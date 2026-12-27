#![forbid(unsafe_code)]
//! Composable, governed engineering workflow runner built on the zero-crypto Rust SDK.
//!
//! Demonstrates wave-based parallel execution, bounded dynamic fan-out, cooperative
//! cancellation, explicit cache-mode declarations, upstream failure propagation
//! (`Skipped` instead of silent pass), and strict fan-in completeness via
//! [`libdagger_domain::lifecycle`].

use std::collections::{BTreeMap, BTreeSet};
use std::thread;
use std::time::Instant;

use libdagger_domain::{
    DomainError, FanInSummary, NodeOutcome, NodeVerdict, WorkflowGraphPolicy, WorkflowNodeSpec,
    evaluate_fan_in, validate_workflow_graph,
};
use libdagger_ffi::DaggerStatus;

use crate::resilience::ResilientExecutor;
use crate::{CancelToken, DaggerClient, SdkError};

/// Explicit cache posture for a workflow execution run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheMode {
    /// Governed reuse under an isolated partition key.
    Governed { partition_key: String },
    /// Empty-cache clean-room execution for independent reproduction.
    FreshCleanRoom,
}

/// Output returned by an individual workflow node closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeExecutionOutput {
    pub verdict: NodeVerdict,
    pub evidence_sha384: String,
    pub detail: String,
}

/// Execution report produced by [`GovernedDagRunner::execute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowExecutionReport {
    pub waves: Vec<Vec<String>>,
    pub outcomes: BTreeMap<String, NodeOutcome>,
    pub fan_in: FanInSummary,
    pub total_duration_ms: u64,
    pub cache_mode: CacheMode,
}

/// Per-node execution context injected into node closures.
pub struct WorkflowContext<'a> {
    pub node_id: &'a str,
    pub client: &'a DaggerClient,
    pub executor: &'a ResilientExecutor,
    pub cache_mode: &'a CacheMode,
    pub cancel: Option<&'a CancelToken>,
}

/// Thread-safe node execution closure.
pub type NodeFn =
    Box<dyn Fn(&WorkflowContext<'_>) -> Result<NodeExecutionOutput, SdkError> + Send + Sync>;

fn domain_err_to_sdk(err: DomainError) -> SdkError {
    let code = match err {
        DomainError::CryptoPolicyViolation(_) => DaggerStatus::ErrScopeAuthorityViolation as i32,
        DomainError::Cancelled => DaggerStatus::ErrCancelled as i32,
        _ => DaggerStatus::ErrInvalidArg as i32,
    };
    SdkError {
        code,
        message: err.to_string(),
    }
}

/// Composable, bounded, governed DAG workflow runner over [`DaggerClient`].
pub struct GovernedDagRunner {
    policy: WorkflowGraphPolicy,
    nodes: Vec<(WorkflowNodeSpec, NodeFn)>,
}

impl GovernedDagRunner {
    #[must_use]
    pub fn new(policy: WorkflowGraphPolicy) -> Self {
        Self {
            policy,
            nodes: Vec::new(),
        }
    }

    pub fn add_node<F>(&mut self, spec: WorkflowNodeSpec, f: F) -> Result<(), SdkError>
    where
        F: Fn(&WorkflowContext<'_>) -> Result<NodeExecutionOutput, SdkError>
            + Send
            + Sync
            + 'static,
    {
        if self.nodes.len() >= self.policy.max_nodes {
            return Err(SdkError {
                code: DaggerStatus::ErrScopeBudgetExhausted as i32,
                message: format!("workflow max_nodes ({}) reached", self.policy.max_nodes),
            });
        }
        self.nodes.push((spec, Box::new(f)));
        Ok(())
    }

    /// Expands a dynamic matrix while enforcing `policy.max_dynamic_expansion`,
    /// `policy.max_nodes`, and duplicate node-ID rejection atomically before mutating `self.nodes`.
    pub fn expand_dynamic<T, F>(&mut self, items: &[T], mut build: F) -> Result<usize, SdkError>
    where
        F: FnMut(&T) -> Result<(WorkflowNodeSpec, NodeFn), SdkError>,
    {
        let existing_dynamic = self.nodes.iter().filter(|(s, _)| s.dynamic).count();
        let next_dynamic = existing_dynamic.saturating_add(items.len());
        if next_dynamic > self.policy.max_dynamic_expansion {
            return Err(SdkError {
                code: DaggerStatus::ErrScopeBudgetExhausted as i32,
                message: format!(
                    "dynamic expansion {next_dynamic} exceeds max_dynamic_expansion {}",
                    self.policy.max_dynamic_expansion
                ),
            });
        }
        if self.nodes.len().saturating_add(items.len()) > self.policy.max_nodes {
            return Err(SdkError {
                code: DaggerStatus::ErrScopeBudgetExhausted as i32,
                message: format!("workflow max_nodes ({}) reached", self.policy.max_nodes),
            });
        }
        let mut seen: BTreeSet<String> = self.nodes.iter().map(|(s, _)| s.id.clone()).collect();
        let mut staged: Vec<(WorkflowNodeSpec, NodeFn)> = Vec::with_capacity(items.len());
        for item in items {
            let (mut spec, f) = build(item)?;
            spec.dynamic = true;
            if !seen.insert(spec.id.clone()) {
                return Err(SdkError {
                    code: DaggerStatus::ErrInvalidArg as i32,
                    message: format!("duplicate workflow node id '{}'", spec.id),
                });
            }
            staged.push((spec, f));
        }
        let added = staged.len();
        self.nodes.extend(staged);
        Ok(added)
    }

    /// Validates the full graph and executes topological waves with bounded parallelism.
    pub fn execute(
        &self,
        client: &DaggerClient,
        executor: &ResilientExecutor,
        cache_mode: CacheMode,
        cancel: Option<&CancelToken>,
    ) -> Result<WorkflowExecutionReport, SdkError> {
        let specs: Vec<WorkflowNodeSpec> = self.nodes.iter().map(|(s, _)| s.clone()).collect();
        let waves = validate_workflow_graph(&specs, &self.policy).map_err(domain_err_to_sdk)?;

        let node_map: BTreeMap<&str, (&WorkflowNodeSpec, &NodeFn)> = self
            .nodes
            .iter()
            .map(|(s, f)| (s.id.as_str(), (s, f)))
            .collect();

        let started = Instant::now();
        let mut outcomes: BTreeMap<String, NodeOutcome> = BTreeMap::new();
        let max_par = self.policy.max_parallelism.max(1);

        for wave in &waves {
            let mut to_run: Vec<(&WorkflowNodeSpec, &NodeFn)> = Vec::new();
            for node_id in wave {
                let Some((spec, func)) = node_map.get(node_id.as_str()) else {
                    return Err(SdkError {
                        code: DaggerStatus::ErrInternal as i32,
                        message: format!("workflow validator returned unknown node id '{node_id}'"),
                    });
                };
                if cancel.is_some_and(CancelToken::is_cancelled) {
                    outcomes.insert(
                        spec.id.clone(),
                        NodeOutcome {
                            node_id: spec.id.clone(),
                            mandatory: spec.mandatory,
                            verdict: NodeVerdict::Cancelled,
                            duration_ms: 0,
                            evidence_sha384: String::new(),
                            detail: "cancelled before dispatch".to_string(),
                        },
                    );
                    continue;
                }
                let failed_dep = spec.deps.iter().find(|dep| {
                    outcomes
                        .get(dep.as_str())
                        .is_none_or(|o| o.verdict != NodeVerdict::Passed)
                });
                if let Some(dep_id) = failed_dep {
                    outcomes.insert(
                        spec.id.clone(),
                        NodeOutcome {
                            node_id: spec.id.clone(),
                            mandatory: spec.mandatory,
                            verdict: NodeVerdict::Skipped,
                            duration_ms: 0,
                            evidence_sha384: String::new(),
                            detail: format!("upstream dependency '{dep_id}' did not pass"),
                        },
                    );
                    continue;
                }
                to_run.push((spec, func));
            }

            for chunk in to_run.chunks(max_par) {
                let chunk_results: Vec<NodeOutcome> = thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(chunk.len());
                    for (spec, func) in chunk {
                        let ctx = WorkflowContext {
                            node_id: &spec.id,
                            client,
                            executor,
                            cache_mode: &cache_mode,
                            cancel,
                        };
                        let t_dispatch = Instant::now();
                        let h = scope.spawn(move || {
                            let t0 = Instant::now();
                            let res = func(&ctx);
                            let dur = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
                            match res {
                                Ok(out) => NodeOutcome {
                                    node_id: spec.id.clone(),
                                    mandatory: spec.mandatory,
                                    verdict: out.verdict,
                                    duration_ms: dur,
                                    evidence_sha384: out.evidence_sha384,
                                    detail: out.detail,
                                },
                                Err(err) if err.code == DaggerStatus::ErrCancelled as i32 => {
                                    NodeOutcome {
                                        node_id: spec.id.clone(),
                                        mandatory: spec.mandatory,
                                        verdict: NodeVerdict::Cancelled,
                                        duration_ms: dur,
                                        evidence_sha384: String::new(),
                                        detail: err.message,
                                    }
                                }
                                Err(err) => NodeOutcome {
                                    node_id: spec.id.clone(),
                                    mandatory: spec.mandatory,
                                    verdict: NodeVerdict::Failed,
                                    duration_ms: dur,
                                    evidence_sha384: String::new(),
                                    detail: err.message,
                                },
                            }
                        });
                        handles.push((spec, t_dispatch, h));
                    }
                    handles
                        .into_iter()
                        .map(|(spec, t_dispatch, h)| match h.join() {
                            Ok(outcome) => outcome,
                            Err(payload) => {
                                let reason = payload
                                    .downcast_ref::<&str>()
                                    .map(|s| (*s).to_string())
                                    .or_else(|| payload.downcast_ref::<String>().cloned())
                                    .unwrap_or_else(|| "unknown panic payload".to_string());
                                NodeOutcome {
                                    node_id: spec.id.clone(),
                                    mandatory: spec.mandatory,
                                    verdict: NodeVerdict::Failed,
                                    duration_ms: u64::try_from(t_dispatch.elapsed().as_millis())
                                        .unwrap_or(u64::MAX),
                                    evidence_sha384: String::new(),
                                    detail: format!("worker thread panicked: {reason}"),
                                }
                            }
                        })
                        .collect()
                });
                for outcome in chunk_results {
                    outcomes.insert(outcome.node_id.clone(), outcome);
                }
            }
        }

        let fan_in = evaluate_fan_in(&specs, &outcomes);
        let total_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(WorkflowExecutionReport {
            waves,
            outcomes,
            fan_in,
            total_duration_ms,
            cache_mode,
        })
    }

    /// Returns the set of registered mandatory node IDs.
    #[must_use]
    pub fn mandatory_ids(&self) -> BTreeSet<String> {
        self.nodes
            .iter()
            .filter(|(s, _)| s.mandatory)
            .map(|(s, _)| s.id.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resilience::{CircuitBreaker, RetryPolicy};
    use crate::v1::Query;
    use crate::{CryptoProfile, DaggerRuntime};
    use libdagger_domain::{CacheClass, EngineeringStream, LifecyclePhase};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn read_http_request(sock: &mut std::net::TcpStream) -> Result<String, String> {
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF reading headers".to_string());
            }
            data.extend_from_slice(&chunk[..n]);
            if let Some(idx) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break idx + 4;
            }
        };
        let headers = String::from_utf8_lossy(&data[..header_end]);
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while data.len().saturating_sub(header_end) < content_len {
            let n = sock
                .read(&mut chunk)
                .map_err(|e| format!("read body: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF reading body".to_string());
            }
            data.extend_from_slice(&chunk[..n]);
        }
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    fn spawn_mock_dagger() -> (
        String,
        Arc<AtomicBool>,
        thread::JoinHandle<Result<(), String>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let h = thread::spawn(move || -> Result<(), String> {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        sock.set_nonblocking(false)
                            .map_err(|e| format!("set_nonblocking: {e}"))?;
                        let _ = read_http_request(&mut sock)?;
                        let body = r#"{"data":{"version":"v1.0.0+workflow-test"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(resp.as_bytes())
                            .map_err(|e| format!("write: {e}"))?;
                        sock.flush().map_err(|e| format!("flush: {e}"))?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => return Err(format!("accept: {e}")),
                }
            }
            Ok(())
        });
        (format!("http://{addr}/query"), stop, h)
    }

    fn spec(id: &str, deps: &[&str], mandatory: bool) -> WorkflowNodeSpec {
        WorkflowNodeSpec {
            id: id.to_string(),
            phase: LifecyclePhase::Day0Engineering,
            stream: EngineeringStream::Verification,
            deps: deps.iter().map(|d| (*d).to_string()).collect(),
            mandatory,
            dynamic: false,
            cache_class: CacheClass::Build,
            max_retries: 1,
        }
    }

    #[test]
    fn workflow_executes_parallel_waves_dynamic_fanout_and_propagates_failure() {
        let _ = DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, false);
        let (uri, stop, srv) = spawn_mock_dagger();
        let client = DaggerClient::open(&uri).unwrap();
        let exec = ResilientExecutor::new(
            RetryPolicy::default(),
            CircuitBreaker::new(3, Duration::from_secs(10)),
        );

        let policy = WorkflowGraphPolicy {
            max_nodes: 8,
            max_parallelism: 2,
            max_dynamic_expansion: 2,
            mandatory_node_ids: BTreeSet::from(["root".to_string(), "fanin".to_string()]),
        };
        let mut runner = GovernedDagRunner::new(policy.clone());
        runner
            .add_node(spec("root", &[], true), |ctx| {
                let ver = Query::new(ctx.client).version()?;
                Ok(NodeExecutionOutput {
                    verdict: NodeVerdict::Passed,
                    evidence_sha384: "a".repeat(96),
                    detail: ver,
                })
            })
            .unwrap();
        runner
            .expand_dynamic(&["crate-a", "crate-b"], |name| {
                let nm = (*name).to_string();
                let mut sp = spec(&nm, &["root"], true);
                sp.dynamic = true;
                Ok((
                    sp,
                    Box::new(move |ctx: &WorkflowContext<'_>| {
                        let _ = Query::new(ctx.client).version()?;
                        Ok(NodeExecutionOutput {
                            verdict: NodeVerdict::Passed,
                            evidence_sha384: "b".repeat(96),
                            detail: format!("verified {}", ctx.node_id),
                        })
                    }),
                ))
            })
            .unwrap();
        runner
            .add_node(spec("fanin", &["crate-a", "crate-b"], true), |_| {
                Ok(NodeExecutionOutput {
                    verdict: NodeVerdict::Passed,
                    evidence_sha384: "c".repeat(96),
                    detail: "complete".to_string(),
                })
            })
            .unwrap();

        let report = runner
            .execute(&client, &exec, CacheMode::FreshCleanRoom, None)
            .unwrap();
        assert!(report.fan_in.complete);
        assert_eq!(report.fan_in.passed, 4);
        assert_eq!(report.waves.len(), 3);

        // Upstream failure skips downstream and marks fan-in incomplete
        let mut failing = GovernedDagRunner::new(policy);
        failing
            .add_node(spec("root", &[], true), |_| {
                Err(SdkError {
                    code: DaggerStatus::ErrInternal as i32,
                    message: "boom".to_string(),
                })
            })
            .unwrap();
        failing
            .add_node(spec("fanin", &["root"], true), |_| {
                Ok(NodeExecutionOutput {
                    verdict: NodeVerdict::Passed,
                    evidence_sha384: String::new(),
                    detail: "should not run".to_string(),
                })
            })
            .unwrap();
        let fail_rep = failing
            .execute(&client, &exec, CacheMode::FreshCleanRoom, None)
            .unwrap();
        assert!(!fail_rep.fan_in.complete);
        assert_eq!(fail_rep.fan_in.failed, 1);
        assert_eq!(fail_rep.fan_in.skipped, 1);

        // Missing mandatory node fails closed before execution
        let incomplete = GovernedDagRunner::new(WorkflowGraphPolicy {
            mandatory_node_ids: BTreeSet::from(["missing-mandatory".to_string()]),
            max_nodes: 4,
            max_parallelism: 1,
            max_dynamic_expansion: 1,
        });
        assert!(
            incomplete
                .execute(&client, &exec, CacheMode::FreshCleanRoom, None)
                .is_err()
        );

        stop.store(true, Ordering::SeqCst);
        srv.join().unwrap().unwrap();
    }

    #[test]
    fn workflow_maps_panicked_worker_to_failed_and_validates_expand_dynamic_atomically() {
        let _ = DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, false);
        let client = DaggerClient::open("unix:///tmp/nonexistent-workflow-panic.sock").unwrap();
        let exec = ResilientExecutor::new(
            RetryPolicy::default(),
            CircuitBreaker::new(3, Duration::from_secs(10)),
        );
        let policy = WorkflowGraphPolicy {
            max_nodes: 3,
            max_parallelism: 2,
            max_dynamic_expansion: 3,
            mandatory_node_ids: BTreeSet::from(["root".to_string()]),
        };

        let mut runner = GovernedDagRunner::new(policy.clone());
        runner
            .add_node(spec("root", &[], true), |_| {
                panic!("simulated worker panic");
            })
            .unwrap();
        runner
            .add_node(spec("after", &["root"], true), |_| {
                Ok(NodeExecutionOutput {
                    verdict: NodeVerdict::Passed,
                    evidence_sha384: String::new(),
                    detail: "must be skipped".to_string(),
                })
            })
            .unwrap();

        let report = runner
            .execute(&client, &exec, CacheMode::FreshCleanRoom, None)
            .unwrap();
        assert!(!report.fan_in.complete);
        let root_out = report.outcomes.get("root").unwrap();
        assert_eq!(root_out.verdict, NodeVerdict::Failed);
        assert!(root_out.detail.contains("panicked"));
        assert_eq!(
            report.outcomes.get("after").unwrap().verdict,
            NodeVerdict::Skipped
        );

        // Atomic duplicate rejection leaves existing nodes untouched
        let mut atomic = GovernedDagRunner::new(policy);
        atomic
            .add_node(spec("root", &[], true), |_| {
                Ok(NodeExecutionOutput {
                    verdict: NodeVerdict::Passed,
                    evidence_sha384: String::new(),
                    detail: "ok".to_string(),
                })
            })
            .unwrap();
        let dup_err = atomic
            .expand_dynamic(&["dyn-1", "root"], |name| {
                Ok((
                    spec(name, &[], false),
                    Box::new(|_| {
                        Ok(NodeExecutionOutput {
                            verdict: NodeVerdict::Passed,
                            evidence_sha384: String::new(),
                            detail: "ok".to_string(),
                        })
                    }),
                ))
            })
            .unwrap_err();
        assert_eq!(dup_err.code, DaggerStatus::ErrInvalidArg as i32);
        assert_eq!(atomic.nodes.len(), 1);
    }
}
