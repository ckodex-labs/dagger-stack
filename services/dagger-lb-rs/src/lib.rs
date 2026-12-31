#![forbid(unsafe_code)]
//! Zone Z3: Primary L7 session-affine Dagger 1.0 load balancer (`dagger-lb-rs`).
//!
//! Terminates TLS 1.3 directly using `rustls` + `aws-lc-rs` (AWS-LC FIPS 4.3.0; NIST CMVP #5596 static, OE applicability under audit)
//! to guarantee `TLS_AES_256_GCM_SHA384` + `MLKEM1024`/`SecP384r1MLKEM1024`,
//! enforces SPIFFE/OIDC branch isolation (`ProtectedRw` vs `IsolatedPrRo`),
//! pins active session UUIDs across multi-connection CLI sessions, and places
//! new sessions via bounded-load Rendezvous hashing (FNV-1a 64-bit).

pub mod audit;
pub mod h2;
pub mod pool_config;
pub mod proxy;

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use libdagger_domain::{CachePartition, CacheTrustTier, DomainError};

/// Default TTL for idle session pins before automatic reaping (1 hour).
pub const DEFAULT_PIN_TTL_SECS: u64 = 3600;
/// Hard upper bound on concurrently tracked session pins.
pub const MAX_PINNED_SESSIONS: usize = 16_384;

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnginePool {
    ProtectedRw,
    IsolatedPrRo,
}

impl EnginePool {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProtectedRw => "PROTECTED_RW",
            Self::IsolatedPrRo => "ISOLATED_PR_RO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainState {
    Active,
    Draining,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineNode {
    pub engine_id: String,
    pub pool: EnginePool,
    pub drain_state: DrainState,
    pub active_sessions: u32,
    pub cpu_utilization_bps: u32,
    pub memory_utilization_bps: u32,
    pub unhealthy: bool,
}

impl EngineNode {
    pub fn is_overloaded(&self, max_cpu_bps: u32, max_mem_bps: u32) -> bool {
        self.cpu_utilization_bps >= max_cpu_bps || self.memory_utilization_bps >= max_mem_bps
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub engine_id: String,
    pub pool: EnginePool,
    pub cache_read_only: bool,
    pub spilled_over: bool,
    pub from_existing_pin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LbError {
    NoHealthyEngine(EnginePool),
    PoolMismatch,
}

pub trait SessionRouterPort {
    fn resolve_route(
        &mut self,
        session_uuid: &str,
        workspace_identity: &str,
        check_target: &str,
        protected_branch: bool,
    ) -> Result<RouteDecision, LbError>;
}

/// FNV-1a 64-bit hash matching `specs/conformance/airgap-fixtures/lb-hashring-vectors.json`.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn rendezvous_score(workspace_identity: &str, check_target: &str, engine_id: &str) -> u64 {
    let mut buf =
        Vec::with_capacity(workspace_identity.len() + check_target.len() + engine_id.len() + 2);
    buf.extend_from_slice(workspace_identity.as_bytes());
    buf.push(0);
    buf.extend_from_slice(check_target.as_bytes());
    buf.push(0);
    buf.extend_from_slice(engine_id.as_bytes());
    fnv1a_64(&buf)
}

pub fn rank_engines(workspace_identity: &str, check_target: &str, engines: &[&str]) -> Vec<String> {
    let mut scored: Vec<(u64, &str)> = engines
        .iter()
        .map(|&id| (rendezvous_score(workspace_identity, check_target, id), id))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    scored.into_iter().map(|(_, id)| id.to_string()).collect()
}

pub struct RendezvousRouter {
    engines: Vec<EngineNode>,
    endpoints: HashMap<String, String>,
    pins: HashMap<String, (String, EnginePool, u64)>,
    quarantined_engines: HashSet<String>,
    max_cpu_bps: u32,
    max_mem_bps: u32,
    pin_ttl_secs: u64,
}

impl RendezvousRouter {
    pub fn new(engines: Vec<EngineNode>, max_cpu_bps: u32, max_mem_bps: u32) -> Self {
        Self {
            engines,
            endpoints: HashMap::new(),
            pins: HashMap::new(),
            quarantined_engines: HashSet::new(),
            max_cpu_bps,
            max_mem_bps,
            pin_ttl_secs: DEFAULT_PIN_TTL_SECS,
        }
    }

    pub fn try_new(
        engines: Vec<EngineNode>,
        max_cpu_bps: u32,
        max_mem_bps: u32,
    ) -> Result<Self, String> {
        let mut seen = HashSet::new();
        for node in &engines {
            if node.engine_id.trim().is_empty() {
                return Err("engine_id must not be empty".to_string());
            }
            if !seen.insert(node.engine_id.clone()) {
                return Err(format!("duplicate engine_id '{}'", node.engine_id));
            }
        }
        Ok(Self::new(engines, max_cpu_bps, max_mem_bps))
    }

    #[must_use]
    pub fn is_quarantined(&self, engine_id: &str) -> bool {
        self.quarantined_engines.contains(engine_id)
    }

    pub fn set_pin_ttl_secs(&mut self, secs: u64) {
        self.pin_ttl_secs = secs.max(1);
    }

    /// Reaps session pins idle for at least `pin_ttl_secs` so crashed clients
    /// cannot block `Draining` engines or leak memory.
    pub fn reap_expired_pins(&mut self, now_s: u64) -> usize {
        let before = self.pins.len();
        let ttl = self.pin_ttl_secs;
        self.pins
            .retain(|_, (_, _, last_seen)| now_s.saturating_sub(*last_seen) < ttl);
        before.saturating_sub(self.pins.len())
    }

    pub fn set_endpoint(&mut self, engine_id: impl Into<String>, addr: impl Into<String>) {
        self.endpoints.insert(engine_id.into(), addr.into());
    }

    pub fn endpoint_of(&self, engine_id: &str) -> Option<&str> {
        self.endpoints.get(engine_id).map(String::as_str)
    }

    pub fn start_drain(&mut self, engine_id: &str) {
        if let Some(node) = self.engines.iter_mut().find(|n| n.engine_id == engine_id) {
            node.drain_state = DrainState::Draining;
        }
    }

    pub fn quarantine_engine(&mut self, engine_id: &str) {
        self.quarantined_engines.insert(engine_id.to_string());
        if let Some(node) = self.engines.iter_mut().find(|n| n.engine_id == engine_id) {
            node.unhealthy = true;
            node.drain_state = DrainState::Offline;
        }
        self.pins.retain(|_, (id, _, _)| id != engine_id);
    }

    pub fn recover_engine(&mut self, engine_id: &str) {
        self.quarantined_engines.remove(engine_id);
        if let Some(node) = self.engines.iter_mut().find(|n| n.engine_id == engine_id) {
            node.unhealthy = false;
            node.drain_state = DrainState::Active;
        }
    }

    pub fn release_pin(&mut self, session_uuid: &str) -> bool {
        self.pins.remove(session_uuid).is_some()
    }

    pub fn remaining_pins(&self, engine_id: &str) -> usize {
        self.pins
            .values()
            .filter(|(id, _, _)| id == engine_id)
            .count()
    }

    pub fn reconcile_pool_endpoints(&mut self, pool: EnginePool, specs: &[(String, String)]) {
        self.reap_expired_pins(now_unix_s());
        let mut active_ids: HashSet<String> = HashSet::with_capacity(specs.len());
        for (id, ep) in specs {
            if !active_ids.insert(id.clone()) {
                eprintln!(
                    "dagger-lb-rs: ignoring duplicate engine_id '{id}' in reconcile_pool_endpoints"
                );
                continue;
            }
            if let Some(node) = self.engines.iter_mut().find(|n| n.engine_id == *id) {
                if node.pool != pool {
                    eprintln!("dagger-lb-rs: refusing cross-pool engine_id collision for '{id}'");
                    continue;
                }
                if self.quarantined_engines.contains(id) {
                    node.drain_state = DrainState::Offline;
                    node.unhealthy = true;
                } else {
                    node.drain_state = DrainState::Active;
                    node.unhealthy = false;
                }
            } else {
                let is_q = self.quarantined_engines.contains(id);
                self.engines.push(EngineNode {
                    engine_id: id.clone(),
                    pool,
                    drain_state: if is_q {
                        DrainState::Offline
                    } else {
                        DrainState::Active
                    },
                    active_sessions: 0,
                    cpu_utilization_bps: 1000,
                    memory_utilization_bps: 1000,
                    unhealthy: is_q,
                });
            }
            self.endpoints.insert(id.clone(), ep.clone());
        }

        let to_update: Vec<(usize, DrainState)> = self
            .engines
            .iter()
            .enumerate()
            .filter(|(_, n)| n.pool == pool && !active_ids.contains(&n.engine_id))
            .map(|(idx, n)| {
                let state = if self.quarantined_engines.contains(&n.engine_id) {
                    DrainState::Offline
                } else if self.remaining_pins(&n.engine_id) > 0 {
                    DrainState::Draining
                } else {
                    DrainState::Offline
                };
                (idx, state)
            })
            .collect();
        for (idx, state) in to_update {
            self.engines[idx].drain_state = state;
        }
    }

    pub fn health_json(&self) -> String {
        let active = self
            .engines
            .iter()
            .filter(|n| {
                n.drain_state == DrainState::Active
                    && !n.unhealthy
                    && !self.quarantined_engines.contains(&n.engine_id)
            })
            .count();
        let protected_rw_active = self
            .engines
            .iter()
            .filter(|n| {
                n.pool == EnginePool::ProtectedRw
                    && n.drain_state == DrainState::Active
                    && !n.unhealthy
                    && !self.quarantined_engines.contains(&n.engine_id)
            })
            .count();
        let isolated_pr_ro_active = self
            .engines
            .iter()
            .filter(|n| {
                n.pool == EnginePool::IsolatedPrRo
                    && n.drain_state == DrainState::Active
                    && !n.unhealthy
                    && !self.quarantined_engines.contains(&n.engine_id)
            })
            .count();
        let draining = self
            .engines
            .iter()
            .filter(|n| n.drain_state == DrainState::Draining)
            .count();
        format!(
            "{{\"status\":\"ok\",\"active_engines\":{},\"protected_rw_active\":{},\"isolated_pr_ro_active\":{},\"draining_engines\":{},\"quarantined_engines\":{},\"pinned_sessions\":{}}}",
            active,
            protected_rw_active,
            isolated_pr_ro_active,
            draining,
            self.quarantined_engines.len(),
            self.pins.len()
        )
    }
}

/// Derives the SHA-384 cache volume partition key binding SPIFFE tenant identity,
/// pool trust tier (`protected-rw` vs `isolated-pr-ro`), check target, and policy epoch.
pub fn cache_partition_for(
    spiffe_id: &str,
    pool: EnginePool,
    policy_epoch: &str,
    check_target: &str,
) -> Result<String, DomainError> {
    let tier = match pool {
        EnginePool::ProtectedRw => CacheTrustTier::ProtectedRw,
        EnginePool::IsolatedPrRo => CacheTrustTier::IsolatedPrRo,
    };
    CachePartition::new(spiffe_id, tier, policy_epoch)?.scoped_volume_key(check_target)
}

impl SessionRouterPort for RendezvousRouter {
    fn resolve_route(
        &mut self,
        session_uuid: &str,
        workspace_identity: &str,
        check_target: &str,
        protected_branch: bool,
    ) -> Result<RouteDecision, LbError> {
        let target_pool = if protected_branch {
            EnginePool::ProtectedRw
        } else {
            EnginePool::IsolatedPrRo
        };
        let cache_read_only = !protected_branch;

        let now = now_unix_s();
        self.reap_expired_pins(now);

        // Existing session pins stay sticky (including across Draining until /shutdown completes).
        if let Some((pinned_id, pinned_pool, last_seen)) = self.pins.get_mut(session_uuid) {
            if *pinned_pool != target_pool {
                return Err(LbError::PoolMismatch);
            }
            let pinned_id_clone = pinned_id.clone();
            if let Some(node) = self.engines.iter().find(|n| {
                n.engine_id == pinned_id_clone
                    && n.drain_state != DrainState::Offline
                    && !n.unhealthy
                    && !self.quarantined_engines.contains(&n.engine_id)
            }) {
                *last_seen = now;
                return Ok(RouteDecision {
                    engine_id: node.engine_id.clone(),
                    pool: target_pool,
                    cache_read_only,
                    spilled_over: false,
                    from_existing_pin: true,
                });
            }
        }

        let candidates: Vec<&EngineNode> = self
            .engines
            .iter()
            .filter(|n| {
                n.pool == target_pool
                    && n.drain_state == DrainState::Active
                    && !n.unhealthy
                    && !self.quarantined_engines.contains(&n.engine_id)
            })
            .collect();
        if candidates.is_empty() {
            return Err(LbError::NoHealthyEngine(target_pool));
        }

        let candidate_ids: Vec<&str> = candidates.iter().map(|n| n.engine_id.as_str()).collect();
        let ranked = rank_engines(workspace_identity, check_target, &candidate_ids);

        let mut selected: Option<&str> = None;
        let mut spilled_over = false;
        for (idx, id) in ranked.iter().enumerate() {
            if let Some(node) = candidates.iter().find(|n| n.engine_id == *id)
                && !node.is_overloaded(self.max_cpu_bps, self.max_mem_bps)
            {
                selected = Some(node.engine_id.as_str());
                spilled_over = idx > 0;
                break;
            }
        }
        let chosen = selected.unwrap_or(ranked[0].as_str()).to_string();
        if self.pins.len() >= MAX_PINNED_SESSIONS
            && !self.pins.contains_key(session_uuid)
            && let Some(oldest_key) = self
                .pins
                .iter()
                .min_by_key(|(_, (_, _, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.pins.remove(&oldest_key);
        }
        self.pins
            .insert(session_uuid.to_string(), (chosen.clone(), target_pool, now));

        Ok(RouteDecision {
            engine_id: chosen,
            pool: target_pool,
            cache_read_only,
            spilled_over,
            from_existing_pin: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_golden_hashring_vectors() {
        let engines = [
            "engine-rw-01",
            "engine-rw-02",
            "engine-rw-03",
            "engine-rw-04",
        ];
        assert_eq!(
            rank_engines(
                "git.internal.corp/platform/rust-ci",
                "security-gate",
                &engines
            ),
            vec![
                "engine-rw-04",
                "engine-rw-02",
                "engine-rw-03",
                "engine-rw-01"
            ]
        );
        assert_eq!(
            rank_engines(
                "git.internal.corp/platform/zig-ci",
                "release-matrix",
                &engines
            ),
            vec![
                "engine-rw-03",
                "engine-rw-02",
                "engine-rw-01",
                "engine-rw-04"
            ]
        );
        assert_eq!(
            rank_engines(
                "git.internal.corp/core/ckx-libcontainer",
                "oci-conformance",
                &engines
            ),
            vec![
                "engine-rw-04",
                "engine-rw-01",
                "engine-rw-03",
                "engine-rw-02"
            ]
        );
    }

    #[test]
    fn isolates_pr_pool_spills_over_and_honors_draining_pins() {
        let nodes = vec![
            EngineNode {
                engine_id: "engine-rw-04".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 10,
                cpu_utilization_bps: 9200, // saturated > 8500
                memory_utilization_bps: 5000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "engine-rw-02".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 1,
                cpu_utilization_bps: 2000,
                memory_utilization_bps: 2000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "engine-pr-01".to_string(),
                pool: EnginePool::IsolatedPrRo,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            },
        ];
        let mut router = RendezvousRouter::new(nodes, 8500, 8500);

        // Protected branch spills from saturated engine-rw-04 to engine-rw-02
        let r1 = router
            .resolve_route(
                "sess-1",
                "git.internal.corp/platform/rust-ci",
                "security-gate",
                true,
            )
            .unwrap();
        assert_eq!(r1.engine_id, "engine-rw-02");
        assert!(r1.spilled_over);
        assert!(!r1.cache_read_only);

        // Draining engine-rw-02 still serves existing pinned session
        router.start_drain("engine-rw-02");
        assert_eq!(router.remaining_pins("engine-rw-02"), 1);
        let r2 = router
            .resolve_route(
                "sess-1",
                "git.internal.corp/platform/rust-ci",
                "security-gate",
                true,
            )
            .unwrap();
        assert_eq!(r2.engine_id, "engine-rw-02");
        assert!(r2.from_existing_pin);

        assert!(router.release_pin("sess-1"));
        assert_eq!(router.remaining_pins("engine-rw-02"), 0);

        // PR branch routes strictly to IsolatedPrRo with read-only cache
        let pr = router
            .resolve_route(
                "sess-pr",
                "git.internal.corp/platform/rust-ci",
                "security-gate",
                false,
            )
            .unwrap();
        assert_eq!(pr.engine_id, "engine-pr-01");
        assert_eq!(pr.pool, EnginePool::IsolatedPrRo);
        assert!(pr.cache_read_only);
    }

    #[test]
    fn quarantine_evicts_pins_fails_over_and_recovers_cleanly() {
        let nodes = vec![
            EngineNode {
                engine_id: "engine-rw-01".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            },
            EngineNode {
                engine_id: "engine-rw-02".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            },
        ];
        let mut router = RendezvousRouter::new(nodes, 8500, 8500);
        let d1 = router
            .resolve_route("sess-q", "ws", "security-gate", true)
            .unwrap();
        let first_id = d1.engine_id.clone();

        // Quarantining the pinned engine evicts its pin and routes to the healthy peer
        router.quarantine_engine(&first_id);
        assert_eq!(router.remaining_pins(&first_id), 0);
        let d2 = router
            .resolve_route("sess-q", "ws", "security-gate", true)
            .unwrap();
        assert_ne!(d2.engine_id, first_id);
        assert!(!d2.from_existing_pin);

        // Recovering restores Active + healthy status
        router.recover_engine(&first_id);
        assert_eq!(
            router
                .engines
                .iter()
                .filter(|n| !n.unhealthy && n.drain_state == DrainState::Active)
                .count(),
            2
        );

        // Cache partition matches SHA-384 deterministic format & isolates tiers/epochs
        let k_rw = cache_partition_for(
            "spiffe://ckodex.internal/ci/protected/main",
            EnginePool::ProtectedRw,
            "epoch-v1",
            "security-gate",
        )
        .unwrap();
        let k_pr = cache_partition_for(
            "spiffe://ckodex.internal/ci/protected/main",
            EnginePool::IsolatedPrRo,
            "epoch-v1",
            "security-gate",
        )
        .unwrap();
        assert_eq!(
            k_rw,
            "ckx-1d16a35f2a20-protected-rw-security-gate-b0191120988e"
        );
        assert!(k_pr.contains("-isolated-pr-ro-security-gate-"));
        assert_ne!(k_rw, k_pr);
        assert!(
            cache_partition_for(
                "spiffe://ckodex.internal/ci/pr/1",
                EnginePool::IsolatedPrRo,
                "epoch-v1",
                "../bad"
            )
            .is_err()
        );
    }

    #[test]
    fn pins_expire_after_ttl_and_unblock_draining_engines() {
        let mut router = RendezvousRouter::new(
            vec![EngineNode {
                engine_id: "engine-rw-01".to_string(),
                pool: EnginePool::ProtectedRw,
                drain_state: DrainState::Active,
                active_sessions: 0,
                cpu_utilization_bps: 1000,
                memory_utilization_bps: 1000,
                unhealthy: false,
            }],
            8500,
            8500,
        );
        router.set_pin_ttl_secs(60);
        let d = router
            .resolve_route("sess-stale", "ws", "chk", true)
            .unwrap();
        assert_eq!(d.engine_id, "engine-rw-01");
        router.start_drain("engine-rw-01");
        assert_eq!(router.remaining_pins("engine-rw-01"), 1);

        let reaped = router.reap_expired_pins(now_unix_s().saturating_add(120));
        assert_eq!(reaped, 1);
        assert_eq!(router.remaining_pins("engine-rw-01"), 0);
    }
}
