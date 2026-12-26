#![forbid(unsafe_code)]
//! Typed Dagger `v1.0.0-beta.32` fluent builders backed strictly by [`crate::DaggerClient`].
//!
//! Zero direct network or cryptography code exists here: every query is compiled
//! deterministically to GraphQL and executed through Zone Z2 `libdagger-ffi`.

use std::fmt::Write as _;

use crate::{DaggerClient, SdkError};

/// Cache sharing mode matching Dagger 1.0 `CacheSharingMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheSharingMode {
    Shared,
    Private,
    Locked,
}

impl CacheSharingMode {
    #[must_use]
    pub fn as_gql_enum(&self) -> &'static str {
        match self {
            Self::Shared => "SHARED",
            Self::Private => "PRIVATE",
            Self::Locked => "LOCKED",
        }
    }
}

/// Merge conflict policy matching Dagger `v1.0.0-beta.32` `ChangesetsMergeConflict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangesetMergeConflict {
    FailEarly,
    Fail,
}

impl ChangesetMergeConflict {
    #[must_use]
    pub fn as_gql_enum(&self) -> &'static str {
        match self {
            Self::FailEarly => "FAIL_EARLY",
            Self::Fail => "FAIL",
        }
    }
}

/// Options for [`Workspace::directory`], preventing accidental cache-busting (`target/`, `.git/`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceDirectoryOpts {
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub gitignore: Option<bool>,
}

/// Security-hardening options for [`Container::with_exec`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WithExecOpts {
    pub disable_dagger_in_dagger: Option<bool>,
    pub insecure_root_capabilities: Option<bool>,
    pub expand: Option<bool>,
}

#[derive(Debug, Clone)]
enum ArgLit {
    Str(String),
    Bool(bool),
    Enum(&'static str),
    StrList(Vec<String>),
}

impl ArgLit {
    fn format_gql(&self, out: &mut String) {
        match self {
            Self::Str(s) => write_gql_str(out, s),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Enum(e) => out.push_str(e),
            Self::StrList(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_gql_str(out, item);
                }
                out.push(']');
            }
        }
    }
}

fn write_gql_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone)]
struct SelectionStep {
    field: String,
    args: Vec<(String, ArgLit)>,
}

#[derive(Debug, Clone, Default)]
struct SelectionChain {
    steps: Vec<SelectionStep>,
}

impl SelectionChain {
    fn push(&self, field: &str, args: Vec<(&str, ArgLit)>) -> Self {
        let mut next = self.clone();
        next.steps.push(SelectionStep {
            field: field.to_string(),
            args: args.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        });
        next
    }

    fn build_gql(&self) -> String {
        let mut out = String::from("{");
        for (i, step) in self.steps.iter().enumerate() {
            if i > 0 {
                out.push('{');
            }
            out.push_str(&step.field);
            if !step.args.is_empty() {
                out.push('(');
                for (j, (k, v)) in step.args.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    let _ = write!(&mut out, "{k}:");
                    v.format_gql(&mut out);
                }
                out.push(')');
            }
        }
        for _ in 0..self.steps.len() {
            out.push('}');
        }
        out
    }
}

fn execute_leaf(client: &DaggerClient, chain: &SelectionChain) -> Result<String, SdkError> {
    let gql = chain.build_gql();
    let resp = client.execute_graphql(&gql, None)?;
    if resp.contains("\"errors\"") && !resp.contains("\"data\"") {
        return Err(SdkError {
            code: 12,
            message: format!("GraphQL domain error: {resp}"),
        });
    }
    Ok(extract_leaf_scalar(&resp).unwrap_or(resp))
}

fn extract_leaf_scalar(json: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut pos = 0usize;
    let mut last_scalar: Option<String> = None;

    while pos < bytes.len() {
        match bytes[pos] {
            b'"' => {
                let start = pos + 1;
                pos += 1;
                while pos < bytes.len() {
                    if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                        pos += 2;
                    } else if bytes[pos] == b'"' {
                        break;
                    } else {
                        pos += 1;
                    }
                }
                let end = pos;
                if pos < bytes.len() {
                    pos += 1;
                }
                let mut kpos = pos;
                while kpos < bytes.len() && bytes[kpos].is_ascii_whitespace() {
                    kpos += 1;
                }
                if kpos >= bytes.len() || bytes[kpos] != b':' {
                    last_scalar = Some(decode_json_str(&json[start..end]));
                }
            }
            b't' if json[pos..].starts_with("true") => {
                last_scalar = Some("true".to_string());
                pos += 4;
            }
            b'f' if json[pos..].starts_with("false") => {
                last_scalar = Some("false".to_string());
                pos += 5;
            }
            _ => pos += 1,
        }
    }

    last_scalar
}

fn decode_json_str(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Root Dagger 1.0 API entry point (`client.dag()`).
#[derive(Clone)]
pub struct Query<'a> {
    client: &'a DaggerClient,
}

impl<'a> Query<'a> {
    #[must_use]
    pub fn new(client: &'a DaggerClient) -> Self {
        Self { client }
    }

    pub fn version(&self) -> Result<String, SdkError> {
        let chain = SelectionChain::default().push("version", Vec::new());
        execute_leaf(self.client, &chain)
    }

    #[must_use]
    pub fn container(&self, platform: Option<&str>) -> Container<'a> {
        let mut args = Vec::new();
        if let Some(p) = platform {
            args.push(("platform", ArgLit::Str(p.to_string())));
        }
        Container {
            client: self.client,
            chain: SelectionChain::default().push("container", args),
        }
    }

    #[must_use]
    pub fn directory(&self) -> Directory<'a> {
        Directory {
            client: self.client,
            chain: SelectionChain::default().push("directory", Vec::new()),
        }
    }

    #[must_use]
    pub fn cache_volume(&self, key: &str, sharing: Option<CacheSharingMode>) -> CacheVolume<'a> {
        let mut args = vec![("key", ArgLit::Str(key.to_string()))];
        if let Some(s) = sharing {
            args.push(("sharing", ArgLit::Enum(s.as_gql_enum())));
        }
        CacheVolume {
            client: self.client,
            chain: SelectionChain::default().push("cacheVolume", args),
        }
    }

    #[must_use]
    pub fn workspace(&self) -> Workspace<'a> {
        Workspace {
            client: self.client,
            chain: SelectionChain::default().push("workspace", Vec::new()),
        }
    }

    #[must_use]
    pub fn changeset(&self) -> Changeset<'a> {
        Changeset {
            client: self.client,
            chain: SelectionChain::default().push("changeset", Vec::new()),
        }
    }

    #[must_use]
    pub fn set_secret(&self, name: &str, plaintext: &str) -> Secret<'a> {
        Secret {
            client: self.client,
            chain: SelectionChain::default().push(
                "setSecret",
                vec![
                    ("name", ArgLit::Str(name.to_string())),
                    ("plaintext", ArgLit::Str(plaintext.to_string())),
                ],
            ),
        }
    }
}

#[derive(Clone)]
pub struct Container<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> Container<'a> {
    #[must_use]
    pub fn gql_query(&self) -> String {
        self.chain.build_gql()
    }

    #[must_use]
    pub fn from(self, address: &str) -> Self {
        Self {
            client: self.client,
            chain: self
                .chain
                .push("from", vec![("address", ArgLit::Str(address.to_string()))]),
        }
    }

    #[must_use]
    pub fn with_workdir(self, path: &str) -> Self {
        Self {
            client: self.client,
            chain: self
                .chain
                .push("withWorkdir", vec![("path", ArgLit::Str(path.to_string()))]),
        }
    }

    #[must_use]
    pub fn with_env_variable(self, name: &str, value: &str) -> Self {
        Self {
            client: self.client,
            chain: self.chain.push(
                "withEnvVariable",
                vec![
                    ("name", ArgLit::Str(name.to_string())),
                    ("value", ArgLit::Str(value.to_string())),
                ],
            ),
        }
    }

    #[must_use]
    pub fn with_new_file(self, path: &str, contents: &str) -> Self {
        Self {
            client: self.client,
            chain: self.chain.push(
                "withNewFile",
                vec![
                    ("path", ArgLit::Str(path.to_string())),
                    ("contents", ArgLit::Str(contents.to_string())),
                ],
            ),
        }
    }

    #[must_use]
    pub fn with_mounted_cache(
        self,
        path: &str,
        cache_id: &str,
        sharing: Option<CacheSharingMode>,
    ) -> Self {
        let mut args = vec![
            ("path", ArgLit::Str(path.to_string())),
            ("cache", ArgLit::Str(cache_id.to_string())),
        ];
        if let Some(s) = sharing {
            args.push(("sharing", ArgLit::Enum(s.as_gql_enum())));
        }
        Self {
            client: self.client,
            chain: self.chain.push("withMountedCache", args),
        }
    }

    #[must_use]
    pub fn with_exec(self, args: &[&str], opts: WithExecOpts) -> Self {
        let mut gql_args = vec![(
            "args",
            ArgLit::StrList(args.iter().map(|s| (*s).to_string()).collect()),
        )];
        if let Some(v) = opts.disable_dagger_in_dagger {
            gql_args.push(("disableDaggerInDagger", ArgLit::Bool(v)));
        }
        if let Some(v) = opts.insecure_root_capabilities {
            gql_args.push(("insecureRootCapabilities", ArgLit::Bool(v)));
        }
        if let Some(v) = opts.expand {
            gql_args.push(("expand", ArgLit::Bool(v)));
        }
        Self {
            client: self.client,
            chain: self.chain.push("withExec", gql_args),
        }
    }

    #[must_use]
    pub fn directory(self, path: &str) -> Directory<'a> {
        Directory {
            client: self.client,
            chain: self
                .chain
                .push("directory", vec![("path", ArgLit::Str(path.to_string()))]),
        }
    }

    pub fn stdout(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("stdout", Vec::new()))
    }

    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }

    pub fn sync(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("sync", Vec::new()))
    }
}

#[derive(Clone)]
pub struct Directory<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> Directory<'a> {
    #[must_use]
    pub fn gql_query(&self) -> String {
        self.chain.build_gql()
    }

    #[must_use]
    pub fn with_new_file(self, path: &str, contents: &str) -> Self {
        Self {
            client: self.client,
            chain: self.chain.push(
                "withNewFile",
                vec![
                    ("path", ArgLit::Str(path.to_string())),
                    ("contents", ArgLit::Str(contents.to_string())),
                ],
            ),
        }
    }

    #[must_use]
    pub fn file(self, path: &str) -> File<'a> {
        File {
            client: self.client,
            chain: self
                .chain
                .push("file", vec![("path", ArgLit::Str(path.to_string()))]),
        }
    }

    #[must_use]
    pub fn directory(self, path: &str) -> Self {
        Self {
            client: self.client,
            chain: self
                .chain
                .push("directory", vec![("path", ArgLit::Str(path.to_string()))]),
        }
    }

    #[must_use]
    pub fn changes(self, from_dir_id: &str) -> Changeset<'a> {
        Changeset {
            client: self.client,
            chain: self.chain.push(
                "changes",
                vec![("from", ArgLit::Str(from_dir_id.to_string()))],
            ),
        }
    }

    #[must_use]
    pub fn with_changes(self, changeset_id: &str) -> Self {
        Self {
            client: self.client,
            chain: self.chain.push(
                "withChanges",
                vec![("changes", ArgLit::Str(changeset_id.to_string()))],
            ),
        }
    }

    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }
}

#[derive(Clone)]
pub struct File<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> File<'a> {
    pub fn contents(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("contents", Vec::new()))
    }

    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }
}

#[derive(Clone)]
pub struct Workspace<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> Workspace<'a> {
    #[must_use]
    pub fn directory(self, path: &str, opts: WorkspaceDirectoryOpts) -> Directory<'a> {
        let mut args = vec![("path", ArgLit::Str(path.to_string()))];
        if !opts.exclude.is_empty() {
            args.push(("exclude", ArgLit::StrList(opts.exclude)));
        }
        if !opts.include.is_empty() {
            args.push(("include", ArgLit::StrList(opts.include)));
        }
        if let Some(g) = opts.gitignore {
            args.push(("gitignore", ArgLit::Bool(g)));
        }
        Directory {
            client: self.client,
            chain: self.chain.push("directory", args),
        }
    }

    #[must_use]
    pub fn file(self, path: &str) -> File<'a> {
        File {
            client: self.client,
            chain: self
                .chain
                .push("file", vec![("path", ArgLit::Str(path.to_string()))]),
        }
    }

    #[must_use]
    pub fn changeset(self) -> Changeset<'a> {
        Changeset {
            client: self.client,
            chain: self.chain.push("changeset", Vec::new()),
        }
    }
}

#[derive(Clone)]
pub struct Changeset<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> Changeset<'a> {
    #[must_use]
    pub fn gql_query(&self) -> String {
        self.chain.build_gql()
    }

    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }

    #[must_use]
    pub fn filter(self, include: &[&str], exclude: &[&str]) -> Self {
        let mut args = Vec::new();
        if !include.is_empty() {
            args.push((
                "include",
                ArgLit::StrList(include.iter().map(|s| (*s).to_string()).collect()),
            ));
        }
        if !exclude.is_empty() {
            args.push((
                "exclude",
                ArgLit::StrList(exclude.iter().map(|s| (*s).to_string()).collect()),
            ));
        }
        Self {
            client: self.client,
            chain: self.chain.push("filter", args),
        }
    }

    #[must_use]
    pub fn as_patch(self) -> File<'a> {
        File {
            client: self.client,
            chain: self.chain.push("asPatch", Vec::new()),
        }
    }

    #[must_use]
    pub fn layer(self) -> Directory<'a> {
        Directory {
            client: self.client,
            chain: self.chain.push("layer", Vec::new()),
        }
    }

    #[must_use]
    pub fn before(self) -> Directory<'a> {
        Directory {
            client: self.client,
            chain: self.chain.push("before", Vec::new()),
        }
    }

    #[must_use]
    pub fn after(self) -> Directory<'a> {
        Directory {
            client: self.client,
            chain: self.chain.push("after", Vec::new()),
        }
    }

    #[must_use]
    pub fn with_changeset(
        self,
        changeset_id: &str,
        on_conflict: Option<ChangesetMergeConflict>,
    ) -> Self {
        let mut args = vec![("changes", ArgLit::Str(changeset_id.to_string()))];
        if let Some(c) = on_conflict {
            args.push(("onConflict", ArgLit::Enum(c.as_gql_enum())));
        }
        Self {
            client: self.client,
            chain: self.chain.push("withChangeset", args),
        }
    }

    pub fn added_paths(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("addedPaths", Vec::new()))
    }

    pub fn modified_paths(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("modifiedPaths", Vec::new()))
    }

    pub fn removed_paths(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("removedPaths", Vec::new()))
    }

    pub fn is_empty(self) -> Result<bool, SdkError> {
        let val = execute_leaf(self.client, &self.chain.push("isEmpty", Vec::new()))?;
        Ok(val == "true")
    }

    pub fn sync(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("sync", Vec::new()))
    }
}

#[derive(Clone)]
pub struct Check<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> Check<'a> {
    #[must_use]
    pub fn from_root(client: &'a DaggerClient, name: &str) -> Self {
        Self {
            client,
            chain: SelectionChain::default()
                .push("check", vec![("name", ArgLit::Str(name.to_string()))]),
        }
    }

    #[must_use]
    pub fn gql_query(&self) -> String {
        self.chain.build_gql()
    }

    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }

    pub fn name(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("name", Vec::new()))
    }

    pub fn pass(self) -> Result<bool, SdkError> {
        let val = execute_leaf(self.client, &self.chain.push("pass", Vec::new()))?;
        Ok(val == "true")
    }

    pub fn passed(self) -> Result<bool, SdkError> {
        let val = execute_leaf(self.client, &self.chain.push("passed", Vec::new()))?;
        Ok(val == "true")
    }

    pub fn sync(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("sync", Vec::new()))
    }

    pub fn error(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("error", Vec::new()))
    }

    pub fn report(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("report", Vec::new()))
    }
}

#[derive(Clone)]
pub struct CacheVolume<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> CacheVolume<'a> {
    #[must_use]
    pub fn gql_query(&self) -> String {
        self.chain.build_gql()
    }

    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }
}

#[derive(Clone)]
pub struct Secret<'a> {
    client: &'a DaggerClient,
    chain: SelectionChain,
}

impl<'a> Secret<'a> {
    pub fn id(self) -> Result<String, SdkError> {
        execute_leaf(self.client, &self.chain.push("id", Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CryptoProfile, DaggerRuntime};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn generates_exact_dagger_v1_graphql_queries_without_runtime_network() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let body =
                    r#"{"data":{"directory":{"withNewFile":{"file":{"contents":"hello-v1"}}}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();
        let client = DaggerClient::open(&format!("http://{addr}/query")).unwrap();

        let ctr = client
            .dag()
            .container(None)
            .from("registry.internal.corp/rust@sha256:aaaa")
            .with_workdir("/src")
            .with_exec(
                &["cargo", "test", "--offline"],
                WithExecOpts {
                    disable_dagger_in_dagger: Some(true),
                    insecure_root_capabilities: Some(false),
                    expand: None,
                },
            );
        assert_eq!(
            ctr.gql_query(),
            "{container{from(address:\"registry.internal.corp/rust@sha256:aaaa\"){withWorkdir(path:\"/src\"){withExec(args:[\"cargo\",\"test\",\"--offline\"],disableDaggerInDagger:true,insecureRootCapabilities:false)}}}}"
        );

        let ws_dir = client.dag().workspace().directory(
            "/",
            WorkspaceDirectoryOpts {
                exclude: vec!["target/".to_string(), ".git/".to_string()],
                include: Vec::new(),
                gitignore: Some(true),
            },
        );
        assert_eq!(
            ws_dir.gql_query(),
            "{workspace{directory(path:\"/\",exclude:[\"target/\",\".git/\"],gitignore:true)}}"
        );

        let cv = client
            .dag()
            .cache_volume("ckx-cargo-locked", Some(CacheSharingMode::Locked));
        assert_eq!(
            cv.gql_query(),
            "{cacheVolume(key:\"ckx-cargo-locked\",sharing:LOCKED)}"
        );

        let contents = client
            .dag()
            .directory()
            .with_new_file("a.txt", "hello-v1")
            .file("a.txt")
            .contents()
            .unwrap();
        assert_eq!(contents, "hello-v1");
        srv.join().unwrap();
    }

    #[test]
    fn generates_exact_changeset_and_check_graphql_queries() {
        DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();
        let client = DaggerClient::open("http://127.0.0.1:9/query").unwrap();

        let cs = client
            .dag()
            .directory()
            .changes("dir-base")
            .filter(&["services/**"], &["target/"])
            .with_changeset("cs-other", Some(ChangesetMergeConflict::FailEarly));
        assert_eq!(
            cs.gql_query(),
            "{directory{changes(from:\"dir-base\"){filter(include:[\"services/**\"],exclude:[\"target/\"]){withChangeset(changes:\"cs-other\",onConflict:FAIL_EARLY)}}}}"
        );

        let patch = client.dag().changeset().as_patch();
        assert_eq!(patch.chain.build_gql(), "{changeset{asPatch}}");

        let chk = Check::from_root(&client, "z0-manifest-integrity");
        assert_eq!(chk.gql_query(), "{check(name:\"z0-manifest-integrity\")}");
    }
}
