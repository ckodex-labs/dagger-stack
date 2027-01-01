#![forbid(unsafe_code)]
//! Typed Dagger `v1.0.0` fluent builders backed strictly by [`crate::DaggerClient`].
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

/// Merge conflict policy matching Dagger `v1.0.0` `ChangesetsMergeConflict`.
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
    pub reproducible: Option<bool>,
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
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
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

enum GqlJson {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<GqlJson>),
    Object(Vec<(String, GqlJson)>),
}

struct GqlJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl GqlJsonParser<'_> {
    fn err(msg: impl Into<String>) -> SdkError {
        SdkError::new(1, format!("invalid GraphQL JSON response: {}", msg.into()))
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_hex4(&mut self) -> Result<u16, SdkError> {
        if self.pos.saturating_add(4) > self.bytes.len() {
            return Err(Self::err("truncated unicode escape"));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| Self::err("invalid unicode escape"))?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| Self::err("bad hex in unicode escape"))
    }

    fn parse_str(&mut self) -> Result<String, SdkError> {
        if self.peek() != Some(b'"') {
            return Err(Self::err("expected string"));
        }
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return String::from_utf8(out).map_err(|_| Self::err("invalid UTF-8 string"));
            }
            if b < 0x20 {
                return Err(Self::err("unescaped control byte"));
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| Self::err("truncated escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos.saturating_add(2) <= self.bytes.len()
                                && self.bytes[self.pos] == b'\\'
                                && self.bytes[self.pos + 1] == b'u'
                            {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Self::err("invalid low surrogate"));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                char::from_u32(cp)
                                    .ok_or_else(|| Self::err("invalid surrogate scalar"))?
                            } else {
                                return Err(Self::err("unpaired high surrogate"));
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(Self::err("unpaired low surrogate"));
                        } else {
                            char::from_u32(u32::from(code))
                                .ok_or_else(|| Self::err("invalid scalar"))?
                        };
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return Err(Self::err("unsupported escape")),
                }
            } else {
                out.push(b);
            }
        }
        Err(Self::err("unterminated string"))
    }

    fn parse_number(&mut self) -> Result<String, SdkError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(Self::err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Self::err("invalid fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Self::err("invalid exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_string)
            .map_err(|_| Self::err("invalid UTF-8 number"))
    }

    fn parse_val(&mut self, depth: usize) -> Result<GqlJson, SdkError> {
        if depth > 64 {
            return Err(Self::err("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut entries = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(GqlJson::Object(entries));
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_str()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(Self::err("expected ':'"));
                    }
                    self.pos += 1;
                    let v = self.parse_val(depth + 1)?;
                    entries.push((k, v));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(GqlJson::Object(entries));
                        }
                        _ => return Err(Self::err("expected ',' or '}'")),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(GqlJson::Array(items));
                }
                loop {
                    items.push(self.parse_val(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(GqlJson::Array(items));
                        }
                        _ => return Err(Self::err("expected ',' or ']'")),
                    }
                }
            }
            Some(b'"') => Ok(GqlJson::Str(self.parse_str()?)),
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(GqlJson::Bool(true))
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(GqlJson::Bool(false))
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(GqlJson::Null)
            }
            Some(b'-' | b'0'..=b'9') => Ok(GqlJson::Number(self.parse_number()?)),
            _ => Err(Self::err("unexpected token")),
        }
    }
}

fn parse_gql_error_entries(val: &GqlJson) -> Vec<crate::GraphQlErrorMessage> {
    let GqlJson::Array(items) = val else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let GqlJson::Object(fields) = item else {
            continue;
        };
        let mut message = String::new();
        let mut locations = Vec::new();
        let mut path = Vec::new();
        let mut extensions = None;
        for (fk, fv) in fields {
            match (fk.as_str(), fv) {
                ("message", GqlJson::Str(s)) => message.clone_from(s),
                ("locations", GqlJson::Array(locs)) => {
                    for loc in locs {
                        if let GqlJson::Object(lf) = loc {
                            let mut line = 0u32;
                            let mut column = 0u32;
                            for (lk, lv) in lf {
                                if let GqlJson::Number(n) = lv {
                                    if lk == "line" {
                                        line = n.parse().unwrap_or(0);
                                    } else if lk == "column" {
                                        column = n.parse().unwrap_or(0);
                                    }
                                }
                            }
                            locations.push(crate::GraphQlErrorLocation { line, column });
                        }
                    }
                }
                ("path", GqlJson::Array(segs)) => {
                    for seg in segs {
                        match seg {
                            GqlJson::Str(s) => {
                                path.push(crate::GraphQlPathSegment::Field(s.clone()));
                            }
                            GqlJson::Number(n) => {
                                if let Ok(idx) = n.parse::<u32>() {
                                    path.push(crate::GraphQlPathSegment::Index(idx));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                ("extensions", GqlJson::Object(ef)) => {
                    let mut kind = None;
                    let mut cmd = Vec::new();
                    let mut exit_code = 0i32;
                    let mut stdout = String::new();
                    let mut stderr = String::new();
                    for (ek, ev) in ef {
                        match (ek.as_str(), ev) {
                            ("_type", GqlJson::Str(s)) => kind = Some(s.clone()),
                            ("cmd", GqlJson::Array(cs)) => {
                                for c in cs {
                                    if let GqlJson::Str(s) = c {
                                        cmd.push(s.clone());
                                    }
                                }
                            }
                            ("exitCode", GqlJson::Number(n)) => {
                                exit_code = n.parse().unwrap_or(0);
                            }
                            ("stdout", GqlJson::Str(s)) => stdout.clone_from(s),
                            ("stderr", GqlJson::Str(s)) => stderr.clone_from(s),
                            _ => {}
                        }
                    }
                    extensions = Some(if kind.as_deref() == Some("EXEC_ERROR") {
                        crate::GraphQlExtension::ExecError(crate::GraphQlExecError {
                            cmd,
                            exit_code,
                            stdout,
                            stderr,
                        })
                    } else {
                        crate::GraphQlExtension::Other { kind }
                    });
                }
                _ => {}
            }
        }
        out.push(crate::GraphQlErrorMessage {
            message,
            locations,
            path,
            extensions,
        });
    }
    out
}

fn parse_gql_envelope(resp: &str) -> Result<String, SdkError> {
    let mut parser = GqlJsonParser {
        bytes: resp.as_bytes(),
        pos: 0,
    };
    let root = parser.parse_val(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(GqlJsonParser::err("trailing data after JSON response"));
    }
    let GqlJson::Object(entries) = root else {
        return Ok(resp.to_string());
    };
    let mut data_val: Option<GqlJson> = None;
    for (k, v) in entries {
        if k == "errors" {
            let has_err = match &v {
                GqlJson::Null => false,
                GqlJson::Array(items) => !items.is_empty(),
                _ => true,
            };
            if has_err {
                let parsed_errors = parse_gql_error_entries(&v);
                let msg = parsed_errors
                    .first()
                    .map(|e| e.message.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("GraphQL domain error: {resp}"));
                return Err(SdkError::graphql_domain(msg, parsed_errors));
            }
        } else if k == "data" {
            data_val = Some(v);
        }
    }
    let mut cur = data_val
        .ok_or_else(|| SdkError::new(1, format!("GraphQL response missing data field: {resp}")))?;
    while let GqlJson::Object(mut obj) = cur {
        if obj.len() == 1 {
            let (_, v) = obj
                .pop()
                .ok_or_else(|| GqlJsonParser::err("empty object"))?;
            cur = v;
        } else {
            return Ok(resp.to_string());
        }
    }
    Ok(match cur {
        GqlJson::Str(s) => s,
        GqlJson::Bool(b) => if b { "true" } else { "false" }.to_string(),
        GqlJson::Number(n) => n,
        GqlJson::Null => String::new(),
        GqlJson::Array(_) | GqlJson::Object(_) => resp.to_string(),
    })
}

fn execute_leaf(client: &DaggerClient, chain: &SelectionChain) -> Result<String, SdkError> {
    let gql = chain.build_gql();
    let resp = client.execute_graphql(&gql, None)?;
    parse_gql_envelope(&resp)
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
        if let Some(v) = opts.reproducible {
            gql_args.push(("reproducible", ArgLit::Bool(v)));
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

    #[test]
    fn generates_exact_dagger_v1_graphql_queries_without_runtime_network() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || -> Result<(), String> {
            let (mut sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
            let req = read_http_request(&mut sock)?;
            if !req.contains("withNewFile") {
                return Err(format!("missing withNewFile in request: {req}"));
            }
            let body = r#"{"data":{"directory":{"withNewFile":{"file":{"contents":"hello-v1"}}}}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes())
                .map_err(|e| format!("write: {e}"))?;
            Ok(())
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
                    reproducible: Some(true),
                },
            );
        assert_eq!(
            ctr.gql_query(),
            "{container{from(address:\"registry.internal.corp/rust@sha256:aaaa\"){withWorkdir(path:\"/src\"){withExec(args:[\"cargo\",\"test\",\"--offline\"],disableDaggerInDagger:true,insecureRootCapabilities:false,reproducible:true)}}}}"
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
            .expect("HTTP loopback test failed (run with DAGGER_SESSION_TOKEN=loopback-fixture)");
        assert_eq!(contents, "hello-v1");
        srv.join().unwrap().unwrap();
    }

    #[test]
    fn json_envelope_handles_colons_unicode_escapes_control_bytes_and_data_with_errors() {
        // Control chars < 0x20 escaped as \u00XX in GraphQL string literals
        let mut escaped = String::new();
        write_gql_str(&mut escaped, "a\u{0000}\u{0008}\u{000c}\u{001f}\n\r\t\"\\");
        assert_eq!(
            escaped,
            "\"a\\u0000\\u0008\\u000c\\u001f\\n\\r\\t\\\"\\\\\""
        );

        // Colon inside string value + surrogate pair unicode escape
        let colon_unicode = r#"{"data":{"msg":"key:val \u0041 \uD83D\uDE00"}}"#;
        assert_eq!(
            parse_gql_envelope(colon_unicode).unwrap(),
            "key:val A \u{1F600}"
        );

        // Unpaired surrogate and unescaped control byte rejected with non-retryable code 1
        let bad_surr = r#"{"data":{"msg":"\uD800"}}"#;
        let err_surr = parse_gql_envelope(bad_surr).unwrap_err();
        assert_eq!(err_surr.code, 1);

        let bad_ctrl = "{\"data\":{\"msg\":\"a\x01b\"}}";
        let err_ctrl = parse_gql_envelope(bad_ctrl).unwrap_err();
        assert_eq!(err_ctrl.code, 1);

        // "data" alongside non-empty "errors" still fails closed with non-retryable code 1
        let partial_err = r#"{"data":{"version":"v1.0.0"},"errors":[{"message":"boom"}]}"#;
        let err_dom = parse_gql_envelope(partial_err).unwrap_err();
        assert_eq!(err_dom.code, 1);
        assert_eq!(err_dom.message, "boom");
        assert_eq!(err_dom.graphql_errors().len(), 1);
        assert_eq!(err_dom.graphql_errors()[0].message, "boom");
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
