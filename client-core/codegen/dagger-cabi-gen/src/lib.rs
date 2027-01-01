#![forbid(unsafe_code)]
//! Zone Z2: Ahead-of-time C ABI & Zig wrapper generator (`dagger-cabi-gen`).
//!
//! Parses Dagger 1.0 `clientSchemaIntrospectionJson` (including the full
//! upstream `v1.0.1` 161-type / 1058-field introspection schema) with a
//! zero-dependency RFC 8259 JSON parser, audits GraphQL TypeRef coverage, and
//! emits deterministic ISO C11 headers and Zig wrappers.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodegenError {
    Parse(String),
    ModuleNotFound(String),
    InvalidIdentifier(String),
    UpstreamCoverageGap(String),
}

impl fmt::Display for CodegenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(msg) => write!(f, "JSON parse error: {msg}"),
            Self::ModuleNotFound(m) => write!(f, "module type not found in schema: {m}"),
            Self::InvalidIdentifier(id) => write!(f, "unsafe identifier in schema: {id}"),
            Self::UpstreamCoverageGap(msg) => write!(f, "upstream schema coverage gap: {msg}"),
        }
    }
}

impl std::error::Error for CodegenError {}

const MAX_JSON_DEPTH: usize = 64;

/// Parses a strict RFC 8259 JSON document (rejecting trailing tokens, excess recursion depth,
/// unescaped control bytes, malformed numbers, and unpaired UTF-16 surrogates).
pub fn parse_json(input: &str) -> Result<JsonValue, CodegenError> {
    let mut parser = Parser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CodegenError::Parse(format!(
            "unexpected trailing token at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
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

    fn parse_hex4(&mut self) -> Result<u16, CodegenError> {
        if self.pos.saturating_add(4) > self.bytes.len() {
            return Err(CodegenError::Parse("truncated \\uXXXX escape".to_string()));
        }
        let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|e| CodegenError::Parse(e.to_string()))?;
        self.pos += 4;
        u16::from_str_radix(hex_str, 16)
            .map_err(|e| CodegenError::Parse(format!("invalid \\uXXXX hex: {e}")))
    }

    fn parse_number(&mut self) -> Result<String, CodegenError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CodegenError::Parse(format!(
                    "invalid JSON number at byte {}",
                    self.pos
                )));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CodegenError::Parse(format!(
                    "invalid JSON fractional number at byte {}",
                    self.pos
                )));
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
                return Err(CodegenError::Parse(format!(
                    "invalid JSON exponent at byte {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_string)
            .map_err(|e| CodegenError::Parse(e.to_string()))
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CodegenError> {
        if depth > MAX_JSON_DEPTH {
            return Err(CodegenError::Parse(format!(
                "JSON nesting depth exceeds maximum ({MAX_JSON_DEPTH})"
            )));
        }
        self.skip_ws();
        let ch = self
            .peek()
            .ok_or_else(|| CodegenError::Parse("unexpected EOF".to_string()))?;
        match ch {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonValue::Bool(true))
                } else {
                    Err(CodegenError::Parse("invalid literal".to_string()))
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonValue::Bool(false))
                } else {
                    Err(CodegenError::Parse("invalid literal".to_string()))
                }
            }
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonValue::Null)
                } else {
                    Err(CodegenError::Parse("invalid literal".to_string()))
                }
            }
            b'-' | b'0'..=b'9' => Ok(JsonValue::Number(self.parse_number()?)),
            _ => Err(CodegenError::Parse(format!(
                "unexpected byte 0x{ch:02x} at {}",
                self.pos
            ))),
        }
    }

    fn parse_string(&mut self) -> Result<String, CodegenError> {
        if self.peek() != Some(b'"') {
            return Err(CodegenError::Parse("expected '\"'".to_string()));
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return String::from_utf8(out)
                    .map_err(|e| CodegenError::Parse(format!("invalid UTF-8 string: {e}")));
            }
            if b < 0x20 {
                return Err(CodegenError::Parse(format!(
                    "unescaped control byte 0x{b:02x} in JSON string"
                )));
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| CodegenError::Parse("unterminated escape".to_string()))?;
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
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000
                                        + (((u32::from(code) - 0xD800) << 10)
                                            | (u32::from(low) - 0xDC00));
                                    char::from_u32(cp).ok_or_else(|| {
                                        CodegenError::Parse(
                                            "invalid Unicode surrogate pair".to_string(),
                                        )
                                    })?
                                } else {
                                    return Err(CodegenError::Parse(
                                        "invalid low surrogate in \\uXXXX escape".to_string(),
                                    ));
                                }
                            } else {
                                return Err(CodegenError::Parse(
                                    "unpaired high surrogate in \\uXXXX escape".to_string(),
                                ));
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(CodegenError::Parse(
                                "unpaired low surrogate in \\uXXXX escape".to_string(),
                            ));
                        } else {
                            char::from_u32(u32::from(code)).ok_or_else(|| {
                                CodegenError::Parse("invalid Unicode scalar value".to_string())
                            })?
                        };
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    other => {
                        return Err(CodegenError::Parse(format!(
                            "unsupported escape \\{}",
                            other as char
                        )));
                    }
                }
            } else {
                out.push(b);
            }
        }
        Err(CodegenError::Parse("unterminated string".to_string()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CodegenError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(CodegenError::Parse("expected ',' or ']'".to_string())),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CodegenError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CodegenError::Parse("expected ':'".to_string()));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(CodegenError::Parse(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(CodegenError::Parse("expected ',' or '}'".to_string())),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeRef {
    NonNull(Box<TypeRef>),
    List(Box<TypeRef>),
    Named { kind: String, name: String },
}

impl TypeRef {
    pub fn from_json(val: &JsonValue) -> Result<Self, CodegenError> {
        let obj = val
            .as_obj()
            .ok_or_else(|| CodegenError::Parse("TypeRef must be object".to_string()))?;
        let kind = obj
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CodegenError::Parse("TypeRef missing kind".to_string()))?;
        match kind {
            "NON_NULL" => {
                let inner = obj
                    .get("ofType")
                    .ok_or_else(|| CodegenError::Parse("NON_NULL missing ofType".to_string()))?;
                Ok(Self::NonNull(Box::new(Self::from_json(inner)?)))
            }
            "LIST" => {
                let inner = obj
                    .get("ofType")
                    .ok_or_else(|| CodegenError::Parse("LIST missing ofType".to_string()))?;
                Ok(Self::List(Box::new(Self::from_json(inner)?)))
            }
            _ => {
                let name = obj
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CodegenError::Parse(format!("TypeRef of kind '{kind}' missing name"))
                    })?;
                Ok(Self::Named {
                    kind: kind.to_string(),
                    name: name.to_string(),
                })
            }
        }
    }

    pub fn base_name(&self) -> &str {
        match self {
            Self::NonNull(inner) | Self::List(inner) => inner.base_name(),
            Self::Named { name, .. } => name.as_str(),
        }
    }

    pub fn is_scalar_string_like(&self) -> bool {
        matches!(self.base_name(), "String" | "ID")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaArg {
    pub name: String,
    pub type_ref: TypeRef,
    pub expected_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleField {
    pub name: String,
    pub args: Vec<SchemaArg>,
    pub return_type: Option<TypeRef>,
    pub expected_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSchema {
    pub type_name: String,
    pub root_field: String,
    pub fields: Vec<ModuleField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumDef {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamAuditReport {
    pub total_types: usize,
    pub object_types: usize,
    pub enum_types: usize,
    pub input_object_types: usize,
    pub scalar_types: usize,
    pub interface_types: usize,
    pub total_fields: usize,
    pub core_types_verified: Vec<String>,
}

pub fn to_snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn to_lower_camel(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_lowercase(), chars.as_str()),
        None => String::new(),
    }
}

fn validate_ident(ident: &str) -> Result<(), CodegenError> {
    let bytes = ident.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(CodegenError::InvalidIdentifier(ident.to_string()));
    };
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CodegenError::InvalidIdentifier(ident.to_string()));
    }
    Ok(())
}

pub fn parse_module_schema(
    json_str: &str,
    module_type: &str,
) -> Result<ModuleSchema, CodegenError> {
    validate_ident(module_type)?;
    let root = parse_json(json_str)?;
    let types = root
        .as_obj()
        .and_then(|o| o.get("__schema"))
        .and_then(JsonValue::as_obj)
        .and_then(|s| s.get("types"))
        .and_then(JsonValue::as_arr)
        .ok_or_else(|| CodegenError::Parse("missing __schema.types array".to_string()))?;

    let target_obj = types
        .iter()
        .find(|t| {
            t.as_obj()
                .and_then(|o| o.get("name"))
                .and_then(JsonValue::as_str)
                == Some(module_type)
        })
        .and_then(JsonValue::as_obj)
        .ok_or_else(|| CodegenError::ModuleNotFound(module_type.to_string()))?;

    let raw_fields = target_obj
        .get("fields")
        .and_then(JsonValue::as_arr)
        .ok_or_else(|| CodegenError::Parse("module object missing fields array".to_string()))?;

    let mut fields = Vec::new();
    for f in raw_fields {
        let fobj = f
            .as_obj()
            .ok_or_else(|| CodegenError::Parse("field entry must be object".to_string()))?;
        let fname = fobj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CodegenError::Parse("field missing name".to_string()))?;
        validate_ident(fname)?;

        let return_type = match fobj.get("type") {
            Some(t) if !matches!(t, JsonValue::Null) => Some(TypeRef::from_json(t)?),
            _ => None,
        };

        let mut args = Vec::new();
        if let Some(arg_arr) = fobj.get("args").and_then(JsonValue::as_arr) {
            for a in arg_arr {
                let aobj = a
                    .as_obj()
                    .ok_or_else(|| CodegenError::Parse("arg must be object".to_string()))?;
                let aname = aobj
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| CodegenError::Parse("arg missing name".to_string()))?;
                validate_ident(aname)?;
                let type_ref = match aobj.get("type") {
                    Some(t) if !matches!(t, JsonValue::Null) => TypeRef::from_json(t)?,
                    _ => {
                        return Err(CodegenError::Parse(format!(
                            "arg '{aname}' on field '{fname}' missing type"
                        )));
                    }
                };
                args.push(SchemaArg {
                    name: aname.to_string(),
                    type_ref,
                    expected_type: None,
                });
            }
        }
        fields.push(ModuleField {
            name: fname.to_string(),
            args,
            return_type,
            expected_type: None,
        });
    }

    Ok(ModuleSchema {
        type_name: module_type.to_string(),
        root_field: to_lower_camel(module_type),
        fields,
    })
}

pub fn audit_upstream_schema(json_str: &str) -> Result<UpstreamAuditReport, CodegenError> {
    let root = parse_json(json_str)?;
    let types = root
        .as_obj()
        .and_then(|o| o.get("__schema"))
        .and_then(JsonValue::as_obj)
        .and_then(|s| s.get("types"))
        .and_then(JsonValue::as_arr)
        .ok_or_else(|| CodegenError::Parse("missing __schema.types array".to_string()))?;

    let mut object_types = 0usize;
    let mut enum_types = 0usize;
    let mut input_object_types = 0usize;
    let mut scalar_types = 0usize;
    let mut interface_types = 0usize;
    let mut total_fields = 0usize;
    let mut seen_objects = BTreeMap::new();

    for t in types {
        let obj = t
            .as_obj()
            .ok_or_else(|| CodegenError::Parse("type entry must be object".to_string()))?;
        let kind = obj
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CodegenError::Parse("type missing kind".to_string()))?;
        let name = obj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| CodegenError::Parse("type missing name".to_string()))?;
        match kind {
            "OBJECT" => {
                object_types += 1;
                if let Some(fields) = obj.get("fields").and_then(JsonValue::as_arr) {
                    total_fields += fields.len();
                    for f in fields {
                        let fobj = f.as_obj().ok_or_else(|| {
                            CodegenError::Parse("field must be object".to_string())
                        })?;
                        if let Some(ft) = fobj.get("type") {
                            let _ = TypeRef::from_json(ft)?;
                        }
                        if let Some(args) = fobj.get("args").and_then(JsonValue::as_arr) {
                            for a in args {
                                if let Some(at) = a.as_obj().and_then(|ao| ao.get("type")) {
                                    let _ = TypeRef::from_json(at)?;
                                }
                            }
                        }
                    }
                    seen_objects.insert(name.to_string(), fields.len());
                }
            }
            "ENUM" => enum_types += 1,
            "INPUT_OBJECT" => input_object_types += 1,
            "SCALAR" => scalar_types += 1,
            "INTERFACE" => {
                interface_types += 1;
                if let Some(fields) = obj.get("fields").and_then(JsonValue::as_arr) {
                    total_fields += fields.len();
                }
            }
            _ => {}
        }
    }

    let required_core = [
        "Query",
        "Container",
        "Directory",
        "File",
        "Secret",
        "Service",
        "CacheVolume",
        "Workspace",
        "Changeset",
        "ModuleSource",
        "Engine",
        "Host",
    ];
    let mut verified = Vec::new();
    for name in required_core {
        match seen_objects.get(name) {
            Some(&count) if count > 0 => verified.push(name.to_string()),
            _ => {
                return Err(CodegenError::UpstreamCoverageGap(format!(
                    "missing core Dagger 1.0 object type or empty fields: {name}"
                )));
            }
        }
    }

    Ok(UpstreamAuditReport {
        total_types: types.len(),
        object_types,
        enum_types,
        input_object_types,
        scalar_types,
        interface_types,
        total_fields,
        core_types_verified: verified,
    })
}

pub fn extract_enums(json_str: &str) -> Result<Vec<EnumDef>, CodegenError> {
    let root = parse_json(json_str)?;
    let types = root
        .as_obj()
        .and_then(|o| o.get("__schema"))
        .and_then(JsonValue::as_obj)
        .and_then(|s| s.get("types"))
        .and_then(JsonValue::as_arr)
        .ok_or_else(|| CodegenError::Parse("missing __schema.types array".to_string()))?;

    let mut out = Vec::new();
    for t in types {
        let Some(obj) = t.as_obj() else { continue };
        if obj.get("kind").and_then(JsonValue::as_str) != Some("ENUM") {
            continue;
        }
        let Some(name) = obj.get("name").and_then(JsonValue::as_str) else {
            continue;
        };
        if name.starts_with("__") {
            continue;
        }
        validate_ident(name)?;
        let mut vals = Vec::new();
        if let Some(ev) = obj.get("enumValues").and_then(JsonValue::as_arr) {
            for item in ev {
                if let Some(vname) = item
                    .as_obj()
                    .and_then(|o| o.get("name"))
                    .and_then(JsonValue::as_str)
                {
                    validate_ident(vname)?;
                    vals.push(vname.to_string());
                }
            }
        }
        out.push(EnumDef {
            name: name.to_string(),
            values: vals,
        });
    }
    Ok(out)
}

pub fn render_c11_header(schema: &ModuleSchema) -> String {
    let mod_snake = to_snake_case(&schema.type_name);
    let guard = format!("CKODEX_DAGGER_MOD_{}_H", mod_snake.to_ascii_uppercase());
    let mut out = String::new();
    out.push_str("/* Generated by dagger-cabi-gen (AOT). Do not edit manually. */\n");
    out.push_str(&format!(
        "#ifndef {guard}\n#define {guard}\n\n#include \"dagger.h\"\n\n"
    ));
    out.push_str("#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");

    for field in &schema.fields {
        let fn_snake = to_snake_case(&field.name);
        let fn_name = format!("dagger_mod_{mod_snake}_{fn_snake}");
        out.push_str(&format!("static inline dagger_status_t {fn_name}(\n"));
        out.push_str("    dagger_client_t *client,\n");
        for arg in &field.args {
            out.push_str(&format!("    const char *{},\n", arg.name));
        }
        out.push_str("    const dagger_cancel_token_t *cancel_token,\n");
        out.push_str("    dagger_bytes_t *response_out,\n");
        out.push_str("    dagger_error_t **err_out\n) {\n");
        out.push_str("    dagger_query_builder_t *qb = NULL;\n");
        out.push_str("    dagger_status_t st = dagger_query_builder_new(&qb, err_out);\n");
        out.push_str("    if (st != DAGGER_OK) { return st; }\n");
        if schema.type_name != "Query" {
            out.push_str(&format!(
                "    st = dagger_query_builder_select(qb, \"{}\", err_out);\n",
                schema.root_field
            ));
            out.push_str(
                "    if (st != DAGGER_OK) { dagger_query_builder_free(qb); return st; }\n",
            );
        }
        out.push_str(&format!(
            "    st = dagger_query_builder_select(qb, \"{}\", err_out);\n",
            field.name
        ));
        out.push_str("    if (st != DAGGER_OK) { dagger_query_builder_free(qb); return st; }\n");
        for arg in &field.args {
            out.push_str(&format!(
                "    st = dagger_query_builder_arg_str(qb, \"{}\", {}, err_out);\n",
                arg.name, arg.name
            ));
            out.push_str(
                "    if (st != DAGGER_OK) { dagger_query_builder_free(qb); return st; }\n",
            );
        }
        out.push_str("    dagger_bytes_t gql = {NULL, 0U};\n");
        out.push_str("    st = dagger_query_builder_build(qb, &gql, err_out);\n");
        out.push_str("    dagger_query_builder_free(qb);\n");
        out.push_str("    if (st != DAGGER_OK) { return st; }\n");
        out.push_str("    st = dagger_execute_graphql(client, (const char *)gql.data, gql.len, cancel_token, response_out, err_out);\n");
        out.push_str("    dagger_bytes_free(&gql);\n");
        out.push_str("    return st;\n}\n\n");
    }

    out.push_str("#ifdef __cplusplus\n}\n#endif\n\n");
    out.push_str(&format!("#endif /* {guard} */\n"));
    out
}

pub fn render_zig_bindings(schema: &ModuleSchema) -> String {
    let mod_snake = to_snake_case(&schema.type_name);
    let mut out = String::new();
    out.push_str("// Generated by dagger-cabi-gen (AOT). Do not edit manually.\n");
    out.push_str("pub const dagger_client_t = opaque {};\n");
    out.push_str("pub const dagger_query_builder_t = opaque {};\n");
    out.push_str("pub const dagger_cancel_token_t = opaque {};\n");
    out.push_str("pub const dagger_error_t = opaque {};\n\n");
    out.push_str("pub const dagger_bytes_t = extern struct {\n");
    out.push_str("    data: ?[*]const u8,\n");
    out.push_str("    len: usize,\n");
    out.push_str("};\n\n");
    out.push_str("pub extern fn dagger_query_builder_new(builder_out: *?*dagger_query_builder_t, err_out: *?*dagger_error_t) c_int;\n");
    out.push_str("pub extern fn dagger_query_builder_select(builder: *dagger_query_builder_t, field_name: [*:0]const u8, err_out: *?*dagger_error_t) c_int;\n");
    out.push_str("pub extern fn dagger_query_builder_arg_str(builder: *dagger_query_builder_t, arg_name: [*:0]const u8, arg_value: [*:0]const u8, err_out: *?*dagger_error_t) c_int;\n");
    out.push_str("pub extern fn dagger_query_builder_build(builder: *const dagger_query_builder_t, graphql_out: *dagger_bytes_t, err_out: *?*dagger_error_t) c_int;\n");
    out.push_str(
        "pub extern fn dagger_query_builder_free(builder: ?*dagger_query_builder_t) void;\n",
    );
    out.push_str("pub extern fn dagger_execute_graphql(client: *dagger_client_t, query: [*]const u8, query_len: usize, cancel: ?*const dagger_cancel_token_t, resp_out: *dagger_bytes_t, err_out: *?*dagger_error_t) c_int;\n");
    out.push_str("pub extern fn dagger_bytes_free(bytes: *dagger_bytes_t) void;\n\n");

    for field in &schema.fields {
        let fn_snake = to_snake_case(&field.name);
        out.push_str(&format!("pub fn {mod_snake}_{fn_snake}(\n"));
        out.push_str("    client: *dagger_client_t,\n");
        for arg in &field.args {
            out.push_str(&format!("    {}: [*:0]const u8,\n", arg.name));
        }
        out.push_str("    cancel_token: ?*const dagger_cancel_token_t,\n");
        out.push_str("    response_out: *dagger_bytes_t,\n");
        out.push_str("    err_out: *?*dagger_error_t,\n");
        out.push_str(") c_int {\n");
        out.push_str("    var qb: ?*dagger_query_builder_t = null;\n");
        out.push_str("    var st = dagger_query_builder_new(&qb, err_out);\n");
        out.push_str("    if (st != 0) return st;\n");
        out.push_str("    defer dagger_query_builder_free(qb);\n");
        if schema.type_name != "Query" {
            out.push_str(&format!(
                "    st = dagger_query_builder_select(qb.?, \"{}\", err_out);\n",
                schema.root_field
            ));
            out.push_str("    if (st != 0) return st;\n");
        }
        out.push_str(&format!(
            "    st = dagger_query_builder_select(qb.?, \"{}\", err_out);\n",
            field.name
        ));
        out.push_str("    if (st != 0) return st;\n");
        for arg in &field.args {
            out.push_str(&format!(
                "    st = dagger_query_builder_arg_str(qb.?, \"{}\", {}, err_out);\n",
                arg.name, arg.name
            ));
            out.push_str("    if (st != 0) return st;\n");
        }
        out.push_str("    var gql = dagger_bytes_t{ .data = null, .len = 0 };\n");
        out.push_str("    st = dagger_query_builder_build(qb.?, &gql, err_out);\n");
        out.push_str("    if (st != 0) return st;\n");
        out.push_str("    defer dagger_bytes_free(&gql);\n");
        out.push_str("    return dagger_execute_graphql(client, gql.data.?, gql.len, cancel_token, response_out, err_out);\n");
        out.push_str("}\n\n");
    }

    out
}

pub fn render_upstream_core_c11_header(json_str: &str) -> Result<String, CodegenError> {
    let query_schema = parse_module_schema(json_str, "Query")?;
    let enums = extract_enums(json_str)?;

    // Filter Query fields whose arguments are all scalar string-like and return scalar/string-like
    // (or zero-arg scalar queries like `version`), ensuring clean pure-C11 helper signatures.
    let safe_fields: Vec<ModuleField> = query_schema
        .fields
        .into_iter()
        .filter(|f| {
            f.args.iter().all(|a| a.type_ref.is_scalar_string_like())
                && f.return_type
                    .as_ref()
                    .is_some_and(|rt| rt.is_scalar_string_like())
        })
        .collect();

    let filtered = ModuleSchema {
        type_name: "Query".to_string(),
        root_field: "query".to_string(),
        fields: safe_fields,
    };

    let mut out = String::new();
    out.push_str("/* Generated by dagger-cabi-gen from upstream Dagger v1.0.1 schema. */\n");
    out.push_str("#ifndef CKODEX_DAGGER_CORE_V1_H\n#define CKODEX_DAGGER_CORE_V1_H\n\n");
    out.push_str("#include \"dagger.h\"\n\n");
    for e in &enums {
        let esnake = to_snake_case(&e.name).to_ascii_uppercase();
        out.push_str(&format!(
            "typedef enum dagger_enum_{} {{\n",
            to_snake_case(&e.name)
        ));
        for (idx, val) in e.values.iter().enumerate() {
            let comma = if idx + 1 < e.values.len() { "," } else { "" };
            out.push_str(&format!("    DAGGER_{esnake}_{val} = {idx}{comma}\n"));
        }
        out.push_str(&format!("}} dagger_enum_{}_t;\n\n", to_snake_case(&e.name)));
    }
    out.push_str(&render_c11_header(&filtered));
    out.push_str("#endif /* CKODEX_DAGGER_CORE_V1_H */\n");
    Ok(out)
}

fn rust_ident(raw: &str) -> String {
    let mut s = to_snake_case(raw);
    if s.is_empty() {
        return "_".to_string();
    }
    if s.as_bytes()[0].is_ascii_digit() {
        s.insert(0, '_');
    }
    match s.as_str() {
        "as" | "async" | "await" | "become" | "box" | "break" | "const" | "continue" | "crate"
        | "do" | "dyn" | "else" | "enum" | "extern" | "false" | "final" | "fn" | "for" | "gen"
        | "if" | "impl" | "in" | "let" | "loop" | "macro" | "match" | "mod" | "move" | "mut"
        | "override" | "priv" | "pub" | "ref" | "return" | "self" | "static" | "struct"
        | "super" | "trait" | "true" | "try" | "type" | "typeof" | "unsafe" | "unsized" | "use"
        | "virtual" | "where" | "while" | "yield" | "abstract" => {
            s.push('_');
            s
        }
        _ => s,
    }
}

fn to_pascal_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut cap_next = true;
    for ch in raw.chars() {
        if ch == '_' || ch == '-' {
            cap_next = true;
        } else if cap_next {
            out.push(ch.to_ascii_uppercase());
            cap_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn unwrap_non_null(t: &TypeRef) -> &TypeRef {
    match t {
        TypeRef::NonNull(inner) => unwrap_non_null(inner),
        other => other,
    }
}

fn is_list_type(t: &TypeRef) -> bool {
    matches!(unwrap_non_null(t), TypeRef::List(_))
}

fn rust_owned_arg_type(t: &TypeRef) -> String {
    let inner = unwrap_non_null(t);
    match inner {
        TypeRef::List(elem) => format!("Vec<{}>", rust_owned_arg_type(elem)),
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => name.clone(),
            _ => match name.as_str() {
                "Int" => "i64".to_string(),
                "Float" => "f64".to_string(),
                "Boolean" => "bool".to_string(),
                _ => "String".to_string(),
            },
        },
        TypeRef::NonNull(_) => "String".to_string(),
    }
}

fn rust_required_param_type(t: &TypeRef) -> (String, String) {
    let inner = unwrap_non_null(t);
    match inner {
        TypeRef::List(elem) => {
            let elem_ty = rust_owned_arg_type(elem);
            if elem_ty == "String" {
                (
                    "impl IntoIterator<Item = impl Into<String>>".to_string(),
                    "into_iter().map(Into::into).collect::<Vec<String>>()".to_string(),
                )
            } else {
                (format!("Vec<{elem_ty}>"), String::new())
            }
        }
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => (name.clone(), String::new()),
            _ => match name.as_str() {
                "Int" => ("i64".to_string(), String::new()),
                "Float" => ("f64".to_string(), String::new()),
                "Boolean" => ("bool".to_string(), String::new()),
                _ => ("impl Into<String>".to_string(), "into()".to_string()),
            },
        },
        TypeRef::NonNull(_) => ("impl Into<String>".to_string(), "into()".to_string()),
    }
}

fn extract_expected_type_directive(obj: &BTreeMap<String, JsonValue>) -> Option<String> {
    let dirs = obj.get("directives").and_then(JsonValue::as_arr)?;
    for d in dirs {
        let Some(dobj) = d.as_obj() else { continue };
        if dobj.get("name").and_then(JsonValue::as_str) != Some("expectedType") {
            continue;
        }
        let Some(args) = dobj.get("args").and_then(JsonValue::as_arr) else {
            continue;
        };
        for a in args {
            let Some(aobj) = a.as_obj() else { continue };
            if aobj.get("name").and_then(JsonValue::as_str) != Some("name") {
                continue;
            }
            let Some(raw) = aobj.get("value").and_then(JsonValue::as_str) else {
                continue;
            };
            if let Ok(JsonValue::Str(unquoted)) = parse_json(raw) {
                return Some(unquoted);
            }
            return Some(raw.trim_matches('"').to_string());
        }
    }
    None
}

fn parse_schema_fields(
    raw_fields: Option<&[JsonValue]>,
) -> Result<(Vec<ModuleField>, Option<String>, bool), CodegenError> {
    let mut fields = Vec::new();
    let mut first_scalar: Option<String> = None;
    let mut has_id = false;
    if let Some(raw_fields) = raw_fields {
        for rf in raw_fields {
            let Some(fobj) = rf.as_obj() else { continue };
            let Some(fname) = fobj.get("name").and_then(JsonValue::as_str) else {
                continue;
            };
            if fname.starts_with('_') {
                continue;
            }
            validate_ident(fname)?;
            let mut args = Vec::new();
            if let Some(raw_args) = fobj.get("args").and_then(JsonValue::as_arr) {
                for ra in raw_args {
                    let Some(aobj) = ra.as_obj() else { continue };
                    let Some(aname) = aobj.get("name").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    validate_ident(aname)?;
                    let aty = aobj
                        .get("type")
                        .ok_or_else(|| CodegenError::Parse("arg missing type".to_string()))?;
                    args.push(SchemaArg {
                        name: aname.to_string(),
                        type_ref: TypeRef::from_json(aty)?,
                        expected_type: extract_expected_type_directive(aobj),
                    });
                }
            }
            let rt = fobj.get("type").map(TypeRef::from_json).transpose()?;
            if fname == "id" {
                has_id = true;
            }
            if first_scalar.is_none()
                && args.is_empty()
                && let Some(ref ret) = rt
                && let TypeRef::Named { kind: rk, .. } = unwrap_non_null(ret)
                && matches!(rk.as_str(), "SCALAR" | "ENUM")
            {
                first_scalar = Some(fname.to_string());
            }
            fields.push(ModuleField {
                name: fname.to_string(),
                args,
                return_type: rt,
                expected_type: extract_expected_type_directive(fobj),
            });
        }
    }
    Ok((fields, first_scalar, has_id))
}

struct ObjectDef {
    name: String,
    fields: Vec<ModuleField>,
    interfaces: Vec<String>,
}

struct InterfaceDef {
    name: String,
    fields: Vec<ModuleField>,
    possible_types: Vec<String>,
}

struct InputFieldDef {
    name: String,
    type_ref: TypeRef,
}

struct InputObjectDef {
    name: String,
    fields: Vec<InputFieldDef>,
}

struct FullSchemaCatalog {
    scalars: Vec<String>,
    enums: Vec<EnumDef>,
    input_objects: Vec<InputObjectDef>,
    interfaces: Vec<InterfaceDef>,
    objects: Vec<ObjectDef>,
    object_scalar_subsel: BTreeMap<String, String>,
    public_object_names: std::collections::BTreeSet<String>,
    public_interface_names: std::collections::BTreeSet<String>,
}

fn parse_full_schema_catalog(json_str: &str) -> Result<FullSchemaCatalog, CodegenError> {
    let root = parse_json(json_str)?;
    let root_obj = root
        .as_obj()
        .ok_or_else(|| CodegenError::Parse("introspection root must be object".to_string()))?;
    let schema = root_obj
        .get("__schema")
        .and_then(JsonValue::as_obj)
        .ok_or_else(|| CodegenError::Parse("missing __schema".to_string()))?;
    let types = schema
        .get("types")
        .and_then(JsonValue::as_arr)
        .ok_or_else(|| CodegenError::Parse("missing __schema.types".to_string()))?;

    let mut scalars: Vec<String> = Vec::new();
    let mut enums: Vec<EnumDef> = Vec::new();
    let mut input_objects: Vec<InputObjectDef> = Vec::new();
    let mut interfaces: Vec<InterfaceDef> = Vec::new();
    let mut objects: Vec<ObjectDef> = Vec::new();
    let mut object_scalar_subsel: BTreeMap<String, String> = BTreeMap::new();

    for ty in types {
        let Some(obj) = ty.as_obj() else { continue };
        let Some(name) = obj.get("name").and_then(JsonValue::as_str) else {
            continue;
        };
        if name.starts_with('_') {
            continue;
        }
        validate_ident(name)?;
        let kind = obj.get("kind").and_then(JsonValue::as_str).unwrap_or("");
        match kind {
            "SCALAR" => {
                if !matches!(name, "String" | "Int" | "Float" | "Boolean") {
                    scalars.push(name.to_string());
                }
            }
            "ENUM" => {
                let mut values = Vec::new();
                if let Some(evs) = obj.get("enumValues").and_then(JsonValue::as_arr) {
                    for ev in evs {
                        if let Some(vname) = ev
                            .as_obj()
                            .and_then(|m| m.get("name"))
                            .and_then(JsonValue::as_str)
                        {
                            validate_ident(vname)?;
                            values.push(vname.to_string());
                        }
                    }
                }
                enums.push(EnumDef {
                    name: name.to_string(),
                    values,
                });
            }
            "INPUT_OBJECT" => {
                let mut fields = Vec::new();
                if let Some(ifs) = obj.get("inputFields").and_then(JsonValue::as_arr) {
                    for f in ifs {
                        let Some(fobj) = f.as_obj() else { continue };
                        let Some(fname) = fobj.get("name").and_then(JsonValue::as_str) else {
                            continue;
                        };
                        validate_ident(fname)?;
                        let fty = fobj.get("type").ok_or_else(|| {
                            CodegenError::Parse("input field missing type".to_string())
                        })?;
                        fields.push(InputFieldDef {
                            name: fname.to_string(),
                            type_ref: TypeRef::from_json(fty)?,
                        });
                    }
                }
                input_objects.push(InputObjectDef {
                    name: name.to_string(),
                    fields,
                });
            }
            "OBJECT" => {
                let (fields, first_scalar, has_id) =
                    parse_schema_fields(obj.get("fields").and_then(JsonValue::as_arr))?;
                let mut obj_ifaces = Vec::new();
                if let Some(raw_ifaces) = obj.get("interfaces").and_then(JsonValue::as_arr) {
                    for iface in raw_ifaces {
                        if let Some(iname) = iface
                            .as_obj()
                            .and_then(|m| m.get("name"))
                            .and_then(JsonValue::as_str)
                            && !iname.starts_with('_')
                        {
                            obj_ifaces.push(iname.to_string());
                        }
                    }
                }
                let subsel = if has_id {
                    "id".to_string()
                } else {
                    first_scalar.unwrap_or_else(|| "__typename".to_string())
                };
                object_scalar_subsel.insert(name.to_string(), subsel);
                objects.push(ObjectDef {
                    name: name.to_string(),
                    fields,
                    interfaces: obj_ifaces,
                });
            }
            "INTERFACE" => {
                let (fields, _, _) =
                    parse_schema_fields(obj.get("fields").and_then(JsonValue::as_arr))?;
                let mut possible_types = Vec::new();
                if let Some(raw_pt) = obj.get("possibleTypes").and_then(JsonValue::as_arr) {
                    for pt in raw_pt {
                        if let Some(pt_name) = pt
                            .as_obj()
                            .and_then(|m| m.get("name"))
                            .and_then(JsonValue::as_str)
                            && !pt_name.starts_with('_')
                        {
                            possible_types.push(pt_name.to_string());
                        }
                    }
                }
                object_scalar_subsel.insert(name.to_string(), "id".to_string());
                interfaces.push(InterfaceDef {
                    name: name.to_string(),
                    fields,
                    possible_types,
                });
            }
            _ => {}
        }
    }

    scalars.sort();
    scalars.dedup();
    enums.sort_by(|a, b| a.name.cmp(&b.name));
    input_objects.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    objects.sort_by(|a, b| a.name.cmp(&b.name));

    let public_object_names: std::collections::BTreeSet<String> =
        objects.iter().map(|o| o.name.clone()).collect();
    let public_interface_names: std::collections::BTreeSet<String> =
        interfaces.iter().map(|i| i.name.clone()).collect();

    Ok(FullSchemaCatalog {
        scalars,
        enums,
        input_objects,
        interfaces,
        objects,
        object_scalar_subsel,
        public_object_names,
        public_interface_names,
    })
}

fn is_id_scalar_type(t: &TypeRef) -> bool {
    matches!(
        unwrap_non_null(t),
        TypeRef::Named { kind, name } if kind == "SCALAR" && name == "ID"
    )
}

fn rust_custom_scalar_type(name: &str) -> &'static str {
    match name {
        "ID" => "Id",
        "Bytes" => "Bytes",
        "JSON" => "Json",
        "Platform" => "Platform",
        "Void" => "Void",
        _ => "String",
    }
}

fn rust_scalar_leaf_type(t: &TypeRef) -> String {
    match unwrap_non_null(t) {
        TypeRef::List(elem) => format!("Vec<{}>", rust_scalar_leaf_type(elem)),
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => name.clone(),
            "SCALAR" => match name.as_str() {
                "Int" => "i64".to_string(),
                "Float" => "f64".to_string(),
                "Boolean" => "bool".to_string(),
                "String" => "String".to_string(),
                other => rust_custom_scalar_type(other).to_string(),
            },
            _ => "String".to_string(),
        },
        TypeRef::NonNull(_) => "String".to_string(),
    }
}

fn rust_type_for_target(
    target: &str,
    public_object_names: &std::collections::BTreeSet<String>,
    public_interface_names: &std::collections::BTreeSet<String>,
) -> Option<String> {
    if public_interface_names.contains(target) {
        Some(format!("{target}Client"))
    } else if public_object_names.contains(target) {
        Some(target.to_string())
    } else {
        None
    }
}

/// Generates a complete, 100%-schema-covering `#![forbid(unsafe_code)]` Rust SDK module (`schema.rs`)
/// backed strictly by `crate::DaggerClient` and `crate::SdkError`.
pub fn render_rust_sdk_module(json_str: &str) -> Result<String, CodegenError> {
    let catalog = parse_full_schema_catalog(json_str)?;
    let scalars = catalog.scalars;
    let enums = catalog.enums;
    let input_objects = catalog.input_objects;
    let interfaces = catalog.interfaces;
    let objects = catalog.objects;
    let public_object_names = catalog.public_object_names;
    let public_interface_names = catalog.public_interface_names;

    let mut out = String::with_capacity(512 * 1024);
    out.push_str("#![forbid(unsafe_code)]\n");
    out.push_str("// @generated by dagger-cabi-gen from upstream Dagger v1.0.1 introspection.\n");
    out.push_str("// Zero direct network or cryptography code exists here: executes strictly through `crate::DaggerClient`.\n\n");
    out.push_str("use std::fmt::{self, Write as _};\n\n");
    out.push_str(
        "use crate::{\n    DaggerClient, GraphQlErrorLocation, GraphQlErrorMessage, GraphQlExecError, GraphQlExtension,\n    GraphQlPathSegment, SdkError,\n};\n\n",
    );

    // Emit custom scalars + IntoId
    for sc in &scalars {
        let ty = rust_custom_scalar_type(sc);
        out.push_str(&format!(
            "#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]\npub struct {ty}(pub String);\n\n"
        ));
        out.push_str(&format!(
            "impl From<&str> for {ty} {{\n    fn from(value: &str) -> Self {{\n        Self(value.to_string())\n    }}\n}}\n\n"
        ));
        out.push_str(&format!(
            "impl From<String> for {ty} {{\n    fn from(value: String) -> Self {{\n        Self(value)\n    }}\n}}\n\n"
        ));
        out.push_str(&format!(
            "impl From<{ty}> for String {{\n    fn from(value: {ty}) -> Self {{\n        value.0\n    }}\n}}\n\n"
        ));
        out.push_str(&format!(
            "impl AsRef<str> for {ty} {{\n    fn as_ref(&self) -> &str {{\n        &self.0\n    }}\n}}\n\n"
        ));
        out.push_str(&format!(
            "impl fmt::Display for {ty} {{\n    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{\n        f.write_str(&self.0)\n    }}\n}}\n\n"
        ));
        out.push_str(&format!(
            "impl PartialEq<&str> for {ty} {{\n    fn eq(&self, other: &&str) -> bool {{\n        self.0 == *other\n    }}\n}}\n\n"
        ));
        out.push_str(&format!(
            "impl PartialEq<String> for {ty} {{\n    fn eq(&self, other: &String) -> bool {{\n        self.0 == *other\n    }}\n}}\n\n"
        ));
    }

    // Core runtime: GqlLit, GqlArg, SelectionChain, GqlJsonParser, FromGqlJson, IntoId, Loadable
    out.push_str(
        r#"#[derive(Debug, Clone)]
enum GqlLit {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Enum(&'static str),
    List(Vec<GqlLit>),
    InputObj(Vec<(&'static str, GqlLit)>),
}

#[derive(Debug, Clone)]
enum GqlArg {
    Lit(GqlLit),
    Err(SdkError),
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

impl GqlLit {
    fn format_gql(&self, out: &mut String) -> Result<(), SdkError> {
        match self {
            Self::Str(s) => write_gql_str(out, s),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err(SdkError::new(1, "GraphQL float argument must be finite"));
                }
                let _ = write!(out, "{f}");
            }
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Enum(e) => out.push_str(e),
            Self::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.format_gql(out)?;
                }
                out.push(']');
            }
            Self::InputObj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{k}:");
                    v.format_gql(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

trait ToGqlLit {
    fn to_gql_lit(&self) -> GqlLit;
}

impl ToGqlLit for String {
    fn to_gql_lit(&self) -> GqlLit {
        GqlLit::Str(self.clone())
    }
}

impl ToGqlLit for i64 {
    fn to_gql_lit(&self) -> GqlLit {
        GqlLit::Int(*self)
    }
}

impl ToGqlLit for f64 {
    fn to_gql_lit(&self) -> GqlLit {
        GqlLit::Float(*self)
    }
}

impl ToGqlLit for bool {
    fn to_gql_lit(&self) -> GqlLit {
        GqlLit::Bool(*self)
    }
}

impl<T: ToGqlLit> ToGqlLit for Vec<T> {
    fn to_gql_lit(&self) -> GqlLit {
        GqlLit::List(self.iter().map(ToGqlLit::to_gql_lit).collect())
    }
}

/// Converts a raw ID string or typed GraphQL object/interface handle into an [`Id`].
pub trait IntoId {
    fn into_id(self) -> Result<Id, SdkError>;
}

impl IntoId for Id {
    fn into_id(self) -> Result<Id, SdkError> {
        Ok(self)
    }
}

impl IntoId for &Id {
    fn into_id(self) -> Result<Id, SdkError> {
        Ok(self.clone())
    }
}

impl IntoId for String {
    fn into_id(self) -> Result<Id, SdkError> {
        Ok(Id(self))
    }
}

impl IntoId for &String {
    fn into_id(self) -> Result<Id, SdkError> {
        Ok(Id(self.clone()))
    }
}

impl IntoId for &str {
    fn into_id(self) -> Result<Id, SdkError> {
        Ok(Id(self.to_string()))
    }
}

fn id_arg_from_into<T: IntoId>(val: T) -> GqlArg {
    match val.into_id() {
        Ok(id) => GqlArg::Lit(GqlLit::Str(id.0)),
        Err(e) => GqlArg::Err(e),
    }
}

#[derive(Debug, Clone)]
struct SelectionStep {
    field: &'static str,
    alias: Option<String>,
    is_inline_fragment: bool,
    args: Vec<(&'static str, GqlArg)>,
    sub_fields: Option<&'static str>,
}

#[derive(Debug, Clone, Default)]
pub struct SelectionChain {
    steps: Vec<SelectionStep>,
}

impl SelectionChain {
    fn push(
        &self,
        field: &'static str,
        args: Vec<(&'static str, GqlArg)>,
        sub_fields: Option<&'static str>,
    ) -> Self {
        let mut next = self.clone();
        next.steps.push(SelectionStep {
            field,
            alias: None,
            is_inline_fragment: false,
            args,
            sub_fields,
        });
        next
    }

    #[must_use]
    pub fn select_with_alias(&self, alias: &str, field: &'static str) -> Self {
        let mut next = self.clone();
        next.steps.push(SelectionStep {
            field,
            alias: Some(alias.to_string()),
            is_inline_fragment: false,
            args: Vec::new(),
            sub_fields: None,
        });
        next
    }

    #[must_use]
    pub fn inline_fragment(&self, type_name: &'static str) -> Self {
        let mut next = self.clone();
        next.steps.push(SelectionStep {
            field: type_name,
            alias: None,
            is_inline_fragment: true,
            args: Vec::new(),
            sub_fields: None,
        });
        next
    }

    #[must_use]
    pub fn node_ref(id: &str, type_name: &'static str) -> Self {
        Self::default()
            .push(
                "node",
                vec![("id", GqlArg::Lit(GqlLit::Str(id.to_string())))],
                None,
            )
            .inline_fragment(type_name)
    }

    fn build_gql(&self) -> Result<String, SdkError> {
        let mut out = String::from("{");
        for (i, step) in self.steps.iter().enumerate() {
            if i > 0 {
                out.push('{');
            }
            if step.is_inline_fragment {
                let _ = write!(&mut out, "... on {}", step.field);
            } else {
                if let Some(ref alias) = step.alias {
                    let _ = write!(&mut out, "{alias}:");
                }
                out.push_str(step.field);
                if !step.args.is_empty() {
                    out.push('(');
                    for (j, (k, v)) in step.args.iter().enumerate() {
                        if j > 0 {
                            out.push(',');
                        }
                        let _ = write!(&mut out, "{k}:");
                        match v {
                            GqlArg::Lit(lit) => lit.format_gql(&mut out)?,
                            GqlArg::Err(err) => return Err(err.clone()),
                        }
                    }
                    out.push(')');
                }
            }
            if let Some(sub) = step.sub_fields {
                let _ = write!(&mut out, "{{{sub}}}");
            }
        }
        for _ in 0..self.steps.len() {
            out.push('}');
        }
        Ok(out)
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

fn parse_gql_error_entries(val: &GqlJson) -> Vec<GraphQlErrorMessage> {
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
                            locations.push(GraphQlErrorLocation { line, column });
                        }
                    }
                }
                ("path", GqlJson::Array(segs)) => {
                    for seg in segs {
                        match seg {
                            GqlJson::Str(s) => path.push(GraphQlPathSegment::Field(s.clone())),
                            GqlJson::Number(n) => {
                                if let Ok(idx) = n.parse::<u32>() {
                                    path.push(GraphQlPathSegment::Index(idx));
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
                        GraphQlExtension::ExecError(GraphQlExecError {
                            cmd,
                            exit_code,
                            stdout,
                            stderr,
                        })
                    } else {
                        GraphQlExtension::Other { kind }
                    });
                }
                _ => {}
            }
        }
        out.push(GraphQlErrorMessage {
            message,
            locations,
            path,
            extensions,
        });
    }
    out
}

fn execute_and_navigate(client: &DaggerClient, chain: &SelectionChain) -> Result<GqlJson, SdkError> {
    let gql = chain.build_gql()?;
    let resp = client.execute_graphql(&gql, None)?;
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
        return Err(GqlJsonParser::err("expected JSON object envelope"));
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
    for step in &chain.steps {
        if step.is_inline_fragment {
            continue;
        }
        let key = step.alias.as_deref().unwrap_or(step.field);
        match cur {
            GqlJson::Object(entries) => {
                cur = entries
                    .into_iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v)
                    .unwrap_or(GqlJson::Null);
            }
            GqlJson::Null => return Ok(GqlJson::Null),
            _ => return Err(GqlJsonParser::err(format!("expected object at '{key}'"))),
        }
    }
    Ok(cur)
}

trait FromGqlJson: Sized {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError>;
}

impl FromGqlJson for String {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {
        match val {
            GqlJson::Str(s) => Ok(s),
            GqlJson::Bool(b) => Ok(if b { "true" } else { "false" }.to_string()),
            GqlJson::Number(n) => Ok(n),
            GqlJson::Null => Err(GqlJsonParser::err("expected string, got null")),
            _ => Err(GqlJsonParser::err("expected string value")),
        }
    }
}

impl FromGqlJson for i64 {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {
        match val {
            GqlJson::Number(n) | GqlJson::Str(n) => n
                .parse::<i64>()
                .map_err(|_| GqlJsonParser::err(format!("expected i64, got '{n}'"))),
            _ => Err(GqlJsonParser::err("expected integer value")),
        }
    }
}

impl FromGqlJson for f64 {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {
        match val {
            GqlJson::Number(n) | GqlJson::Str(n) => n
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
                .ok_or_else(|| GqlJsonParser::err(format!("expected finite f64, got '{n}'"))),
            _ => Err(GqlJsonParser::err("expected float value")),
        }
    }
}

impl FromGqlJson for bool {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {
        match val {
            GqlJson::Bool(b) => Ok(b),
            GqlJson::Str(s) => s
                .parse::<bool>()
                .map_err(|_| GqlJsonParser::err(format!("expected bool, got '{s}'"))),
            _ => Err(GqlJsonParser::err("expected boolean value")),
        }
    }
}

impl<T: FromGqlJson> FromGqlJson for Option<T> {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {
        match val {
            GqlJson::Null => Ok(None),
            other => T::from_gql_json(other).map(Some),
        }
    }
}

impl<T: FromGqlJson> FromGqlJson for Vec<T> {
    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {
        match val {
            GqlJson::Array(items) => items.into_iter().map(T::from_gql_json).collect(),
            GqlJson::Null => Ok(Vec::new()),
            _ => Err(GqlJsonParser::err("expected array value")),
        }
    }
}

fn execute_leaf<T: FromGqlJson>(client: &DaggerClient, chain: &SelectionChain) -> Result<T, SdkError> {
    let val = execute_and_navigate(client, chain)?;
    T::from_gql_json(val)
}

fn extract_object_id(val: GqlJson) -> Result<Option<Id>, SdkError> {
    match val {
        GqlJson::Null => Ok(None),
        GqlJson::Object(entries) => {
            if entries.is_empty() {
                return Ok(None);
            }
            match entries
                .into_iter()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v)
            {
                Some(GqlJson::Str(s)) => Ok(Some(Id(s))),
                Some(GqlJson::Null) | None => Ok(None),
                _ => Err(GqlJsonParser::err("expected string 'id' field")),
            }
        }
        _ => Err(GqlJsonParser::err("expected object or null for node id")),
    }
}

fn execute_leaf_opt_id(client: &DaggerClient, chain: &SelectionChain) -> Result<Option<Id>, SdkError> {
    let val = execute_and_navigate(client, chain)?;
    extract_object_id(val)
}

fn execute_leaf_id_list(client: &DaggerClient, chain: &SelectionChain) -> Result<Vec<Id>, SdkError> {
    let val = execute_and_navigate(client, chain)?;
    match val {
        GqlJson::Null => Ok(Vec::new()),
        GqlJson::Array(items) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                let id = extract_object_id(item)?
                    .ok_or_else(|| GqlJsonParser::err("list object entry missing string 'id'"))?;
                ids.push(id);
            }
            Ok(ids)
        }
        _ => Err(GqlJsonParser::err("expected array of object ids")),
    }
}

/// Entry point for the generated 100%-coverage Dagger `v1.0.1` client.
#[must_use]
pub fn query(client: &DaggerClient) -> Query<'_> {
    Query {
        client,
        chain: SelectionChain::default(),
    }
}

"#,
    );

    // ToGqlLit + FromGqlJson for custom scalars
    for sc in &scalars {
        let ty = rust_custom_scalar_type(sc);
        out.push_str(&format!(
            "impl ToGqlLit for {ty} {{\n    fn to_gql_lit(&self) -> GqlLit {{\n        GqlLit::Str(self.0.clone())\n    }}\n}}\n\n"
        ));
        if ty == "Void" {
            out.push_str(
                "impl FromGqlJson for Void {\n    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {\n        match val {\n            GqlJson::Null => Ok(Self(String::new())),\n            GqlJson::Str(s) => Ok(Self(s)),\n            _ => Err(GqlJsonParser::err(\"expected Void (null or string)\")),\n        }\n    }\n}\n\n",
            );
        } else {
            out.push_str(&format!(
                "impl FromGqlJson for {ty} {{\n    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {{\n        match val {{\n            GqlJson::Str(s) => Ok(Self(s)),\n            _ => Err(GqlJsonParser::err(\"expected string scalar '{ty}'\")),\n        }}\n    }}\n}}\n\n"
            ));
        }
    }

    // Emit all ENUMs
    for e in &enums {
        out.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]\n");
        out.push_str(&format!("pub enum {} {{\n", e.name));
        for (idx, val) in e.values.iter().enumerate() {
            let vident = to_pascal_case(val);
            if idx == 0 {
                out.push_str("    #[default]\n");
            }
            out.push_str(&format!("    {vident},\n"));
        }
        out.push_str("}\n\n");
        out.push_str(&format!("impl {} {{\n", e.name));
        out.push_str("    #[must_use]\n    pub fn as_gql_enum(&self) -> &'static str {\n        match self {\n");
        for val in &e.values {
            let vident = to_pascal_case(val);
            out.push_str(&format!("            Self::{vident} => \"{val}\",\n"));
        }
        out.push_str("        }\n    }\n\n");
        out.push_str(
            "    pub fn from_gql_enum(raw: &str) -> Result<Self, SdkError> {\n        match raw {\n",
        );
        for val in &e.values {
            let vident = to_pascal_case(val);
            out.push_str(&format!("            \"{val}\" => Ok(Self::{vident}),\n"));
        }
        out.push_str(&format!(
            "            other => Err(GqlJsonParser::err(format!(\"unknown enum value '{{other}}' for {}\"))),\n        }}\n    }}\n}}\n\n",
            e.name
        ));
        out.push_str(&format!(
            "impl ToGqlLit for {} {{\n    fn to_gql_lit(&self) -> GqlLit {{\n        GqlLit::Enum(self.as_gql_enum())\n    }}\n}}\n\n",
            e.name
        ));
        out.push_str(&format!(
            "impl FromGqlJson for {} {{\n    fn from_gql_json(val: GqlJson) -> Result<Self, SdkError> {{\n        match val {{\n            GqlJson::Str(s) => Self::from_gql_enum(&s),\n            _ => Err(GqlJsonParser::err(\"expected enum string for {}\")),\n        }}\n    }}\n}}\n\n",
            e.name, e.name
        ));
    }

    // Emit all INPUT_OBJECTs
    for inp in &input_objects {
        out.push_str("#[derive(Debug, Clone, Default, PartialEq)]\n");
        out.push_str(&format!("pub struct {} {{\n", inp.name));
        for f in &inp.fields {
            let rname = rust_ident(&f.name);
            let rty = rust_owned_arg_type(&f.type_ref);
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                out.push_str(&format!("    pub {rname}: {rty},\n"));
            } else {
                out.push_str(&format!("    pub {rname}: Option<{rty}>,\n"));
            }
        }
        out.push_str("}\n\n");
        let has_opt_inp = inp
            .fields
            .iter()
            .any(|f| !matches!(f.type_ref, TypeRef::NonNull(_)));
        out.push_str(&format!(
            "impl ToGqlLit for {} {{\n    fn to_gql_lit(&self) -> GqlLit {{\n",
            inp.name
        ));
        if has_opt_inp {
            out.push_str("        let mut fields = Vec::new();\n");
            for f in &inp.fields {
                let rname = rust_ident(&f.name);
                let gname = &f.name;
                if matches!(f.type_ref, TypeRef::NonNull(_)) {
                    out.push_str(&format!(
                        "        fields.push((\"{gname}\", self.{rname}.to_gql_lit()));\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "        if let Some(ref v) = self.{rname} {{\n            fields.push((\"{gname}\", v.to_gql_lit()));\n        }}\n"
                    ));
                }
            }
        } else {
            out.push_str("        let fields = vec![\n");
            for f in &inp.fields {
                let rname = rust_ident(&f.name);
                let gname = &f.name;
                out.push_str(&format!(
                    "            (\"{gname}\", self.{rname}.to_gql_lit()),\n"
                ));
            }
            out.push_str("        ];\n");
        }
        out.push_str("        GqlLit::InputObj(fields)\n    }\n}\n\n");
    }

    // Helper closure to emit a struct + Opts + inherent impl (shared by objects and interface *Client structs)
    let emit_object_struct_and_impl =
        |out: &mut String, struct_name: &str, graphql_name: &str, fields: &[ModuleField]| {
            out.push_str("#[derive(Clone)]\n");
            out.push_str(&format!(
            "pub struct {struct_name}<'a> {{\n    client: &'a DaggerClient,\n    chain: SelectionChain,\n}}\n\n"
        ));

            for f in fields {
                let opt_args: Vec<&SchemaArg> = f
                    .args
                    .iter()
                    .filter(|a| !matches!(a.type_ref, TypeRef::NonNull(_)))
                    .collect();
                if opt_args.is_empty() {
                    continue;
                }
                let opts_struct = format!("{struct_name}{}Opts", to_pascal_case(&f.name));
                out.push_str("#[derive(Debug, Clone, Default, PartialEq)]\n");
                out.push_str(&format!("pub struct {opts_struct} {{\n"));
                for a in opt_args {
                    let rname = rust_ident(&a.name);
                    let rty = rust_owned_arg_type(&a.type_ref);
                    out.push_str(&format!("    pub {rname}: Option<{rty}>,\n"));
                }
                out.push_str("}\n\n");
            }

            out.push_str(&format!("impl<'a> {struct_name}<'a> {{\n"));
            for f in fields {
                let rfield = rust_ident(&f.name);
                let req_args: Vec<&SchemaArg> = f
                    .args
                    .iter()
                    .filter(|a| matches!(a.type_ref, TypeRef::NonNull(_)))
                    .collect();
                let opt_args: Vec<&SchemaArg> = f
                    .args
                    .iter()
                    .filter(|a| !matches!(a.type_ref, TypeRef::NonNull(_)))
                    .collect();
                let opts_struct = format!("{struct_name}{}Opts", to_pascal_case(&f.name));

                enum FieldKind {
                    Builder(String),
                    ConvertId(String),
                    NullableObj(String),
                    ObjList(String),
                    Leaf(String),
                }

                let kind = match &f.return_type {
                    Some(rt) => {
                        let bname = rt.base_name();
                        let is_non_null = matches!(rt, TypeRef::NonNull(_));
                        let is_list = is_list_type(rt);
                        if f.name != "id"
                            && !is_list
                            && is_id_scalar_type(rt)
                            && let Some(ref target) = f.expected_type
                            && let Some(target_ty) = rust_type_for_target(
                                target,
                                &public_object_names,
                                &public_interface_names,
                            )
                        {
                            FieldKind::ConvertId(target_ty)
                        } else if !is_list
                            && let Some(target_ty) = rust_type_for_target(
                                bname,
                                &public_object_names,
                                &public_interface_names,
                            )
                        {
                            if is_non_null {
                                FieldKind::Builder(target_ty)
                            } else {
                                FieldKind::NullableObj(target_ty)
                            }
                        } else if is_list
                            && let Some(target_ty) = rust_type_for_target(
                                bname,
                                &public_object_names,
                                &public_interface_names,
                            )
                        {
                            FieldKind::ObjList(target_ty)
                        } else if is_list {
                            let elem_ty = match unwrap_non_null(rt) {
                                TypeRef::List(inner) => rust_scalar_leaf_type(inner),
                                _ => "String".to_string(),
                            };
                            FieldKind::Leaf(format!("Vec<{elem_ty}>"))
                        } else {
                            let leaf = rust_scalar_leaf_type(rt);
                            if is_non_null {
                                FieldKind::Leaf(leaf)
                            } else {
                                FieldKind::Leaf(format!("Option<{leaf}>"))
                            }
                        }
                    }
                    None => FieldKind::Leaf("String".to_string()),
                };

                let (ret_rust_ty, subsel_lit) = match &kind {
                    FieldKind::Builder(t) => (format!("{t}<'a>"), "None"),
                    FieldKind::ConvertId(t) => (format!("Result<{t}<'a>, SdkError>"), "None"),
                    FieldKind::NullableObj(t) => {
                        (format!("Result<Option<{t}<'a>>, SdkError>"), "Some(\"id\")")
                    }
                    FieldKind::ObjList(t) => {
                        (format!("Result<Vec<{t}<'a>>, SdkError>"), "Some(\"id\")")
                    }
                    FieldKind::Leaf(t) => (format!("Result<{t}, SdkError>"), "None"),
                };

                let emit_body = |out: &mut String, indent: &str| {
                    out.push_str(&format!(
                        "{indent}let chain = self.chain.push(\"{}\", gql_args, {subsel_lit});\n",
                        f.name
                    ));
                    match &kind {
                        FieldKind::Builder(t) => {
                            out.push_str(&format!(
                                "{indent}{t} {{ client: self.client, chain }}\n"
                            ));
                        }
                        FieldKind::ConvertId(t) => {
                            out.push_str(&format!(
                                "{indent}let id: Id = execute_leaf(self.client, &chain)?;\n"
                            ));
                            out.push_str(&format!(
                            "{indent}Ok({t}::from_selection(self.client, SelectionChain::node_ref(&id.0, {t}::graphql_type())))\n"
                        ));
                        }
                        FieldKind::NullableObj(t) => {
                            out.push_str(&format!(
                                "{indent}let id = execute_leaf_opt_id(self.client, &chain)?;\n"
                            ));
                            out.push_str(&format!(
                            "{indent}Ok(id.map(|id| {t}::from_selection(self.client, SelectionChain::node_ref(&id.0, {t}::graphql_type()))))\n"
                        ));
                        }
                        FieldKind::ObjList(t) => {
                            out.push_str(&format!(
                                "{indent}let ids = execute_leaf_id_list(self.client, &chain)?;\n"
                            ));
                            out.push_str(&format!(
                            "{indent}Ok(ids.into_iter().map(|id| {t}::from_selection(self.client, SelectionChain::node_ref(&id.0, {t}::graphql_type()))).collect())\n"
                        ));
                        }
                        FieldKind::Leaf(t) => {
                            out.push_str(&format!(
                                "{indent}execute_leaf::<{t}>(self.client, &chain)\n"
                            ));
                        }
                    }
                };

                let mut req_sig = String::new();
                for a in &req_args {
                    let pname = rust_ident(&a.name);
                    if is_id_scalar_type(&a.type_ref) && !is_list_type(&a.type_ref) {
                        let _ = write!(&mut req_sig, ", {pname}: impl IntoId");
                    } else {
                        let (pty, _) = rust_required_param_type(&a.type_ref);
                        let _ = write!(&mut req_sig, ", {pname}: {pty}");
                    }
                }

                let emit_req_args = |out: &mut String, mutable: bool| {
                    if req_args.is_empty() {
                        if mutable {
                            out.push_str("        let mut gql_args = Vec::new();\n");
                        } else {
                            out.push_str("        let gql_args = Vec::new();\n");
                        }
                    } else {
                        let kw = if mutable { "let mut" } else { "let" };
                        out.push_str(&format!("        {kw} gql_args = vec![\n"));
                        for a in &req_args {
                            let pname = rust_ident(&a.name);
                            let expr =
                                if is_id_scalar_type(&a.type_ref) && !is_list_type(&a.type_ref) {
                                    format!("id_arg_from_into({pname})")
                                } else {
                                    let (_, conv) = rust_required_param_type(&a.type_ref);
                                    if conv.is_empty() {
                                        format!("GqlArg::Lit({pname}.to_gql_lit())")
                                    } else {
                                        format!("GqlArg::Lit({pname}.{conv}.to_gql_lit())")
                                    }
                                };
                            out.push_str(&format!("            (\"{}\", {expr}),\n", a.name));
                        }
                        out.push_str("        ];\n");
                    }
                };

                if opt_args.is_empty() {
                    out.push_str(&format!(
                        "    pub fn {rfield}(&self{req_sig}) -> {ret_rust_ty} {{\n"
                    ));
                    emit_req_args(out, false);
                    emit_body(out, "        ");
                    out.push_str("    }\n\n");
                } else {
                    let rfield_opts = format!("{}_opts", rfield.trim_end_matches('_'));
                    out.push_str(&format!(
                        "    pub fn {rfield}(&self{req_sig}) -> {ret_rust_ty} {{\n"
                    ));
                    if req_args.is_empty() {
                        out.push_str(&format!("        self.{rfield_opts}(Default::default())\n"));
                    } else {
                        let fwd = req_args
                            .iter()
                            .map(|a| rust_ident(&a.name))
                            .collect::<Vec<_>>()
                            .join(", ");
                        out.push_str(&format!(
                            "        self.{rfield_opts}({fwd}, Default::default())\n"
                        ));
                    }
                    out.push_str("    }\n\n");

                    out.push_str(&format!(
                    "    pub fn {rfield_opts}(&self{req_sig}, opts: {opts_struct}) -> {ret_rust_ty} {{\n"
                ));
                    emit_req_args(out, true);
                    for a in &opt_args {
                        let pname = rust_ident(&a.name);
                        out.push_str(&format!(
                        "        if let Some(ref v) = opts.{pname} {{\n            gql_args.push((\"{}\", GqlArg::Lit(v.to_gql_lit())));\n        }}\n",
                        a.name
                    ));
                    }
                    emit_body(out, "        ");
                    out.push_str("    }\n\n");
                }
            }
            out.push_str("}\n\n");

            let has_id = fields.iter().any(|f| f.name == "id");
            if has_id {
                out.push_str(&format!(
                "impl<'a> Loadable<'a> for {struct_name}<'a> {{\n    fn graphql_type() -> &'static str {{\n        \"{graphql_name}\"\n    }}\n\n    fn inline_fragment() -> &'static str {{\n        \"... on {graphql_name}\"\n    }}\n\n    fn from_selection(client: &'a DaggerClient, chain: SelectionChain) -> Self {{\n        Self {{ client, chain }}\n    }}\n}}\n\n"
            ));
                out.push_str(&format!(
                "impl<'a> IntoId for {struct_name}<'a> {{\n    fn into_id(self) -> Result<Id, SdkError> {{\n        self.id()\n    }}\n}}\n\n"
            ));
                out.push_str(&format!(
                "impl<'a> IntoId for &{struct_name}<'a> {{\n    fn into_id(self) -> Result<Id, SdkError> {{\n        self.id()\n    }}\n}}\n\n"
            ));
            }
        };

    // Emit Loadable trait and Query::{r#ref, ref_node, load}
    out.push_str(
        r#"/// GraphQL object or interface types that can be addressed by ID via `node(id:) { ... on Type }`.
pub trait Loadable<'a>: Sized {
    /// GraphQL type name (for example `"Container"` or `"Node"`).
    fn graphql_type() -> &'static str;

    /// Inline GraphQL fragment selector (for example `"... on Container"`).
    fn inline_fragment() -> &'static str;

    /// Constructs a handle from the owning client and selection chain.
    fn from_selection(client: &'a DaggerClient, chain: SelectionChain) -> Self;
}

impl<'a> Query<'a> {
    /// Returns a lazy typed handle for a GraphQL node ID using an inline fragment.
    #[must_use]
    pub fn r#ref<T: Loadable<'a>>(&self, id: impl IntoId) -> T {
        let chain = match id.into_id() {
            Ok(resolved) => SelectionChain::node_ref(&resolved.0, T::graphql_type()),
            Err(err) => self
                .chain
                .push("node", vec![("id", GqlArg::Err(err))], None)
                .inline_fragment(T::graphql_type()),
        };
        T::from_selection(self.client, chain)
    }

    /// Alias for [`Self::r#ref`] without raw identifier syntax.
    #[must_use]
    pub fn ref_node<T: Loadable<'a>>(&self, id: impl IntoId) -> T {
        self.r#ref(id)
    }

    /// Verifies that `id` resolves to concrete GraphQL type `T` before returning a handle.
    pub fn load<T: Loadable<'a>>(&self, id: impl IntoId) -> Result<T, SdkError> {
        let resolved = id.into_id()?;
        let check_chain = SelectionChain::node_ref(&resolved.0, T::graphql_type())
            .push(
                "id",
                Vec::new(),
                None,
            );
        // Strip the extra `{id}` step into `sub_fields` on the inline fragment so JSON stays flat under `node`.
        let mut steps = check_chain.steps;
        let _ = steps.pop();
        if let Some(last) = steps.last_mut() {
            last.sub_fields = Some("id");
        }
        let query_chain = SelectionChain { steps };
        match execute_leaf_opt_id(self.client, &query_chain)? {
            Some(_) => Ok(self.r#ref::<T>(resolved)),
            None => Err(SdkError::new(
                1,
                format!(
                    "node did not match expected GraphQL type '{}'",
                    T::graphql_type()
                ),
            )),
        }
    }
}

"#,
    );

    // Helper to compute trait method return type & signature
    let format_trait_sig = |iface_name: &str, f: &ModuleField| -> (String, String, bool) {
        let rfield = rust_ident(&f.name);
        let req_args: Vec<&SchemaArg> = f
            .args
            .iter()
            .filter(|a| matches!(a.type_ref, TypeRef::NonNull(_)))
            .collect();
        let mut sig = String::new();
        for a in &req_args {
            let pname = rust_ident(&a.name);
            if is_id_scalar_type(&a.type_ref) && !is_list_type(&a.type_ref) {
                let _ = write!(&mut sig, ", {pname}: impl IntoId");
            } else {
                let (pty, _) = rust_required_param_type(&a.type_ref);
                let _ = write!(&mut sig, ", {pname}: {pty}");
            }
        }
        let mut needs_sized = false;
        let ret = match &f.return_type {
            Some(rt) => {
                let bname = rt.base_name();
                let is_non_null = matches!(rt, TypeRef::NonNull(_));
                let is_list = is_list_type(rt);
                if f.name != "id"
                    && !is_list
                    && is_id_scalar_type(rt)
                    && let Some(ref target) = f.expected_type
                {
                    if target == iface_name {
                        needs_sized = true;
                        "Result<Self, SdkError>".to_string()
                    } else if let Some(target_ty) =
                        rust_type_for_target(target, &public_object_names, &public_interface_names)
                    {
                        format!("Result<{target_ty}<'a>, SdkError>")
                    } else {
                        "Result<Id, SdkError>".to_string()
                    }
                } else if !is_list
                    && let Some(target_ty) =
                        rust_type_for_target(bname, &public_object_names, &public_interface_names)
                {
                    if is_non_null {
                        format!("{target_ty}<'a>")
                    } else {
                        format!("Result<Option<{target_ty}<'a>>, SdkError>")
                    }
                } else if is_list
                    && let Some(target_ty) =
                        rust_type_for_target(bname, &public_object_names, &public_interface_names)
                {
                    format!("Result<Vec<{target_ty}<'a>>, SdkError>")
                } else if is_list {
                    let elem_ty = match unwrap_non_null(rt) {
                        TypeRef::List(inner) => rust_scalar_leaf_type(inner),
                        _ => "String".to_string(),
                    };
                    format!("Result<Vec<{elem_ty}>, SdkError>")
                } else {
                    let leaf = rust_scalar_leaf_type(rt);
                    if is_non_null {
                        format!("Result<{leaf}, SdkError>")
                    } else {
                        format!("Result<Option<{leaf}>, SdkError>")
                    }
                }
            }
            None => "Result<String, SdkError>".to_string(),
        };
        (
            format!("fn {rfield}(&self{sig}) -> {ret}"),
            {
                let fwd = req_args
                    .iter()
                    .map(|a| rust_ident(&a.name))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("self.{rfield}({fwd})")
            },
            needs_sized,
        )
    };

    // Emit all 4 INTERFACE traits + *Client structs + impl Iface for IfaceClient
    for iface in &interfaces {
        let iname = &iface.name;
        let client_name = format!("{iname}Client");
        out.push_str(&format!("pub trait {iname}<'a> {{\n"));
        for f in &iface.fields {
            let (sig, _, needs_sized) = format_trait_sig(iname, f);
            if needs_sized {
                out.push_str(&format!("    {sig}\n    where\n        Self: Sized;\n"));
            } else {
                out.push_str(&format!("    {sig};\n"));
            }
        }
        out.push_str("}\n\n");

        emit_object_struct_and_impl(&mut out, &client_name, iname, &iface.fields);

        out.push_str(&format!("impl<'a> {iname}<'a> for {client_name}<'a> {{\n"));
        for f in &iface.fields {
            let (sig, call, _) = format_trait_sig(iname, f);
            out.push_str(&format!("    {sig} {{\n        {call}\n    }}\n\n"));
        }
        out.push_str("}\n\n");
    }

    // Build reverse lookup for interface possibleTypes so we emit impl Iface for Object reliably
    let iface_by_name: BTreeMap<&str, &InterfaceDef> =
        interfaces.iter().map(|i| (i.name.as_str(), i)).collect();

    // Emit all 103 public OBJECT structs + Opts + methods + Loadable + IntoId + interface impls
    for obj in &objects {
        emit_object_struct_and_impl(&mut out, &obj.name, &obj.name, &obj.fields);

        let mut impl_ifaces: std::collections::BTreeSet<&str> =
            obj.interfaces.iter().map(String::as_str).collect();
        for iface in &interfaces {
            if iface.possible_types.iter().any(|pt| pt == &obj.name) {
                impl_ifaces.insert(iface.name.as_str());
            }
        }
        for iname in impl_ifaces {
            let Some(iface) = iface_by_name.get(iname) else {
                continue;
            };
            out.push_str(&format!("impl<'a> {iname}<'a> for {}<'a> {{\n", obj.name));
            for f in &iface.fields {
                let (sig, call, _) = format_trait_sig(iname, f);
                out.push_str(&format!("    {sig} {{\n        {call}\n    }}\n\n"));
            }
            out.push_str("}\n\n");
        }
    }

    Ok(out)
}

fn zig_ident(name: &str) -> String {
    match name {
        "align" | "allowzero" | "and" | "anyerror" | "anyframe" | "anyopaque" | "anytype"
        | "asm" | "async" | "await" | "break" | "callconv" | "catch" | "comptime" | "const"
        | "continue" | "defer" | "else" | "enum" | "errdefer" | "error" | "export" | "extern"
        | "false" | "fn" | "for" | "if" | "inline" | "linksection" | "noalias" | "noinline"
        | "nosuspend" | "null" | "opaque" | "or" | "orelse" | "packed" | "pub" | "resume"
        | "return" | "struct" | "suspend" | "switch" | "test" | "threadlocal" | "true" | "try"
        | "type" | "undefined" | "union" | "unreachable" | "usingnamespace" | "var"
        | "volatile" | "while" => format!("@\"{name}\""),
        _ => name.to_string(),
    }
}

fn zig_arg_type(ty: &TypeRef, is_optional: bool) -> String {
    let base = match unwrap_non_null(ty) {
        TypeRef::List(inner) => format!("[]const {}", zig_arg_type(inner, false)),
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => name.clone(),
            _ => match name.as_str() {
                "Int" => "i64".to_string(),
                "Float" => "f64".to_string(),
                "Boolean" => "bool".to_string(),
                _ => "[]const u8".to_string(),
            },
        },
        TypeRef::NonNull(_) => "[]const u8".to_string(),
    };
    if is_optional {
        format!("?{base}")
    } else {
        base
    }
}

fn zig_input_field_type(ty: &TypeRef) -> String {
    let required = matches!(ty, TypeRef::NonNull(_));
    zig_arg_type(ty, !required)
}

fn zig_arg_serialize_expr(ty: &TypeRef, val_expr: &str) -> (&'static str, String) {
    match unwrap_non_null(ty) {
        TypeRef::List(inner) => match unwrap_non_null(inner) {
            TypeRef::Named { kind, name }
                if kind != "ENUM"
                    && kind != "INPUT_OBJECT"
                    && !matches!(name.as_str(), "Int" | "Float" | "Boolean") =>
            {
                (
                    "eager",
                    format!("try qb.serializeStringList(self.arena, {val_expr})"),
                )
            }
            _ => (
                "eager",
                format!("try qb.serializeInputList(self.arena, {val_expr})"),
            ),
        },
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" => (
                "eager",
                format!("try qb.serializeEnum(self.arena, @tagName({val_expr}))"),
            ),
            "INPUT_OBJECT" => (
                "eager",
                format!("try qb.serializeInputList(self.arena, {val_expr})"),
            ),
            _ => match name.as_str() {
                "Int" => (
                    "eager",
                    format!("try std.fmt.allocPrint(self.arena, \"{{d}}\", .{{{val_expr}}})"),
                ),
                "Float" => (
                    "eager",
                    format!("try qb.serializeInputList(self.arena, {val_expr})"),
                ),
                "Boolean" => ("eager", format!("if ({val_expr}) \"true\" else \"false\"")),
                _ => ("str", val_expr.to_string()),
            },
        },
        TypeRef::NonNull(_) => ("str", val_expr.to_string()),
    }
}

/// Generates a complete, 100%-schema-covering Zig SDK module (`gen.zig`)
/// backed strictly by `sdk_core.zig` (`GraphQLClient` / `Selection`).
pub fn render_zig_sdk_module(json_str: &str) -> Result<String, CodegenError> {
    let catalog = parse_full_schema_catalog(json_str)?;
    let enums = catalog.enums;
    let input_objects = catalog.input_objects;
    let objects = catalog.objects;
    let public_object_names = catalog.public_object_names;
    let enum_names: std::collections::BTreeSet<&str> =
        enums.iter().map(|e| e.name.as_str()).collect();

    let mut out = String::with_capacity(256 * 1024);
    out.push_str(
        "// @generated by dagger-cabi-gen --emit-zig from upstream Dagger v1.0.1 introspection.\n",
    );
    out.push_str("// DO NOT EDIT — regenerate with:\n");
    out.push_str("//   cargo run --locked --manifest-path client-core/codegen/dagger-cabi-gen/Cargo.toml -- \\\n");
    out.push_str("//     --emit-zig specs/upstream/dagger-v1.0.1-introspection.json --out-dir sdks/zig/src\n\n");
    out.push_str("const std = @import(\"std\");\n");
    out.push_str("const sdk = @import(\"sdk_core.zig\");\n");
    out.push_str("const qb = sdk.querybuilder;\n\n");
    out.push_str("const Selection = qb.Selection;\n");
    out.push_str("const GraphQLClient = sdk.GraphQLClient;\n\n");

    out.push_str("pub const ID = struct {\n");
    out.push_str("    value: []const u8,\n\n");
    out.push_str("    pub fn deinit(self: *ID, allocator: std.mem.Allocator) void {\n");
    out.push_str("        allocator.free(self.value);\n");
    out.push_str("    }\n");
    out.push_str("};\n\n");
    out.push_str("pub const Platform = struct { value: []const u8 };\n\n");

    for en in &enums {
        out.push_str(&format!("pub const {} = enum {{\n", en.name));
        for v in &en.values {
            out.push_str(&format!("    {},\n", zig_ident(v)));
        }
        out.push_str("};\n\n");
    }

    for inp in &input_objects {
        out.push_str(&format!("pub const {} = struct {{\n", inp.name));
        for f in &inp.fields {
            let zname = zig_ident(&f.name);
            let zty = zig_input_field_type(&f.type_ref);
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                out.push_str(&format!("    {zname}: {zty},\n"));
            } else {
                out.push_str(&format!("    {zname}: {zty} = null,\n"));
            }
        }
        out.push_str("};\n\n");
    }

    for obj in &objects {
        let oname = &obj.name;
        out.push_str(&format!("pub const {oname} = struct {{\n"));
        out.push_str("    allocator: std.mem.Allocator,\n");
        out.push_str("    arena: std.mem.Allocator,\n");
        out.push_str("    selection: *const Selection,\n");
        out.push_str("    gql: *GraphQLClient,\n\n");

        let obj_field_names: std::collections::BTreeSet<&str> =
            obj.fields.iter().map(|ff| ff.name.as_str()).collect();
        for f in &obj.fields {
            let zfield = zig_ident(&f.name);
            let mut params = vec![format!("self: {oname}")];
            for a in &f.args {
                let is_opt = !matches!(a.type_ref, TypeRef::NonNull(_));
                let zarg = if obj_field_names.contains(a.name.as_str()) {
                    format!("{}_arg", a.name)
                } else {
                    zig_ident(&a.name)
                };
                params.push(format!("{zarg}: {}", zig_arg_type(&a.type_ref, is_opt)));
            }
            let sig_params = params.join(", ");

            let (ret_zig_ty, call_kind, target_name) = match &f.return_type {
                Some(rt) => {
                    let bname = rt.base_name();
                    let is_list = is_list_type(rt);
                    if !is_list && public_object_names.contains(bname) {
                        (format!("!{bname}"), "object", bname.to_string())
                    } else if is_list && public_object_names.contains(bname) {
                        (format!("![]{bname}"), "object_list", bname.to_string())
                    } else if !is_list && enum_names.contains(bname) {
                        (format!("!{bname}"), "enum", bname.to_string())
                    } else if is_list {
                        match bname {
                            "Int" => ("![]i64".to_string(), "int_list", String::new()),
                            "Float" => ("![]f64".to_string(), "float_list", String::new()),
                            "Boolean" => ("![]bool".to_string(), "bool_list", String::new()),
                            _ => ("![][]u8".to_string(), "str_list", String::new()),
                        }
                    } else {
                        match bname {
                            "Int" => ("!i64".to_string(), "int", String::new()),
                            "Float" => ("!f64".to_string(), "float", String::new()),
                            "Boolean" => ("!bool".to_string(), "bool", String::new()),
                            _ => ("![]u8".to_string(), "str", String::new()),
                        }
                    }
                }
                None => ("![]u8".to_string(), "str", String::new()),
            };

            out.push_str(&format!(
                "    pub fn {zfield}({sig_params}) {ret_zig_ty} {{\n"
            ));
            if f.args.is_empty() {
                out.push_str(&format!(
                    "        const cur = try self.selection.select(self.arena, \"{}\");\n",
                    f.name
                ));
            } else {
                out.push_str(&format!(
                    "        var cur = try self.selection.select(self.arena, \"{}\");\n",
                    f.name
                ));
                for a in &f.args {
                    let zarg = if obj_field_names.contains(a.name.as_str()) {
                        format!("{}_arg", a.name)
                    } else {
                        zig_ident(&a.name)
                    };
                    let is_opt = !matches!(a.type_ref, TypeRef::NonNull(_));
                    if is_opt {
                        let tmp = format!("_arg_{}_val", to_snake_case(&a.name));
                        let (kind, expr) = zig_arg_serialize_expr(&a.type_ref, &tmp);
                        out.push_str(&format!("        if ({zarg}) |{tmp}| {{\n"));
                        if kind == "str" {
                            out.push_str(&format!(
                                "            cur = try cur.argStr(self.arena, \"{}\", {expr});\n",
                                a.name
                            ));
                        } else {
                            out.push_str(&format!(
                                "            cur = try cur.arg(self.arena, \"{}\", .{{ .eager = {expr} }});\n",
                                a.name
                            ));
                        }
                        out.push_str("        }\n");
                    } else {
                        let (kind, expr) = zig_arg_serialize_expr(&a.type_ref, &zarg);
                        if kind == "str" {
                            out.push_str(&format!(
                                "        cur = try cur.argStr(self.arena, \"{}\", {expr});\n",
                                a.name
                            ));
                        } else {
                            out.push_str(&format!(
                                "        cur = try cur.arg(self.arena, \"{}\", .{{ .eager = {expr} }});\n",
                                a.name
                            ));
                        }
                    }
                }
            }

            match call_kind {
                "object" => {
                    out.push_str("        return .{\n");
                    out.push_str("            .allocator = self.allocator,\n");
                    out.push_str("            .arena = self.arena,\n");
                    out.push_str("            .selection = cur,\n");
                    out.push_str("            .gql = self.gql,\n");
                    out.push_str("        };\n");
                }
                "object_list" => out.push_str(&format!(
                    "        return executeObjectList({target_name}, self.allocator, self.arena, cur, self.gql);\n"
                )),
                "enum" => out.push_str(&format!(
                    "        return executeEnum({target_name}, self.allocator, cur, self.gql);\n"
                )),
                "int" => out.push_str(
                    "        return executeScalarInt(self.allocator, cur, self.gql);\n",
                ),
                "float" => out.push_str(
                    "        return executeScalarFloat(self.allocator, cur, self.gql);\n",
                ),
                "bool" => out.push_str(
                    "        return executeScalarBool(self.allocator, cur, self.gql);\n",
                ),
                "int_list" => out.push_str(
                    "        return executeScalarIntList(self.allocator, cur, self.gql);\n",
                ),
                "float_list" => out.push_str(
                    "        return executeScalarFloatList(self.allocator, cur, self.gql);\n",
                ),
                "bool_list" => out.push_str(
                    "        return executeScalarBoolList(self.allocator, cur, self.gql);\n",
                ),
                "str_list" => out.push_str(
                    "        return executeScalarStringList(self.allocator, cur, self.gql);\n",
                ),
                _ => out.push_str(
                    "        return executeScalarString(self.allocator, cur, self.gql);\n",
                ),
            }
            out.push_str("    }\n\n");
        }
        out.push_str("};\n\n");
    }

    out.push_str(
        r#"fn executeEnum(
    comptime E: type,
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) !E {
    const s = try executeScalarString(allocator, sel, client);
    defer allocator.free(s);
    return std.meta.stringToEnum(E, s) orelse error.InvalidEnvelope;
}

fn executeScalarString(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) ![]u8 {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const leaf = walkToStringLeaf(root) orelse return error.InvalidEnvelope;
    return allocator.dupe(u8, leaf);
}

fn executeScalarInt(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) !i64 {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const leaf = walkToLeaf(root) orelse return error.InvalidEnvelope;
    return switch (leaf) {
        .integer => |n| n,
        .string => |s| std.fmt.parseInt(i64, s, 10) catch return error.MalformedResponse,
        else => error.MalformedResponse,
    };
}

fn executeScalarBool(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) !bool {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const leaf = walkToLeaf(root) orelse return error.InvalidEnvelope;
    return switch (leaf) {
        .bool => |b| b,
        .string => |s| if (std.mem.eql(u8, s, "true")) true else if (std.mem.eql(u8, s, "false")) false else error.MalformedResponse,
        else => error.MalformedResponse,
    };
}

fn executeScalarFloat(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) !f64 {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const leaf = walkToLeaf(root) orelse return error.InvalidEnvelope;
    return switch (leaf) {
        .float => |f| f,
        .integer => |n| @as(f64, @floatFromInt(n)),
        .string => |s| std.fmt.parseFloat(f64, s) catch return error.MalformedResponse,
        else => error.MalformedResponse,
    };
}

fn executeScalarStringList(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) ![][]u8 {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const arr = walkToArrayLeaf(root) orelse return error.InvalidEnvelope;
    var out = try allocator.alloc([]u8, arr.items.len);
    errdefer allocator.free(out);
    for (arr.items, 0..) |item, i| {
        const s = switch (item) {
            .string => |s| s,
            else => return error.InvalidEnvelope,
        };
        out[i] = try allocator.dupe(u8, s);
    }
    return out;
}

fn executeScalarIntList(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) ![]i64 {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const arr = walkToArrayLeaf(root) orelse return error.InvalidEnvelope;
    var out = try allocator.alloc(i64, arr.items.len);
    errdefer allocator.free(out);
    for (arr.items, 0..) |item, i| {
        out[i] = switch (item) {
            .integer => |n| n,
            .string => |s| std.fmt.parseInt(i64, s, 10) catch return error.MalformedResponse,
            else => return error.InvalidEnvelope,
        };
    }
    return out;
}

fn executeScalarBoolList(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) ![]bool {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const arr = walkToArrayLeaf(root) orelse return error.InvalidEnvelope;
    var out = try allocator.alloc(bool, arr.items.len);
    errdefer allocator.free(out);
    for (arr.items, 0..) |item, i| {
        out[i] = switch (item) {
            .bool => |b| b,
            .string => |s| std.mem.eql(u8, s, "true"),
            else => return error.InvalidEnvelope,
        };
    }
    return out;
}

fn executeScalarFloatList(
    allocator: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) ![]f64 {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const arr = walkToArrayLeaf(root) orelse return error.InvalidEnvelope;
    var out = try allocator.alloc(f64, arr.items.len);
    errdefer allocator.free(out);
    for (arr.items, 0..) |item, i| {
        out[i] = switch (item) {
            .float => |f| f,
            .integer => |n| @as(f64, @floatFromInt(n)),
            .string => |s| std.fmt.parseFloat(f64, s) catch return error.MalformedResponse,
            else => return error.InvalidEnvelope,
        };
    }
    return out;
}

fn executeObjectList(
    comptime Handle: type,
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    sel: *const Selection,
    client: *GraphQLClient,
) ![]Handle {
    const query_str = try sel.build(allocator);
    defer allocator.free(query_str);
    const body = try client.query(query_str);
    defer allocator.free(body);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
        return error.MalformedResponse;
    defer parsed.deinit();
    const root = parsed.value.object.get("data") orelse return error.InvalidEnvelope;
    const arr = walkToArrayLeaf(root) orelse return error.InvalidEnvelope;
    var out = try allocator.alloc(Handle, arr.items.len);
    errdefer allocator.free(out);
    for (arr.items, 0..) |item, i| {
        _ = walkToStringLeaf(item) orelse return error.InvalidEnvelope;
        out[i] = .{
            .allocator = allocator,
            .arena = arena,
            .selection = sel,
            .gql = client,
        };
    }
    return out;
}

fn walkToLeaf(v: std.json.Value) ?std.json.Value {
    return switch (v) {
        .object => |o| blk: {
            if (o.count() != 1) break :blk null;
            var it = o.iterator();
            const entry = it.next() orelse break :blk null;
            break :blk walkToLeaf(entry.value_ptr.*);
        },
        else => v,
    };
}

fn walkToStringLeaf(v: std.json.Value) ?[]const u8 {
    return switch (v) {
        .string => |s| s,
        .object => |o| blk: {
            if (o.count() != 1) break :blk null;
            var it = o.iterator();
            const entry = it.next() orelse break :blk null;
            break :blk walkToStringLeaf(entry.value_ptr.*);
        },
        else => null,
    };
}

fn walkToArrayLeaf(v: std.json.Value) ?std.json.Array {
    return switch (v) {
        .array => |a| a,
        .object => |o| blk: {
            if (o.count() != 1) break :blk null;
            var it = o.iterator();
            const entry = it.next() orelse break :blk null;
            break :blk walkToArrayLeaf(entry.value_ptr.*);
        },
        else => null,
    };
}

test "gen compiles cleanly with sdk_core and covers v1.0.1 APIs" {
    const Mock = struct {
        fn call(_: *anyopaque, allocator: std.mem.Allocator, q: []const u8) anyerror![]u8 {
            if (std.mem.indexOf(u8, q, "reproducible:true") != null) {
                return allocator.dupe(u8, "{\"data\":{\"container\":{\"from\":{\"withExec\":{\"stdout\":\"ok\"}}}}}");
            }
            if (std.mem.indexOf(u8, q, "includeCompacted:true") != null) {
                return allocator.dupe(u8, "{\"data\":{\"llm\":{\"messages\":[]}}}");
            }
            return allocator.dupe(u8, "{\"data\":{\"agent\":{\"state\":\"RUNNING\"}}}");
        }
    };
    var dummy: u8 = 0;
    var gql_client: GraphQLClient = .{
        .ctx = @ptrCast(&dummy),
        .query_fn = Mock.call,
        .allocator = std.testing.allocator,
    };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const q: Query = .{
        .allocator = std.testing.allocator,
        .arena = arena_state.allocator(),
        .selection = &Selection.root,
        .gql = &gql_client,
    };
    const ag: Agent = .{
        .allocator = std.testing.allocator,
        .arena = arena_state.allocator(),
        .selection = &Selection.root,
        .gql = &gql_client,
    };
    try std.testing.expectEqual(AgentState.RUNNING, try ag.state());

    const c = try q.container(null);
    const c_from = try c.from("registry.internal.corp/alpine@sha256:0000", null, null, null, null, null, null);
    const c_exec = try c_from.withExec(&.{"echo"}, null, null, null, null, null, null, true, null, false, null, null, null, true);
    const stdout_val = try c_exec.stdout();
    defer std.testing.allocator.free(stdout_val);
    try std.testing.expectEqualStrings("ok", stdout_val);

    const llm = try q.llm(null, null);
    const llm_nc = try llm.withoutAutoCompaction();
    const llm_th = try llm_nc.withAutoCompactionThreshold(200000);
    const llm_cmp = try llm_th.compact();
    const msgs = try llm_cmp.messages(true);
    defer std.testing.allocator.free(msgs);
    try std.testing.expectEqual(@as(usize, 0), msgs.len);

    const ag_compact = try ag.compact();
    defer std.testing.allocator.free(ag_compact);

    inline for (comptime std.meta.declarations(@This())) |decl| {
        const decl_name = if (@typeInfo(@TypeOf(decl)) == .pointer) decl else decl.name;
        const val = @field(@This(), decl_name);
        if (@TypeOf(val) == type) {
            switch (@typeInfo(val)) {
                .@"struct" => std.testing.refAllDecls(val),
                else => {},
            }
        }
    }
}
"#,
    );

    Ok(out)
}

fn swift_ident(name: &str) -> String {
    match name {
        "associatedtype" | "class" | "deinit" | "enum" | "extension" | "fileprivate" | "func"
        | "import" | "init" | "inout" | "internal" | "let" | "open" | "operator" | "private"
        | "precedencegroup" | "protocol" | "public" | "rethrows" | "static" | "struct"
        | "subscript" | "typealias" | "var" | "break" | "case" | "catch" | "continue"
        | "default" | "defer" | "do" | "else" | "fallthrough" | "for" | "guard" | "if" | "in"
        | "repeat" | "return" | "switch" | "throw" | "where" | "while" | "as" | "Any" | "false"
        | "is" | "nil" | "self" | "Self" | "super" | "throws" | "true" | "try" | "Type" => {
            format!("`{name}`")
        }
        _ => name.to_string(),
    }
}

fn swift_value_type(ty: &TypeRef) -> String {
    match unwrap_non_null(ty) {
        TypeRef::List(inner) => format!("[{}]", swift_value_type(inner)),
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => name.clone(),
            _ => match name.as_str() {
                "Int" => "Int".to_string(),
                "Float" => "Double".to_string(),
                "Boolean" => "Bool".to_string(),
                _ => "String".to_string(),
            },
        },
        TypeRef::NonNull(_) => "String".to_string(),
    }
}

/// Generates a complete, 100%-schema-covering Swift 6 SDK module (`Schema.swift`)
/// backed strictly by `DaggerClient` over the Zone Z2 C11 ABI.
pub fn render_swift_sdk_module(json_str: &str) -> Result<String, CodegenError> {
    let catalog = parse_full_schema_catalog(json_str)?;

    let mut out = String::with_capacity(256 * 1024);
    out.push_str(
        r#"// @generated by dagger-cabi-gen from upstream Dagger v1.0.1 introspection.
// Zero direct network or cryptography code exists here: executes strictly through `DaggerClient`.

import Foundation

public indirect enum GraphQLLiteral: Sendable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case enumVal(String)
    case list([GraphQLLiteral])
    case inputObject([(String, GraphQLLiteral)])

    fileprivate func formatGraphQL(into out: inout String) throws {
        switch self {
        case .string(let s):
            out.append("\"")
            for scalar in s.unicodeScalars {
                switch scalar.value {
                case 0x5c: out.append("\\\\")
                case 0x22: out.append("\\\"")
                case 0x0a: out.append("\\n")
                case 0x0d: out.append("\\r")
                case 0x09: out.append("\\t")
                case 0x00..<0x20:
                    let hex = String(scalar.value, radix: 16, uppercase: false)
                    let pad = String(repeating: "0", count: max(0, 4 - hex.count))
                    out.append("\\u\(pad)\(hex)")
                default:
                    out.unicodeScalars.append(scalar)
                }
            }
            out.append("\"")
        case .int(let n):
            out.append(String(n))
        case .double(let f):
            guard f.isFinite else {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.invalidArg.rawValue,
                    message: "GraphQL float argument must be finite"
                )
            }
            out.append(String(f))
        case .bool(let b):
            out.append(b ? "true" : "false")
        case .enumVal(let e):
            out.append(e)
        case .list(let items):
            out.append("[")
            for (idx, item) in items.enumerated() {
                if idx > 0 { out.append(",") }
                try item.formatGraphQL(into: &out)
            }
            out.append("]")
        case .inputObject(let fields):
            out.append("{")
            for (idx, pair) in fields.enumerated() {
                if idx > 0 { out.append(",") }
                out.append(pair.0)
                out.append(":")
                try pair.1.formatGraphQL(into: &out)
            }
            out.append("}")
        }
    }
}

public protocol GraphQLEncodable: Sendable {
    func toGraphQLLiteral() -> GraphQLLiteral
}

extension String: GraphQLEncodable {
    public func toGraphQLLiteral() -> GraphQLLiteral { .string(self) }
}

extension Int: GraphQLEncodable {
    public func toGraphQLLiteral() -> GraphQLLiteral { .int(self) }
}

extension Double: GraphQLEncodable {
    public func toGraphQLLiteral() -> GraphQLLiteral { .double(self) }
}

extension Bool: GraphQLEncodable {
    public func toGraphQLLiteral() -> GraphQLLiteral { .bool(self) }
}

extension Array: GraphQLEncodable where Element: GraphQLEncodable {
    public func toGraphQLLiteral() -> GraphQLLiteral {
        .list(self.map { $0.toGraphQLLiteral() })
    }
}

public struct SelectionStep: Sendable {
    let field: String
    let args: [(String, GraphQLLiteral)]
    let subFields: String?
}

public struct SelectionChain: Sendable {
    let steps: [SelectionStep]

    public init(steps: [SelectionStep] = []) {
        self.steps = steps
    }

    public func push(field: String, args: [(String, GraphQLLiteral)], subFields: String?) -> SelectionChain {
        var next = steps
        next.append(SelectionStep(field: field, args: args, subFields: subFields))
        return SelectionChain(steps: next)
    }

    public func buildGraphQL() throws -> String {
        var out = "{"
        for (i, step) in steps.enumerated() {
            if i > 0 { out.append("{") }
            out.append(step.field)
            if !step.args.isEmpty {
                out.append("(")
                for (j, pair) in step.args.enumerated() {
                    if j > 0 { out.append(",") }
                    out.append(pair.0)
                    out.append(":")
                    try pair.1.formatGraphQL(into: &out)
                }
                out.append(")")
            }
            if let sub = step.subFields {
                out.append("{")
                out.append(sub)
                out.append("}")
            }
        }
        for _ in 0..<steps.count {
            out.append("}")
        }
        return out
    }
}

private func unwrapLeafJSONValue(from rawJSON: String) throws -> Any {
    guard let data = rawJSON.data(using: .utf8) else {
        throw DaggerError.abiError(
            code: DaggerStatusCode.invalidArg.rawValue,
            message: "non-UTF8 GraphQL response"
        )
    }
    let parsed: Any
    do {
        parsed = try JSONSerialization.jsonObject(with: data, options: [])
    } catch {
        throw DaggerError.abiError(
            code: DaggerStatusCode.invalidArg.rawValue,
            message: "invalid GraphQL JSON response: \(error)"
        )
    }
    guard let root = parsed as? [String: Any] else {
        return parsed
    }
    if let errVal = root["errors"], !(errVal is NSNull) {
        if let errArr = errVal as? [Any] {
            if !errArr.isEmpty {
                throw DaggerError.abiError(
                    code: DaggerStatusCode.invalidArg.rawValue,
                    message: "GraphQL domain error: \(rawJSON)"
                )
            }
        } else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "GraphQL domain error: \(rawJSON)"
            )
        }
    }
    guard let dataRoot = root["data"], !(dataRoot is NSNull) else {
        throw DaggerError.abiError(
            code: DaggerStatusCode.invalidArg.rawValue,
            message: "GraphQL response missing data field: \(rawJSON)"
        )
    }
    var cur: Any = dataRoot
    while let dict = cur as? [String: Any], dict.count == 1, let onlyVal = dict.values.first {
        cur = onlyVal
    }
    return cur
}

private func executeLeafString(_ client: DaggerClient, chain: SelectionChain) throws -> String {
    let raw = try client.executeGraphQL(try chain.buildGraphQL())
    let val = try unwrapLeafJSONValue(from: raw)
    if let s = val as? String {
        return s
    }
    if let n = val as? NSNumber {
        return n.stringValue
    }
    if val is NSNull {
        return ""
    }
    if JSONSerialization.isValidJSONObject(val) {
        let d: Data
        do {
            d = try JSONSerialization.data(withJSONObject: val, options: [.sortedKeys])
        } catch {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "failed to encode GraphQL response JSON: \(error)"
            )
        }
        guard let s = String(data: d, encoding: .utf8) else {
            throw DaggerError.abiError(
                code: DaggerStatusCode.invalidArg.rawValue,
                message: "GraphQL response JSON was not valid UTF-8"
            )
        }
        return s
    }
    return raw
}

private func executeLeafBool(_ client: DaggerClient, chain: SelectionChain) throws -> Bool {
    let raw = try client.executeGraphQL(try chain.buildGraphQL())
    let val = try unwrapLeafJSONValue(from: raw)
    if let n = val as? NSNumber {
        return n.boolValue
    }
    if let s = val as? String {
        if s.lowercased() == "true" { return true }
        if s.lowercased() == "false" { return false }
    }
    throw DaggerError.abiError(
        code: DaggerStatusCode.invalidArg.rawValue,
        message: "expected Bool from GraphQL response: \(raw)"
    )
}

private func executeLeafInt(_ client: DaggerClient, chain: SelectionChain) throws -> Int {
    let raw = try client.executeGraphQL(try chain.buildGraphQL())
    let val = try unwrapLeafJSONValue(from: raw)
    if let n = val as? NSNumber {
        return n.intValue
    }
    if let s = val as? String, let i = Int(s) {
        return i
    }
    throw DaggerError.abiError(
        code: DaggerStatusCode.invalidArg.rawValue,
        message: "expected Int from GraphQL response: \(raw)"
    )
}

private func executeLeafDouble(_ client: DaggerClient, chain: SelectionChain) throws -> Double {
    let raw = try client.executeGraphQL(try chain.buildGraphQL())
    let val = try unwrapLeafJSONValue(from: raw)
    if let n = val as? NSNumber, n.doubleValue.isFinite {
        return n.doubleValue
    }
    if let s = val as? String, let d = Double(s), d.isFinite {
        return d
    }
    throw DaggerError.abiError(
        code: DaggerStatusCode.invalidArg.rawValue,
        message: "expected finite Double from GraphQL response: \(raw)"
    )
}

extension DaggerClient {
    /// Entry point for the generated 100%-coverage Dagger `v1.0.1` Swift client.
    public func query() -> Query {
        Query(_client: self, _chain: SelectionChain())
    }
}

"#,
    );

    // Emit all ENUMs
    for e in &catalog.enums {
        out.push_str(&format!(
            "public enum {}: String, Sendable, CaseIterable, GraphQLEncodable {{\n",
            e.name
        ));
        for val in &e.values {
            out.push_str(&format!("    case {} = \"{}\"\n", swift_ident(val), val));
        }
        out.push_str(
            "    public func toGraphQLLiteral() -> GraphQLLiteral { .enumVal(self.rawValue) }\n",
        );
        out.push_str("}\n\n");
    }

    // Emit all INPUT_OBJECTs
    for inp in &catalog.input_objects {
        out.push_str(&format!(
            "public struct {}: Sendable, Equatable, GraphQLEncodable {{\n",
            inp.name
        ));
        let mut init_params = Vec::with_capacity(inp.fields.len());
        let mut init_assigns = Vec::with_capacity(inp.fields.len());
        for f in &inp.fields {
            let sname = swift_ident(&f.name);
            let sty = swift_value_type(&f.type_ref);
            let is_req = matches!(f.type_ref, TypeRef::NonNull(_));
            if is_req {
                out.push_str(&format!("    public var {sname}: {sty}\n"));
                init_params.push(format!("{sname}: {sty}"));
            } else {
                out.push_str(&format!("    public var {sname}: {sty}?\n"));
                init_params.push(format!("{sname}: {sty}? = nil"));
            }
            init_assigns.push(format!("        self.{sname} = {sname}"));
        }
        out.push_str(&format!("    public init({}) {{\n", init_params.join(", ")));
        for line in init_assigns {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("    }\n");
        out.push_str("    public func toGraphQLLiteral() -> GraphQLLiteral {\n        var fields: [(String, GraphQLLiteral)] = []\n");
        for f in &inp.fields {
            let sname = swift_ident(&f.name);
            let gname = &f.name;
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                out.push_str(&format!(
                    "        fields.append((\"{gname}\", self.{sname}.toGraphQLLiteral()))\n"
                ));
            } else {
                out.push_str(&format!(
                    "        if let v = self.{sname} {{ fields.append((\"{gname}\", v.toGraphQLLiteral())) }}\n"
                ));
            }
        }
        out.push_str("        return .inputObject(fields)\n    }\n}\n\n");
    }

    // Emit all public OBJECTs and their methods
    for obj in &catalog.objects {
        let pascal_obj = &obj.name;
        out.push_str(&format!(
            "public struct {pascal_obj}: Sendable {{\n    internal let _client: DaggerClient\n    internal let _chain: SelectionChain\n\n"
        ));
        for f in &obj.fields {
            let mname = swift_ident(&f.name);
            let mut params = Vec::with_capacity(f.args.len());
            for a in &f.args {
                let pname = swift_ident(&a.name);
                let pty = swift_value_type(&a.type_ref);
                if matches!(a.type_ref, TypeRef::NonNull(_)) {
                    params.push(format!("{pname}: {pty}"));
                } else {
                    params.push(format!("{pname}: {pty}? = nil"));
                }
            }

            let (ret_sig, subsel_lit, is_object_builder, leaf_fn) = match &f.return_type {
                Some(rt) => {
                    let bname = rt.base_name();
                    if !is_list_type(rt) && catalog.public_object_names.contains(bname) {
                        (bname.to_string(), "nil".to_string(), true, String::new())
                    } else if matches!(unwrap_non_null(rt), TypeRef::List(_))
                        && let Some(sub) = catalog.object_scalar_subsel.get(bname)
                    {
                        (
                            "String".to_string(),
                            format!("\"{sub}\""),
                            false,
                            "executeLeafString".to_string(),
                        )
                    } else if matches!(
                        unwrap_non_null(rt),
                        TypeRef::Named { kind, .. } if kind == "INTERFACE"
                    ) {
                        let sub = catalog
                            .object_scalar_subsel
                            .get(bname)
                            .map(String::as_str)
                            .unwrap_or("id");
                        (
                            "String".to_string(),
                            format!("\"{sub}\""),
                            false,
                            "executeLeafString".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Boolean" {
                        (
                            "Bool".to_string(),
                            "nil".to_string(),
                            false,
                            "executeLeafBool".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Int" {
                        (
                            "Int".to_string(),
                            "nil".to_string(),
                            false,
                            "executeLeafInt".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Float" {
                        (
                            "Double".to_string(),
                            "nil".to_string(),
                            false,
                            "executeLeafDouble".to_string(),
                        )
                    } else {
                        (
                            "String".to_string(),
                            "nil".to_string(),
                            false,
                            "executeLeafString".to_string(),
                        )
                    }
                }
                None => (
                    "String".to_string(),
                    "nil".to_string(),
                    false,
                    "executeLeafString".to_string(),
                ),
            };

            let throws_kw = if is_object_builder { "" } else { "throws " };
            out.push_str(&format!(
                "    public func {mname}({}) {throws_kw}-> {ret_sig} {{\n",
                params.join(", ")
            ));
            if f.args.is_empty() {
                out.push_str(&format!(
                    "        let nextChain = _chain.push(field: \"{}\", args: [], subFields: {subsel_lit})\n",
                    f.name
                ));
            } else {
                out.push_str("        var gqlArgs: [(String, GraphQLLiteral)] = []\n");
                for a in &f.args {
                    let pname = swift_ident(&a.name);
                    let gname = &a.name;
                    if matches!(a.type_ref, TypeRef::NonNull(_)) {
                        out.push_str(&format!(
                            "        gqlArgs.append((\"{gname}\", {pname}.toGraphQLLiteral()))\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "        if let v = {pname} {{ gqlArgs.append((\"{gname}\", v.toGraphQLLiteral())) }}\n"
                        ));
                    }
                }
                out.push_str(&format!(
                    "        let nextChain = _chain.push(field: \"{}\", args: gqlArgs, subFields: {subsel_lit})\n",
                    f.name
                ));
            }
            if let Some(rt) = f.return_type.as_ref().filter(|_| is_object_builder) {
                let bname = rt.base_name();
                out.push_str(&format!(
                    "        return {bname}(_client: _client, _chain: nextChain)\n"
                ));
            } else {
                out.push_str(&format!(
                    "        return try {leaf_fn}(_client, chain: nextChain)\n"
                ));
            }
            out.push_str("    }\n\n");
        }
        out.push_str("}\n\n");
    }

    Ok(out)
}

fn csharp_ident(name: &str) -> String {
    match name {
        "abstract" | "as" | "base" | "bool" | "break" | "byte" | "case" | "catch" | "char"
        | "checked" | "class" | "const" | "continue" | "decimal" | "default" | "delegate"
        | "do" | "double" | "else" | "enum" | "event" | "explicit" | "extern" | "false"
        | "finally" | "fixed" | "float" | "for" | "foreach" | "goto" | "if" | "implicit" | "in"
        | "int" | "interface" | "internal" | "is" | "lock" | "long" | "namespace" | "new"
        | "null" | "object" | "operator" | "out" | "override" | "params" | "private"
        | "protected" | "public" | "readonly" | "ref" | "return" | "sbyte" | "sealed" | "short"
        | "sizeof" | "stackalloc" | "static" | "string" | "struct" | "switch" | "this"
        | "throw" | "true" | "try" | "typeof" | "uint" | "ulong" | "unchecked" | "unsafe"
        | "ushort" | "using" | "virtual" | "void" | "volatile" | "while" => {
            format!("@{name}")
        }
        _ => name.to_string(),
    }
}

fn csharp_pascal(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn csharp_member_name(name: &str, enclosing_type: &str) -> String {
    let pascal = csharp_pascal(name);
    if pascal == enclosing_type
        || matches!(
            pascal.as_str(),
            "Equals"
                | "GetHashCode"
                | "GetType"
                | "ToString"
                | "ReferenceEquals"
                | "MemberwiseClone"
                | "BuildGraphQl"
        )
    {
        format!("{pascal}_")
    } else {
        csharp_ident(&pascal)
    }
}

fn csharp_base_type(ty: &TypeRef) -> String {
    match unwrap_non_null(ty) {
        TypeRef::List(inner) => format!("IReadOnlyList<{}>", csharp_base_type(inner)),
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => name.clone(),
            _ => match name.as_str() {
                "Int" => "long".to_string(),
                "Float" => "double".to_string(),
                "Boolean" => "bool".to_string(),
                _ => "string".to_string(),
            },
        },
        TypeRef::NonNull(_) => "string".to_string(),
    }
}

fn csharp_is_value_type(ty: &TypeRef) -> bool {
    match unwrap_non_null(ty) {
        TypeRef::Named { kind, name } => {
            kind == "ENUM" || matches!(name.as_str(), "Int" | "Float" | "Boolean")
        }
        _ => false,
    }
}

fn csharp_encode_expr(expr: &str, ty: &TypeRef) -> String {
    match unwrap_non_null(ty) {
        TypeRef::List(inner) => {
            let inner_expr = csharp_encode_expr("item", inner);
            format!("GraphQlLiteral.FromList({expr}, item => {inner_expr})")
        }
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" => format!("GraphQlLiteral.Enum({expr}.ToString())"),
            "INPUT_OBJECT" => format!("{expr}.ToGraphQlLiteral()"),
            _ => match name.as_str() {
                "Int" => format!("GraphQlLiteral.Int({expr})"),
                "Float" => format!("GraphQlLiteral.Float({expr})"),
                "Boolean" => format!("GraphQlLiteral.Bool({expr})"),
                _ => format!("GraphQlLiteral.String({expr})"),
            },
        },
        TypeRef::NonNull(_) => format!("GraphQlLiteral.String({expr})"),
    }
}

fn blood_ident(raw: &str) -> String {
    let mut s = to_snake_case(raw);
    if s.is_empty() {
        return "v_".to_string();
    }
    if s.as_bytes()[0].is_ascii_digit() {
        s.insert_str(0, "v_");
    }
    match s.as_str() {
        "namespace" | "priv" | "fn" | "struct" | "enum" | "const" | "test" | "requires"
        | "ensures" | "view" | "mut" | "move" | "let" | "if" | "else" | "match" | "loop"
        | "for" | "recur" | "continue" | "while" | "return" | "break" | "region" | "self"
        | "true" | "false" | "assert" | "fail" | "try" | "provide" | "scope" | "fork" | "all"
        | "race" | "quote" | "race_ok" | "with_timeout" | "dyn" | "buf" | "simd" | "is" | "as"
        | "in" | "where" | "from" | "needs" | "fails" | "catch" | "extern" | "service"
        | "layer" | "bundle" | "default" | "trait" | "impl" | "type" | "linear" | "defer"
        | "copy" | "errdefer" | "shareable" | "pub" | "prop" | "build_graphql" | "client"
        | "opts" | "chain" | "obj" => {
            s.push('_');
            s
        }
        _ => s,
    }
}

fn blood_type_is_copy(ty: &TypeRef) -> bool {
    match unwrap_non_null(ty) {
        TypeRef::List(_) => false,
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" => true,
            "INPUT_OBJECT" => false,
            _ => matches!(name.as_str(), "Int" | "Float" | "Boolean"),
        },
        TypeRef::NonNull(_) => false,
    }
}

fn blood_estimated_field_size(ty: &TypeRef, optional: bool) -> usize {
    let base = match unwrap_non_null(ty) {
        TypeRef::List(_) => 24,
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" => 8,
            "INPUT_OBJECT" => 64,
            _ => match name.as_str() {
                "Int" | "Float" => 8,
                "Boolean" => 8,
                _ => 24,
            },
        },
        TypeRef::NonNull(_) => 24,
    };
    if optional { base + 8 } else { base }
}

fn blood_struct_should_derive_copy<T>(
    items: &[T],
    ty_of: impl Fn(&T) -> &TypeRef,
    optional_of: impl Fn(&T) -> bool,
) -> bool {
    let all_copy = items.iter().all(|item| blood_type_is_copy(ty_of(item)));
    let est_size: usize = items
        .iter()
        .map(|item| blood_estimated_field_size(ty_of(item), optional_of(item)))
        .sum();
    all_copy && est_size <= 64
}

fn blood_value_type(ty: &TypeRef) -> String {
    match unwrap_non_null(ty) {
        TypeRef::List(inner) => format!("Vec<{}>", blood_value_type(inner)),
        TypeRef::Named { kind, name } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => name.clone(),
            _ => match name.as_str() {
                "Int" => "i64".to_string(),
                "Float" => "f64".to_string(),
                "Boolean" => "bool".to_string(),
                _ => "str".to_string(),
            },
        },
        TypeRef::NonNull(_) => "str".to_string(),
    }
}

fn blood_encode_expr(expr: &str, ty: &TypeRef) -> String {
    match unwrap_non_null(ty) {
        TypeRef::List(inner) => {
            let inner_expr = blood_encode_expr("item", inner);
            format!(
                "{{ let _xs: Vec<GraphQLLiteral> = []; for item in {expr} {{ _xs.push({inner_expr}) }}; GraphQLLiteral.List(_xs) }}"
            )
        }
        TypeRef::Named { kind, .. } => match kind.as_str() {
            "ENUM" | "INPUT_OBJECT" => format!("{expr}.to_graphql()"),
            _ => match ty_scalar_name(ty) {
                "Int" => format!("GraphQLLiteral.Int({expr})"),
                "Float" => format!("GraphQLLiteral.Float({expr})"),
                "Boolean" => format!("GraphQLLiteral.Bool({expr})"),
                _ => format!("GraphQLLiteral.Str({expr}.clone())"),
            },
        },
        TypeRef::NonNull(_) => format!("GraphQLLiteral.Str({expr}.clone())"),
    }
}

fn ty_scalar_name(ty: &TypeRef) -> &str {
    match unwrap_non_null(ty) {
        TypeRef::Named { name, .. } => name.as_str(),
        _ => "String",
    }
}

/// Generates a complete, 100%-schema-covering Blood (`0.0.27`) SDK module (`schema.blood`)
/// backed strictly by `Client` over the Zone Z2 C11 ABI (`zero std.Unsafe`).
pub fn render_blood_sdk_module(json_str: &str) -> Result<String, CodegenError> {
    let catalog = parse_full_schema_catalog(json_str)?;

    let mut out = String::with_capacity(256 * 1024);
    out.push_str(
        r#"// @generated by dagger-cabi-gen from upstream Dagger v1.0.1 introspection.
// Zero direct network, zero unsafe capabilities, and zero cryptography code exists here.
namespace dagger

pub struct GraphQLArg {
    pub name: str
    pub value: GraphQLLiteral
}

pub enum GraphQLLiteral {
    Str(str),
    Int(i64),
    Float(f64),
    Bool(bool),
    EnumVal(str),
    List(Vec<GraphQLLiteral>),
    InputObj(Vec<GraphQLArg>),
}

priv fn push_hex_byte(n: u8, mut out: std.bytes.Bytes) {
    let digits = "0123456789abcdef"
    let hi = ((n >> 4u8) & 0x0fu8).to_u64()
    let lo = (n & 0x0fu8).to_u64()
    out.push_byte(digits.byte(hi))
    out.push_byte(digits.byte(lo))
}

priv fn push_graphql_str(s: str, mut out: std.bytes.Bytes) {
    out.push_byte('"')
    let n = s.len()
    for i in 0..n {
        let b = s.byte(i)
        if b == '\\' {
            out.push_str("\\\\")
        } else if b == '"' {
            out.push_str("\\\"")
        } else if b == '\n' {
            out.push_str("\\n")
        } else if b == '\r' {
            out.push_str("\\r")
        } else if b == '\t' {
            out.push_str("\\t")
        } else if b < 0x20u8 {
            out.push_str("\\u00")
            push_hex_byte(b, mut out)
        } else {
            out.push_byte(b)
        }
    }
    out.push_byte('"')
}

pub fn GraphQLLiteral.format_into(lit: GraphQLLiteral, mut out: std.bytes.Bytes) fails { DaggerError } {
    match lit {
        .Str(s) => push_graphql_str(s, mut out),
        .Int(n) => out.push_i64(n),
        .Float(f) => {
            if f != f || f == std.f64.INFINITY || f == std.f64.NEG_INFINITY {
                fail DaggerError.abi(STATUS_INVALID_ARG, "GraphQL float argument must be finite")
            }
            out.push_str("${f}")
        }
        .Bool(b) => {
            if b {
                out.push_str("true")
            } else {
                out.push_str("false")
            }
        }
        .EnumVal(e) => out.push_str(e),
        .List(items) => {
            out.push_byte('[')
            let n = items.len()
            for i in 0..n {
                if i > 0 {
                    out.push_byte(',')
                }
                items[i].format_into(mut out)?
            }
            out.push_byte(']')
        }
        .InputObj(fields) => {
            out.push_byte('{')
            let n = fields.len()
            for i in 0..n {
                if i > 0 {
                    out.push_byte(',')
                }
                out.push_str(fields[i].name)
                out.push_byte(':')
                fields[i].value.format_into(mut out)?
            }
            out.push_byte('}')
        }
    }
}

pub struct SelectionStep {
    pub field: str
    pub args: Vec<GraphQLArg>
    pub sub_fields: Option<str>
}

pub struct SelectionChain {
    pub steps: Vec<SelectionStep>
}

pub fn SelectionChain.new() -> SelectionChain {
    SelectionChain { steps: [] }
}

pub fn SelectionChain.push(
    chain: SelectionChain,
    field: str,
    move args: Vec<GraphQLArg>,
    sub_fields: Option<str>,
) -> SelectionChain {
    let next = chain.steps.clone()
    next.push(SelectionStep { field: field.clone(), args, sub_fields: sub_fields.clone() })
    SelectionChain { steps: next }
}

pub fn SelectionChain.build_graphql(chain: SelectionChain) -> str fails { DaggerError } {
    let out = std.bytes.Bytes.new()
    out.push_byte('{')
    let n = chain.steps.len()
    for i in 0..n {
        if i > 0 {
            out.push_byte('{')
        }
        let step = chain.steps[i]
        out.push_str(step.field)
        let argc = step.args.len()
        if argc > 0 {
            out.push_byte('(')
            for j in 0..argc {
                if j > 0 {
                    out.push_byte(',')
                }
                out.push_str(step.args[j].name)
                out.push_byte(':')
                step.args[j].value.format_into(mut out)?
            }
            out.push_byte(')')
        }
        if step.sub_fields is .Some(sub) {
            out.push_byte('{')
            out.push_str(sub)
            out.push_byte('}')
        }
    }
    for _ in 0..n {
        out.push_byte('}')
    }
    out.to_str() catch {
        std.Malformed { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "non-UTF8 GraphQL query")
    }
}

priv fn check_graphql_errors(root: std.json.Cursor, raw_json: str) fails { DaggerError } {
    let err_opt = root.opt_field("errors") catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL JSON response")
    }
    if err_opt is .Some(err_cur) {
        let kind = err_cur.kind() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL errors field")
        }
        if kind is .Null {
            return
        }
        if kind is .Array {
            let iter = err_cur
            let first = iter.next_elem() catch {
                std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL errors array")
            }
            if first is .Some(_) {
                fail DaggerError.abi(STATUS_INVALID_ARG, "GraphQL domain error: ${raw_json}")
            }
            return
        }
        fail DaggerError.abi(STATUS_INVALID_ARG, "GraphQL domain error: ${raw_json}")
    }
}

priv fn unwrap_leaf_bytes(raw_json: str) -> Vec<u8> fails { DaggerError } {
    let raw_bytes = std.bytes.of_str(raw_json)
    let root = std.json.Cursor.new(raw_bytes.view_of())
    check_graphql_errors(root, raw_json)?
    let data_opt = root.opt_field("data") catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL JSON response")
    }
    let .Some(start) = data_opt else {
        fail DaggerError.abi(STATUS_INVALID_ARG, "GraphQL response missing data field")
    }
    let start_kind = start.kind() catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL data field")
    }
    if start_kind is .Null {
        fail DaggerError.abi(STATUS_INVALID_ARG, "GraphQL response data field is null")
    }
    let start_raw = start.raw() catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL data raw value")
    }
    loop (cur_bytes: Vec<u8> = start_raw.to_vec(), depth: u64 = 0u64) {
        if depth >= 64u64 {
            break cur_bytes
        }
        let cur = std.json.Cursor.new(cur_bytes.view_of())
        let k = cur.kind() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL JSON value")
        }
        if !(k is .Object) {
            break cur_bytes
        }
        let first_opt = cur.next_field() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL JSON object")
        }
        let .Some(first) = first_opt else {
            break cur_bytes
        }
        let next_raw = first.value.raw() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL nested value")
        }
        let next_owned = next_raw.to_vec()
        let second_opt = cur.next_field() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL JSON object")
        }
        if second_opt is .Some(_) {
            break cur_bytes
        }
        continue(next_owned, depth + 1u64)
    }
}

priv fn decode_leaf_str(raw_json: str) -> str fails { DaggerError } {
    let leaf = unwrap_leaf_bytes(raw_json)?
    let cur = std.json.Cursor.new(leaf.view_of())
    let k = cur.kind() catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL leaf kind")
    }
    match k {
        .Str => cur.as_str() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL string leaf")
        },
        .Null => "",
        _ => std.text.from_utf8_slice(leaf.view_of()) catch {
            std.Malformed { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "non-UTF8 GraphQL leaf")
        },
    }
}

priv fn decode_leaf_bool(raw_json: str) -> bool fails { DaggerError } {
    let leaf = unwrap_leaf_bytes(raw_json)?
    let cur = std.json.Cursor.new(leaf.view_of())
    let k = cur.kind() catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL leaf kind")
    }
    match k {
        .Bool => cur.as_bool() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL bool leaf")
        },
        .Str => {
            let s = cur.as_str() catch {
                std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL bool string")
            }
            if s == "true" { true } else if s == "false" { false } else {
                fail DaggerError.abi(STATUS_INVALID_ARG, "expected bool from GraphQL response")
            }
        }
        _ => fail DaggerError.abi(STATUS_INVALID_ARG, "expected bool from GraphQL response"),
    }
}

priv fn decode_leaf_i64(raw_json: str) -> i64 fails { DaggerError } {
    let leaf = unwrap_leaf_bytes(raw_json)?
    let cur = std.json.Cursor.new(leaf.view_of())
    let k = cur.kind() catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL leaf kind")
    }
    match k {
        .Number => cur.as_i64() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL int leaf")
        },
        .Str => {
            let s = cur.as_str() catch {
                std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL int string")
            }
            std.num.parse_i64(s) catch {
                std.Malformed { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "expected i64 from GraphQL response"),
                std.Overflow { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "GraphQL i64 overflow"),
            }
        }
        _ => fail DaggerError.abi(STATUS_INVALID_ARG, "expected i64 from GraphQL response"),
    }
}

priv fn decode_leaf_f64(raw_json: str) -> f64 fails { DaggerError } {
    let leaf = unwrap_leaf_bytes(raw_json)?
    let cur = std.json.Cursor.new(leaf.view_of())
    let k = cur.kind() catch {
        std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL leaf kind")
    }
    let val = match k {
        .Number => cur.as_f64() catch {
            std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL float leaf")
        },
        .Str => {
            let s = cur.as_str() catch {
                std.json.Bad { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "invalid GraphQL float string")
            }
            std.num.parse_f64(s) catch {
                std.Malformed { .. } => fail DaggerError.abi(STATUS_INVALID_ARG, "expected f64 from GraphQL response")
            }
        }
        _ => fail DaggerError.abi(STATUS_INVALID_ARG, "expected f64 from GraphQL response"),
    }
    if val != val || val == std.f64.INFINITY || val == std.f64.NEG_INFINITY {
        fail DaggerError.abi(STATUS_INVALID_ARG, "expected finite f64 from GraphQL response")
    }
    val
}

priv fn execute_leaf_str(client: Client, chain: SelectionChain) -> str needs { Sys } fails { DaggerError } {
    let q = chain.build_graphql()?
    let raw = client.execute_graphql(q)?
    decode_leaf_str(raw)?
}

priv fn execute_leaf_bool(client: Client, chain: SelectionChain) -> bool needs { Sys } fails { DaggerError } {
    let q = chain.build_graphql()?
    let raw = client.execute_graphql(q)?
    decode_leaf_bool(raw)?
}

priv fn execute_leaf_i64(client: Client, chain: SelectionChain) -> i64 needs { Sys } fails { DaggerError } {
    let q = chain.build_graphql()?
    let raw = client.execute_graphql(q)?
    decode_leaf_i64(raw)?
}

priv fn execute_leaf_f64(client: Client, chain: SelectionChain) -> f64 needs { Sys } fails { DaggerError } {
    let q = chain.build_graphql()?
    let raw = client.execute_graphql(q)?
    decode_leaf_f64(raw)?
}

/// Entry point for the generated 100%-coverage Dagger `v1.0.1` Blood client.
pub fn query() -> Query {
    Query { chain: SelectionChain.new() }
}

"#,
    );

    // Emit all ENUMs
    for e in &catalog.enums {
        out.push_str(&format!(
            "@derive(Copy, Eq, Show)\npub enum {} {{\n",
            e.name
        ));
        for val in &e.values {
            out.push_str(&format!("    {val},\n"));
        }
        out.push_str("}\n\n");
        out.push_str(&format!(
            "pub fn {}.graphql_name(v: {}) -> str {{\n    match v {{\n",
            e.name, e.name
        ));
        for val in &e.values {
            out.push_str(&format!("        .{val} => \"{val}\",\n"));
        }
        out.push_str("    }\n}\n\n");
        out.push_str(&format!(
            "pub fn {}.to_graphql(v: {}) -> GraphQLLiteral {{\n    GraphQLLiteral.EnumVal(v.graphql_name())\n}}\n\n",
            e.name, e.name
        ));
    }

    // Emit all INPUT_OBJECTs
    for inp in &catalog.input_objects {
        if blood_struct_should_derive_copy(
            &inp.fields,
            |f| &f.type_ref,
            |f| !matches!(f.type_ref, TypeRef::NonNull(_)),
        ) {
            out.push_str("@derive(Copy)\n");
        }
        out.push_str(&format!("pub struct {} {{\n", inp.name));
        for f in &inp.fields {
            let bname = blood_ident(&f.name);
            let bty = blood_value_type(&f.type_ref);
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                out.push_str(&format!("    pub {bname}: {bty}\n"));
            } else {
                out.push_str(&format!("    pub {bname}: Option<{bty}> = .None\n"));
            }
        }
        out.push_str("}\n\n");
        out.push_str(&format!(
            "pub fn {}.to_graphql(v: {}) -> GraphQLLiteral {{\n    let fields: Vec<GraphQLArg> = []\n",
            inp.name, inp.name
        ));
        for f in &inp.fields {
            let bname = blood_ident(&f.name);
            let gname = &f.name;
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                let expr = blood_encode_expr(&format!("v.{bname}"), &f.type_ref);
                out.push_str(&format!(
                    "    fields.push(GraphQLArg {{ name: \"{gname}\", value: {expr} }})\n"
                ));
            } else {
                let expr = blood_encode_expr("_arg_v", &f.type_ref);
                out.push_str(&format!(
                    "    if v.{bname} is .Some(_arg_v) {{\n        fields.push(GraphQLArg {{ name: \"{gname}\", value: {expr} }})\n    }}\n"
                ));
            }
        }
        out.push_str("    GraphQLLiteral.InputObj(fields)\n}\n\n");
    }

    // Emit all public OBJECTs and their methods
    for obj in &catalog.objects {
        let oname = &obj.name;
        out.push_str(&format!(
            "pub struct {oname} {{\n    pub chain: SelectionChain\n}}\n\n"
        ));
        out.push_str(&format!(
            "pub fn {oname}.build_graphql(obj: {oname}) -> str fails {{ DaggerError }} {{\n    obj.chain.build_graphql()?\n}}\n\n"
        ));

        for f in &obj.fields {
            let mname = blood_ident(&f.name);
            let req_args: Vec<&_> = f
                .args
                .iter()
                .filter(|a| matches!(a.type_ref, TypeRef::NonNull(_)))
                .collect();
            let opt_args: Vec<&_> = f
                .args
                .iter()
                .filter(|a| !matches!(a.type_ref, TypeRef::NonNull(_)))
                .collect();

            let opts_struct_name = if opt_args.is_empty() {
                None
            } else {
                let sname = format!("{oname}{}Opts", to_pascal_case(&f.name));
                if blood_struct_should_derive_copy(&opt_args, |a| &a.type_ref, |_| true) {
                    out.push_str("@derive(Copy)\n");
                }
                out.push_str(&format!("pub struct {sname} {{\n"));
                for a in &opt_args {
                    let aname = blood_ident(&a.name);
                    let aty = blood_value_type(&a.type_ref);
                    out.push_str(&format!("    pub {aname}: Option<{aty}> = .None\n"));
                }
                out.push_str("}\n\n");
                Some(sname)
            };

            let (ret_sig, subsel_lit, is_object_builder, leaf_fn) = match &f.return_type {
                Some(rt) => {
                    let bname = rt.base_name();
                    if !is_list_type(rt) && catalog.public_object_names.contains(bname) {
                        (bname.to_string(), ".None".to_string(), true, String::new())
                    } else if matches!(unwrap_non_null(rt), TypeRef::List(_))
                        && let Some(sub) = catalog.object_scalar_subsel.get(bname)
                    {
                        (
                            "str".to_string(),
                            format!(".Some(\"{sub}\")"),
                            false,
                            "execute_leaf_str".to_string(),
                        )
                    } else if matches!(
                        unwrap_non_null(rt),
                        TypeRef::Named { kind, .. } if kind == "INTERFACE"
                    ) {
                        let sub = catalog
                            .object_scalar_subsel
                            .get(bname)
                            .map(String::as_str)
                            .unwrap_or("id");
                        (
                            "str".to_string(),
                            format!(".Some(\"{sub}\")"),
                            false,
                            "execute_leaf_str".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Boolean" {
                        (
                            "bool".to_string(),
                            ".None".to_string(),
                            false,
                            "execute_leaf_bool".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Int" {
                        (
                            "i64".to_string(),
                            ".None".to_string(),
                            false,
                            "execute_leaf_i64".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Float" {
                        (
                            "f64".to_string(),
                            ".None".to_string(),
                            false,
                            "execute_leaf_f64".to_string(),
                        )
                    } else {
                        (
                            "str".to_string(),
                            ".None".to_string(),
                            false,
                            "execute_leaf_str".to_string(),
                        )
                    }
                }
                None => (
                    "str".to_string(),
                    ".None".to_string(),
                    false,
                    "execute_leaf_str".to_string(),
                ),
            };

            let mut params = Vec::with_capacity(f.args.len() + 2);
            params.push(format!("obj: {oname}"));
            if !is_object_builder {
                params.push("client: Client".to_string());
            }
            for a in &req_args {
                let pname = blood_ident(&a.name);
                let pty = blood_value_type(&a.type_ref);
                params.push(format!("{pname}: {pty}"));
            }
            if let Some(sname) = &opts_struct_name {
                params.push(format!("opts: {sname}"));
            }

            let effects = if is_object_builder {
                ""
            } else {
                " needs { Sys } fails { DaggerError }"
            };
            out.push_str(&format!(
                "pub fn {oname}.{mname}({}) -> {ret_sig}{effects} {{\n",
                params.join(", ")
            ));
            out.push_str("    let gql_args: Vec<GraphQLArg> = []\n");
            for a in &req_args {
                let pname = blood_ident(&a.name);
                let gname = &a.name;
                let expr = blood_encode_expr(&pname, &a.type_ref);
                out.push_str(&format!(
                    "    gql_args.push(GraphQLArg {{ name: \"{gname}\", value: {expr} }})\n"
                ));
            }
            for a in &opt_args {
                let pname = blood_ident(&a.name);
                let gname = &a.name;
                let expr = blood_encode_expr("_arg_v", &a.type_ref);
                out.push_str(&format!(
                    "    if opts.{pname} is .Some(_arg_v) {{\n        gql_args.push(GraphQLArg {{ name: \"{gname}\", value: {expr} }})\n    }}\n"
                ));
            }
            out.push_str(&format!(
                "    let next_chain = obj.chain.push(\"{}\", move gql_args, {subsel_lit})\n",
                f.name
            ));
            if let Some(rt) = f.return_type.as_ref().filter(|_| is_object_builder) {
                let bname = rt.base_name();
                out.push_str(&format!("    {bname} {{ chain: next_chain }}\n"));
            } else {
                out.push_str(&format!("    {leaf_fn}(client, next_chain)?\n"));
            }
            out.push_str("}\n\n");
        }
    }

    Ok(out)
}

/// Generates a complete, 100%-schema-covering C# (.NET pure-BCL) SDK module (`Schema.cs`)
/// backed strictly by `DaggerClient` over the Zone Z2 C11 ABI.
pub fn render_csharp_sdk_module(json_str: &str) -> Result<String, CodegenError> {
    let catalog = parse_full_schema_catalog(json_str)?;

    let mut out = String::with_capacity(320 * 1024);
    out.push_str(
        r#"// @generated by dagger-cabi-gen from upstream Dagger v1.0.1 introspection.
// Zero direct network or cryptography code exists here: executes strictly through `DaggerClient`.

#nullable enable
#pragma warning disable CA1707, CA1716, CA1720

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Ckodex.Dagger
{
    public sealed class GraphQlLiteral
    {
        private readonly Action<StringBuilder> _write;

        private GraphQlLiteral(Action<StringBuilder> write)
        {
            _write = write;
        }

        public static GraphQlLiteral String(string value) =>
            new(sb =>
            {
                sb.Append('"');
                foreach (char ch in value)
                {
                    switch (ch)
                    {
                        case '\\': sb.Append("\\\\"); break;
                        case '"': sb.Append("\\\""); break;
                        case '\n': sb.Append("\\n"); break;
                        case '\r': sb.Append("\\r"); break;
                        case '\t': sb.Append("\\t"); break;
                        default:
                            if (ch < 0x20)
                            {
                                sb.Append("\\u");
                                sb.Append(((int)ch).ToString("x4", CultureInfo.InvariantCulture));
                            }
                            else
                            {
                                sb.Append(ch);
                            }
                            break;
                    }
                }
                sb.Append('"');
            });

        public static GraphQlLiteral Int(long value) =>
            new(sb => sb.Append(value.ToString(CultureInfo.InvariantCulture)));

        public static GraphQlLiteral Float(double value) =>
            new(sb =>
            {
                if (double.IsNaN(value) || double.IsInfinity(value))
                {
                    throw new ArgumentOutOfRangeException(nameof(value), "GraphQL float must be finite.");
                }
                sb.Append(value.ToString("G17", CultureInfo.InvariantCulture));
            });

        public static GraphQlLiteral Bool(bool value) =>
            new(sb => sb.Append(value ? "true" : "false"));

        public static GraphQlLiteral Enum(string enumName)
        {
            SelectionChain.RequireValidName(enumName, nameof(enumName));
            return new(sb => sb.Append(enumName));
        }

        public static GraphQlLiteral FromList<T>(IReadOnlyList<T> items, Func<T, GraphQlLiteral> encode) =>
            new(sb =>
            {
                sb.Append('[');
                for (int i = 0; i < items.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    encode(items[i]).Format(sb);
                }
                sb.Append(']');
            });

        public static GraphQlLiteral InputObject(IReadOnlyList<(string Name, GraphQlLiteral Value)> fields)
        {
            for (int i = 0; i < fields.Count; i++)
            {
                SelectionChain.RequireValidName(fields[i].Name, nameof(fields));
            }
            return new(sb =>
            {
                sb.Append('{');
                for (int i = 0; i < fields.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(fields[i].Name);
                    sb.Append(':');
                    fields[i].Value.Format(sb);
                }
                sb.Append('}');
            });
        }

        public void Format(StringBuilder sb) => _write(sb);
    }

    public interface IGraphQlEncodable
    {
        GraphQlLiteral ToGraphQlLiteral();
    }

    public sealed class SelectionStep
    {
        internal string Field { get; }
        internal IReadOnlyList<(string Name, GraphQlLiteral Value)> Args { get; }
        internal string? SubFields { get; }

        public SelectionStep(string field, IReadOnlyList<(string Name, GraphQlLiteral Value)> args, string? subFields)
        {
            Field = field;
            Args = args;
            SubFields = subFields;
        }
    }

    public sealed class SelectionChain
    {
        public static readonly SelectionChain Empty = new(Array.Empty<SelectionStep>());

        private readonly IReadOnlyList<SelectionStep> _steps;

        public SelectionChain(IReadOnlyList<SelectionStep> steps)
        {
            _steps = steps;
        }

        internal static void RequireValidName(string name, string paramName)
        {
            if (string.IsNullOrEmpty(name))
            {
                throw new ArgumentException("GraphQL name must not be empty.", paramName);
            }
            char first = name[0];
            bool firstOk = (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_';
            if (!firstOk)
            {
                throw new ArgumentException($"Invalid GraphQL name '{name}'.", paramName);
            }
            for (int i = 1; i < name.Length; i++)
            {
                char ch = name[i];
                bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_';
                if (!ok)
                {
                    throw new ArgumentException($"Invalid GraphQL name '{name}'.", paramName);
                }
            }
        }

        public SelectionChain Push(string field, IReadOnlyList<(string Name, GraphQlLiteral Value)> args, string? subFields)
        {
            RequireValidName(field, nameof(field));
            for (int i = 0; i < args.Count; i++)
            {
                RequireValidName(args[i].Name, nameof(args));
            }
            var next = new SelectionStep[_steps.Count + 1];
            for (int i = 0; i < _steps.Count; i++)
            {
                next[i] = _steps[i];
            }
            next[_steps.Count] = new SelectionStep(field, args, subFields);
            return new SelectionChain(next);
        }

        public string BuildGraphQl()
        {
            var sb = new StringBuilder();
            sb.Append('{');
            for (int i = 0; i < _steps.Count; i++)
            {
                if (i > 0) sb.Append('{');
                SelectionStep step = _steps[i];
                sb.Append(step.Field);
                if (step.Args.Count > 0)
                {
                    sb.Append('(');
                    for (int j = 0; j < step.Args.Count; j++)
                    {
                        if (j > 0) sb.Append(',');
                        sb.Append(step.Args[j].Name);
                        sb.Append(':');
                        step.Args[j].Value.Format(sb);
                    }
                    sb.Append(')');
                }
                if (step.SubFields is not null)
                {
                    sb.Append('{');
                    sb.Append(step.SubFields);
                    sb.Append('}');
                }
            }
            for (int i = 0; i < _steps.Count; i++)
            {
                sb.Append('}');
            }
            return sb.ToString();
        }
    }

    internal static class GraphQlLeafExecutor
    {
        private static JsonElement UnwrapLeaf(string rawJson, out JsonDocument doc)
        {
            try
            {
                doc = JsonDocument.Parse(rawJson);
            }
            catch (JsonException ex)
            {
                throw new DaggerException(DaggerStatus.ErrInvalidArg, $"invalid GraphQL JSON response: {ex.Message}");
            }

            JsonElement cur = doc.RootElement;
            if (cur.ValueKind != JsonValueKind.Object)
            {
                return cur;
            }

            if (cur.TryGetProperty("errors", out JsonElement errProp) && errProp.ValueKind != JsonValueKind.Null)
            {
                bool hasErr = errProp.ValueKind != JsonValueKind.Array || errProp.GetArrayLength() > 0;
                if (hasErr)
                {
                    doc.Dispose();
                    throw new DaggerException(DaggerStatus.ErrInvalidArg, $"GraphQL domain error: {rawJson}");
                }
            }

            if (cur.TryGetProperty("data", out JsonElement dataProp) && dataProp.ValueKind != JsonValueKind.Null)
            {
                cur = dataProp;
            }
            else
            {
                doc.Dispose();
                throw new DaggerException(DaggerStatus.ErrInvalidArg, $"GraphQL response missing data field: {rawJson}");
            }

            while (cur.ValueKind == JsonValueKind.Object)
            {
                int count = 0;
                JsonElement onlyVal = default;
                foreach (JsonProperty prop in cur.EnumerateObject())
                {
                    count++;
                    if (count == 1) onlyVal = prop.Value;
                    else break;
                }
                if (count == 1)
                {
                    cur = onlyVal;
                }
                else
                {
                    break;
                }
            }

            return cur;
        }

        internal static string ExecuteString(DaggerClient client, SelectionChain chain)
        {
            string raw = client.ExecuteGraphQl(chain.BuildGraphQl());
            JsonElement val = UnwrapLeaf(raw, out JsonDocument doc);
            using (doc)
            {
                return val.ValueKind switch
                {
                    JsonValueKind.String => val.GetString() ?? string.Empty,
                    JsonValueKind.Null => string.Empty,
                    _ => val.GetRawText(),
                };
            }
        }

        internal static bool ExecuteBool(DaggerClient client, SelectionChain chain)
        {
            string raw = client.ExecuteGraphQl(chain.BuildGraphQl());
            JsonElement val = UnwrapLeaf(raw, out JsonDocument doc);
            using (doc)
            {
                if (val.ValueKind == JsonValueKind.True) return true;
                if (val.ValueKind == JsonValueKind.False) return false;
                if (val.ValueKind == JsonValueKind.String && bool.TryParse(val.GetString(), out bool b)) return b;
                throw new DaggerException(DaggerStatus.ErrInvalidArg, $"expected bool from GraphQL response: {raw}");
            }
        }

        internal static long ExecuteInt(DaggerClient client, SelectionChain chain)
        {
            string raw = client.ExecuteGraphQl(chain.BuildGraphQl());
            JsonElement val = UnwrapLeaf(raw, out JsonDocument doc);
            using (doc)
            {
                if (val.ValueKind == JsonValueKind.Number && val.TryGetInt64(out long n)) return n;
                if (val.ValueKind == JsonValueKind.String && long.TryParse(val.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long p)) return p;
                throw new DaggerException(DaggerStatus.ErrInvalidArg, $"expected int64 from GraphQL response: {raw}");
            }
        }

        internal static double ExecuteDouble(DaggerClient client, SelectionChain chain)
        {
            string raw = client.ExecuteGraphQl(chain.BuildGraphQl());
            JsonElement val = UnwrapLeaf(raw, out JsonDocument doc);
            using (doc)
            {
                if (val.ValueKind == JsonValueKind.Number && val.TryGetDouble(out double d) && !double.IsNaN(d) && !double.IsInfinity(d)) return d;
                if (val.ValueKind == JsonValueKind.String && double.TryParse(val.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out double p) && !double.IsNaN(p) && !double.IsInfinity(p)) return p;
                throw new DaggerException(DaggerStatus.ErrInvalidArg, $"expected finite double from GraphQL response: {raw}");
            }
        }
    }

    public static class DaggerClientSchemaExtensions
    {
        /// <summary>Entry point for the generated 100%-coverage Dagger v1.0.1 C# client.</summary>
        public static Query Query(this DaggerClient client) => new(client, SelectionChain.Empty);
    }

"#,
    );

    // Emit all ENUMs
    for e in &catalog.enums {
        out.push_str(&format!("    public enum {}\n    {{\n", e.name));
        for val in &e.values {
            out.push_str(&format!("        {},\n", csharp_ident(val)));
        }
        out.push_str("    }\n\n");
    }

    // Emit all INPUT_OBJECTs
    for inp in &catalog.input_objects {
        out.push_str(&format!(
            "    public sealed class {} : IGraphQlEncodable\n    {{\n",
            inp.name
        ));
        let mut req_fields = Vec::new();
        let mut opt_fields = Vec::new();
        for f in &inp.fields {
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                req_fields.push(f);
            } else {
                opt_fields.push(f);
            }
        }
        let ordered_fields: Vec<_> = req_fields
            .iter()
            .copied()
            .chain(opt_fields.iter().copied())
            .collect();

        let mut ctor_params = Vec::with_capacity(ordered_fields.len());
        let mut ctor_assigns = Vec::with_capacity(ordered_fields.len());
        for f in &ordered_fields {
            let prop_name = csharp_member_name(&f.name, &inp.name);
            let param_name = csharp_ident(&f.name);
            let base_ty = csharp_base_type(&f.type_ref);
            let is_req = matches!(f.type_ref, TypeRef::NonNull(_));
            if is_req {
                out.push_str(&format!(
                    "        public {base_ty} {prop_name} {{ get; set; }}\n"
                ));
                ctor_params.push(format!("{base_ty} {param_name}"));
            } else {
                out.push_str(&format!(
                    "        public {base_ty}? {prop_name} {{ get; set; }}\n"
                ));
                ctor_params.push(format!("{base_ty}? {param_name} = null"));
            }
            ctor_assigns.push(format!("            {prop_name} = {param_name};"));
        }
        out.push_str(&format!(
            "\n        public {}({})\n        {{\n",
            inp.name,
            ctor_params.join(", ")
        ));
        for line in ctor_assigns {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str("        }\n\n");
        out.push_str("        public GraphQlLiteral ToGraphQlLiteral()\n        {\n            var fields = new List<(string, GraphQlLiteral)>();\n");
        for f in &inp.fields {
            let prop_name = csharp_member_name(&f.name, &inp.name);
            let gname = &f.name;
            if matches!(f.type_ref, TypeRef::NonNull(_)) {
                let enc = csharp_encode_expr(&prop_name, &f.type_ref);
                out.push_str(&format!("            fields.Add((\"{gname}\", {enc}));\n"));
            } else if csharp_is_value_type(&f.type_ref) {
                let val_expr = format!("{prop_name}.Value");
                let enc = csharp_encode_expr(&val_expr, &f.type_ref);
                out.push_str(&format!(
                    "            if ({prop_name}.HasValue) fields.Add((\"{gname}\", {enc}));\n"
                ));
            } else {
                let enc = csharp_encode_expr(&prop_name, &f.type_ref);
                out.push_str(&format!(
                    "            if ({prop_name} is not null) fields.Add((\"{gname}\", {enc}));\n"
                ));
            }
        }
        out.push_str(
            "            return GraphQlLiteral.InputObject(fields);\n        }\n    }\n\n",
        );
    }

    // Emit all public OBJECTs and their methods
    for obj in &catalog.objects {
        let cls_name = &obj.name;
        out.push_str(&format!(
            "    public sealed class {cls_name}\n    {{\n        internal readonly DaggerClient _client;\n        internal readonly SelectionChain _chain;\n\n        internal {cls_name}(DaggerClient client, SelectionChain chain)\n        {{\n            _client = client;\n            _chain = chain;\n        }}\n\n        public string BuildGraphQl() => _chain.BuildGraphQl();\n\n"
        ));
        for f in &obj.fields {
            let mname = csharp_member_name(&f.name, cls_name);
            let mut req_args = Vec::new();
            let mut opt_args = Vec::new();
            for a in &f.args {
                if matches!(a.type_ref, TypeRef::NonNull(_)) {
                    req_args.push(a);
                } else {
                    opt_args.push(a);
                }
            }
            let ordered_args: Vec<_> = req_args
                .iter()
                .copied()
                .chain(opt_args.iter().copied())
                .collect();

            let mut params = Vec::with_capacity(ordered_args.len());
            for a in &ordered_args {
                let pname = csharp_ident(&a.name);
                let base_ty = csharp_base_type(&a.type_ref);
                if matches!(a.type_ref, TypeRef::NonNull(_)) {
                    params.push(format!("{base_ty} {pname}"));
                } else {
                    params.push(format!("{base_ty}? {pname} = null"));
                }
            }

            let (ret_sig, subsel_lit, is_object_builder, leaf_fn) = match &f.return_type {
                Some(rt) => {
                    let bname = rt.base_name();
                    if !is_list_type(rt) && catalog.public_object_names.contains(bname) {
                        (bname.to_string(), "null".to_string(), true, String::new())
                    } else if matches!(unwrap_non_null(rt), TypeRef::List(_))
                        && let Some(sub) = catalog.object_scalar_subsel.get(bname)
                    {
                        (
                            "string".to_string(),
                            format!("\"{sub}\""),
                            false,
                            "GraphQlLeafExecutor.ExecuteString".to_string(),
                        )
                    } else if matches!(
                        unwrap_non_null(rt),
                        TypeRef::Named { kind, .. } if kind == "INTERFACE"
                    ) {
                        let sub = catalog
                            .object_scalar_subsel
                            .get(bname)
                            .map(String::as_str)
                            .unwrap_or("id");
                        (
                            "string".to_string(),
                            format!("\"{sub}\""),
                            false,
                            "GraphQlLeafExecutor.ExecuteString".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Boolean" {
                        (
                            "bool".to_string(),
                            "null".to_string(),
                            false,
                            "GraphQlLeafExecutor.ExecuteBool".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Int" {
                        (
                            "long".to_string(),
                            "null".to_string(),
                            false,
                            "GraphQlLeafExecutor.ExecuteInt".to_string(),
                        )
                    } else if !is_list_type(rt) && bname == "Float" {
                        (
                            "double".to_string(),
                            "null".to_string(),
                            false,
                            "GraphQlLeafExecutor.ExecuteDouble".to_string(),
                        )
                    } else {
                        (
                            "string".to_string(),
                            "null".to_string(),
                            false,
                            "GraphQlLeafExecutor.ExecuteString".to_string(),
                        )
                    }
                }
                None => (
                    "string".to_string(),
                    "null".to_string(),
                    false,
                    "GraphQlLeafExecutor.ExecuteString".to_string(),
                ),
            };

            out.push_str(&format!(
                "        public {ret_sig} {mname}({})\n        {{\n",
                params.join(", ")
            ));
            if f.args.is_empty() {
                out.push_str(&format!(
                    "            SelectionChain nextChain = _chain.Push(\"{}\", Array.Empty<(string, GraphQlLiteral)>(), {subsel_lit});\n",
                    f.name
                ));
            } else {
                out.push_str("            var gqlArgs = new List<(string, GraphQlLiteral)>();\n");
                for a in &f.args {
                    let pname = csharp_ident(&a.name);
                    let gname = &a.name;
                    if matches!(a.type_ref, TypeRef::NonNull(_)) {
                        let enc = csharp_encode_expr(&pname, &a.type_ref);
                        out.push_str(&format!("            gqlArgs.Add((\"{gname}\", {enc}));\n"));
                    } else if csharp_is_value_type(&a.type_ref) {
                        let val_expr = format!("{pname}.Value");
                        let enc = csharp_encode_expr(&val_expr, &a.type_ref);
                        out.push_str(&format!(
                            "            if ({pname}.HasValue) gqlArgs.Add((\"{gname}\", {enc}));\n"
                        ));
                    } else {
                        let enc = csharp_encode_expr(&pname, &a.type_ref);
                        out.push_str(&format!(
                            "            if ({pname} is not null) gqlArgs.Add((\"{gname}\", {enc}));\n"
                        ));
                    }
                }
                out.push_str(&format!(
                    "            SelectionChain nextChain = _chain.Push(\"{}\", gqlArgs, {subsel_lit});\n",
                    f.name
                ));
            }
            if let Some(rt) = f.return_type.as_ref().filter(|_| is_object_builder) {
                let bname = rt.base_name();
                out.push_str(&format!(
                    "            return new {bname}(_client, nextChain);\n"
                ));
            } else {
                out.push_str(&format!(
                    "            return {leaf_fn}(_client, nextChain);\n"
                ));
            }
            out.push_str("        }\n\n");
        }
        out.push_str("    }\n\n");
    }

    out.push_str("}\n");
    Ok(out)
}

/// Generated zero-dependency Go bindings for a Dagger 1.0 split CI module (`check-generated = true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoModuleBindings {
    pub go_mod: String,
    pub dagger_gen_go: String,
    pub internal_dagger_gen_go: String,
}

/// Emits pure-stdlib, offline-buildable Go bindings for a Dagger 1.0 CI module stamped with
/// the upstream tag and `schema_sha384` provenance digest.
pub fn render_go_module_bindings(
    json_str: &str,
    module_name: &str,
    upstream_tag: &str,
    schema_sha384: &str,
) -> Result<GoModuleBindings, CodegenError> {
    if module_name.is_empty()
        || !module_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CodegenError::InvalidIdentifier(module_name.to_string()));
    }
    if upstream_tag.is_empty()
        || upstream_tag
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0)
        || !upstream_tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(CodegenError::InvalidIdentifier(format!(
            "unsafe upstream_tag: {upstream_tag}"
        )));
    }
    if schema_sha384.len() != 96 || !schema_sha384.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CodegenError::InvalidIdentifier(format!(
            "schema_sha384 must be 96 hex chars, got length {}",
            schema_sha384.len()
        )));
    }
    // Validate the upstream schema before emitting bindings.
    let _report = audit_upstream_schema(json_str)?;

    let stamp = format!(
        "// Code generated by dagger-cabi-gen from {upstream_tag} (schema_sha384={schema_sha384}); DO NOT EDIT."
    );
    let go_mod = format!("module dagger/{module_name}\n\ngo 1.27.0\n");
    let dagger_gen_go = format!(
        "{stamp}\n\npackage main\n\nimport \"dagger/{module_name}/internal/dagger\"\n\n// dag is the package-level Dagger 1.0 client bound to the active session.\nvar dag = dagger.Connect()\n\nfunc main() {{}}\n"
    );
    let internal_dagger_gen_go = format!(
        r#"{stamp}

package dagger

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// CacheSharingMode defines how mounted CacheVolume instances are shared across execs.
type CacheSharingMode string

const (
	CacheSharingModeShared  CacheSharingMode = "SHARED"
	CacheSharingModePrivate CacheSharingMode = "PRIVATE"
	CacheSharingModeLocked  CacheSharingMode = "LOCKED"
)

// WorkspaceDirectoryOpts configures cache-safe filtering for Workspace.Directory.
type WorkspaceDirectoryOpts struct {{
	Exclude   []string
	Include   []string
	Gitignore bool
}}

// ContainerWithMountedCacheOpts configures CacheVolume mount behavior.
type ContainerWithMountedCacheOpts struct {{
	Sharing CacheSharingMode
}}

type gqlStep struct {{
	name    string
	args    []string
	sharing CacheSharingMode
	depArg  string
	depDir  *Directory
	depFile *File
	depVol  *CacheVolume
}}

func renderBalancedChain(steps []gqlStep, resolvedArgs []string, leaf string) string {{
	var out strings.Builder
	out.WriteByte('{{')
	for i, st := range steps {{
		if i > 0 {{
			out.WriteByte('{{')
		}}
		out.WriteString(st.name)
		var args []string
		args = append(args, st.args...)
		if st.sharing != "" {{
			args = append(args, fmt.Sprintf("sharing:%s", st.sharing))
		}}
		if st.depArg != "" && resolvedArgs[i] != "" {{
			args = append(args, fmt.Sprintf("%s:%s", st.depArg, gqlStr(resolvedArgs[i])))
		}}
		if len(args) > 0 {{
			out.WriteByte('(')
			out.WriteString(strings.Join(args, ","))
			out.WriteByte(')')
		}}
	}}
	if leaf != "" {{
		out.WriteByte('{{')
		out.WriteString(leaf)
		out.WriteByte('}}')
	}}
	out.WriteString(strings.Repeat("}}", len(steps)))
	return out.String()
}}

func resolveSteps(ctx context.Context, steps []gqlStep) ([]string, error) {{
	resolved := make([]string, len(steps))
	for i, st := range steps {{
		switch st.sharing {{
		case "", CacheSharingModeShared, CacheSharingModePrivate, CacheSharingModeLocked:
		default:
			return nil, fmt.Errorf("invalid CacheSharingMode %q (must be SHARED, PRIVATE, or LOCKED)", st.sharing)
		}}
		if st.depArg != "" && st.depDir == nil && st.depFile == nil && st.depVol == nil {{
			return nil, fmt.Errorf("nil dependency passed for GraphQL argument %q on step %q", st.depArg, st.name)
		}}
		switch {{
		case st.depDir != nil:
			id, err := st.depDir.ID(ctx)
			if err != nil {{
				return nil, err
			}}
			resolved[i] = id
		case st.depFile != nil:
			id, err := st.depFile.ID(ctx)
			if err != nil {{
				return nil, err
			}}
			resolved[i] = id
		case st.depVol != nil:
			id, err := st.depVol.ID(ctx)
			if err != nil {{
				return nil, err
			}}
			resolved[i] = id
		}}
	}}
	return resolved, nil
}}

func cloneAndAppendStep(base []gqlStep, next gqlStep) []gqlStep {{
	out := make([]gqlStep, len(base)+1)
	copy(out, base)
	out[len(base)] = next
	return out
}}

// Client executes GraphQL selections against DAGGER_SESSION_PORT over loopback HTTP.
type Client struct {{
	endpoint string
	authHdr  string
	hasToken bool
	httpCli  *http.Client
}}

// Connect constructs a zero-dependency Dagger 1.0 session client.
func Connect() *Client {{
	port := strings.TrimSpace(os.Getenv("DAGGER_SESSION_PORT"))
	token := strings.TrimSpace(os.Getenv("DAGGER_SESSION_TOKEN"))
	endpoint := ""
	if port != "" {{
		if p, err := strconv.ParseUint(port, 10, 16); err == nil && p > 0 {{
			endpoint = fmt.Sprintf("http://127.0.0.1:%d/query", p)
		}}
	}}
	authHdr := ""
	hasToken := token != ""
	if hasToken {{
		authHdr = "Basic " + base64.StdEncoding.EncodeToString([]byte(token+":"))
	}}
	return &Client{{
		endpoint: endpoint,
		authHdr:  authHdr,
		hasToken: hasToken,
		httpCli: &http.Client{{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {{
				return http.ErrUseLastResponse
			}},
		}},
	}}
}}

// Container returns a new Container builder bound to the active client.
func (c *Client) Container() *Container {{
	return &Container{{client: c, steps: []gqlStep{{{{name: "container"}}}}}}
}}

// Directory returns a new Directory builder bound to the active client.
func (c *Client) Directory() *Directory {{
	return &Directory{{client: c, steps: []gqlStep{{{{name: "directory"}}}}}}
}}

// CacheVolume returns a named CacheVolume handle.
func (c *Client) CacheVolume(key string) *CacheVolume {{
	return &CacheVolume{{client: c, key: key}}
}}

type gqlEnvelope struct {{
	Data   json.RawMessage `json:"data"`
	Errors []struct {{
		Message string `json:"message"`
	}} `json:"errors"`
}}

const maxResponseBytes = 16 * 1024 * 1024

func (c *Client) execQuery(ctx context.Context, query string) (json.RawMessage, error) {{
	if c.endpoint == "" {{
		return nil, fmt.Errorf("DAGGER_SESSION_PORT is not set; run under dagger api with-session")
	}}
	if !c.hasToken {{
		return nil, fmt.Errorf("DAGGER_SESSION_TOKEN is required and must be non-empty")
	}}
	payload, err := json.Marshal(map[string]string{{"query": query}})
	if err != nil {{
		return nil, err
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {{
		return nil, err
	}}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.authHdr)
	resp, err := c.httpCli.Do(req)
	if err != nil {{
		return nil, err
	}}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {{
		return nil, err
	}}
	if len(body) > maxResponseBytes {{
		return nil, fmt.Errorf("dagger engine response exceeded %d bytes", maxResponseBytes)
	}}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {{
		return nil, fmt.Errorf("dagger engine HTTP %d: %s", resp.StatusCode, string(body))
	}}
	var env gqlEnvelope
	if err := json.Unmarshal(body, &env); err != nil {{
		return nil, fmt.Errorf("invalid GraphQL response JSON: %w", err)
	}}
	if len(env.Errors) > 0 {{
		msgs := make([]string, len(env.Errors))
		for i, e := range env.Errors {{
			msgs[i] = e.Message
		}}
		return nil, fmt.Errorf("dagger GraphQL error: %s", strings.Join(msgs, "; "))
	}}
	return env.Data, nil
}}

func extractLeafString(data json.RawMessage, path []string) (string, error) {{
	var cur any
	if err := json.Unmarshal(data, &cur); err != nil {{
		return "", err
	}}
	for _, k := range path {{
		m, ok := cur.(map[string]any)
		if !ok {{
			return "", fmt.Errorf("expected JSON object at field %q", k)
		}}
		next, exists := m[k]
		if !exists {{
			return "", fmt.Errorf("missing JSON field %q", k)
		}}
		cur = next
	}}
	s, ok := cur.(string)
	if !ok {{
		return "", fmt.Errorf("expected string leaf value")
	}}
	return s, nil
}}

// Workspace represents the injected Dagger 1.0 split workspace.
type Workspace struct {{
	client *Client
}}

// Directory returns a filtered Directory from the workspace root.
func (w *Workspace) Directory(path string, opts ...WorkspaceDirectoryOpts) *Directory {{
	var args []string
	args = append(args, fmt.Sprintf("path:%s", gqlStr(path)))
	if len(opts) > 0 {{
		if len(opts[0].Exclude) > 0 {{
			args = append(args, fmt.Sprintf("exclude:%s", gqlList(opts[0].Exclude)))
		}}
		if len(opts[0].Include) > 0 {{
			args = append(args, fmt.Sprintf("include:%s", gqlList(opts[0].Include)))
		}}
		if opts[0].Gitignore {{
			args = append(args, "gitignore:true")
		}}
	}}
	return &Directory{{
		client: w.client,
		steps: []gqlStep{{
			{{name: "workspace"}},
			{{name: "directory", args: args}},
		}},
	}}
}}

// CacheVolume represents a persistent named cache volume.
type CacheVolume struct {{
	client *Client
	key    string
}}

// ID resolves the engine CacheVolumeID via GraphQL.
func (v *CacheVolume) ID(ctx context.Context) (string, error) {{
	if v == nil || v.client == nil {{
		return "", fmt.Errorf("nil CacheVolume receiver")
	}}
	q := fmt.Sprintf("{{cacheVolume(key:%s){{id}}}}", gqlStr(v.key))
	data, err := v.client.execQuery(ctx, q)
	if err != nil {{
		return "", err
	}}
	return extractLeafString(data, []string{{"cacheVolume", "id"}})
}}

// File represents a file artifact inside the Dagger DAG.
type File struct {{
	client *Client
	steps  []gqlStep
}}

// ID resolves the engine FileID via GraphQL.
func (f *File) ID(ctx context.Context) (string, error) {{
	if f == nil || f.client == nil {{
		return "", fmt.Errorf("nil File receiver")
	}}
	resolved, err := resolveSteps(ctx, f.steps)
	if err != nil {{
		return "", err
	}}
	q := renderBalancedChain(f.steps, resolved, "id")
	data, err := f.client.execQuery(ctx, q)
	if err != nil {{
		return "", err
	}}
	path := make([]string, len(f.steps)+1)
	for i, st := range f.steps {{
		path[i] = st.name
	}}
	path[len(f.steps)] = "id"
	return extractLeafString(data, path)
}}

// Directory represents a directory artifact inside the Dagger DAG.
type Directory struct {{
	client *Client
	steps  []gqlStep
}}

// ID resolves the engine DirectoryID via GraphQL.
func (d *Directory) ID(ctx context.Context) (string, error) {{
	if d == nil || d.client == nil {{
		return "", fmt.Errorf("nil Directory receiver")
	}}
	resolved, err := resolveSteps(ctx, d.steps)
	if err != nil {{
		return "", err
	}}
	q := renderBalancedChain(d.steps, resolved, "id")
	data, err := d.client.execQuery(ctx, q)
	if err != nil {{
		return "", err
	}}
	path := make([]string, len(d.steps)+1)
	for i, st := range d.steps {{
		path[i] = st.name
	}}
	path[len(d.steps)] = "id"
	return extractLeafString(data, path)
}}

// WithDirectory copies a directory into the receiver at path.
func (d *Directory) WithDirectory(path string, src *Directory) *Directory {{
	return &Directory{{
		client: d.client,
		steps: cloneAndAppendStep(d.steps, gqlStep{{
			name:   "withDirectory",
			args:   []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
			depArg: "directory",
			depDir: src,
		}}),
	}}
}}

// Container represents a sandboxed OCI container build/exec step.
type Container struct {{
	client *Client
	steps  []gqlStep
}}

// From initializes the container from an immutable digest-pinned image reference.
func (c *Container) From(address string) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "from",
			args: []string{{fmt.Sprintf("address:%s", gqlStr(address))}},
		}}),
	}}
}}

// WithWorkdir sets the container working directory.
func (c *Container) WithWorkdir(path string) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "withWorkdir",
			args: []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
		}}),
	}}
}}

// WithDirectory copies a directory into the container.
func (c *Container) WithDirectory(path string, src *Directory) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name:   "withDirectory",
			args:   []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
			depArg: "source",
			depDir: src,
		}}),
	}}
}}

// WithMountedDirectory mounts a directory read-only into the container.
func (c *Container) WithMountedDirectory(path string, src *Directory) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name:   "withMountedDirectory",
			args:   []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
			depArg: "source",
			depDir: src,
		}}),
	}}
}}

// WithFile copies a file into the container.
func (c *Container) WithFile(path string, src *File) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name:    "withFile",
			args:    []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
			depArg:  "source",
			depFile: src,
		}}),
	}}
}}

// WithEnvVariable sets an environment variable inside the container.
func (c *Container) WithEnvVariable(name string, value string) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "withEnvVariable",
			args: []string{{
				fmt.Sprintf("name:%s", gqlStr(name)),
				fmt.Sprintf("value:%s", gqlStr(value)),
			}},
		}}),
	}}
}}

// WithMountedCache mounts a CacheVolume with optional sharing policy.
func (c *Container) WithMountedCache(path string, cache *CacheVolume, opts ...ContainerWithMountedCacheOpts) *Container {{
	sharing := CacheSharingModeShared
	if len(opts) > 0 && opts[0].Sharing != "" {{
		sharing = opts[0].Sharing
	}}
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "withMountedCache",
			args: []string{{
				fmt.Sprintf("path:%s", gqlStr(path)),
			}},
			sharing: sharing,
			depArg:  "cache",
			depVol:  cache,
		}}),
	}}
}}

// WithExec executes args inside the container.
func (c *Container) WithExec(args []string) *Container {{
	return &Container{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "withExec",
			args: []string{{fmt.Sprintf("args:%s", gqlList(args))}},
		}}),
	}}
}}

// File selects a file produced inside the container.
func (c *Container) File(path string) *File {{
	return &File{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "file",
			args: []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
		}}),
	}}
}}

// Directory selects a directory produced inside the container.
func (c *Container) Directory(path string) *Directory {{
	return &Directory{{
		client: c.client,
		steps: cloneAndAppendStep(c.steps, gqlStep{{
			name: "directory",
			args: []string{{fmt.Sprintf("path:%s", gqlStr(path))}},
		}}),
	}}
}}

// Stdout executes the built query chain and returns stdout.
func (c *Container) Stdout(ctx context.Context) (string, error) {{
	if c == nil || c.client == nil {{
		return "", fmt.Errorf("nil Container receiver")
	}}
	resolved, err := resolveSteps(ctx, c.steps)
	if err != nil {{
		return "", err
	}}
	query := renderBalancedChain(c.steps, resolved, "stdout")
	data, err := c.client.execQuery(ctx, query)
	if err != nil {{
		return "", err
	}}
	path := make([]string, len(c.steps)+1)
	for i, st := range c.steps {{
		path[i] = st.name
	}}
	path[len(c.steps)] = "stdout"
	return extractLeafString(data, path)
}}

func gqlStr(s string) string {{
	b, err := json.Marshal(s)
	if err != nil {{
		return "\"\""
	}}
	return string(b)
}}

func gqlList(items []string) string {{
	var out strings.Builder
	out.WriteByte('[')
	for i, item := range items {{
		if i > 0 {{
			out.WriteByte(',')
		}}
		out.WriteString(gqlStr(item))
	}}
	out.WriteByte(']')
	return out.String()
}}
"#
    );

    Ok(GoModuleBindings {
        go_mod,
        dagger_gen_go,
        internal_dagger_gen_go,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_deterministic_c11_and_zig_from_introspection_fixture() {
        let fixture =
            include_str!("../../../../specs/conformance/airgap-fixtures/introspection-sample.json");
        let s1 = parse_module_schema(fixture, "RustCi").unwrap();
        assert_eq!(s1.root_field, "rustCi");
        assert_eq!(s1.fields.len(), 3);
        assert_eq!(s1.fields[0].name, "build");
        assert_eq!(
            s1.fields[0]
                .args
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            vec!["target", "binaryName"]
        );

        let c1 = render_c11_header(&s1);
        let c2 = render_c11_header(&s1);
        assert_eq!(c1, c2);
        assert!(c1.contains("dagger_mod_rust_ci_build"));
        assert!(c1.contains("dagger_mod_rust_ci_security_gate"));
        assert!(c1.contains("dagger_mod_rust_ci_generate_sbom"));

        let z1 = render_zig_bindings(&s1);
        let z2 = render_zig_bindings(&s1);
        assert_eq!(z1, z2);
        assert!(z1.contains("pub fn rust_ci_build"));
    }

    #[test]
    fn audits_full_upstream_v1_0_schema_161_types_1058_fields() {
        let upstream = include_str!("../../../../specs/upstream/dagger-v1.0.1-introspection.json");
        let report = audit_upstream_schema(upstream).unwrap();
        assert_eq!(report.total_types, 161);
        assert_eq!(report.object_types, 111);
        assert_eq!(report.enum_types, 32);
        assert_eq!(report.total_fields, 1058);
        assert_eq!(report.core_types_verified.len(), 12);

        let core_h = render_upstream_core_c11_header(upstream).unwrap();
        assert!(core_h.contains("dagger_enum_cache_sharing_mode_t"));
        assert!(core_h.contains("dagger_mod_query_version"));

        let rust_src = render_rust_sdk_module(upstream).unwrap();
        assert!(rust_src.contains("pub struct Query<'a>"));
        assert!(rust_src.contains("pub struct Container<'a>"));
        assert!(rust_src.contains("pub struct Service<'a>"));
        assert!(rust_src.contains("pub struct Workspace<'a>"));
        assert!(rust_src.contains("pub enum CacheSharingMode"));
        assert!(rust_src.contains("pub struct BuildArg"));
        assert!(rust_src.contains("pub fn with_exec_opts"));

        let swift_src = render_swift_sdk_module(upstream).unwrap();
        assert!(swift_src.contains("public struct Query: Sendable"));
        assert!(swift_src.contains("public struct Container: Sendable"));
        assert!(swift_src.contains("public struct Error: Sendable"));
        assert!(swift_src.contains("public enum CacheSharingMode: String"));
        assert!(swift_src.contains("public struct BuildArg: Sendable"));
        assert!(swift_src.contains("public func withExec("));
        assert!(swift_src.contains("public func dockerBuild("));
        assert!(swift_src.contains("d = try JSONSerialization.data(withJSONObject: val"));
        assert!(!swift_src.contains("code: DaggerStatusCode.invalidArg,"));

        let cs_src = render_csharp_sdk_module(upstream).unwrap();
        assert!(cs_src.contains("public sealed class Query"));
        assert!(cs_src.contains("public sealed class Container"));
        assert!(cs_src.contains("public sealed class Error"));
        assert!(cs_src.contains("public enum CacheSharingMode"));
        assert!(cs_src.contains("public sealed class BuildArg : IGraphQlEncodable"));
        assert!(cs_src.contains("public Container WithExec("));
        assert!(cs_src.contains("public Container DockerBuild("));
    }

    #[test]
    fn rejects_injection_identifier() {
        let bad =
            r#"{"__schema":{"types":[{"name":"Evil","fields":[{"name":"run;rm","args":[]}]}]}}"#;
        assert!(matches!(
            parse_module_schema(bad, "Evil"),
            Err(CodegenError::InvalidIdentifier(_))
        ));
    }

    #[test]
    fn emits_go_module_bindings_stamped_with_schema_sha384() {
        let upstream = include_str!("../../../../specs/upstream/dagger-v1.0.1-introspection.json");
        let bindings = render_go_module_bindings(
            upstream,
            "rust-ci",
            "v1.0.1",
            "49481b40492bc8ae7784730e379e65fd58b323544cadada8506d340b9b9daef2d5ab87c1ebf3ac78e548655bb66897d6",
        )
        .unwrap();
        assert!(bindings.go_mod.contains("module dagger/rust-ci"));
        assert!(!bindings.go_mod.contains("require "));
        assert!(
            bindings
                .dagger_gen_go
                .contains("schema_sha384=49481b40492bc8ae")
        );
        assert!(
            bindings
                .internal_dagger_gen_go
                .contains("CacheSharingModeLocked")
        );
        assert!(
            bindings
                .internal_dagger_gen_go
                .contains("WorkspaceDirectoryOpts")
        );
        assert!(bindings.internal_dagger_gen_go.contains("CheckRedirect"));
        assert!(
            bindings
                .internal_dagger_gen_go
                .contains("maxResponseBytes+1")
        );
        assert!(!bindings.internal_dagger_gen_go.contains("60 * time.Second"));
        assert!(
            render_go_module_bindings(
                upstream,
                "rust-ci",
                "v1.0.1\n//evil",
                "49481b40492bc8ae7784730e379e65fd58b323544cadada8506d340b9b9daef2d5ab87c1ebf3ac78e548655bb66897d6",
            )
            .is_err()
        );
        assert!(render_go_module_bindings(upstream, "rust-ci", "v1.0.1", "badsha").is_err());
    }

    #[test]
    fn emits_blood_sdk_module_covering_full_v1_schema() {
        let upstream = include_str!("../../../../specs/upstream/dagger-v1.0.1-introspection.json");
        let blood_src = render_blood_sdk_module(upstream).unwrap();
        assert!(blood_src.contains("namespace dagger"));
        assert!(!blood_src.contains("std.Unsafe"));
        assert!(blood_src.contains("pub struct Query {"));
        assert!(blood_src.contains("pub struct Container {"));
        assert!(blood_src.contains("pub fn Container.from_("));
        assert!(blood_src.contains("pub enum CacheSharingMode {"));
        assert!(blood_src.contains("pub struct BuildArg {"));
        assert!(blood_src.contains("std.json.Cursor"));
        let mut depth: isize = 0;
        let bytes = blood_src.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            match bytes[idx] {
                b'\'' => {
                    idx += 1;
                    if idx < bytes.len() && bytes[idx] == b'\\' {
                        idx += 1;
                    }
                    idx += 2;
                }
                b'"' => {
                    idx += 1;
                    while idx < bytes.len() && bytes[idx] != b'"' {
                        if bytes[idx] == b'\\' {
                            idx += 1;
                        }
                        idx += 1;
                    }
                    idx += 1;
                }
                b'{' => {
                    depth += 1;
                    idx += 1;
                }
                b'}' => {
                    depth -= 1;
                    assert!(depth >= 0, "negative brace depth in schema.blood");
                    idx += 1;
                }
                _ => idx += 1,
            }
        }
        assert_eq!(depth, 0, "unbalanced braces in schema.blood");
    }

    #[test]
    fn strict_json_parser_and_schema_validation_fail_closed() {
        assert!(parse_json(r#"{"a":1} trailing"#).is_err());
        assert!(parse_json(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json(r#"{"a":01}"#).is_err());
        assert!(parse_json(r#"{"a":-}"#).is_err());
        assert!(parse_json(r#"{"a":1.}"#).is_err());
        assert!(parse_json("{\"a\":\"\x01\"}").is_err());
        assert!(parse_json(r#"{"a":"\uD800"}"#).is_err());
        assert!(parse_json(r#"{"a":"\uDC00"}"#).is_err());
        let deep = format!("{}{}", "[".repeat(66), "]".repeat(66));
        assert!(parse_json(&deep).is_err());
        assert!(parse_json(r#"{"ok":"\uD83D\uDE00","n":-1.5e+2}"#).is_ok());

        let lead_digit =
            r#"{"__schema":{"types":[{"name":"Bad","fields":[{"name":"1abc","args":[]}]}]}}"#;
        assert!(matches!(
            parse_module_schema(lead_digit, "Bad"),
            Err(CodegenError::InvalidIdentifier(_))
        ));
        let missing_arg_ty = r#"{"__schema":{"types":[{"name":"Bad","fields":[{"name":"ok","args":[{"name":"x"}]}]}]}}"#;
        assert!(matches!(
            parse_module_schema(missing_arg_ty, "Bad"),
            Err(CodegenError::Parse(_))
        ));
        let missing_type_name = r#"{"__schema":{"types":[{"name":"Bad","fields":[{"name":"ok","args":[],"type":{"kind":"SCALAR"}}]}]}}"#;
        assert!(matches!(
            parse_module_schema(missing_type_name, "Bad"),
            Err(CodegenError::Parse(_))
        ));
    }

    #[test]
    fn emit_zig_and_rust_loadable_cover_v1_0_1_schema() {
        let raw = include_str!("../../../../specs/upstream/dagger-v1.0.1-introspection.json");
        let rust_src = render_rust_sdk_module(raw).unwrap();
        assert!(rust_src.contains("pub trait Loadable<'a>: Sized"));
        assert!(rust_src.contains("pub fn ref_node<T: Loadable<'a>>"));
        assert!(rust_src.contains("pub fn load<T: Loadable<'a>>"));
        assert!(rust_src.contains("impl<'a> Loadable<'a> for Container<'a>"));

        let zig_src = render_zig_sdk_module(raw).unwrap();
        assert!(!zig_src.contains("dagger develop"));
        assert!(zig_src.contains("dagger-cabi-gen --emit-zig"));
        assert!(zig_src.contains("reproducible: ?bool"));
        assert!(zig_src.contains("withoutAutoCompaction("));
        assert!(zig_src.contains("withAutoCompactionThreshold("));
        assert!(zig_src.contains("includeCompacted: ?bool"));
        assert!(zig_src.contains("pub fn compact("));
    }
}
