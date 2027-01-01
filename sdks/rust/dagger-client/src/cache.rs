#![forbid(unsafe_code)]
//! Deterministic, validated cache-key builder, enclave-safe presets, and mounting helpers
//! for Dagger `CacheVolume` mounts across both `schema` and `v1` client APIs.

use libdagger_ffi::DaggerStatus;

use crate::{SdkError, schema, v1};

/// Maximum allowed length for a Dagger cache key produced or accepted by this module.
pub const MAX_CACHE_KEY_LEN: usize = 128;

/// Maximum allowed length for a POSIX mount path accepted by this module.
pub const MAX_MOUNT_PATH_LEN: usize = 1024;

/// Maximum allowed length for an optional POSIX owner string.
pub const MAX_OWNER_LEN: usize = 128;

fn invalid_arg(message: impl Into<String>) -> SdkError {
    SdkError::new(DaggerStatus::ErrInvalidArg as i32, message)
}

fn is_valid_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')
}

/// Validates a Dagger cache key against `[a-zA-Z0-9._:-]` and `1..=128` bytes.
pub fn validate_cache_key(key: &str) -> Result<(), SdkError> {
    if key.is_empty() {
        return Err(invalid_arg("cache key must not be empty"));
    }
    if key.len() > MAX_CACHE_KEY_LEN {
        return Err(invalid_arg(format!(
            "cache key length {} exceeds maximum {MAX_CACHE_KEY_LEN}",
            key.len()
        )));
    }
    if let Some(bad) = key.bytes().find(|b| !is_valid_key_byte(*b)) {
        return Err(invalid_arg(format!(
            "cache key contains disallowed byte 0x{bad:02x}; allowed ASCII set is [a-zA-Z0-9._:-]"
        )));
    }
    Ok(())
}

fn validate_key_segment(name: &str, value: &str) -> Result<(), SdkError> {
    if value.is_empty() {
        return Err(invalid_arg(format!(
            "cache key segment '{name}' must not be empty"
        )));
    }
    if let Some(bad) = value.bytes().find(|b| !is_valid_key_byte(*b)) {
        return Err(invalid_arg(format!(
            "cache key segment '{name}' contains disallowed byte 0x{bad:02x}; allowed ASCII set is [a-zA-Z0-9._:-]"
        )));
    }
    Ok(())
}

/// Validates an absolute POSIX mount path with no NUL/control bytes or `..` segments.
pub fn validate_mount_path(path: &str) -> Result<(), SdkError> {
    if path.is_empty() {
        return Err(invalid_arg("mount_path must not be empty"));
    }
    if path.len() > MAX_MOUNT_PATH_LEN {
        return Err(invalid_arg(format!(
            "mount_path length {} exceeds maximum {MAX_MOUNT_PATH_LEN}",
            path.len()
        )));
    }
    if !path.starts_with('/') {
        return Err(invalid_arg(format!(
            "mount_path '{path}' must be an absolute POSIX path starting with '/'"
        )));
    }
    if let Some(ch) = path.chars().find(|c| c.is_control()) {
        return Err(invalid_arg(format!(
            "mount_path contains control character U+{:04X}",
            ch as u32
        )));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(invalid_arg(format!(
            "mount_path '{path}' must not contain '..' traversal segments"
        )));
    }
    Ok(())
}

fn validate_owner(owner: &str) -> Result<(), SdkError> {
    if owner.is_empty() {
        return Err(invalid_arg("cache owner must not be empty when specified"));
    }
    if owner.len() > MAX_OWNER_LEN {
        return Err(invalid_arg(format!(
            "cache owner length {} exceeds maximum {MAX_OWNER_LEN}",
            owner.len()
        )));
    }
    if let Some(ch) = owner.chars().find(|c| c.is_control()) {
        return Err(invalid_arg(format!(
            "cache owner contains control character U+{:04X}",
            ch as u32
        )));
    }
    Ok(())
}

fn join_workspace_path(workspace: &str, suffix: &str) -> Result<String, SdkError> {
    validate_mount_path(workspace)?;
    let trimmed = workspace.trim_end_matches('/');
    let joined = if trimmed.is_empty() {
        format!("/{suffix}")
    } else {
        format!("{trimmed}/{suffix}")
    };
    validate_mount_path(&joined)?;
    Ok(joined)
}

/// Deterministic builder for scoped Dagger cache keys bounded to [`MAX_CACHE_KEY_LEN`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKeyBuilder {
    namespace: String,
    toolchain: String,
    target: String,
    variant: Option<String>,
    lock_digest: Option<String>,
}

impl CacheKeyBuilder {
    /// Creates a new builder with the required scoping segments.
    #[must_use]
    pub fn new(
        namespace: impl Into<String>,
        toolchain: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            toolchain: toolchain.into(),
            target: target.into(),
            variant: None,
            lock_digest: None,
        }
    }

    /// Sets an optional cache variant segment (for example `"registry"`, `"git"`, or `"target"`).
    #[must_use]
    pub fn variant(mut self, variant: impl Into<String>) -> Self {
        self.variant = Some(variant.into());
        self
    }

    /// Sets an optional lockfile digest segment to bust caches deterministically on dependency updates.
    #[must_use]
    pub fn lock_digest(mut self, lock_digest: impl Into<String>) -> Self {
        self.lock_digest = Some(lock_digest.into());
        self
    }

    /// Validates all segments and formats the bounded ASCII cache key.
    pub fn build(&self) -> Result<String, SdkError> {
        validate_key_segment("namespace", &self.namespace)?;
        validate_key_segment("toolchain", &self.toolchain)?;
        validate_key_segment("target", &self.target)?;

        let mut parts = vec![
            self.namespace.as_str(),
            self.toolchain.as_str(),
            self.target.as_str(),
        ];
        if let Some(ref variant) = self.variant {
            validate_key_segment("variant", variant)?;
            parts.push(variant.as_str());
        }
        if let Some(ref digest) = self.lock_digest {
            validate_key_segment("lock_digest", digest)?;
            parts.push(digest.as_str());
        }

        let key = parts.join(":");
        validate_cache_key(&key)?;
        Ok(key)
    }
}

/// Declarative specification for mounting a Dagger `CacheVolume` into a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheMountSpec {
    pub key: String,
    pub mount_path: String,
    pub sharing: schema::CacheSharingMode,
    pub owner: Option<String>,
    pub inherit_owner: Option<bool>,
    pub expand: Option<bool>,
    pub mergeable: Option<bool>,
}

impl CacheMountSpec {
    /// Creates a new specification with default optional flags.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        mount_path: impl Into<String>,
        sharing: schema::CacheSharingMode,
    ) -> Self {
        Self {
            key: key.into(),
            mount_path: mount_path.into(),
            sharing,
            owner: None,
            inherit_owner: None,
            expand: None,
            mergeable: None,
        }
    }

    /// Validates the cache key, mount path, and optional owner field.
    pub fn validate(&self) -> Result<(), SdkError> {
        validate_cache_key(&self.key)?;
        validate_mount_path(&self.mount_path)?;
        if let Some(ref owner) = self.owner {
            validate_owner(owner)?;
        }
        Ok(())
    }
}

fn build_preset(
    namespace: &str,
    toolchain: &str,
    target: &str,
    variant: &str,
    mount_path: String,
    sharing: schema::CacheSharingMode,
) -> Result<CacheMountSpec, SdkError> {
    let key = CacheKeyBuilder::new(namespace, toolchain, target)
        .variant(variant)
        .build()?;
    let spec = CacheMountSpec::new(key, mount_path, sharing);
    spec.validate()?;
    Ok(spec)
}

/// Preset for immutable Cargo registry downloads (`SHARED`).
pub fn cargo_registry_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "cargo-registry",
        "/root/.cargo/registry".to_string(),
        schema::CacheSharingMode::SHARED,
    )
}

/// Preset for mutable Cargo git checkouts (`LOCKED`).
pub fn cargo_git_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "cargo-git",
        "/root/.cargo/git".to_string(),
        schema::CacheSharingMode::LOCKED,
    )
}

/// Preset for mutable Cargo target build directory under `workspace` (`LOCKED`).
pub fn cargo_target_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
    workspace: &str,
) -> Result<CacheMountSpec, SdkError> {
    let mount_path = join_workspace_path(workspace, "target")?;
    build_preset(
        namespace,
        toolchain,
        target,
        "cargo-target",
        mount_path,
        schema::CacheSharingMode::LOCKED,
    )
}

/// Preset for immutable Go module downloads (`SHARED`).
pub fn go_mod_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "go-mod",
        "/go/pkg/mod".to_string(),
        schema::CacheSharingMode::SHARED,
    )
}

/// Preset for mutable Go build cache (`LOCKED`).
pub fn go_build_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "go-build",
        "/root/.cache/go-build".to_string(),
        schema::CacheSharingMode::LOCKED,
    )
}

/// Preset for mutable Zig global cache (`LOCKED`).
pub fn zig_global_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "zig-global",
        "/root/.cache/zig".to_string(),
        schema::CacheSharingMode::LOCKED,
    )
}

/// Preset for immutable .NET NuGet package downloads (`SHARED`).
pub fn dotnet_nuget_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "dotnet-nuget",
        "/root/.nuget/packages".to_string(),
        schema::CacheSharingMode::SHARED,
    )
}

/// Preset for mutable Swift Package Manager build cache under `workspace` (`LOCKED`).
pub fn swift_pm_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
    workspace: &str,
) -> Result<CacheMountSpec, SdkError> {
    let mount_path = join_workspace_path(workspace, ".build")?;
    build_preset(
        namespace,
        toolchain,
        target,
        "swift-pm",
        mount_path,
        schema::CacheSharingMode::LOCKED,
    )
}

/// Preset for immutable pip download cache (`SHARED`).
pub fn pip_cache(
    namespace: &str,
    toolchain: &str,
    target: &str,
) -> Result<CacheMountSpec, SdkError> {
    build_preset(
        namespace,
        toolchain,
        target,
        "pip",
        "/root/.cache/pip".to_string(),
        schema::CacheSharingMode::SHARED,
    )
}

fn to_v1_sharing(mode: schema::CacheSharingMode) -> v1::CacheSharingMode {
    match mode {
        schema::CacheSharingMode::SHARED => v1::CacheSharingMode::Shared,
        schema::CacheSharingMode::PRIVATE => v1::CacheSharingMode::Private,
        schema::CacheSharingMode::LOCKED => v1::CacheSharingMode::Locked,
    }
}

/// Validates `spec`, resolves its `CacheVolume` ID through `schema::Query`, and mounts it on `container`.
pub fn mount_cache_spec<'a>(
    q: &schema::Query<'a>,
    container: schema::Container<'a>,
    spec: &CacheMountSpec,
) -> Result<schema::Container<'a>, SdkError> {
    spec.validate()?;
    let cache_id = q
        .cache_volume_opts(
            &spec.key,
            schema::QueryCacheVolumeOpts {
                source: None,
                sharing: Some(spec.sharing),
                owner: spec.owner.clone(),
                mergeable: spec.mergeable,
            },
        )
        .id()?;
    Ok(container.with_mounted_cache_opts(
        &spec.mount_path,
        cache_id,
        schema::ContainerWithMountedCacheOpts {
            source: None,
            sharing: Some(spec.sharing),
            owner: spec.owner.clone(),
            inherit_owner: spec.inherit_owner,
            expand: spec.expand,
        },
    ))
}

/// Validates and mounts each [`CacheMountSpec`] sequentially onto a `schema::Container`.
pub fn mount_cache_specs<'a>(
    q: &schema::Query<'a>,
    mut container: schema::Container<'a>,
    specs: &[CacheMountSpec],
) -> Result<schema::Container<'a>, SdkError> {
    for spec in specs {
        container = mount_cache_spec(q, container, spec)?;
    }
    Ok(container)
}

/// Mounts the standard Rust workspace cache suite (`registry`, `git`, `target`) onto a `schema::Container`.
pub fn mount_rust_workspace_caches<'a>(
    q: &schema::Query<'a>,
    container: schema::Container<'a>,
    namespace: &str,
    toolchain: &str,
    target: &str,
    workspace: &str,
) -> Result<schema::Container<'a>, SdkError> {
    let specs = [
        cargo_registry_cache(namespace, toolchain, target)?,
        cargo_git_cache(namespace, toolchain, target)?,
        cargo_target_cache(namespace, toolchain, target, workspace)?,
    ];
    mount_cache_specs(q, container, &specs)
}

/// Validates `spec`, resolves its `CacheVolume` ID through `v1::Query`, and mounts it on `container`.
pub fn mount_v1_cache_spec<'a>(
    q: &v1::Query<'a>,
    container: v1::Container<'a>,
    spec: &CacheMountSpec,
) -> Result<v1::Container<'a>, SdkError> {
    spec.validate()?;
    let sharing = to_v1_sharing(spec.sharing);
    let cache_id = q.cache_volume(&spec.key, Some(sharing)).id()?;
    Ok(container.with_mounted_cache(&spec.mount_path, &cache_id, Some(sharing)))
}

/// Validates and mounts each [`CacheMountSpec`] sequentially onto a `v1::Container`.
pub fn mount_v1_cache_specs<'a>(
    q: &v1::Query<'a>,
    mut container: v1::Container<'a>,
    specs: &[CacheMountSpec],
) -> Result<v1::Container<'a>, SdkError> {
    for spec in specs {
        container = mount_v1_cache_spec(q, container, spec)?;
    }
    Ok(container)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_builder_accepts_valid_segments_and_bounds() {
        let key = CacheKeyBuilder::new("ckx.ci", "rust-1.100", "aarch64-unknown-linux-gnu")
            .variant("cargo-target")
            .lock_digest("sha384-abc_123")
            .build();
        assert_eq!(
            key.ok().as_deref(),
            Some("ckx.ci:rust-1.100:aarch64-unknown-linux-gnu:cargo-target:sha384-abc_123")
        );

        let exact_max = "a".repeat(MAX_CACHE_KEY_LEN - 4);
        let at_limit = CacheKeyBuilder::new("n", "t", exact_max).build();
        assert_eq!(at_limit.map(|s| s.len()).ok(), Some(MAX_CACHE_KEY_LEN));
    }

    #[test]
    fn cache_key_builder_rejects_empty_invalid_control_and_oversized() {
        assert!(CacheKeyBuilder::new("", "rust", "x86_64").build().is_err());
        assert!(CacheKeyBuilder::new("ns", "", "x86_64").build().is_err());
        assert!(CacheKeyBuilder::new("ns", "rust", "").build().is_err());
        assert!(
            CacheKeyBuilder::new("ns/bad", "rust", "x86_64")
                .build()
                .is_err()
        );
        assert!(
            CacheKeyBuilder::new("ns", "rust 1", "x86_64")
                .build()
                .is_err()
        );
        assert!(
            CacheKeyBuilder::new("ns", "rust", "x86_64\n")
                .build()
                .is_err()
        );
        assert!(
            CacheKeyBuilder::new("ns", "rust", "x86_64")
                .variant("bad\0var")
                .build()
                .is_err()
        );
        assert!(
            CacheKeyBuilder::new("ns", "rust", "x86_64")
                .lock_digest("a".repeat(MAX_CACHE_KEY_LEN))
                .build()
                .is_err()
        );
    }

    #[test]
    fn cache_mount_spec_validation_enforces_key_path_and_owner_rules() {
        let mut valid = CacheMountSpec::new(
            "ckx:rust:x86_64",
            "/workspace/target",
            schema::CacheSharingMode::LOCKED,
        );
        valid.owner = Some("1000:1000".to_string());
        assert!(valid.validate().is_ok());

        let bad_key =
            CacheMountSpec::new("", "/workspace/target", schema::CacheSharingMode::LOCKED);
        assert!(bad_key.validate().is_err());

        let rel_path = CacheMountSpec::new(
            "ckx:rust:x86_64",
            "workspace/target",
            schema::CacheSharingMode::LOCKED,
        );
        assert!(rel_path.validate().is_err());

        let traversal = CacheMountSpec::new(
            "ckx:rust:x86_64",
            "/workspace/../etc",
            schema::CacheSharingMode::LOCKED,
        );
        assert!(traversal.validate().is_err());

        let ctrl_path = CacheMountSpec::new(
            "ckx:rust:x86_64",
            "/workspace/\0bad",
            schema::CacheSharingMode::LOCKED,
        );
        assert!(ctrl_path.validate().is_err());

        let mut bad_owner = valid.clone();
        bad_owner.owner = Some(String::new());
        assert!(bad_owner.validate().is_err());

        let mut ctrl_owner = valid;
        ctrl_owner.owner = Some("root\n".to_string());
        assert!(ctrl_owner.validate().is_err());
    }

    #[test]
    fn presets_use_expected_sharing_modes_and_hermetic_paths() {
        let reg = cargo_registry_cache("ckx", "rust-1.100", "x86_64");
        assert!(matches!(
            reg,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::SHARED && s.mount_path == "/root/.cargo/registry"
        ));
        let git = cargo_git_cache("ckx", "rust-1.100", "x86_64");
        assert!(matches!(
            git,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::LOCKED && s.mount_path == "/root/.cargo/git"
        ));
        let tgt = cargo_target_cache("ckx", "rust-1.100", "x86_64", "/workspace/");
        assert!(matches!(
            tgt,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::LOCKED && s.mount_path == "/workspace/target"
        ));
        let gomod = go_mod_cache("ckx", "go-1.27", "amd64");
        assert!(matches!(
            gomod,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::SHARED && s.mount_path == "/go/pkg/mod"
        ));
        let gobuild = go_build_cache("ckx", "go-1.27", "amd64");
        assert!(matches!(
            gobuild,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::LOCKED && s.mount_path == "/root/.cache/go-build"
        ));
        let zig = zig_global_cache("ckx", "zig-0.16", "x86_64");
        assert!(matches!(
            zig,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::LOCKED && s.mount_path == "/root/.cache/zig"
        ));
        let nuget = dotnet_nuget_cache("ckx", "dotnet-10", "x64");
        assert!(matches!(
            nuget,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::SHARED && s.mount_path == "/root/.nuget/packages"
        ));
        let swift = swift_pm_cache("ckx", "swift-6.2", "arm64", "/src/app");
        assert!(matches!(
            swift,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::LOCKED && s.mount_path == "/src/app/.build"
        ));
        let pip = pip_cache("ckx", "py-3.13", "x86_64");
        assert!(matches!(
            pip,
            Ok(ref s) if s.sharing == schema::CacheSharingMode::SHARED && s.mount_path == "/root/.cache/pip"
        ));

        assert!(cargo_target_cache("ckx", "rust-1.100", "x86_64", "../escape").is_err());
        assert!(swift_pm_cache("ckx", "swift-6.2", "arm64", "relative/dir").is_err());
    }

    #[test]
    fn v1_sharing_mapping_preserves_variants() {
        assert_eq!(
            to_v1_sharing(schema::CacheSharingMode::SHARED),
            v1::CacheSharingMode::Shared
        );
        assert_eq!(
            to_v1_sharing(schema::CacheSharingMode::PRIVATE),
            v1::CacheSharingMode::Private
        );
        assert_eq!(
            to_v1_sharing(schema::CacheSharingMode::LOCKED),
            v1::CacheSharingMode::Locked
        );
    }
}
