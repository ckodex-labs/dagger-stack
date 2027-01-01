//! Live integration tests against a real Dagger `v1.0.1` engine.
//!
//! Gated on `DAGGER_LIVE_TEST=1` so offline air-gapped `cargo test` runs remain green.
//! Execute with:
//! `DAGGER_LIVE_TEST=1 DO_NOT_TRACK=1 .cache/dagger-v1.0.1/dagger api with-session sh -c 'cd sdks/rust/dagger-client && cargo test --locked --test live_v1_0_1_parity -- --nocapture'`

use std::path::PathBuf;
use std::time::Duration;

use dagger_client::schema::{Container, Directory, File, query};
use dagger_client::{CryptoProfile, DaggerClient, DaggerRuntime, DaggerSession, SessionConfig};

fn live_enabled() -> bool {
    std::env::var("DAGGER_LIVE_TEST").as_deref() == Ok("1")
}

#[test]
fn live_v1_0_1_full_rust_sdk_parity_via_env_session() {
    if !live_enabled() {
        return;
    }
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();
    let client = DaggerClient::connect_env().expect("connect_env to live Dagger v1.0.1");
    let q = query(&client);

    // 1. Version
    let ver = q.version().expect("version()");
    assert!(ver.starts_with("v1.0.1"), "unexpected version: {ver}");

    // 2. EXEC_ERROR parsing (mirrors upstream test_error_parsing)
    let err = q
        .container()
        .from("alpine:3.20.2")
        .with_exec(["/bin/sh", "-c", "echo test; exit 1"])
        .stdout()
        .expect_err("expected EXEC_ERROR");
    let exec_err = err.exec_error().expect("expected GraphQlExecError");
    assert_eq!(exec_err.exit_code, 1);
    assert_eq!(exec_err.stdout.trim(), "test");
    assert_eq!(exec_err.cmd, vec!["/bin/sh", "-c", "echo test; exit 1"]);

    // 3. Directory + entries() Vec<String>
    let dir = q
        .directory()
        .with_new_file("/hello.txt", "world")
        .with_new_file("/second.txt", "ok");
    let contents = dir.file("/hello.txt").contents().expect("file contents");
    assert_eq!(contents, "world");
    let entries = dir.entries().expect("entries()");
    assert!(entries.contains(&"hello.txt".to_string()), "{entries:?}");
    assert!(entries.contains(&"second.txt".to_string()), "{entries:?}");

    // 4. Container + sync() ConvertID roundtrip
    let alpine = q.container().from("alpine:3.20.2");
    let synced: Container<'_> = alpine.sync().expect("sync() returns Container");
    let rel = synced
        .with_exec(["cat", "/etc/alpine-release"])
        .stdout()
        .expect("synced stdout");
    assert_eq!(rel.trim(), "3.20.2");

    // 5. env_variables() Vec<EnvVariable>
    let envs = alpine
        .with_env_variable("FOO", "bar")
        .env_variables()
        .expect("env_variables()");
    let names: Vec<String> = envs
        .iter()
        .map(|ev| ev.name().expect("EnvVariable::name"))
        .collect();
    assert!(names.contains(&"PATH".to_string()), "{names:?}");
    assert!(names.contains(&"FOO".to_string()), "{names:?}");

    // 6. Query::r#ref, Query::load, and negative type-mismatch rejection
    let ctr_id = alpine.id().expect("container id");
    let loaded_ctr: Container<'_> = q.load(&ctr_id).expect("load Container");
    assert_eq!(
        loaded_ctr
            .with_exec(["cat", "/etc/alpine-release"])
            .stdout()
            .expect("loaded ctr stdout")
            .trim(),
        "3.20.2"
    );
    let lazy_ctr: Container<'_> = q.r#ref(&ctr_id);
    assert_eq!(
        lazy_ctr
            .file("/etc/alpine-release")
            .contents()
            .expect("lazy ctr file")
            .trim(),
        "3.20.2"
    );
    assert!(
        q.load::<Directory<'_>>(&ctr_id).is_err(),
        "loading container ID as Directory must fail closed"
    );

    let dir_id = dir.id().expect("dir id");
    let loaded_dir: Directory<'_> = q.load(&dir_id).expect("load Directory");
    assert_eq!(
        loaded_dir.file("/hello.txt").contents().expect("dir file"),
        "world"
    );

    let file_id = dir.file("/hello.txt").id().expect("file id");
    let loaded_file: File<'_> = q.load(&file_id).expect("load File");
    assert_eq!(loaded_file.contents().expect("file contents"), "world");

    // 7. Nullable object stat() (Dagger v1.0.1 returns Stat for existing path and GraphQL error for missing)
    let st_some = alpine
        .stat("/etc/alpine-release")
        .expect("stat existing")
        .expect("expected Some(Stat)");
    assert!(st_some.size().expect("stat size") > 0);
    let missing_err = alpine
        .stat("/definitely-does-not-exist-ckx")
        .err()
        .expect("stat missing returns GraphQL error on Dagger v1.0.1");
    assert!(
        missing_err.message.contains("no such file or directory"),
        "{missing_err}"
    );

    // 8. IntoId mounts Directory directly without manual .id()?
    let mounted_out = alpine
        .with_mounted_directory("/mnt", &dir)
        .with_exec(["cat", "/mnt/hello.txt"])
        .stdout()
        .expect("mounted stdout");
    assert_eq!(mounted_out, "world");
}

#[test]
fn live_standalone_dagger_session_connect_and_shutdown() {
    if !live_enabled() {
        return;
    }
    let Ok(cli_bin) = std::env::var("DAGGER_CLI_BIN") else {
        return;
    };
    DaggerRuntime::init_with_fips(CryptoProfile::Cnsa2Strict, cfg!(feature = "fips")).unwrap();
    let cfg = SessionConfig {
        cli_path: Some(PathBuf::from(cli_bin)),
        connect_timeout: Duration::from_secs(30),
        execute_timeout: Some(Duration::from_secs(60)),
        ..SessionConfig::default()
    };
    let ver = DaggerSession::with_session(&cfg, |sess| sess.dag().version())
        .expect("standalone DaggerSession::with_session");
    assert!(ver.starts_with("v1.0.1"), "unexpected version: {ver}");
}
