#![forbid(unsafe_code)]

use std::path::PathBuf;

use ckx_zygote::{
    KernelCapabilities, ZygoteOp, ZygoteServer, call_zygote, harden_and_admit_dagger_spec_json,
};
use oci_spec::runtime::Capabilities;

fn base_dagger_spec_value() -> serde_json::Value {
    serde_json::json!({
        "ociVersion": "1.3.0",
        "process": {
            "user": { "uid": 0, "gid": 0 },
            "args": ["/.init", "echo", "dagger-step-ok"],
            "env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
            "cwd": "/",
            "noNewPrivileges": false,
            "capabilities": {
                "bounding": ["CAP_CHOWN", "CAP_NET_RAW", "CAP_DAC_OVERRIDE"],
                "effective": ["CAP_NET_RAW", "CAP_DAC_OVERRIDE"],
                "permitted": ["CAP_NET_RAW", "CAP_DAC_OVERRIDE"]
            }
        },
        "root": { "path": "/tmp/rootfs-dagger-step" },
        "hostname": "dagger",
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] },
            { "destination": "/cache", "type": "bind", "source": "/var/lib/dagger/worker/cache1", "options": ["rbind", "rw"] }
        ],
        "linux": {
            "resources": {
                "devices": [{ "allow": false, "access": "rwm" }]
            },
            "cgroupsPath": "/buildkit/step1",
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network", "path": "/var/lib/dagger/net/cni/l3vximxl0jhm3dzwicmqz4k91" },
                { "type": "cgroup" },
                { "type": "user" }
            ],
            "uidMappings": [{ "containerID": 0, "hostID": 1000, "size": 1 }],
            "gidMappings": [{ "containerID": 0, "hostID": 1000, "size": 1 }],
            "seccomp": {
                "defaultAction": "SCMP_ACT_ERRNO",
                "defaultErrnoRet": 1,
                "architectures": ["SCMP_ARCH_X86_64"],
                "syscalls": [
                    { "names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW" },
                    { "names": ["ptrace", "chroot"], "action": "SCMP_ACT_ALLOW" }
                ]
            },
            "maskedPaths": ["/proc/kcore"],
            "readonlyPaths": ["/proc/sys"]
        }
    })
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_unique_temp_dir(tag: &str) -> TempDirGuard {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    // Keep Unix domain socket path well below macOS SUN_LEN (104 bytes).
    let base = if std::env::temp_dir().as_os_str().len() <= 16 {
        std::env::temp_dir()
    } else {
        PathBuf::from("/tmp")
    };
    let dir = base.join(format!("z-{tag}-{}-{nanos:x}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

#[test]
fn e2e_zygote_unix_socket_lifecycle_and_hardened_spec_cache() {
    let dir = make_unique_temp_dir("e2e");
    let sock = dir.0.join("s.sock");
    let caps = KernelCapabilities {
        openat2: true,
        clone3_into_cgroup: true,
        open_tree_namespace: true,
        fsmount_namespace: false,
        close_range: true,
        pidfd_get_info: true,
        fsopen_proc: true,
    };

    #[cfg(target_os = "linux")]
    if let Ok(uid_map) = std::fs::read_to_string("/proc/self/uid_map")
        && ckx_zygote::verify_uid_map_not_host_root(&uid_map).is_err()
    {
        let err = match ZygoteServer::start(&sock, caps) {
            Ok(srv) => {
                srv.shutdown();
                panic!("expected PermissionDenied when /proc/self/uid_map maps host root");
            }
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        return;
    }

    let server = ZygoteServer::start(&sock, caps).unwrap();

    // 1. ProbeCapabilities
    let (op1, r1) = call_zygote(&sock, ZygoteOp::ProbeCapabilities, b"").unwrap();
    assert_eq!(op1, ZygoteOp::ProbeCapabilities as u8);
    assert!(r1.contains("openat2=true"));

    // 2. Spawn two containers sharing the same SHA-384 policy -> 1 cache miss, 1 cache hit
    let sha384 = "b".repeat(96);
    let req_a = format!("ctr-a|/sys/fs/cgroup/dagger/a|{sha384}");
    let req_b = format!("ctr-b|/sys/fs/cgroup/dagger/b|{sha384}");

    let (op2a, r2a) = call_zygote(&sock, ZygoteOp::SpawnContainer, req_a.as_bytes()).unwrap();
    assert_eq!(op2a, ZygoteOp::SpawnContainer as u8);
    assert!(r2a.starts_with("OK:RUNNING:seccomp_rules="), "got {r2a}");

    let (op2b, r2b) = call_zygote(&sock, ZygoteOp::SpawnContainer, req_b.as_bytes()).unwrap();
    assert_eq!(op2b, ZygoteOp::SpawnContainer as u8);
    assert!(r2b.starts_with("OK:RUNNING:seccomp_rules="), "got {r2b}");
    assert_eq!(server.spec_cache_stats(), (1, 1));

    // 3. Fail-closed rejection of invalid container ID (../escape) and short SHA-384 digest
    let req_bad_id = format!("../escape|/sys/fs/cgroup/dagger/bad|{sha384}");
    let (op_bad_id, r_bad_id) =
        call_zygote(&sock, ZygoteOp::SpawnContainer, req_bad_id.as_bytes()).unwrap();
    assert_eq!(op_bad_id, 0xff);
    assert!(r_bad_id.starts_with("ERR:"), "got {r_bad_id}");

    let (op_bad_digest, r_bad_digest) =
        call_zygote(&sock, ZygoteOp::SpawnContainer, b"ctr-bad|/cg|short").unwrap();
    assert_eq!(op_bad_digest, 0xff);
    assert!(r_bad_digest.starts_with("ERR:"), "got {r_bad_digest}");

    // 4. Duplicate active container_id, invalid UTF-8, and bad CleanupMounts ID fail closed.
    let (op_dup, r_dup) = call_zygote(&sock, ZygoteOp::SpawnContainer, req_a.as_bytes()).unwrap();
    assert_eq!(op_dup, 0xff);
    assert!(r_dup.contains("duplicate"), "got {r_dup}");

    let (op_utf8, r_utf8) =
        call_zygote(&sock, ZygoteOp::SpawnContainer, b"ctr-u|/cg/\xff|bad").unwrap();
    assert_eq!(op_utf8, 0xff);
    assert!(r_utf8.contains("UTF-8"), "got {r_utf8}");

    let (op_bad_clean, r_bad_clean) =
        call_zygote(&sock, ZygoteOp::CleanupMounts, b"../escape").unwrap();
    assert_eq!(op_bad_clean, 0xff);
    assert!(r_bad_clean.starts_with("ERR:"), "got {r_bad_clean}");

    // 5. Wait, Wait-after-Kill (Stopped -> Stopped), & CleanupMounts -> 0 leaked mounts
    let (op3, r3) = call_zygote(&sock, ZygoteOp::WaitContainer, b"ctr-a").unwrap();
    assert_eq!(op3, ZygoteOp::WaitContainer as u8);
    assert_eq!(r3, "OK:STOPPED:0");

    let (op_kill_b, r_kill_b) = call_zygote(&sock, ZygoteOp::KillContainer, b"ctr-b").unwrap();
    assert_eq!(op_kill_b, ZygoteOp::KillContainer as u8);
    assert_eq!(r_kill_b, "OK:STOPPED:0");

    let (op_wait_after_kill, r_wak) =
        call_zygote(&sock, ZygoteOp::WaitContainer, b"ctr-b").unwrap();
    assert_eq!(op_wait_after_kill, 0xff);
    assert!(r_wak.starts_with("ERR:"), "got {r_wak}");

    let (op4, r4) = call_zygote(&sock, ZygoteOp::CleanupMounts, b"ctr-a").unwrap();
    assert_eq!(op4, ZygoteOp::CleanupMounts as u8);
    assert_eq!(r4, "OK:unmounted=3,detached=1,leaked=0");

    server.shutdown();
}

#[test]
fn canonical_ckx_container_hardens_dagger_spec_and_blocks_escalations() {
    let raw_json = serde_json::to_string(&base_dagger_spec_value()).unwrap();
    let hardened = harden_and_admit_dagger_spec_json(&raw_json)
        .expect("compliant Dagger spec must harden via ckx-container");

    let proc = hardened.process().as_ref().unwrap();
    assert_eq!(proc.no_new_privileges(), Some(true));
    let caps = proc.capabilities().as_ref().unwrap();
    assert!(
        caps.effective()
            .as_ref()
            .is_some_and(Capabilities::is_empty)
    );
    assert!(caps.bounding().as_ref().is_some_and(Capabilities::is_empty));

    // Rejects CAP_SYS_ADMIN
    let mut cap_sys_admin = base_dagger_spec_value();
    cap_sys_admin["process"]["capabilities"]["effective"] = serde_json::json!(["CAP_SYS_ADMIN"]);
    assert!(
        harden_and_admit_dagger_spec_json(&serde_json::to_string(&cap_sys_admin).unwrap()).is_err()
    );

    // Rejects CAP_SYS_NICE
    let mut cap_sys_nice = base_dagger_spec_value();
    cap_sys_nice["process"]["capabilities"]["effective"] = serde_json::json!(["CAP_SYS_NICE"]);
    assert!(
        harden_and_admit_dagger_spec_json(&serde_json::to_string(&cap_sys_nice).unwrap()).is_err()
    );

    // Rejects /var/run/docker.sock bind mount
    let mut docker_sock = base_dagger_spec_value();
    docker_sock["mounts"] = serde_json::json!([
        { "destination": "/var/run/docker.sock", "type": "bind", "source": "/var/run/docker.sock", "options": ["rbind"] }
    ]);
    assert!(
        harden_and_admit_dagger_spec_json(&serde_json::to_string(&docker_sock).unwrap()).is_err()
    );
}
