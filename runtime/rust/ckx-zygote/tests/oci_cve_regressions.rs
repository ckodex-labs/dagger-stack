#![forbid(unsafe_code)]

use std::path::PathBuf;

use ckx_oci_contract::oci::{
    HardenedContainerConfig, OciAdmissionProfile, compile_hardened_oci_spec,
    validate_oci_spec_with_profile,
};
use ckx_zygote::{
    KernelCapabilities, UnmountAttempt, harden_and_admit_dagger_spec_json, teardown_mounts,
};

fn base_spec() -> serde_json::Value {
    serde_json::json!({
        "ociVersion": "1.3.0",
        "process": {
            "user": { "uid": 1000, "gid": 1000 },
            "args": ["/.init", "true"],
            "env": ["PATH=/usr/bin:/bin"],
            "cwd": "/",
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
                "ambient": []
            }
        },
        "root": { "path": "/var/lib/dagger/rootfs", "readonly": true },
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] },
            { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755"] }
        ],
        "linux": {
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network" },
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
                    { "names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW" }
                ]
            }
        }
    })
}

fn assert_mount_rejected(mount: serde_json::Value, vector_id: &str) {
    let mut spec = base_spec();
    spec["mounts"] = serde_json::json!([mount]);
    let json = serde_json::to_string(&spec).unwrap();
    assert!(
        harden_and_admit_dagger_spec_json(&json).is_err(),
        "vector {vector_id}: expected mount to be rejected"
    );
    let parsed: oci_spec::runtime::Spec = serde_json::from_str(&json).unwrap();
    assert!(
        validate_oci_spec_with_profile(&parsed, OciAdmissionProfile::HardenedSandbox).is_err(),
        "vector {vector_id}: expected validate_oci_spec_with_profile to reject mount"
    );
}

#[test]
fn executes_all_nine_oci_cve_regression_vectors() {
    let raw = include_str!("../../../../specs/conformance/oci-cve-regressions/vectors.json");
    let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(
        vectors.len(),
        9,
        "expected exactly 9 CVE regression vectors"
    );

    let mandatory = doc["mandatory_syscalls"].as_array().unwrap();
    assert!(mandatory.iter().any(|v| v == "openat2"));
    assert!(mandatory.iter().any(|v| v == "fsopen"));
    let missing_openat2 = KernelCapabilities {
        openat2: false,
        clone3_into_cgroup: true,
        open_tree_namespace: true,
        fsmount_namespace: true,
        close_range: true,
        pidfd_get_info: true,
        fsopen_proc: true,
    };
    assert!(missing_openat2.validate_minimum_security().is_err());
    let missing_fsopen = KernelCapabilities {
        openat2: true,
        fsopen_proc: false,
        ..missing_openat2
    };
    assert!(missing_fsopen.validate_minimum_security().is_err());

    let mut covered = 0usize;
    for vec_entry in vectors {
        let id = vec_entry["id"].as_str().unwrap();
        let attack_path = vec_entry["attack_path"].as_str().unwrap();
        let symlink_target = vec_entry["symlink_target"].as_str().unwrap();

        match id {
            "CVE-2025-31133" => {
                // Masked /dev/null symlink race targeting /proc/sys/kernel/core_pattern
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["bind", "ro"]
                    }),
                    id,
                );
            }
            "CVE-2025-52565" => {
                // Console mount race replacing /dev/pts/0 with /proc/sysrq-trigger
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["rbind", "rw"]
                    }),
                    id,
                );
            }
            "CVE-2025-52881" => {
                // Procfs write redirection from /proc/self/attr/current to core_pattern
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["bind", "rw"]
                    }),
                    id,
                );
            }
            "CVE-2025-24965" => {
                // Symlink traversal writing outside rootfs via ../../../../etc/cron.d/pwn
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["bind", "rw"]
                    }),
                    id,
                );
                let mut cfg = HardenedContainerConfig::minimal_sandbox(
                    "cve-2025-24965",
                    vec!["/bin/true".to_owned()],
                );
                cfg.working_dir = PathBuf::from(format!("/{symlink_target}"));
                assert!(
                    compile_hardened_oci_spec(&cfg).is_err(),
                    "{id}: cwd traversal"
                );
            }
            "CVE-2026-47766" => {
                // Opening rootfs /dev pointing at /host-dev
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["rbind"]
                    }),
                    id,
                );
            }
            "CVE-2026-88264" => {
                // Bind mount replacing /dev/console with /etc/shadow
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["bind", "ro"]
                    }),
                    id,
                );
            }
            "CVE-2026-84042" => {
                // /dev/kvm confinement bypass + NNP false + bpf/mount seccomp allow
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": attack_path,
                        "type": "bind",
                        "source": symlink_target,
                        "options": ["bind", "rw"]
                    }),
                    id,
                );
                let mut bad_nnp = base_spec();
                bad_nnp["process"]["noNewPrivileges"] = serde_json::json!(false);
                let parsed: oci_spec::runtime::Spec = serde_json::from_value(bad_nnp).unwrap();
                assert!(
                    validate_oci_spec_with_profile(&parsed, OciAdmissionProfile::HardenedSandbox)
                        .is_err(),
                    "{id}: noNewPrivileges=false must fail closed"
                );
                let mut bad_seccomp = base_spec();
                bad_seccomp["linux"]["seccomp"]["syscalls"] = serde_json::json!([
                    { "names": ["bpf", "mount"], "action": "SCMP_ACT_ALLOW" }
                ]);
                let parsed_sc: oci_spec::runtime::Spec =
                    serde_json::from_value(bad_seccomp).unwrap();
                assert!(
                    validate_oci_spec_with_profile(
                        &parsed_sc,
                        OciAdmissionProfile::HardenedSandbox
                    )
                    .is_err(),
                    "{id}: bpf/mount allow rule must fail closed"
                );
            }
            "CVE-2026-115520" => {
                // Mount option comma injection + /proc/self/mountinfo bind escape
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": "/merged",
                        "type": "overlay",
                        "source": "overlay",
                        "options": ["lowerdir=/var/lib/layers/a,rw"]
                    }),
                    id,
                );
                assert_mount_rejected(
                    serde_json::json!({
                        "destination": "/mnt/mountinfo",
                        "type": "bind",
                        "source": attack_path,
                        "options": ["ro,nosuid"]
                    }),
                    id,
                );
            }
            "DAGGER-15038-EBUSY" => {
                // 1000-container teardown encountering transient EBUSY -> zero leaked mounts
                let stats = teardown_mounts(1000, true, |idx, attempt| {
                    if (idx % 3 == 0 && attempt < 3) || (idx % 5 == 0 && attempt == 0) {
                        UnmountAttempt::Busy
                    } else {
                        UnmountAttempt::Clean
                    }
                });
                assert_eq!(
                    stats.leaked_mount_count, 0,
                    "{id}: expected zero leaked mounts"
                );
                assert_eq!(
                    stats.unmounted_count + stats.detached_fallback_count,
                    1000,
                    "{id}: expected all 1000 mounts settled"
                );
                assert!(
                    stats.detached_fallback_count > 0,
                    "{id}: expected MNT_DETACH fallbacks"
                );
            }
            other => panic!("unhandled CVE regression vector: {other}"),
        }
        covered += 1;
    }

    assert_eq!(covered, 9);
}
