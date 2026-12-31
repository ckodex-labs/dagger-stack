#![forbid(unsafe_code)]
//! Zero-LGPL pure-Rust Linux cBPF (`struct sock_filter`) seccomp compiler.
//!
//! Compiles validated OCI `LinuxSeccomp` default-deny profiles into classic BPF bytecode
//! without linking LGPL `libseccomp-sys`. Fails closed on:
//! - `SCMP_ACT_ALLOW` default action (must be default-deny)
//! - `SCMP_ACT_NOTIFY` default action or `write` notifications
//! - Unknown / 32-bit compatibility architectures
//! - Dangerous escalation syscalls (`ptrace`, `chroot`, `bpf`, `kexec_load`, etc.)
//! - Unrecognized syscall names

use std::collections::BTreeSet;

use ckx_oci_contract::oci::FORBIDDEN_SYSCALLS;
use ckx_oci_contract::oci::validation::validate_seccomp_spec;
use oci_spec::runtime::{Arch, LinuxSeccomp, LinuxSeccompAction, LinuxSyscall};

use crate::ZygoteError;

// Linux classic BPF opcodes (`linux/filter.h`).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

// `seccomp_data` field offsets (`linux/seccomp.h`).
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// Linux `AUDIT_ARCH_*` constants (`linux/audit.h`).
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

// Seccomp return actions (`linux/seccomp.h`).
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// Maximum jump distance kept safely inside `jt: u8` / `jf: u8`.
const MAX_CHUNK_SYSCALLS: usize = 200;

/// Linux `struct sock_filter` instruction representation.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompBpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = assert!(std::mem::size_of::<SeccompBpfInsn>() == 8);

impl SeccompBpfInsn {
    const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    fn from_oci(arch: Arch) -> Result<Self, ZygoteError> {
        match arch {
            Arch::ScmpArchX86_64 => Ok(Self::X86_64),
            Arch::ScmpArchAarch64 => Ok(Self::Aarch64),
            Arch::ScmpArchNative => {
                if cfg!(target_arch = "x86_64") {
                    Ok(Self::X86_64)
                } else if cfg!(target_arch = "aarch64") {
                    Ok(Self::Aarch64)
                } else {
                    Err(ZygoteError::InvalidEnvelope(
                        "unsupported native architecture for cBPF seccomp".to_owned(),
                    ))
                }
            }
            other => Err(ZygoteError::InvalidEnvelope(format!(
                "unsupported seccomp architecture {other:?}; only x86_64/aarch64 permitted"
            ))),
        }
    }
}

/// Resolves an OCI syscall name to its Linux syscall number for `arch`.
/// Returns `Ok(None)` only for known x86_64-only legacy aliases when targeting `aarch64`.
fn resolve_syscall_nr(arch: TargetArch, name: &str) -> Result<Option<u32>, ZygoteError> {
    let nr = match arch {
        TargetArch::X86_64 => match name {
            "read" => Some(0),
            "write" => Some(1),
            "open" => Some(2),
            "close" => Some(3),
            "stat" => Some(4),
            "fstat" => Some(5),
            "lstat" => Some(6),
            "poll" => Some(7),
            "lseek" => Some(8),
            "mmap" => Some(9),
            "mprotect" => Some(10),
            "munmap" => Some(11),
            "brk" => Some(12),
            "rt_sigaction" => Some(13),
            "rt_sigprocmask" => Some(14),
            "rt_sigreturn" => Some(15),
            "ioctl" => Some(16),
            "pread64" => Some(17),
            "pwrite64" => Some(18),
            "readv" => Some(19),
            "writev" => Some(20),
            "access" => Some(21),
            "pipe" => Some(22),
            "sched_yield" => Some(24),
            "mremap" => Some(25),
            "madvise" => Some(28),
            "dup" => Some(32),
            "dup2" => Some(33),
            "nanosleep" => Some(35),
            "getpid" => Some(39),
            "accept" => Some(43),
            "sendto" => Some(44),
            "recvfrom" => Some(45),
            "sendmsg" => Some(46),
            "recvmsg" => Some(47),
            "shutdown" => Some(48),
            "clone" => Some(56),
            "fork" => Some(57),
            "vfork" => Some(58),
            "execve" => Some(59),
            "exit" => Some(60),
            "wait4" => Some(61),
            "uname" => Some(63),
            "fcntl" => Some(72),
            "getcwd" => Some(79),
            "chdir" => Some(80),
            "fchdir" => Some(81),
            "readlink" => Some(89),
            "getrlimit" => Some(97),
            "getuid" => Some(102),
            "getgid" => Some(104),
            "setuid" => Some(105),
            "setgid" => Some(106),
            "geteuid" => Some(107),
            "getegid" => Some(108),
            "getppid" => Some(110),
            "getpgrp" => Some(111),
            "getgroups" => Some(115),
            "setgroups" => Some(116),
            "getpgid" => Some(121),
            "capget" => Some(125),
            "capset" => Some(126),
            "sigaltstack" => Some(131),
            "fstatfs" => Some(138),
            "prctl" => Some(157),
            "arch_prctl" => Some(158),
            "gettid" => Some(186),
            "futex" => Some(202),
            "sched_getaffinity" => Some(204),
            "getdents64" => Some(217),
            "set_tid_address" => Some(218),
            "restart_syscall" => Some(219),
            "clock_gettime" => Some(228),
            "clock_getres" => Some(229),
            "clock_nanosleep" => Some(230),
            "exit_group" => Some(231),
            "epoll_ctl" => Some(233),
            "tgkill" => Some(234),
            "waitid" => Some(247),
            "openat" => Some(257),
            "newfstatat" => Some(262),
            "readlinkat" => Some(267),
            "faccessat" => Some(269),
            "ppoll" => Some(271),
            "set_robust_list" => Some(273),
            "epoll_pwait" => Some(281),
            "accept4" => Some(288),
            "epoll_create1" => Some(291),
            "dup3" => Some(292),
            "pipe2" => Some(293),
            "prlimit64" => Some(302),
            "getrandom" => Some(318),
            "statx" => Some(332),
            "rseq" => Some(334),
            "clone3" => Some(435),
            "close_range" => Some(436),
            "openat2" => Some(437),
            "faccessat2" => Some(439),
            _ => {
                return Err(ZygoteError::InvalidEnvelope(format!(
                    "unknown x86_64 seccomp syscall '{name}'"
                )));
            }
        },
        TargetArch::Aarch64 => match name {
            // x86_64-only legacy aliases omitted safely on aarch64.
            "access" | "arch_prctl" | "dup2" | "fork" | "getpgrp" | "lstat" | "open" | "pipe"
            | "poll" | "readlink" | "stat" | "vfork" => None,
            "getcwd" => Some(17),
            "dup" => Some(23),
            "dup3" => Some(24),
            "fcntl" => Some(25),
            "ioctl" => Some(29),
            "fstatfs" => Some(44),
            "faccessat" => Some(48),
            "chdir" => Some(49),
            "fchdir" => Some(50),
            "openat" => Some(56),
            "close" => Some(57),
            "pipe2" => Some(59),
            "getdents64" => Some(61),
            "lseek" => Some(62),
            "read" => Some(63),
            "write" => Some(64),
            "readv" => Some(65),
            "writev" => Some(66),
            "pread64" => Some(67),
            "pwrite64" => Some(68),
            "ppoll" => Some(73),
            "readlinkat" => Some(78),
            "newfstatat" => Some(79),
            "fstat" => Some(80),
            "capget" => Some(90),
            "capset" => Some(91),
            "exit" => Some(93),
            "exit_group" => Some(94),
            "waitid" => Some(95),
            "set_tid_address" => Some(96),
            "futex" => Some(98),
            "set_robust_list" => Some(99),
            "nanosleep" => Some(101),
            "clock_gettime" => Some(113),
            "clock_getres" => Some(114),
            "clock_nanosleep" => Some(115),
            "sched_getaffinity" => Some(123),
            "sched_yield" => Some(124),
            "restart_syscall" => Some(128),
            "tgkill" => Some(131),
            "sigaltstack" => Some(132),
            "rt_sigaction" => Some(134),
            "rt_sigprocmask" => Some(135),
            "rt_sigreturn" => Some(139),
            "setgid" => Some(144),
            "setuid" => Some(146),
            "setgroups" => Some(159),
            "uname" => Some(160),
            "getrlimit" => Some(163),
            "prctl" => Some(167),
            "getpid" => Some(172),
            "getppid" => Some(173),
            "getuid" => Some(174),
            "geteuid" => Some(175),
            "getgid" => Some(176),
            "getegid" => Some(177),
            "gettid" => Some(178),
            "getgroups" => Some(158),
            "getpgid" => Some(155),
            "accept" => Some(202),
            "sendto" => Some(206),
            "recvfrom" => Some(207),
            "shutdown" => Some(210),
            "sendmsg" => Some(211),
            "recvmsg" => Some(212),
            "brk" => Some(214),
            "munmap" => Some(215),
            "mremap" => Some(216),
            "clone" => Some(220),
            "execve" => Some(221),
            "mmap" => Some(222),
            "mprotect" => Some(226),
            "madvise" => Some(233),
            "accept4" => Some(242),
            "wait4" => Some(260),
            "prlimit64" => Some(261),
            "getrandom" => Some(278),
            "epoll_create1" => Some(20),
            "epoll_ctl" => Some(21),
            "epoll_pwait" => Some(22),
            "statx" => Some(291),
            "rseq" => Some(293),
            "clone3" => Some(435),
            "close_range" => Some(436),
            "openat2" => Some(437),
            "faccessat2" => Some(439),
            _ => {
                return Err(ZygoteError::InvalidEnvelope(format!(
                    "unknown aarch64 seccomp syscall '{name}'"
                )));
            }
        },
    };
    Ok(nr)
}

fn deny_action_return(
    action: LinuxSeccompAction,
    errno_ret: Option<u32>,
    label: &str,
) -> Result<u32, ZygoteError> {
    match action {
        LinuxSeccompAction::ScmpActErrno => {
            let errno = errno_ret.unwrap_or(1);
            if errno == 0 || errno > 4095 {
                return Err(ZygoteError::InvalidEnvelope(format!(
                    "seccomp {label} errno {errno} out of valid range 1..=4095"
                )));
            }
            Ok(SECCOMP_RET_ERRNO | errno)
        }
        LinuxSeccompAction::ScmpActKill | LinuxSeccompAction::ScmpActKillProcess => {
            Ok(SECCOMP_RET_KILL_PROCESS)
        }
        LinuxSeccompAction::ScmpActKillThread => Ok(SECCOMP_RET_KILL_THREAD),
        LinuxSeccompAction::ScmpActTrap => Ok(SECCOMP_RET_TRAP),
        LinuxSeccompAction::ScmpActAllow => Err(ZygoteError::InvalidEnvelope(format!(
            "seccomp {label} MUST NOT be SCMP_ACT_ALLOW (default-deny required)"
        ))),
        other => Err(ZygoteError::InvalidEnvelope(format!(
            "unsupported seccomp {label} action {other:?}"
        ))),
    }
}

fn default_deny_return(seccomp: &LinuxSeccomp) -> Result<u32, ZygoteError> {
    deny_action_return(
        seccomp.default_action(),
        seccomp.default_errno_ret(),
        "defaultAction",
    )
}

fn rule_deny_return(rule: &LinuxSyscall) -> Result<u32, ZygoteError> {
    deny_action_return(rule.action(), rule.errno_ret(), "rule")
}

/// Strips forbidden escalation syscalls from an OCI `SCMP_ACT_ALLOW` / `SCMP_ACT_LOG` rule set
/// (matching `ckx-oci-contract`'s hardening semantics without linking LGPL `libseccomp`).
pub fn strip_forbidden_seccomp_syscalls(
    seccomp: &LinuxSeccomp,
) -> Result<LinuxSeccomp, ZygoteError> {
    let mut filtered = seccomp.clone();
    if let Some(rules) = seccomp.syscalls() {
        let mut out_rules = Vec::with_capacity(rules.len());
        for rule in rules {
            if matches!(
                rule.action(),
                LinuxSeccompAction::ScmpActAllow | LinuxSeccompAction::ScmpActLog
            ) {
                let kept: Vec<String> = rule
                    .names()
                    .iter()
                    .filter(|n| !FORBIDDEN_SYSCALLS.contains(&n.as_str()))
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    continue;
                }
                let mut r = rule.clone();
                r.set_names(kept);
                out_rules.push(r);
            } else {
                out_rules.push(rule.clone());
            }
        }
        filtered.set_syscalls(Some(out_rules));
    }
    Ok(filtered)
}

/// Builds a default-deny `LinuxSeccomp` profile suitable for `HardenedSpecCache` on Linux
/// without invoking LGPL `libseccomp-sys`.
pub fn default_deny_sandbox_seccomp() -> Result<LinuxSeccomp, ZygoteError> {
    ckx_oci_contract::oci::default_deny_sandbox_seccomp().map_err(ZygoteError::from)
}

/// Compiles a validated OCI [`LinuxSeccomp`] profile into verified Linux cBPF instructions.
pub fn compile_oci_seccomp_cbpf(
    seccomp: &LinuxSeccomp,
) -> Result<Vec<SeccompBpfInsn>, ZygoteError> {
    validate_seccomp_spec(seccomp, false)?;
    let default_ret = default_deny_return(seccomp)?;

    let arch = match seccomp.architectures().as_ref() {
        Some(list) if !list.is_empty() => {
            let mut parsed = Vec::with_capacity(list.len());
            for &entry in list {
                parsed.push(TargetArch::from_oci(entry)?);
            }
            if parsed.len() > 1 {
                return Err(ZygoteError::InvalidEnvelope(
                    "multi-architecture seccomp profiles are not yet supported by pure-Rust cBPF compiler (fail closed)".to_owned(),
                ));
            }
            parsed[0]
        }
        _ => TargetArch::from_oci(Arch::ScmpArchNative)?,
    };

    let mut allowed_nrs = BTreeSet::new();
    let mut non_allow_names = BTreeSet::new();
    if let Some(rules) = seccomp.syscalls() {
        for rule in rules {
            if rule.args().as_ref().is_some_and(|a| !a.is_empty()) {
                return Err(ZygoteError::InvalidEnvelope(
                    "argument-filtered OCI seccomp rules are not yet supported by pure-Rust cBPF compiler (fail closed)".to_owned(),
                ));
            }
            match rule.action() {
                LinuxSeccompAction::ScmpActAllow => {
                    for name in rule.names() {
                        if FORBIDDEN_SYSCALLS.contains(&name.as_str()) {
                            return Err(ZygoteError::InvalidEnvelope(format!(
                                "forbidden escalation syscall '{name}' in seccomp allowlist"
                            )));
                        }
                        if let Some(nr) = resolve_syscall_nr(arch, name)? {
                            allowed_nrs.insert(nr);
                        }
                    }
                }
                LinuxSeccompAction::ScmpActNotify
                | LinuxSeccompAction::ScmpActLog
                | LinuxSeccompAction::ScmpActTrace => {
                    return Err(ZygoteError::InvalidEnvelope(format!(
                        "unsupported non-deny seccomp rule action {:?}",
                        rule.action()
                    )));
                }
                _ => {
                    let rule_ret = rule_deny_return(rule)?;
                    if rule_ret != default_ret {
                        return Err(ZygoteError::InvalidEnvelope(format!(
                            "distinct non-default deny action {rule_ret:#x} != default {default_ret:#x} rejected (fail closed)"
                        )));
                    }
                    for name in rule.names() {
                        non_allow_names.insert(name.clone());
                    }
                }
            }
        }
    }
    for name in &non_allow_names {
        if let Ok(Some(nr)) = resolve_syscall_nr(arch, name)
            && allowed_nrs.contains(&nr)
        {
            return Err(ZygoteError::InvalidEnvelope(format!(
                "conflicting ALLOW and non-ALLOW seccomp rules for syscall '{name}'"
            )));
        }
    }

    let nrs: Vec<u32> = allowed_nrs.into_iter().collect();
    let mut insns = Vec::with_capacity(nrs.len() + 16);

    // 1. Validate `seccomp_data.arch`; kill immediately on mismatch.
    insns.push(SeccompBpfInsn::stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET));
    insns.push(SeccompBpfInsn::jump(BPF_JMP_JEQ_K, arch.audit_arch(), 1, 0));
    insns.push(SeccompBpfInsn::stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load `seccomp_data.nr`.
    insns.push(SeccompBpfInsn::stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET));

    // 3. Emit chunked comparisons so `jt: u8` never overflows.
    for chunk in nrs.chunks(MAX_CHUNK_SYSCALLS) {
        let len = chunk.len();
        for (idx, &nr) in chunk.iter().enumerate() {
            let dist_to_allow = u8::try_from(len - idx).map_err(|_| {
                ZygoteError::InvalidEnvelope("seccomp chunk jump exceeds u8 range".to_owned())
            })?;
            insns.push(SeccompBpfInsn::jump(BPF_JMP_JEQ_K, nr, dist_to_allow, 0));
        }
        // Unconditional jump over the chunk's ALLOW return on fall-through.
        insns.push(SeccompBpfInsn::stmt(BPF_JMP_JA, 1));
        insns.push(SeccompBpfInsn::stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    }

    // 4. Default-deny return.
    insns.push(SeccompBpfInsn::stmt(BPF_RET_K, default_ret));
    Ok(insns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_cbpf(insns: &[SeccompBpfInsn], arch: u32, nr: u32) -> u32 {
        let mut pc: usize = 0;
        let mut acc: u32 = 0;
        while pc < insns.len() {
            let insn = insns[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        SECCOMP_DATA_NR_OFFSET => nr,
                        SECCOMP_DATA_ARCH_OFFSET => arch,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JA => {
                    let step = usize::try_from(insn.k).unwrap_or(usize::MAX);
                    pc += 1 + step;
                }
                BPF_JMP_JEQ_K => {
                    let delta = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(delta);
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        panic!("cBPF program fell off the end");
    }

    #[test]
    fn cbpf_interpreter_verifies_arch_allowlist_and_default_deny() {
        let seccomp = default_deny_sandbox_seccomp().unwrap();
        let insns = compile_oci_seccomp_cbpf(&seccomp).unwrap();

        let (native_audit, allowed_sample, denied_nr) = if cfg!(target_arch = "aarch64") {
            (AUDIT_ARCH_AARCH64, [56u32, 63, 439], 117u32) // openat, read, faccessat2; ptrace=117
        } else {
            (AUDIT_ARCH_X86_64, [0u32, 9, 439], 101u32) // read, mmap, faccessat2; ptrace=101
        };

        // Wrong architecture (i386) -> KILL_PROCESS
        assert_eq!(
            eval_cbpf(&insns, 0x4000_0003, allowed_sample[0]),
            SECCOMP_RET_KILL_PROCESS
        );

        // Allowed syscalls (first, middle, last) -> ALLOW
        for nr in allowed_sample {
            assert_eq!(
                eval_cbpf(&insns, native_audit, nr),
                SECCOMP_RET_ALLOW,
                "syscall nr {nr} should be allowed"
            );
        }

        // Disallowed syscall (ptrace) -> ERRNO | EPERM
        assert_eq!(
            eval_cbpf(&insns, native_audit, denied_nr),
            SECCOMP_RET_ERRNO | 1
        );
    }

    #[test]
    fn resolves_wave_b_legacy_posix_syscalls_on_x86_64_and_skips_on_aarch64() {
        let names = ["open", "stat", "lstat", "pipe", "fork"];
        let x86_nrs: Vec<Option<u32>> = names
            .iter()
            .map(|n| resolve_syscall_nr(TargetArch::X86_64, n).unwrap())
            .collect();
        assert_eq!(x86_nrs, vec![Some(2), Some(4), Some(6), Some(22), Some(57)]);
        for name in names {
            assert_eq!(resolve_syscall_nr(TargetArch::Aarch64, name).unwrap(), None);
        }
        assert_eq!(
            resolve_syscall_nr(TargetArch::Aarch64, "getpgrp").unwrap(),
            None
        );
        assert_eq!(
            resolve_syscall_nr(TargetArch::X86_64, "getpgid").unwrap(),
            Some(121)
        );
        assert_eq!(
            resolve_syscall_nr(TargetArch::Aarch64, "getpgid").unwrap(),
            Some(155)
        );
    }

    #[test]
    fn rejects_multi_arch_and_distinct_deny_action_and_skips_unknown_non_allow() {
        use oci_spec::runtime::{LinuxSeccompBuilder, LinuxSyscallBuilder};

        let multi_arch = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64, Arch::ScmpArchAarch64])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&multi_arch).is_err());

        let distinct_deny = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .syscalls(vec![
                LinuxSyscallBuilder::default()
                    .names(vec!["ptrace".to_owned()])
                    .action(LinuxSeccompAction::ScmpActKillProcess)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&distinct_deny).is_err());

        let unknown_deny = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .syscalls(vec![
                LinuxSyscallBuilder::default()
                    .names(vec!["read".to_owned()])
                    .action(LinuxSeccompAction::ScmpActAllow)
                    .build()
                    .unwrap(),
                LinuxSyscallBuilder::default()
                    .names(vec![
                        "io_uring_setup".to_owned(),
                        "future_syscall".to_owned(),
                    ])
                    .action(LinuxSeccompAction::ScmpActErrno)
                    .errno_ret(1u32)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&unknown_deny).is_ok());
    }

    #[test]
    fn rejects_invalid_errno_zero_32bit_secondary_arch_and_arg_filters() {
        use oci_spec::runtime::{
            LinuxSeccompArgBuilder, LinuxSeccompBuilder, LinuxSeccompOperator, LinuxSyscallBuilder,
        };

        // errno=0 must fail closed.
        let bad_errno = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(0u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&bad_errno).is_err());

        // 32-bit compatibility arch in architectures[1..] must fail closed.
        let bad_arch = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64, Arch::ScmpArchX86])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&bad_arch).is_err());

        // Argument-constrained allow rule must fail closed instead of broadening.
        let arg = LinuxSeccompArgBuilder::default()
            .index(0usize)
            .value(1u64)
            .op(LinuxSeccompOperator::ScmpCmpEq)
            .build()
            .unwrap();
        let rule = LinuxSyscallBuilder::default()
            .names(vec!["read".to_owned()])
            .action(LinuxSeccompAction::ScmpActAllow)
            .args(vec![arg])
            .build()
            .unwrap();
        let bad_args = LinuxSeccompBuilder::default()
            .default_action(LinuxSeccompAction::ScmpActErrno)
            .default_errno_ret(1u32)
            .architectures(vec![Arch::ScmpArchX86_64])
            .syscalls(vec![rule])
            .build()
            .unwrap();
        assert!(compile_oci_seccomp_cbpf(&bad_args).is_err());
    }
}
