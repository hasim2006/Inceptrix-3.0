"""Unit tests for kernel eBPF/seccomp process isolation posture."""

from __future__ import annotations

import platform

from airlock.isolation.sandbox import ProcessIsolator, build_seccomp_bpf_bytecode


def test_process_isolator_loads_seccomp_and_ebpf_artifacts() -> None:
    isolator = ProcessIsolator(enforce=True)
    posture = isolator.inspect_posture()
    assert posture.seccomp_profile_loaded is True
    assert posture.blocked_syscalls_count >= 20
    assert posture.ebpf_program_present is True


def test_seccomp_bpf_compiler_builds_valid_filter_bytecode() -> None:
    bpf = build_seccomp_bpf_bytecode(["ptrace", "mount", "unshare", "bpf"])
    if platform.machine().lower() in {"x86_64", "amd64", "aarch64", "arm64"}:
        assert bpf is not None
        # 4 header insns + 4 syscall checks + ALLOW + ERRNO = 10 instructions * 8 bytes
        assert len(bpf) == 10 * 8
