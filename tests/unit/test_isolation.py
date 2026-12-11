"""Unit tests for kernel eBPF/seccomp process isolation posture."""

from __future__ import annotations

from airlock.isolation.sandbox import ProcessIsolator


def test_process_isolator_loads_seccomp_and_ebpf_artifacts() -> None:
    isolator = ProcessIsolator(enforce=True)
    posture = isolator.inspect_posture()
    assert posture.seccomp_profile_loaded is True
    assert posture.blocked_syscalls_count >= 20
    assert posture.ebpf_program_present is True
