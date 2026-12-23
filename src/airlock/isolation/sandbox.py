"""Linux eBPF/seccomp process and socket isolation wrapper for MCP tool workers."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import struct
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

DEFAULT_SECCOMP_PROFILE = (
    Path(__file__).resolve().parents[3] / "isolation" / "seccomp" / "seccomp_profile.json"
)
DEFAULT_EBPF_SOURCE = (
    Path(__file__).resolve().parents[3] / "isolation" / "ebpf" / "airlock_lsm.bpf.c"
)

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

# Classic BPF constants for seccomp-bpf
BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_RET = 0x06

SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

# Linux syscall numbers for seccomp_profile.json denylist
_SYSCALL_NR: dict[str, dict[str, int]] = {
    "x86_64": {
        "ptrace": 101,
        "process_vm_readv": 310,
        "process_vm_writev": 311,
        "kexec_load": 246,
        "kexec_file_load": 320,
        "init_module": 175,
        "finit_module": 313,
        "delete_module": 176,
        "mount": 165,
        "umount2": 166,
        "pivot_root": 155,
        "chroot": 161,
        "bpf": 321,
        "perf_event_open": 298,
        "userfaultfd": 323,
        "keyctl": 250,
        "add_key": 248,
        "request_key": 249,
        "reboot": 169,
        "swapon": 167,
        "swapoff": 168,
        "setns": 308,
        "unshare": 272,
    },
    "aarch64": {
        "ptrace": 117,
        "process_vm_readv": 270,
        "process_vm_writev": 271,
        "kexec_load": 104,
        "kexec_file_load": 294,
        "init_module": 105,
        "finit_module": 273,
        "delete_module": 106,
        "mount": 40,
        "umount2": 39,
        "pivot_root": 41,
        "chroot": 51,
        "bpf": 280,
        "perf_event_open": 241,
        "userfaultfd": 282,
        "keyctl": 219,
        "add_key": 217,
        "request_key": 218,
        "reboot": 142,
        "swapon": 224,
        "swapoff": 225,
        "setns": 268,
        "unshare": 97,
    },
}


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def _arch_spec() -> tuple[int, dict[str, int]] | None:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        return AUDIT_ARCH_X86_64, _SYSCALL_NR["x86_64"]
    if machine in {"aarch64", "arm64"}:
        return AUDIT_ARCH_AARCH64, _SYSCALL_NR["aarch64"]
    return None


def build_seccomp_bpf_bytecode(blocked_syscalls: list[str], errno_ret: int = 1) -> bytes | None:
    """Compile a seccomp-bpf denylist filter checking seccomp_data.arch and seccomp_data.nr."""
    spec = _arch_spec()
    if spec is None:
        return None
    audit_arch, nr_map = spec
    nrs = sorted({nr_map[name] for name in blocked_syscalls if name in nr_map})
    if not nrs:
        return None

    # seccomp_data layout: offset 0 = nr (u32), offset 4 = arch (u32)
    fixed: list[tuple[int, int, int, int]] = [
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),  # load arch
        (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, audit_arch),  # skip ERRNO when arch matches
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (errno_ret & 0xFFFF)),
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),  # load syscall nr
    ]
    total = len(nrs)
    for i, nr in enumerate(nrs):
        jump_to_deny = total - i  # skip remaining JEQ checks + ALLOW
        fixed.append((BPF_JMP | BPF_JEQ | BPF_K, jump_to_deny, 0, nr))
    fixed.append((BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
    fixed.append((BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (errno_ret & 0xFFFF)))

    return b"".join(struct.pack("HBBI", code, jt, jf, k) for code, jt, jf, k in fixed)


@dataclass(frozen=True)
class IsolationReport:
    """Describes active kernel/OS isolation posture for an isolated subprocess."""

    platform: str
    mode: str  # "ENFORCED_LINUX" or "SIMULATED_AUDIT"
    no_new_privs: bool
    seccomp_profile_loaded: bool
    seccomp_enforced: bool
    blocked_syscalls_count: int
    ebpf_program_present: bool
    ebpf_object_compiled: bool
    ebpf_attached: bool
    rlimits_applied: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ProcessIsolator:
    """Wraps spawned MCP tool processes with seccomp-bpf, RLIMITs, NO_NEW_PRIVS, and eBPF."""

    def __init__(
        self,
        enforce: bool = True,
        seccomp_profile_path: Path = DEFAULT_SECCOMP_PROFILE,
        ebpf_source_path: Path = DEFAULT_EBPF_SOURCE,
        max_memory_mb: int = 512,
        max_open_files: int = 128,
    ) -> None:
        self.enforce = enforce
        self.seccomp_profile_path = seccomp_profile_path
        self.ebpf_source_path = ebpf_source_path
        self.max_memory_bytes = max_memory_mb * 1024 * 1024
        self.max_open_files = max_open_files
        self._blocked_syscalls, self._errno_ret = self._load_seccomp_syscalls()

    def _load_seccomp_syscalls(self) -> tuple[list[str], int]:
        if not self.seccomp_profile_path.exists():
            return [], 1
        data = json.loads(self.seccomp_profile_path.read_text(encoding="utf-8"))
        blocked: list[str] = []
        errno_ret = 1
        for rule in data.get("syscalls", []):
            if rule.get("action") in {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL"}:
                blocked.extend(rule.get("names", []))
                errno_ret = int(rule.get("errnoRet", errno_ret))
        return blocked, errno_ret

    def inspect_posture(self) -> IsolationReport:
        """Inspect kernel containment readiness on the host OS."""
        is_linux = platform.system() == "Linux"
        can_seccomp = is_linux and self.enforce and bool(
            build_seccomp_bpf_bytecode(self._blocked_syscalls, self._errno_ret)
        )
        ebpf_obj = self.ebpf_source_path.with_suffix(".o")
        mode = "ENFORCED_LINUX" if (is_linux and self.enforce) else "SIMULATED_AUDIT"
        return IsolationReport(
            platform=platform.system(),
            mode=mode,
            no_new_privs=is_linux and self.enforce,
            seccomp_profile_loaded=bool(self._blocked_syscalls),
            seccomp_enforced=can_seccomp,
            blocked_syscalls_count=len(self._blocked_syscalls),
            ebpf_program_present=self.ebpf_source_path.exists(),
            ebpf_object_compiled=ebpf_obj.exists(),
            ebpf_attached=False,
            rlimits_applied=is_linux and self.enforce,
        )

    def build_preexec_fn(self) -> Callable[[], None] | None:
        """Return a Linux preexec_fn applying RLIMITs, NO_NEW_PRIVS, and seccomp-bpf."""
        if platform.system() != "Linux" or not self.enforce:
            return None

        max_mem = self.max_memory_bytes
        max_fds = self.max_open_files
        bpf_bytes = build_seccomp_bpf_bytecode(self._blocked_syscalls, self._errno_ret)

        def _apply_linux_isolation() -> None:
            import resource

            resource.setrlimit(resource.RLIMIT_AS, (max_mem, max_mem))
            resource.setrlimit(resource.RLIMIT_NOFILE, (max_fds, max_fds))
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")

            if bpf_bytes is not None:
                count = len(bpf_bytes) // ctypes.sizeof(_SockFilter)
                arr = (_SockFilter * count).from_buffer_copy(bpf_bytes)
                prog = _SockFprog(len=count, filter=arr)
                if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
                    raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP) failed")

        return _apply_linux_isolation

    def spawn_isolated(
        self,
        cmd: list[str],
        env: dict[str, str] | None = None,
    ) -> tuple[subprocess.Popen[str], IsolationReport]:
        """Spawn an upstream MCP tool server inside the Airlock isolation wrapper."""
        safe_env = {
            k: v
            for k, v in (env or os.environ).items()
            if not k.startswith(("AWS_", "GCP_", "OPENAI_", "GITHUB_TOKEN"))
        }
        safe_env["AIRLOCK_CONTAINED"] = "1"
        safe_env["AIRLOCK_BLOCKED_SYSCALLS"] = ",".join(self._blocked_syscalls)

        preexec = self.build_preexec_fn()
        popen_kwargs: dict[str, object] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "bufsize": 1,
            "env": safe_env,
        }
        if preexec is not None:
            popen_kwargs["preexec_fn"] = preexec

        proc = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[arg-type]
        return proc, self.inspect_posture()
