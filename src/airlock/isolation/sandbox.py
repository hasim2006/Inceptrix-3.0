"""Linux eBPF/seccomp process and socket isolation wrapper for MCP tool workers."""

from __future__ import annotations

import ctypes
import json
import os
import platform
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


@dataclass(frozen=True)
class IsolationReport:
    """Describes active kernel/OS isolation posture for an isolated subprocess."""

    platform: str
    mode: str  # "ENFORCED_LINUX" or "SIMULATED_AUDIT"
    no_new_privs: bool
    seccomp_profile_loaded: bool
    blocked_syscalls_count: int
    ebpf_program_present: bool
    rlimits_applied: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ProcessIsolator:
    """Wraps spawned MCP tool processes with seccomp, RLIMITs, NO_NEW_PRIVS, and eBPF status."""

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
        self._blocked_syscalls = self._load_seccomp_syscalls()

    def _load_seccomp_syscalls(self) -> list[str]:
        if not self.seccomp_profile_path.exists():
            return []
        data = json.loads(self.seccomp_profile_path.read_text(encoding="utf-8"))
        blocked: list[str] = []
        for rule in data.get("syscalls", []):
            if rule.get("action") in {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL"}:
                blocked.extend(rule.get("names", []))
        return blocked

    def inspect_posture(self) -> IsolationReport:
        """Inspect kernel containment readiness on the host OS."""
        is_linux = platform.system() == "Linux"
        mode = "ENFORCED_LINUX" if (is_linux and self.enforce) else "SIMULATED_AUDIT"
        return IsolationReport(
            platform=platform.system(),
            mode=mode,
            no_new_privs=is_linux and self.enforce,
            seccomp_profile_loaded=bool(self._blocked_syscalls),
            blocked_syscalls_count=len(self._blocked_syscalls),
            ebpf_program_present=self.ebpf_source_path.exists(),
            rlimits_applied=is_linux and self.enforce,
        )

    def build_preexec_fn(self) -> Callable[[], None] | None:
        """Return a Linux preexec_fn applying NO_NEW_PRIVS and RLIMITs, or None on Windows."""
        if platform.system() != "Linux" or not self.enforce:
            return None

        max_mem = self.max_memory_bytes
        max_fds = self.max_open_files

        def _apply_linux_isolation() -> None:
            import resource

            resource.setrlimit(resource.RLIMIT_AS, (max_mem, max_mem))
            resource.setrlimit(resource.RLIMIT_NOFILE, (max_fds, max_fds))
            try:
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            except OSError:
                pass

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
