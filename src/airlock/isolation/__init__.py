"""Linux eBPF/seccomp process and socket isolation wrapper package."""

from airlock.isolation.sandbox import IsolationReport, ProcessIsolator

__all__ = ["IsolationReport", "ProcessIsolator"]
