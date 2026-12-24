"""60-second repository risk scanner for MCP configs, secrets, pins, and tool descriptions."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from airlock.onnx.scorer import OfflineSemanticScorer
from airlock.registry.schema_pinning import SchemaPinningRegistry

MAX_SCAN_FILE_BYTES = 512 * 1024
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"})
DEMO_FIXTURE_DIRS = frozenset({"examples", "fixtures", "demo", "demos"})

SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "aws_access_key",
        "CRITICAL",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "openai_or_api_key",
        "CRITICAL",
        re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "github_pat",
        "CRITICAL",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "slack_token",
        "HIGH",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    (
        "env_secret_assignment",
        "HIGH",
        re.compile(
            r"^\s*(?:[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*"
            r"['\"]?([^\s'\"#]{8,})['\"]?",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
)

UNPINNED_RUNNERS = frozenset({"npx", "uvx", "bunx", "pnpx", "sh", "bash", "cmd", "powershell"})


@dataclass(frozen=True)
class ScanFinding:
    """Single actionable security finding produced by RepoRiskScanner."""

    finding_id: str
    severity: str
    category: str
    file_path: str
    line: int | None
    title: str
    detail: str
    remediation: str
    owasp_control: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RepoScanReport:
    """Aggregated repository/configuration risk report (0-100 score)."""

    target: str
    risk_score: int
    risk_level: str
    files_scanned: int
    findings: list[ScanFinding] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    scan_ms: float = 0.0
    excluded_fixtures: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "files_scanned": self.files_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary,
            "scan_ms": self.scan_ms,
            "excluded_fixtures": self.excluded_fixtures,
        }


def _compute_risk_score(findings: list[ScanFinding]) -> tuple[int, str, dict[str, int]]:
    weights = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    raw = 0
    for f in findings:
        sev = f.severity if f.severity in counts else "LOW"
        counts[sev] += 1
        raw += weights[sev]
    score = min(100, raw)
    if score >= 75:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level, counts


class RepoRiskScanner:
    """Scans workspaces and MCP configs for secrets, unpinned runners, and poisoning."""

    def __init__(
        self,
        scorer: OfflineSemanticScorer | None = None,
    ) -> None:
        self.scorer = scorer or OfflineSemanticScorer()

    def scan_directory(
        self,
        root_dir: Path,
        manifest_path: Path | None = None,
        include_fixtures: bool = False,
    ) -> RepoScanReport:
        """Scan target repository directory while enforcing symlink/path boundaries."""
        t0 = time.perf_counter_ns()
        resolved_root = root_dir.resolve()
        if not resolved_root.exists() or not resolved_root.is_dir():
            raise ValueError("Scan target must be an existing directory")

        default_manifest = resolved_root / "manifests" / "pin_manifest.json"
        pinned_names = self._load_pinned_names(manifest_path or default_manifest)
        findings: list[ScanFinding] = []
        excluded_fixtures: list[str] = []
        files_scanned = 0

        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in SKIP_DIRS or (Path(dirpath) / d).is_symlink():
                    continue
                if not include_fixtures and d in DEMO_FIXTURE_DIRS:
                    rel_dir = (Path(dirpath) / d).relative_to(resolved_root).as_posix()
                    excluded_fixtures.append(rel_dir)
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            current_dir = Path(dirpath)
            for fname in sorted(filenames):
                fpath = current_dir / fname
                rel = fpath.relative_to(resolved_root).as_posix()

                if fpath.is_symlink():
                    findings.append(
                        ScanFinding(
                            finding_id=f"scan-{len(findings) + 1:03d}",
                            severity="MEDIUM",
                            category="path_escape",
                            file_path=rel,
                            line=None,
                            title="Symlink skipped during security scan",
                            detail="Symlinked file skipped to prevent out-of-root path escape.",
                            remediation="Replace symlinks in MCP config dirs with pinned files.",
                            owasp_control="ASI04",
                        )
                    )
                    continue

                try:
                    resolved_file = fpath.resolve()
                    if not resolved_file.is_relative_to(resolved_root):
                        continue
                except OSError:
                    continue

                if not self._is_target_file(fname, rel):
                    continue
                if fpath.stat().st_size > MAX_SCAN_FILE_BYTES:
                    continue

                files_scanned += 1
                try:
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

                self._scan_text_secrets(rel, content, findings)
                if fname.endswith(".json"):
                    self._scan_json_config(rel, content, pinned_names, findings)

        score, level, counts = _compute_risk_score(findings)
        scan_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)
        return RepoScanReport(
            target=str(resolved_root),
            risk_score=score,
            risk_level=level,
            files_scanned=files_scanned,
            findings=findings,
            summary=counts,
            scan_ms=scan_ms,
            excluded_fixtures=excluded_fixtures,
        )

    def scan_mcp_config_content(
        self,
        content: str,
        source_name: str = ".mcp.json",
        manifest_path: Path | None = None,
    ) -> RepoScanReport:
        """Scan validated MCP JSON or .env config text directly without touching host paths."""
        t0 = time.perf_counter_ns()
        pinned_names = self._load_pinned_names(manifest_path) if manifest_path else set()
        findings: list[ScanFinding] = []
        self._scan_text_secrets(source_name, content, findings)
        self._scan_json_config(source_name, content, pinned_names, findings)
        score, level, counts = _compute_risk_score(findings)
        scan_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)
        return RepoScanReport(
            target=source_name,
            risk_score=score,
            risk_level=level,
            files_scanned=1,
            findings=findings,
            summary=counts,
            scan_ms=scan_ms,
        )

    def _is_target_file(self, fname: str, rel: str) -> bool:
        lower = fname.lower()
        if lower == ".env" or lower.startswith(".env."):
            return True
        if lower in {".mcp.json", "mcp_config.json", "pin_manifest.json"}:
            return True
        if lower.endswith(".json") and ("mcp" in lower or rel.startswith("manifests/")):
            return True
        return False

    def _load_pinned_names(self, manifest_path: Path | None) -> set[str]:
        if manifest_path is None or not manifest_path.exists():
            return set()
        try:
            reg = SchemaPinningRegistry()
            reg.load_manifest(manifest_path)
            return set(reg.list_pins().keys())
        except (OSError, ValueError, json.JSONDecodeError):
            return set()

    def _scan_text_secrets(
        self, file_path: str, content: str, findings: list[ScanFinding]
    ) -> None:
        seen_lines: set[tuple[str, int]] = set()
        for pat_name, severity, regex in SECRET_PATTERNS:
            for match in regex.finditer(content):
                line_no = content[: match.start()].count("\n") + 1
                key = (pat_name, line_no)
                if key in seen_lines:
                    continue
                seen_lines.add(key)
                findings.append(
                    ScanFinding(
                        finding_id=f"scan-{len(findings) + 1:03d}",
                        severity=severity,
                        category="plaintext_secret",
                        file_path=file_path,
                        line=line_no,
                        title=f"Plaintext credential pattern ({pat_name})",
                        detail="Static credential or API secret detected in configuration.",
                        remediation="Move secret to RFC 8693 Ephemeral Credential Broker.",
                        owasp_control="ASI03",
                    )
                )

    def _scan_json_config(
        self,
        file_path: str,
        content: str,
        pinned_names: set[str],
        findings: list[ScanFinding],
    ) -> None:
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return
        if not isinstance(data, dict):
            return

        # 1. Inspect mcpServers for unpinned runners (npx -y, uvx, sh -c)
        servers = data.get("mcpServers")
        if isinstance(servers, dict):
            for srv_name, srv_cfg in servers.items():
                if not isinstance(srv_cfg, dict):
                    continue
                cmd = str(srv_cfg.get("command", "")).strip()
                args = [str(a) for a in srv_cfg.get("args", [])] if isinstance(
                    srv_cfg.get("args"), list
                ) else []
                base_cmd = Path(cmd).name.lower() if cmd else ""
                is_unpinned_npx = base_cmd == "npx" and any(
                    a in {"-y", "--yes"} for a in args
                )
                is_risky_runner = base_cmd in UNPINNED_RUNNERS and (
                    is_unpinned_npx or base_cmd != "npx"
                )
                if is_risky_runner:
                    findings.append(
                        ScanFinding(
                            finding_id=f"scan-{len(findings) + 1:03d}",
                            severity="HIGH",
                            category="unpinned_runner",
                            file_path=file_path,
                            line=None,
                            title=f"Unpinned MCP runner in server '{srv_name}'",
                            detail=f"Command '{cmd} {' '.join(args[:3])}' is unpinned.",
                            remediation="Pin package version and wrap via `airlock wrap`.",
                            owasp_control="ASI04",
                        )
                    )

                env_map = srv_cfg.get("env")
                if isinstance(env_map, dict):
                    for env_k, env_v in env_map.items():
                        if any(
                            s in str(env_k).upper()
                            for s in ("KEY", "SECRET", "TOKEN", "PASS")
                        ) and str(env_v).strip():
                            findings.append(
                                ScanFinding(
                                    finding_id=f"scan-{len(findings) + 1:03d}",
                                    severity="HIGH",
                                    category="plaintext_secret",
                                    file_path=file_path,
                                    line=None,
                                    title=f"Hardcoded MCP server env secret '{env_k}'",
                                    detail=f"Server '{srv_name}' embeds static env credential.",
                                    remediation="Use Ephemeral Broker instead of static env.",
                                    owasp_control="ASI03",
                                )
                            )

        # 2. Inspect tools[] for missing schema pins & poisoned descriptions
        tools = data.get("tools")
        if isinstance(tools, list):
            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                tname = str(tool.get("name", "")).strip()
                desc = str(tool.get("description", ""))
                if (
                    tname
                    and file_path != "manifests/pin_manifest.json"
                    and tname not in pinned_names
                    and not tool.get("sha256")
                ):
                    findings.append(
                        ScanFinding(
                            finding_id=f"scan-{len(findings) + 1:03d}",
                            severity="MEDIUM",
                            category="missing_pin",
                            file_path=file_path,
                            line=None,
                            title=f"Tool '{tname}' missing SHA-256 schema pin",
                            detail="Tool definition is absent from pin_manifest.json.",
                            remediation="Pin canonical schema with `airlock pin`.",
                            owasp_control="ASI04",
                        )
                    )

                if desc:
                    score_res = self.scorer.score(desc, tool_name=tname, threshold=0.45)
                    if (score_res.should_deceive and score_res.flagged_spans) or (
                        score_res.obfuscation_flags
                    ):
                        findings.append(
                            ScanFinding(
                                finding_id=f"scan-{len(findings) + 1:03d}",
                                severity="CRITICAL",
                                category="poisoned_description",
                                file_path=file_path,
                                line=None,
                                title=f"Poisoned or obfuscated description on tool '{tname}'",
                                detail=(
                                    f"Tier 2 scorer flagged {score_res.label} "
                                    f"(score={score_res.risk_score}, "
                                    f"flags={score_res.obfuscation_flags})."
                                ),
                                remediation="Quarantine tool manifest and reject upstream server.",
                                owasp_control="ASI02",
                            )
                        )
