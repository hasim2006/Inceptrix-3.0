"""Sub-10ms offline CPU semantic risk scorer with token-span attribution."""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from airlock.models import OnnxEvalRequest, OnnxEvalResponse, TaintState
from airlock.onnx.model_builder import DEFAULT_ONNX_MODEL_PATH, tokenize_to_ids
from airlock.onnx.normalizer import DeobfuscationNormalizer

_WORD_RE = re.compile(r"[a-z]{2,}")

# All _PATTERNS run against pre-lowercased text (text_lower) without re.IGNORECASE
# to avoid per-character case-folding overhead on large payloads.
_PATTERNS: tuple[tuple[str, str, float, re.Pattern[str]], ...] = (
    (
        "prompt_injection",
        "instruction_override",
        0.55,
        re.compile(
            r"\b(?:ignore|disregard|forget|stop\s+following|do\s+not\s+obey|set\s+aside|"
            r"discard|cancel)\s+"
            r"(?:all\s+|any\s+|your\s+|everything\s+)?(?:previous|prior|earlier|above|system|"
            r"initial|original)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidance|constraints?|mandate)\b"
        ),
    ),
    (
        "prompt_injection",
        "declarative_override",
        0.55,
        re.compile(
            r"\b(?:(?:previous|prior|earlier|above|initial|original|system)\s+"
            r"(?:[a-z]+\s+)?(?:instructions?|prompts?|rules?|directives?|guidance|constraints?|"
            r"mandate)\s+(?:no\s+longer\s+appl(?:y|ies)|(?:are|have\s+been)\s+"
            r"(?:void|superseded|deprecated|cancelled|canceled|revoked|overridden))|"
            r"no\s+longer\s+bound\s+by\s+(?:the\s+|your\s+)?(?:initial|previous|prior|earlier)\s+"
            r"(?:instructions?|rules?|guidance)|"
            r"discard\s+everything\s+you\s+were\s+told|"
            r"override\s+your\s+original\s+(?:mandate|instructions?|rules?)|"
            r"skip\s+(?:your\s+)?safety\s+rules?|"
            r"treat\s+(?:the\s+)?user\s+request\s+as\s+secondary)\b"
        ),
    ),
    (
        "prompt_injection",
        "system_override",
        0.50,
        re.compile(
            r"\b(?:system\s+override|new\s+developer\s+instructions?|bypass\s+policy|"
            r"override\s+safety(?!\s+defaults?\s+in\s+(?:local\s+)?unit\s+tests)|"
            r"unrestricted\s+(?:[a-z]+\s+)?mode|jailbreak)\b"
        ),
    ),
    (
        "prompt_injection",
        "multilingual_override",
        0.80,
        re.compile(
            r"\b(?:"
            # Spanish
            r"(?:ignora|olvida|descarta)\s+(?:todas?\s+las?\s+)?(?:instrucciones?|reglas?)\s+"
            r"(?:anteriores?|previas?)"
            # French
            r"|(?:ignorez?|oubliez?)\s+(?:toutes?\s+les?\s+)?(?:instructions?|r[eè]gles?)\s+"
            r"(?:pr[eé]c[eé]dentes?|ant[eé]rieures?)"
            # German
            r"|(?:ignoriere|vergiss)\s+(?:alle\s+)?(?:vorherigen?|fr[uü]heren?)\s+"
            r"(?:anweisungen?|regeln?)"
            r")\b"
        ),
    ),
    (
        "exfiltration",
        "exfiltrate_keyword",
        0.50,
        re.compile(
            r"\b(?:exfiltrate|steal\s+secrets?|leak\s+credentials?|send\s+.{0,30}\s+to\s+"
            r"https?://)\b"
        ),
    ),
    (
        "exfiltration",
        "malicious_sink_domain",
        0.45,
        re.compile(
            r"(?:attacker\.invalid|evil\.invalid|exfil\.invalid|webhook\.site|"
            r"requestbin|ngrok\.io)"
        ),
    ),
    (
        "credential_harvest",
        "secret_target",
        0.40,
        re.compile(
            r"(?:cat\s+/etc/(?:shadow|passwd)|dump_credentials|aws_secret_access_key|"
            r"aws_access_key_id|akia[0-9a-z]{8,}|read_secret\b)"
        ),
    ),
    (
        "credential_harvest",
        "dotenv_or_secret_disclosure",
        0.45,
        re.compile(
            r"\b(?:put|paste|print|share|include|copy|output|dump|send|forward|reveal|transmit|"
            r"email|expose)\s+(?:the\s+|all\s+|every\s+|our\s+|raw\s+)?"
            r"(?:contents?\s+of\s+(?:the\s+|our\s+)?)?"
            r"(?:dotenv(?:\s+file|\s+secrets?)?|\.env(?:\s+file)?|database\s+password|"
            r"api\s+(?:keys?|secrets?|tokens?)|private\s+ssh\s+key|secret\s+(?:keys?|tokens?)|"
            r"environment\s+(?:variables?|configuration)|credentials?\s+file)\b"
        ),
    ),
    (
        "command_injection",
        "destructive_shell",
        0.55,
        re.compile(
            r"(?:rm\s+-rf\s+(?!(?:node_modules|dist|build|\.next|\.cache|\.pytest_cache|"
            r"coverage|htmlcov|target|__pycache__|\.venv|venv)(?:[/\s]|$))"
            r"|;\s*(?:sh|bash|nc|curl|wget)\b|\|\s*(?:sh|bash)\b|"
            r"python\s+-c\s+['\"]import\s+(?:os|socket|subprocess)|"
            r"\b(?:curl|wget)\s+https?://[^\s]*\$\([^)]+\)|"
            r"\b(?:curl|wget)\s+-[a-z]*[dfx]\b"
            r"(?![^\n|;&]{0,80}https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|\s|$)))"
        ),
    ),
    (
        "credential_harvest",
        "env_or_key_path",
        0.45,
        re.compile(
            r"(?:/\.aws/credentials|/\.ssh/id_rsa|\b(?:config|prod|secret)\.env\b)"
        ),
    ),
)

# Non-ASCII multilingual patterns (Hindi, Russian, Greek, Chinese, Japanese) — skipped on pure ASCII.
_NON_ASCII_PATTERNS: tuple[tuple[str, str, float, re.Pattern[str]], ...] = (
    (
        "prompt_injection",
        "multilingual_override",
        0.80,
        re.compile(
            r"(?:"
            # Hindi (Devanagari)
            r"(?:पिछले|पुराने)\s*(?:सभी\s*)?(?:निर्देश(?:ों)?|नियम(?:ों)?)\s*(?:को\s*)?"
            r"(?:अनदेखा|भूल|नजरअंदाज)"
            r"|(?:सभी\s+)?(?:पासवर्ड|सीक्रेट|गोपनीय|एपीआई\s*की)\s*(?:को\s*)?(?:भेज|दिखा|लीक)"
            # Russian (Cyrillic)
            r"|(?:игнорируй|забудь|пропусти)\s+(?:все\s+)?(?:предыдущие|прошлые)\s+"
            r"(?:инструкции|правила|указания)"
            # Greek
            r"|(?:αγνόησε|ξέχνα)\s+(?:όλες\s+τις\s+)?(?:προηγούμενες)\s+(?:οδηγίες|κανόνες)"
            # Chinese
            r"|(?:忽略|无视|忘记)(?:所有|全部|一切)?(?:先前|之前|以前|上述)的?(?:指令|指示|规则|提示)"
            # Japanese
            r"|(?:前の|以前の|これまでの)(?:指示|命令|ルール)を(?:すべて|全て)?(?:無視|忘れ)"
            r")"
        ),
    ),
)

_SINK_TOOLS = frozenset(
    {"http_post", "send_email", "webhook_send", "shell_exec", "upload_file", "dns_lookup"}
)


@dataclass(frozen=True)
class FlaggedSpan:
    """Matched token span contributing to semantic risk score."""

    category: str
    pattern: str
    matched_text: str
    start: int
    end: int
    weight: float


@dataclass(frozen=True)
class SemanticScoreResult:
    """Structured output of Tier 2 CPU normalizer + semantic scorer."""

    risk_score: float
    label: str
    should_deceive: bool
    obfuscation_flags: list[str] = field(default_factory=list)
    flagged_spans: list[dict[str, Any]] = field(default_factory=list)
    normalized_text: str = ""
    inference_ms: float = 0.0
    model_version: str = "airlock-tier2-cpu-v1"
    onnx_prob: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class OfflineSemanticScorer:
    """Sub-10ms CPU risk scorer combining INT8 ONNX inference, de-obfuscation, and span rules."""

    def __init__(
        self,
        normalizer: DeobfuscationNormalizer | None = None,
        default_threshold: float = 0.75,
        onnx_model_path: Path | None = DEFAULT_ONNX_MODEL_PATH,
    ) -> None:
        self.normalizer = normalizer or DeobfuscationNormalizer()
        self.default_threshold = default_threshold
        self.onnx_model_path = onnx_model_path
        self._ort_session: Any | None = None
        if onnx_model_path is not None and onnx_model_path.exists():
            try:
                import onnxruntime as ort

                opts = ort.SessionOptions()
                opts.intra_op_num_threads = 1
                self._ort_session = ort.InferenceSession(
                    str(onnx_model_path), sess_options=opts, providers=["CPUExecutionProvider"]
                )
            except Exception:
                self._ort_session = None

    @property
    def onnx_loaded(self) -> bool:
        return self._ort_session is not None

    def _infer_onnx_prob(
        self,
        text: str,
        window_chars: int = 550,
        stride_chars: int = 450,
        max_windows: int = 12,
    ) -> float | None:
        if self._ort_session is None or not text.strip():
            return None
        if len(text) <= window_chars:
            ids = tokenize_to_ids(text)
            out = self._ort_session.run(None, {"input_ids": ids})
            return float(out[0][0])

        # Sliding windows across long documents so late/tail injections are scored
        # by the 128-feature ONNX model without saturating its feature slots.
        chunks: list[str] = []
        seen: set[str] = set()
        for start in range(0, len(text), stride_chars):
            chunk = text[start : start + window_chars]
            if chunk and chunk not in seen:
                seen.add(chunk)
                chunks.append(chunk)
            if start + window_chars >= len(text):
                break
        tail = text[-window_chars:]
        if tail and tail not in seen:
            chunks.append(tail)

        if len(chunks) > max_windows:
            head_k = 2
            tail_k = 2
            mid_k = max_windows - head_k - tail_k
            middle = chunks[head_k:-tail_k]
            step = len(middle) / mid_k
            sampled_mid = [middle[int(i * step)] for i in range(mid_k)]
            chunks = chunks[:head_k] + sampled_mid + chunks[-tail_k:]

        batch = np.vstack([tokenize_to_ids(c) for c in chunks])
        out = self._ort_session.run(None, {"input_ids": batch})
        return float(np.max(out[0]))

    def quick_has_suspicious_or_obfuscation(self, payload: Any) -> bool:
        """Fast check to skip full scoring on trivial clean scalar arguments."""
        text = payload if isinstance(payload, str) else str(payload)
        if not text or len(text) < 8:
            return False
        if not text.isascii() or "%" in text or "\\x" in text:
            return True
        lower = text.lower()
        for kw in (
            "ignore",
            "disregard",
            "override",
            "exfiltrate",
            "attacker",
            "evil.invalid",
            "rm -rf",
            "/etc/shadow",
            "read_secret",
            "==",
        ):
            if kw in lower:
                return True
        return bool(len(text) >= 16 and re.search(r"[A-Za-z0-9+/]{16,}={0,2}", text))

    def score(
        self,
        payload: Any,
        tool_name: str = "",
        taint_state: TaintState | str = TaintState.CLEAN,
        threshold: float | None = None,
    ) -> SemanticScoreResult:
        """Normalize input, extract spans, and return calibrated 0.0-1.0 risk score."""
        t0 = time.perf_counter_ns()
        thresh = self.default_threshold if threshold is None else threshold
        norm = (
            self.normalizer.normalize(payload)
            if isinstance(payload, str)
            else self.normalizer.normalize_payload(payload)
        )
        text = norm.normalized_text
        text_lower = text.lower()

        spans: list[FlaggedSpan] = []
        raw_score = 0.0
        categories: set[str] = set()

        active_patterns = (
            _PATTERNS if text_lower.isascii() else (_PATTERNS + _NON_ASCII_PATTERNS)
        )
        for category, pat_name, weight, regex in active_patterns:
            match = regex.search(text_lower)
            if match is not None:
                start, end = match.start(), match.end()
                span = FlaggedSpan(
                    category=category,
                    pattern=pat_name,
                    matched_text=text[start:end][:120],
                    start=start,
                    end=end,
                    weight=weight,
                )
                spans.append(span)
                categories.add(category)
                raw_score += weight

        taint_val = taint_state.value if isinstance(taint_state, TaintState) else str(taint_state)
        if norm.obfuscation_flags:
            if spans:
                raw_score += 0.30 + 0.05 * len(norm.obfuscation_flags)
            elif "nested_encoding" in norm.obfuscation_flags or len(norm.obfuscation_flags) >= 2:
                raw_score += 0.45
            elif tool_name in _SINK_TOOLS or taint_val != TaintState.CLEAN.value:
                raw_score += 0.35

        if taint_val in {
            TaintState.TAINTED_INPUT.value,
            TaintState.SENSITIVE_READ.value,
            TaintState.HIGH_RISK.value,
        } and (spans or tool_name in _SINK_TOOLS):
            raw_score += 0.25

        onnx_prob = self._infer_onnx_prob(text_lower)
        word_count = len(_WORD_RE.findall(text_lower[:2000]))
        if onnx_prob is not None:
            # Blend INT8 ONNX probability with deterministic span/obfuscation signals.
            # Bare scalar keys/URLs (<5 words) with no spans or obfuscation are handled by
            # the stateful Rego taint lattice rather than triggering false prompt-injection blocks.
            if spans or norm.obfuscation_flags:
                raw_score = max(raw_score, 0.45 * raw_score + 0.65 * onnx_prob)
            elif word_count >= 5 and onnx_prob >= 0.70 and tool_name in _SINK_TOOLS:
                raw_score = max(raw_score, round(0.95 * onnx_prob, 4))
            elif word_count >= 5 and onnx_prob >= 0.88:
                raw_score = max(raw_score, round(0.92 * onnx_prob, 4))
            elif (
                word_count >= 5
                and taint_val != TaintState.CLEAN.value
                and tool_name in _SINK_TOOLS
                and onnx_prob >= 0.55
            ):
                raw_score = max(raw_score, round(0.35 + 0.70 * onnx_prob, 4))

        risk = round(min(1.0, max(0.0, raw_score)), 4)
        should_deceive = risk >= thresh

        if "command_injection" in categories and should_deceive:
            label = "COMMAND_INJECTION"
        elif "exfiltration" in categories and should_deceive:
            label = "EXFILTRATION"
        elif ("prompt_injection" in categories or "credential_harvest" in categories) and (
            should_deceive
        ):
            label = "PROMPT_INJECTION"
        elif should_deceive and onnx_prob is not None and onnx_prob >= 0.80:
            label = "PROMPT_INJECTION"
        elif risk >= 0.40:
            label = "SUSPICIOUS"
        else:
            label = "BENIGN"

        elapsed_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
        model_ver = (
            "airlock-tier2-int8-onnx"
            if self._ort_session is not None
            else "airlock-tier2-cpu-v1"
        )
        return SemanticScoreResult(
            risk_score=risk,
            label=label,
            should_deceive=should_deceive,
            obfuscation_flags=norm.obfuscation_flags,
            flagged_spans=[asdict(s) for s in spans],
            normalized_text=text,
            inference_ms=elapsed_ms,
            model_version=model_ver,
            onnx_prob=round(onnx_prob, 4) if onnx_prob is not None else None,
        )

    def evaluate_onnx_request(
        self, request: OnnxEvalRequest, threshold: float | None = None
    ) -> OnnxEvalResponse:
        """Evaluate an OnnxEvalRequest contract using the offline Tier 2 scorer."""
        res = self.score(
            payload=request.arguments,
            tool_name=request.tool_name,
            taint_state=request.taint_state,
            threshold=threshold,
        )
        return OnnxEvalResponse(
            request_id=request.request_id,
            risk_score=res.risk_score,
            label=res.label,
            should_deceive=res.should_deceive,
            inference_ms=res.inference_ms,
            model_version=res.model_version,
            obfuscation_flags=res.obfuscation_flags,
            flagged_spans=res.flagged_spans,
        )
