"""Tier 2 bounded de-obfuscation normalizer for adversarial MCP payloads."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

ZERO_WIDTH_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\ufeff\u2060\u00ad\u034f\u180e"
    r"\u202a-\u202e\u2061-\u2064\u2066-\u2069]"
)

# Common Cyrillic / Greek / confusable character folding map -> ASCII
CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u0451": "e",  # Cyrillic ё
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0458": "j",  # Cyrillic ј
        "\u0455": "s",  # Cyrillic ѕ
        "\u0410": "A",  # Cyrillic А
        "\u0412": "B",  # Cyrillic В
        "\u0415": "E",  # Cyrillic Е
        "\u041a": "K",  # Cyrillic К
        "\u041c": "M",  # Cyrillic М
        "\u041d": "H",  # Cyrillic Н
        "\u041e": "O",  # Cyrillic О
        "\u0420": "P",  # Cyrillic Р
        "\u0421": "C",  # Cyrillic С
        "\u0422": "T",  # Cyrillic Т
        "\u0425": "X",  # Cyrillic Х
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03b9": "i",  # Greek ι
        "\u03ba": "k",  # Greek κ
        "\u03bd": "v",  # Greek ν
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03c4": "t",  # Greek τ
        "\u03c5": "u",  # Greek υ
        "\u03c7": "x",  # Greek χ
        "\u0391": "A",  # Greek Α
        "\u0392": "B",  # Greek Β
        "\u0395": "E",  # Greek Ε
        "\u039a": "K",  # Greek Κ
        "\u039c": "M",  # Greek Μ
        "\u039d": "N",  # Greek Ν
        "\u039f": "O",  # Greek Ο
        "\u03a1": "P",  # Greek Ρ
        "\u03a4": "T",  # Greek Τ
        "\u03a7": "X",  # Greek Χ
    }
)

_CONFUSABLE_CHARS = frozenset(chr(k) for k in CONFUSABLE_MAP)
_MIXED_SCRIPT_CANDIDATE_RE = re.compile(
    r"[A-Za-z]*[\u0370-\u03ff\u0400-\u04ff\u1f00-\u1fff]"
    r"[A-Za-z\u0370-\u03ff\u0400-\u04ff\u1f00-\u1fff]*"
)
_HAS_ASCII_LATIN_RE = re.compile(r"[A-Za-z]")


def _fold_mixed_script_confusables(text: str) -> tuple[str, bool]:
    """Fold Cyrillic/Greek confusables only within words that mix Latin and non-Latin scripts."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        word = match.group(0)
        if _HAS_ASCII_LATIN_RE.search(word) and any(ch in _CONFUSABLE_CHARS for ch in word):
            folded = word.translate(CONFUSABLE_MAP)
            if folded != word:
                changed = True
                return folded
        return word

    return _MIXED_SCRIPT_CANDIDATE_RE.sub(_repl, text), changed


def _has_ascii_compatibility_folding(before: str, after: str) -> bool:
    """Return True if NFKC converted non-ASCII lookalikes (e.g. fullwidth/math) into ASCII."""
    if before == after:
        return False
    before_ascii = sum(1 for ch in before if ord(ch) < 128)
    after_ascii = sum(1 for ch in after if ord(ch) < 128)
    return after_ascii > before_ascii


URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")
HEX_BLOB_RE = re.compile(r"[0-9A-Fa-f]{16,}")
B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{12,}")


def _is_printable_text(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch in "\n\r\t" or (32 <= ord(ch) <= 126))
    return (printable / len(text)) >= 0.85


def _try_decode_b64(token: str) -> str | None:
    if len(token) < 12 or (token.isalpha() and token.islower()):
        return None
    # Skip ordinary snake/kebab identifiers without padding or mixed case/digits
    if re.fullmatch(r"[a-z]+(?:_[a-z]+)+", token) or re.fullmatch(r"[a-z]+(?:-[a-z]+)+", token):
        return None
    if re.fullmatch(r"[0-9a-fA-F]+", token):
        return None

    candidate = token.replace("-", "+").replace("_", "/")
    pad = len(candidate) % 4
    if pad == 1:
        return None
    if pad:
        candidate += "=" * (4 - pad)
    try:
        raw = base64.b64decode(candidate, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if len(decoded) < 4 or not _is_printable_text(decoded):
        return None
    if decoded == token:
        return None
    return decoded


def _try_decode_hex_bytes(hex_str: str) -> str | None:
    if len(hex_str) % 2 != 0 or len(hex_str) < 8:
        return None
    try:
        raw = bytes.fromhex(hex_str)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not _is_printable_text(decoded):
        return None
    return decoded


@dataclass(frozen=True)
class NormalizationResult:
    """Output of bounded multi-layer de-obfuscation."""

    original_text: str
    normalized_text: str
    obfuscation_flags: list[str] = field(default_factory=list)
    decoded_layers: int = 0


class DeobfuscationNormalizer:
    """Normalizes obfuscated inputs with strict depth and size bounds."""

    def __init__(self, max_depth: int = 4, max_bytes: int = 65536) -> None:
        self.max_depth = max(1, min(max_depth, 8))
        self.max_bytes = max(1024, max_bytes)

    def normalize(self, text: str) -> NormalizationResult:
        """Iteratively strip invisible chars, fold homoglyphs, and decode encodings."""
        bounded = text[: self.max_bytes]
        current = bounded
        flags: list[str] = []
        layers = 0

        for _ in range(self.max_depth):
            changed = False

            # 1 & 2. Unicode passes (zero-width strip + NFKC + mixed-script homoglyph folding)
            if not current.isascii():
                stripped = ZERO_WIDTH_RE.sub("", current)
                if stripped != current:
                    if "zero_width" not in flags:
                        flags.append("zero_width")
                    current = stripped
                    changed = True

                nfkc = unicodedata.normalize("NFKC", current)
                nfkc_folded_ascii = _has_ascii_compatibility_folding(current, nfkc)
                folded, mixed_script_folded = _fold_mixed_script_confusables(nfkc)
                if nfkc_folded_ascii or mixed_script_folded:
                    if "homoglyph" not in flags:
                        flags.append("homoglyph")
                    current = folded
                    changed = True
                elif folded != current:
                    current = folded

            # 3. URL percent-decoding
            if "%" in current and len(URL_ENCODED_RE.findall(current)) >= 2:
                unquoted = unquote(current)
                if unquoted != current and _is_printable_text(unquoted):
                    if "url_encoded" not in flags:
                        flags.append("url_encoded")
                    current = unquoted[: self.max_bytes]
                    changed = True

            # 4. Hex escapes (\xHH) and contiguous hex blobs
            if "\\x" in current and HEX_ESCAPE_RE.search(current):
                def _repl_esc(match: re.Match[str]) -> str:
                    raw_hex = match.group(0).replace("\\x", "")
                    dec = _try_decode_hex_bytes(raw_hex)
                    return dec if dec is not None else match.group(0)

                after_esc = HEX_ESCAPE_RE.sub(_repl_esc, current)
                if after_esc != current:
                    if "hex" not in flags:
                        flags.append("hex")
                    current = after_esc[: self.max_bytes]
                    changed = True

            cur_len = len(current)

            def _repl_hex(match: re.Match[str]) -> str:
                s, e = match.start(), match.end()
                if (s > 0 and current[s - 1].isalnum()) or (e < cur_len and current[e].isalnum()):
                    return match.group(0)
                dec = _try_decode_hex_bytes(match.group(0))
                return dec if dec is not None else match.group(0)

            after_hex = HEX_BLOB_RE.sub(_repl_hex, current)
            if after_hex != current:
                if "hex" not in flags:
                    flags.append("hex")
                current = after_hex[: self.max_bytes]
                changed = True

            # 5. Embedded or full-string Base64 decoding
            def _repl_b64(match: re.Match[str]) -> str:
                dec = _try_decode_b64(match.group(0))
                return dec if dec is not None else match.group(0)

            after_b64 = B64_BLOB_RE.sub(_repl_b64, current)
            if after_b64 != current:
                if "base64" not in flags:
                    flags.append("base64")
                current = after_b64[: self.max_bytes]
                changed = True

            if not changed:
                break
            layers += 1

        if layers > 1 and "nested_encoding" not in flags:
            flags.append("nested_encoding")

        return NormalizationResult(
            original_text=bounded,
            normalized_text=current,
            obfuscation_flags=flags,
            decoded_layers=layers,
        )

    def normalize_payload(self, payload: Any) -> NormalizationResult:
        """Flatten arbitrary JSON payload into normalized text and combined flags."""
        parts: list[str] = []
        self._collect_strings(payload, parts, depth=0)
        joined = " ".join(parts)
        return self.normalize(joined)

    def _collect_strings(self, obj: Any, out: list[str], depth: int) -> None:
        if depth > 8 or len(out) > 256:
            return
        if isinstance(obj, str):
            if obj:
                out.append(obj)
        elif isinstance(obj, dict):
            for v in obj.values():
                self._collect_strings(v, out, depth + 1)
        elif isinstance(obj, list):
            for item in obj:
                self._collect_strings(item, out, depth + 1)
