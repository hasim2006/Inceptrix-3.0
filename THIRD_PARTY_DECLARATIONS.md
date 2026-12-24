# Third-Party Declarations & Open-Source Manifest

**Project:** INCEPTRIX 3.0 — Airlock  
**Project License:** Apache License 2.0  
**Purpose:** Disclosure of all third-party libraries, protocol standards, regulatory references, and external assets used in this repository.

---

## 1. Python Runtime & Development Dependencies

| Package | License | Usage in Airlock |
| --- | --- | --- |
| `fastapi` | MIT | Tier 1 HTTP/WS/SSE proxy & Compliance Control Plane API |
| `uvicorn` | BSD-3-Clause | ASGI HTTP server |
| `pydantic` | MIT | Strict schema validation for telemetry & compliance models |
| `httpx` | BSD-3-Clause | Async HTTP client for OPA sidecar and ONNX endpoint |
| `orjson` | Apache-2.0 / MIT | Sub-millisecond JSON serialization for telemetry |
| `PyJWT` | MIT | RFC 9068/8693 JWT capability token encoding and verification |
| `cryptography` | Apache-2.0 / BSD-3-Clause | Ed25519 digital signatures & SHA-256 hash chaining for compliance exports |
| `jsonschema` | MIT | Validation of telemetry and compliance export JSON schemas |
| `rich` | MIT | Terminal telemetry monitor UI |
| `sse-starlette` | BSD-3-Clause | Server-Sent Events stream for telemetry |
| `websockets` | BSD-3-Clause | WebSocket telemetry streaming |
| `numpy` | BSD-3-Clause | Tensor tokenization and feature array construction |
| `onnxruntime` | MIT | Local CPU inference for compact ~283 KB dynamic-INT8 hashed-feature 1D-CNN (`models/airlock_tier2_int8.onnx`, trained on synthetic corpus) |
| `typer` | MIT | CLI commands (`serve`, `proxy-stdio`, `wrap`, `pin`, `scan`, `eval`, `sandbox-check`, `monitor`, `benchmark`) |
| `pytest` (dev) | MIT | Unit, integration, and eval harness test runner |
| `flake8` / `ruff` (dev) | MIT | Static linting and formatting checks |
| `torch` / `onnx` / `onnxscript` (build-time) | BSD-3-Clause / Apache-2.0 / MIT | Offline training, export, and dynamic INT8 quantization of `AirlockRiskNet` (`model_builder.py`) |

---

## 2. Policy, Kernel & Protocol Standards Referenced

| Standard / Specification | Attribution / Maintainer | Usage |
| --- | --- | --- |
| Model Context Protocol (MCP) JSON-RPC 2.0 | Anthropic / Open Specification | Intercepted tool-call transport and schema pinning |
| Open Policy Agent (OPA) / Rego v1 | Cloud Native Computing Foundation (CNCF) | Stateful taint and compliance policy rules (`policies/*.rego`) |
| RFC 9068 (JWT Profile for OAuth 2.0 Access Tokens) | IETF | Ephemeral capability token claim structure (`aud`, `iss`, `jti`, `client_id`) |
| RFC 8693 (OAuth 2.0 Token Exchange) | IETF | Single-task downscoped token exchange & actor (`act`) delegation |
| OWASP Top 10 for Agentic Applications (2026) | OWASP Foundation | `ASI01`–`ASI10` threat taxonomy & control mapping |
| SOC 2 Trust Services Criteria | AICPA | `CC6.x`, `CC7.x`, `CC8.x`, `C1.x` audit control cross-references |
| ISO/IEC 27001:2022 | ISO / IEC | Annex A control cross-references |
| Digital Personal Data Protection Rules 2025 | Ministry of Electronics and Information Technology (MeitY), India | Rule 6 security safeguards and Rule 7 breach intimation mapping |
| CERT-In Cyber Security Directions (28.04.2022) | Indian Computer Emergency Response Team | 6-hour mandatory incident reporting packet structure |

---

## 3. Web Frontend Assets (`web/`)

| Asset | Source / License | Usage |
| --- | --- | --- |
| Web Crypto API (`SubtleCrypto`) | W3C Browser Standard (built-in) | Client-side SHA-256 hash chaining & cryptographic verification support |
| Self-hosted Fonts (`Inter`, `Space Grotesk`, `Instrument Serif`, `JetBrains Mono`) | SIL Open Font License 1.1 (`web/fonts/*.woff2`) | Local typography in `web/index.html` and `web/styles.css` |
| Inline Geometric SVG Icons | Original authored assets for Airlock (Apache-2.0) | Navigation, pillar icons, and architectural visualization |

No proprietary datasets, closed-source SDKs, or unattributed third-party source code are bundled in this repository.
