import http from "node:http";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = fs.realpathSync(path.resolve(__dirname));
const REPO_ROOT = path.resolve(WEB_DIR, "..");
const PORT = Number(process.env.PORT || process.env.AIRLOCK_WEB_PORT || 4173);
const HOST = process.env.AIRLOCK_WEB_HOST || "127.0.0.1";
const API_URL = resolveApiUrl(
  process.env.AIRLOCK_API_URL || process.env.AIRLOCK_BACKEND_URL || "http://127.0.0.1:8080"
);

// Local-only toggle scoped strictly to the bundled Victim Stack demo harness.
let victimProtectionEnabled = true;
let lastVictimRun = null;

function resolvePythonBin() {
  const venvPy = path.join(REPO_ROOT, ".venv", "bin", "python");
  if (fs.existsSync(venvPy)) return venvPy;
  const venvWin = path.join(REPO_ROOT, ".venv", "Scripts", "python.exe");
  if (fs.existsSync(venvWin)) return venvWin;
  return process.platform === "win32" ? "python" : "python3";
}

function runLocalVictimDemo(protectedMode) {
  const script = protectedMode
    ? path.join(REPO_ROOT, "scripts", "run_attack_protected.py")
    : path.join(REPO_ROOT, "scripts", "run_attack_unguarded.py");
  return new Promise((resolve, reject) => {
    execFile(
      resolvePythonBin(),
      [script, "--json"],
      { cwd: REPO_ROOT, timeout: 15_000, maxBuffer: 512 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          return reject(new Error(stderr?.trim() || err.message));
        }
        try {
          resolve(JSON.parse(stdout));
        } catch {
          reject(new Error("Victim stack script returned non-JSON output."));
        }
      }
    );
  });
}

const MAX_BODY_BYTES = 1_048_576; // 1 MiB strict payload cap

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
});

const ALLOWED_STATIC_EXTS = new Set(Object.keys(MIME_TYPES));
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const PROXY_PREFIXES = [
  "/api/",
  "/mcp",
  "/ready",
  "/telemetry/",
  "/events/",
  "/registry/",
  "/taint/",
  "/isolation/",
];

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function resolveApiUrl(raw) {
  const trimmed = String(raw || "").trim().replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("AIRLOCK_API_URL must be a valid http:// or https:// URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("AIRLOCK_API_URL must use http: or https:");
  }
  return parsed.origin;
}

function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function buildSecurityHeaders(requestId, extra = {}) {
  return {
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    "X-Request-Id": requestId,
    ...extra,
  };
}

function sendJson(res, status, data, requestId, extraHeaders = {}) {
  res.writeHead(
    status,
    buildSecurityHeaders(requestId, {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    })
  );
  res.end(JSON.stringify(data));
}

function readJsonBodyBytes(req) {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers["content-type"] || "");
    if (contentType && !contentType.toLowerCase().startsWith("application/json")) {
      return reject(
        new HttpError(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.")
      );
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        settled = true;
        req.pause();
        reject(new HttpError(413, "PAYLOAD_TOO_LARGE", "Request payload exceeds 1 MiB limit."));
        return;
      }
      chunks.push(chunk);
    });

    req.on("error", () => {
      if (!settled) {
        settled = true;
        reject(new HttpError(400, "BAD_REQUEST", "Request stream failed."));
      }
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      const buf = Buffer.concat(chunks);
      const raw = buf.toString("utf8").trim();
      if (!raw) {
        return resolve("{}");
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return reject(new HttpError(400, "INVALID_JSON", "Malformed JSON body."));
      }
      if (!isPlainObject(parsed)) {
        return reject(new HttpError(400, "INVALID_JSON", "JSON payload must be an object."));
      }
      resolve(raw);
    });
  });
}

function resolveSafeStaticPath(rawUrlPath) {
  let cleanPath;
  try {
    cleanPath = decodeURIComponent((rawUrlPath || "/").split("?")[0]);
  } catch {
    throw new HttpError(400, "BAD_REQUEST", "Malformed URL encoding.");
  }

  if (cleanPath.includes("\0") || cleanPath.includes("\\")) {
    return null;
  }

  const rel = cleanPath === "/" ? "index.html" : cleanPath.replace(/^\/+/, "");
  const segments = rel.split("/");
  if (
    segments.some(
      (seg) => seg === "" || seg === "." || seg === ".." || seg.startsWith(".")
    )
  ) {
    return null;
  }

  const ext = path.extname(rel).toLowerCase();
  if (!ALLOWED_STATIC_EXTS.has(ext) || rel === "server.mjs") {
    return null;
  }

  const candidate = path.resolve(WEB_DIR, rel);
  if (candidate !== WEB_DIR && !candidate.startsWith(WEB_DIR + path.sep)) {
    return null;
  }

  try {
    const real = fs.realpathSync(candidate);
    if (real !== WEB_DIR && !real.startsWith(WEB_DIR + path.sep)) {
      return null;
    }
    const stat = fs.statSync(real);
    if (!stat.isFile()) return null;
    return { path: real, ext };
  } catch {
    return null;
  }
}

function verifySameOrigin(req) {
  if (MUTATING_METHODS.has(req.method || "") && req.headers.origin) {
    try {
      const originUrl = new URL(req.headers.origin);
      const reqHost = req.headers.host || `${HOST}:${PORT}`;
      const fwdHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
      const trustedVercel =
        originUrl.protocol === "https:" &&
        originUrl.host.endsWith(".vercel.app") &&
        fwdHost === originUrl.host;
      if (originUrl.host !== reqHost && !trustedVercel) {
        throw new HttpError(403, "CSRF_ORIGIN_MISMATCH", "Cross-origin mutating request rejected.");
      }
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(403, "CSRF_ORIGIN_MISMATCH", "Invalid Origin header.");
    }
  }
}

function isProxyRoute(cleanUrl) {
  return PROXY_PREFIXES.some((prefix) =>
    prefix.endsWith("/") ? cleanUrl.startsWith(prefix) : cleanUrl === prefix
  );
}

async function handleHealthz(res, requestId) {
  try {
    const upstream = await fetch(`${API_URL}/healthz`, {
      method: "GET",
      headers: { "X-Request-Id": requestId },
      signal: AbortSignal.timeout(3000),
    });
    const payload = await upstream.json().catch(() => ({}));
    if (upstream.ok) {
      return sendJson(
        res,
        200,
        {
          status: "ok",
          service: "airlock-web-proxy",
          backend_status: payload.status || "ok",
          backend_version: payload.version || null,
        },
        requestId
      );
    }
    return sendJson(
      res,
      503,
      { status: "degraded", service: "airlock-web-proxy", backend_reachable: false, requestId },
      requestId
    );
  } catch {
    return sendJson(
      res,
      503,
      { status: "degraded", service: "airlock-web-proxy", backend_reachable: false, requestId },
      requestId
    );
  }
}

async function proxyToBackend(req, res, requestId) {
  const method = req.method || "GET";
  if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    throw new HttpError(405, "METHOD_NOT_ALLOWED", "Unsupported HTTP method.");
  }

  let bodyStr;
  if (MUTATING_METHODS.has(method)) {
    bodyStr = await readJsonBodyBytes(req);
  }

  const forwardHeaders = {
    "X-Request-Id": requestId,
  };
  if (bodyStr !== undefined) {
    forwardHeaders["Content-Type"] = "application/json";
  }
  if (req.headers.authorization) {
    forwardHeaders.Authorization = String(req.headers.authorization);
  }
  if (req.headers["x-airlock-admin"]) {
    forwardHeaders["X-Airlock-Admin"] = String(req.headers["x-airlock-admin"]);
  }
  if (req.headers["x-agent-id"]) {
    forwardHeaders["X-Agent-Id"] = String(req.headers["x-agent-id"]);
  }
  if (req.headers.accept) {
    forwardHeaders.Accept = String(req.headers.accept);
  }

  const targetUrl = `${API_URL}${req.url}`;
  let upstream;
  try {
    upstream = await fetch(targetUrl, {
      method,
      headers: forwardHeaders,
      body: bodyStr,
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return sendJson(
      res,
      502,
      {
        error: "UPSTREAM_UNAVAILABLE",
        detail: "Airlock backend service is unreachable.",
        requestId,
      },
      requestId
    );
  }

  const contentType = upstream.headers.get("content-type") || "application/json; charset=utf-8";
  const allowHeader = upstream.headers.get("allow");
  const headers = buildSecurityHeaders(requestId, {
    "Content-Type": contentType,
    ...(allowHeader ? { Allow: allowHeader } : {}),
  });

  res.writeHead(upstream.status, headers);
  if (method === "HEAD" || !upstream.body) {
    res.end();
    return;
  }
  Readable.fromWeb(upstream.body).pipe(res);
}

export function createWebServer() {
  return http.createServer(async (req, res) => {
    const requestId = `req_${crypto.randomBytes(6).toString("hex")}`;
    const cleanUrl = (req.url || "/").split("?")[0];

    try {
      verifySameOrigin(req);

      if (cleanUrl === "/healthz") {
        if (req.method !== "GET" && req.method !== "HEAD") {
          return sendJson(
            res,
            405,
            { error: "METHOD_NOT_ALLOWED", detail: "Allowed: GET, HEAD", requestId },
            requestId,
            { Allow: "GET, HEAD" }
          );
        }
        return await handleHealthz(res, requestId);
      }

      if (cleanUrl === "/local/victim/status") {
        if (req.method !== "GET") {
          return sendJson(
            res,
            405,
            { error: "METHOD_NOT_ALLOWED", detail: "Allowed: GET", requestId },
            requestId,
            { Allow: "GET" }
          );
        }
        return sendJson(
          res,
          200,
          {
            protection_enabled: victimProtectionEnabled,
            scope: "local_victim_stack_only",
            last_run: lastVictimRun,
          },
          requestId
        );
      }

      if (cleanUrl === "/local/victim/protection") {
        if (req.method !== "POST") {
          return sendJson(
            res,
            405,
            { error: "METHOD_NOT_ALLOWED", detail: "Allowed: POST", requestId },
            requestId,
            { Allow: "POST" }
          );
        }
        const raw = await readJsonBodyBytes(req);
        const parsed = JSON.parse(raw);
        if (typeof parsed.enabled !== "boolean") {
          throw new HttpError(400, "INVALID_PARAM", "Field 'enabled' must be a boolean.");
        }
        victimProtectionEnabled = parsed.enabled;
        return sendJson(
          res,
          200,
          {
            protection_enabled: victimProtectionEnabled,
            scope: "local_victim_stack_only",
            last_run: lastVictimRun,
          },
          requestId
        );
      }

      if (cleanUrl === "/local/victim/run") {
        if (req.method !== "POST") {
          return sendJson(
            res,
            405,
            { error: "METHOD_NOT_ALLOWED", detail: "Allowed: POST", requestId },
            requestId,
            { Allow: "POST" }
          );
        }
        await readJsonBodyBytes(req);
        const report = await runLocalVictimDemo(victimProtectionEnabled);
        lastVictimRun = {
          ran_at: new Date().toISOString(),
          protection_enabled: victimProtectionEnabled,
          report,
        };
        return sendJson(
          res,
          200,
          {
            protection_enabled: victimProtectionEnabled,
            scope: "local_victim_stack_only",
            last_run: lastVictimRun,
          },
          requestId
        );
      }

      if (isProxyRoute(cleanUrl)) {
        return await proxyToBackend(req, res, requestId);
      }

      if (req.method !== "GET" && req.method !== "HEAD") {
        return sendJson(
          res,
          405,
          { error: "METHOD_NOT_ALLOWED", detail: "Only GET/HEAD supported for static assets.", requestId },
          requestId,
          { Allow: "GET, HEAD" }
        );
      }

      const resolved = resolveSafeStaticPath(req.url || "/");
      if (!resolved) {
        return sendJson(res, 404, { error: "NOT_FOUND", requestId }, requestId);
      }

      res.writeHead(
        200,
        buildSecurityHeaders(requestId, {
          "Content-Type": MIME_TYPES[resolved.ext] || "application/octet-stream",
        })
      );
      if (req.method === "HEAD") {
        res.end();
        return;
      }
      fs.createReadStream(resolved.path).pipe(res);
    } catch (err) {
      if (err instanceof HttpError) {
        const extra = err.status === 413 ? { Connection: "close" } : {};
        sendJson(
          res,
          err.status,
          {
            valid: false,
            error: err.code,
            detail: err.message,
            requestId,
          },
          requestId,
          extra
        );
        if (err.status === 413) {
          res.once("finish", () => req.destroy());
        }
        return;
      }
      console.error(`[${requestId}] Unhandled proxy error:`, err);
      return sendJson(
        res,
        500,
        { error: "INTERNAL_ERROR", detail: "An internal error occurred.", requestId },
        requestId
      );
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createWebServer();
  const apiParsed = new URL(API_URL);

  server.on("upgrade", (req, clientSocket, head) => {
    const cleanUrl = (req.url || "/").split("?")[0];
    if (cleanUrl !== "/ws/telemetry") {
      clientSocket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    if (req.headers.origin) {
      try {
        const originUrl = new URL(req.headers.origin);
        const reqHost = req.headers.host || `${HOST}:${PORT}`;
        if (originUrl.host !== reqHost) {
          clientSocket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
          clientSocket.destroy();
          return;
        }
      } catch {
        clientSocket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        clientSocket.destroy();
        return;
      }
    }

    const upstreamPort = Number(apiParsed.port || (apiParsed.protocol === "https:" ? 443 : 80));
    const wsKey = String(req.headers["sec-websocket-key"] || "");
    const wsVer = String(req.headers["sec-websocket-version"] || "13");
    if (!/^[A-Za-z0-9+/=]{16,64}$/.test(wsKey) || !/^\d{1,3}$/.test(wsVer)) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    const upstreamSocket = net.connect(upstreamPort, apiParsed.hostname, () => {
      const handshake =
        `GET /ws/telemetry HTTP/1.1\r\n` +
        `Host: ${apiParsed.host}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: ${wsVer}\r\n` +
        `\r\n`;
      upstreamSocket.write(handshake);
      if (head && head.length) upstreamSocket.write(head);
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });

    const closeBoth = () => {
      upstreamSocket.destroy();
      clientSocket.destroy();
    };
    upstreamSocket.on("error", closeBoth);
    clientSocket.on("error", closeBoth);
  });

  server.listen(PORT, HOST, () => {
    console.log(
      `Airlock Web Console listening at http://${HOST}:${PORT} (proxying API & WS to ${API_URL})`
    );
  });
}
