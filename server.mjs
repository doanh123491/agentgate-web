// AgentGate Production Server (Zero external dependencies, Render-ready).
// Serves three interconnected MVP Profile 0.3 Open Agentic Web sites under public/:
//   1. /           -> AgentGate Trust & Conformance Inspector (agentgate_inspector)
//   2. /supplier/  -> EcoSteel Verified Supplier Hub (ecosteel_supplier)
//   3. /registry/  -> VeriCarbon Independent Certificate Registry (vericarbon_registry)
//   + /rogue-demo/ -> Inert deliberately non-compliant test fixture for live security demos
// Plus GET /health and SSRF-protected read-only GET /api/inspect?url=<network_url>.

import { readFile, realpath, stat } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateInspectTarget } from "./lib/ssrf-guard.mjs";
import { auditBundle, collectRemoteBundle, parseNetworkUrl } from "./public/js/inspector-core.js";

const WORKER_CSP = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";
const MAX_INSPECT_BYTES = 512 * 1024;
const INSPECT_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 3;

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".hocon": "text/plain; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".woff2": "font/woff2",
};

/**
 * Determine whether a URL path is an Open Agentic Web public artifact that requires
 * Access-Control-Allow-Origin: * per MVP Profile 0.3 §3.3-3.4.
 *
 * :param urlPath: Normalized URL pathname starting with "/".
 * :return: True when CORS wildcard header should be emitted.
 */
export function isPublicAgentArtifact(urlPath) {
  const clean = String(urlPath || "");
  if (/\/agent-manifest\.json$/.test(clean)) return true;
  if (/\/[^/]+\.network\.json$/.test(clean)) return true;
  if (/\/links\.json$/.test(clean)) return true;
  if (/\/agent-mcp\.json$/.test(clean)) return true;
  if (/\/\.well-known\/[a-z0-9-]+\.json$/i.test(clean)) return true;
  if (/\/bridge\/bridge-actions\.js$/.test(clean)) return true;
  return false;
}

/**
 * Determine whether a URL path points to a runtime sandbox worker requiring strict CSP.
 *
 * :param urlPath: Normalized URL pathname.
 * :return: True if path ends in /runtime/sandbox-worker.js.
 */
export function isSandboxWorkerPath(urlPath) {
  return /\/runtime\/sandbox-worker\.js$/.test(String(urlPath || ""));
}

/**
 * Create an SSRF-safe read-only fetch wrapper for /api/inspect.
 *
 * :param options: { allowSelfOrigin, callerOrigin, fetchImpl, resolveDns }.
 * :return: Fetch-compatible async function.
 */
export function createSafeInspectFetch(options = {}) {
  const baseFetch = options.fetchImpl || globalThis.fetch;
  const allowSelfOrigin = options.allowSelfOrigin || "";
  const callerOrigin = options.callerOrigin || allowSelfOrigin || "https://agentgate-web-n9mk.onrender.com";
  const resolveDns = options.resolveDns;

  return async function safeFetch(rawUrl) {
    let currentUrl = String(rawUrl);
    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      const check = await validateInspectTarget(currentUrl, { allowSelfOrigin, resolveDns });
      if (!check.ok) {
        throw new Error(`SSRF blocked: ${check.reason}`);
      }
      const res = await baseFetch(check.url.href, {
        method: "GET",
        redirect: "manual",
        headers: {
          "Accept": "application/json, text/html, text/javascript, text/plain;q=0.8",
          "Origin": callerOrigin,
          "User-Agent": "AgentGate-Inspector/1.0 (MVP-0.3 Read-Only Auditor)",
        },
        signal: AbortSignal.timeout(INSPECT_TIMEOUT_MS),
      });

      const location = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && location) {
        if (hop === MAX_REDIRECTS) {
          throw new Error("Too many redirects while inspecting target.");
        }
        currentUrl = new URL(location, check.url.href).href;
        continue;
      }

      // Enforce body byte cap so malicious endpoints cannot exhaust memory.
      const reader = res.body?.getReader ? res.body.getReader() : null;
      let text = "";
      if (reader) {
        const chunks = [];
        let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_INSPECT_BYTES) {
            try { await reader.cancel(); } catch { /* ignore */ }
            throw new Error(`Artifact exceeded ${MAX_INSPECT_BYTES} byte limit.`);
          }
          chunks.push(value);
        }
        text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
      } else {
        text = await res.text();
        if (Buffer.byteLength(text, "utf8") > MAX_INSPECT_BYTES) {
          throw new Error(`Artifact exceeded ${MAX_INSPECT_BYTES} byte limit.`);
        }
      }

      return {
        status: res.status,
        ok: res.ok,
        headers: res.headers,
        async text() {
          return text;
        },
      };
    }
    throw new Error("Redirect loop detected.");
  };
}

/**
 * Create the AgentGate HTTP server instance.
 *
 * :param config: { rootDir, allowSelfOrigin, fetchImpl, resolveDns }.
 * :return: Promise<http.Server>.
 */
export async function createAgentGateServer(config = {}) {
  const defaultRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "public");
  const rootDir = await realpath(config.rootDir || defaultRoot);
  const allowSelfOrigin = config.allowSelfOrigin ?? process.env.ALLOW_SELF_ORIGIN ?? "";

  function isInsideRoot(targetPath) {
    return targetPath === rootDir || targetPath.startsWith(`${rootDir}${path.sep}`);
  }

  async function resolveSafeFile(decodedPath) {
    if (decodedPath.includes("\0")) return null;
    const candidate = path.resolve(rootDir, `.${path.sep}${decodedPath}`);
    if (!isInsideRoot(candidate)) return null;
    try {
      const real = await realpath(candidate);
      return isInsideRoot(real) ? real : null;
    } catch {
      return candidate;
    }
  }

  function sendJson(req, res, status, payload, extraHeaders = {}) {
    const body = `${JSON.stringify(payload, null, 2)}\n`;
    const headers = {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Length": Buffer.byteLength(body),
      ...extraHeaders,
    };
    res.writeHead(status, headers);
    res.end(req.method === "HEAD" ? "" : body);
  }

  function sendText(req, res, status, text, extraHeaders = {}) {
    const headers = {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Length": Buffer.byteLength(text),
      ...extraHeaders,
    };
    res.writeHead(status, headers);
    res.end(req.method === "HEAD" ? "" : text);
  }

  async function handleInspect(req, res, reqUrl) {
    const rawTarget = reqUrl.searchParams.get("url") || "";
    const parsedTarget = parseNetworkUrl(rawTarget);
    if (!parsedTarget.ok) {
      sendJson(req, res, 400, { ok: false, error: parsedTarget.reason });
      return;
    }
    const ssrfCheck = await validateInspectTarget(parsedTarget.targetUrl, {
      allowSelfOrigin,
      resolveDns: config.resolveDns,
    });
    if (!ssrfCheck.ok) {
      sendJson(req, res, 403, { ok: false, error: `Target rejected by SSRF guard: ${ssrfCheck.reason}` });
      return;
    }

    const callerOrigin = req.headers.origin || allowSelfOrigin || "https://agentgate-web-n9mk.onrender.com";
    const safeFetch = createSafeInspectFetch({
      allowSelfOrigin,
      callerOrigin,
      fetchImpl: config.fetchImpl,
      resolveDns: config.resolveDns,
    });

    try {
      const bundle = await collectRemoteBundle(parsedTarget, safeFetch);
      bundle.transport = "server-inspect-proxy";
      const report = await auditBundle(bundle, { callerOrigin });
      sendJson(req, res, 200, { ok: true, report });
    } catch (err) {
      sendJson(req, res, 502, { ok: false, error: err.message || "Inspection failed." });
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      let reqUrl;
      try {
        reqUrl = new URL(req.url || "/", "http://localhost");
      } catch {
        sendText(req, res, 400, "Bad request");
        return;
      }

      const urlPath = reqUrl.pathname;

      if (req.method !== "GET" && req.method !== "HEAD") {
        sendText(req, res, 405, "Method not allowed", { Allow: "GET, HEAD" });
        return;
      }

      if (urlPath === "/health") {
        sendJson(req, res, 200, {
          status: "ok",
          service: "agentgate-web",
          profile: "worldwide-agentic-web-mvp-0.3",
          sites: [
            { name: "agentgate_inspector", path: "/" },
            { name: "ecosteel_supplier", path: "/supplier/" },
            { name: "vericarbon_registry", path: "/registry/" },
          ],
        });
        return;
      }

      if (urlPath === "/api/inspect") {
        await handleInspect(req, res, reqUrl);
        return;
      }

      let decoded;
      try {
        decoded = decodeURIComponent(urlPath);
      } catch {
        sendText(req, res, 400, "Bad request");
        return;
      }

      const filePath = await resolveSafeFile(decoded);
      if (!filePath) {
        sendText(req, res, 403, "Forbidden");
        return;
      }

      let info;
      try {
        info = await stat(filePath);
      } catch {
        sendText(req, res, 404, "Not found");
        return;
      }

      let targetFile = filePath;
      let effectivePath = urlPath;
      if (info.isDirectory()) {
        if (!urlPath.endsWith("/")) {
          res.writeHead(301, {
            Location: `${urlPath}/`,
            "Cache-Control": "no-store",
            "Content-Length": 0,
          });
          res.end();
          return;
        }
        targetFile = path.join(filePath, "index.html");
        effectivePath = `${urlPath}index.html`;
      }

      let body;
      try {
        body = await readFile(targetFile);
      } catch {
        sendText(req, res, 404, "Not found");
        return;
      }

      const ext = path.extname(targetFile).toLowerCase();
      const headers = {
        "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Length": body.byteLength,
      };

      if (isPublicAgentArtifact(effectivePath)) {
        headers["Access-Control-Allow-Origin"] = "*";
      }
      if (isSandboxWorkerPath(effectivePath)) {
        headers["Content-Security-Policy"] = WORKER_CSP;
      }

      res.writeHead(200, headers);
      res.end(req.method === "HEAD" ? "" : body);
    } catch (error) {
      if (!res.headersSent) {
        sendText(res, res, 500, "Internal server error");
      }
    }
  });

  return server;
}

const isDirectRun = process.argv[1]
  && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.HOST || "0.0.0.0";
  const server = await createAgentGateServer();
  server.listen(port, host, () => {
    const addr = server.address();
    console.log(`AgentGate server listening on http://${host}:${addr.port}/`);
    console.log(`  - Inspector: http://127.0.0.1:${addr.port}/`);
    console.log(`  - Supplier:  http://127.0.0.1:${addr.port}/supplier/`);
    console.log(`  - Registry:  http://127.0.0.1:${addr.port}/registry/`);
    console.log(`  - Health:    http://127.0.0.1:${addr.port}/health`);
  });
}
