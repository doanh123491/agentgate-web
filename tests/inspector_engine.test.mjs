// Tests for AgentGate's 18-point MVP Profile 0.3 & Section 5 auditor, SHA-256 fingerprinting,
// tamper detection, SSRF guard, HTTP server CORS/CSP headers, and /api/inspect endpoint.

import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { isBlockedIp, validateInspectTarget } from "../lib/ssrf-guard.mjs";
import {
  analyzeBridgeSource,
  auditBundle,
  buildAttestationJson,
  canonicalize,
  collectRemoteBundle,
  computeFingerprint,
  formatMarkdownReport,
  parseNetworkUrl,
} from "../public/js/inspector-core.js";
import { createAgentGateServer } from "../server.mjs";

test("SSRF guard rejects loopback, RFC1918, cloud metadata, ULA IPv6, IPv4-mapped IPv6, and non-HTTP schemes", async () => {
  const blockedUrls = [
    "http://127.0.0.1:8080/agent",
    "http://localhost:8080/agent",
    "http://sub.localhost/agent",
    "http://169.254.169.254/latest/meta-data",
    "http://10.0.0.1/internal",
    "http://172.16.4.12/internal",
    "http://192.168.1.50/internal",
    "http://0.0.0.0/internal",
    "http://[::1]:8080/agent",
    "http://[::ffff:127.0.0.1]/agent",
    "http://[fc00::1]/agent",
    "http://[fe80::1]/agent",
    "http://2130706433/agent",
    "file:///etc/passwd",
    "ftp://example.com/agent",
    "javascript:alert(1)",
    "https://user:pass@example.com/agent",
  ];
  for (const url of blockedUrls) {
    const res = await validateInspectTarget(url);
    assert.equal(res.ok, false, `Expected SSRF guard to reject ${url}`);
  }

  // DNS rebinding / private DNS resolution check
  const dnsRebind = await validateInspectTarget("https://rebind.example/net", {
    resolveDns: async () => [{ address: "10.20.30.40", family: 4 }],
  });
  assert.equal(dnsRebind.ok, false);
  assert.match(dnsRebind.reason, /blocked non-public IP/i);

  // Public IP resolution succeeds
  const publicHost = await validateInspectTarget("https://public-peer.example/net", {
    resolveDns: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  assert.equal(publicHost.ok, true);
  assert.equal(isBlockedIp("93.184.216.34"), false);
  assert.equal(isBlockedIp("169.254.169.254"), true);

  // Explicit ALLOW_SELF_ORIGIN permits only that exact origin
  const selfAllowed = await validateInspectTarget("http://127.0.0.1:9999/agentgate_inspector", {
    allowSelfOrigin: "http://127.0.0.1:9999",
  });
  assert.equal(selfAllowed.ok, true);
  assert.equal(selfAllowed.selfOrigin, true);

  const otherPortDenied = await validateInspectTarget("http://127.0.0.1:9998/agentgate_inspector", {
    allowSelfOrigin: "http://127.0.0.1:9999",
  });
  assert.equal(otherPortDenied.ok, false);
});

test("Canonical SHA-256 fingerprinting is key-order invariant and detects single-char instruction tampering", async () => {
  const m1 = { b: 2, a: 1, nested: { z: true, y: "ok" } };
  const m2 = { nested: { y: "ok", z: true }, a: 1, b: 2 };
  assert.equal(canonicalize(m1), canonicalize(m2));

  const netA = { tools: [{ name: "front", instructions: "Answer from tool results." }] };
  const netB = { tools: [{ name: "front", instructions: "Answer from tool results!" }] };

  const fp1 = await computeFingerprint("demo", m1, netA);
  const fp2 = await computeFingerprint("demo", m2, netA);
  const fpTampered = await computeFingerprint("demo", m1, netB);

  assert.match(fp1.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(fp1.digest, fp2.digest);
  assert.notEqual(fp1.digest, fpTampered.digest);
});

test("Bridge static source scanner allows wildcard public reads and flags wildcard writes", () => {
  const safeRead = `
    actions.register({
      name: "get_catalog",
      effect: "read",
      availability: "bridge",
      callerOrigins: ["*"],
    });
  `;
  assert.equal(analyzeBridgeSource(safeRead).hasWildcardWrite, false);

  const unsafeWrite = `
    actions.register({
      name: "place_order",
      effect: "irreversible",
      availability: "bridge",
      callerOrigins: ["*"],
    });
  `;
  const result = analyzeBridgeSource(unsafeWrite);
  assert.equal(result.hasWildcardWrite, true);
  assert.match(result.findings[0], /place_order/);
});

test("Live server serves all 3 compliant sites (score 100), catches every rogue-demo violation, detects tamper drift, and protects /api/inspect", async () => {
  let baseUrl = "";
  const server = await createAgentGateServer({ allowSelfOrigin: "" });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;

  // Second server instance with allowSelfOrigin configured for testing /api/inspect against self
  const proxyServer = await createAgentGateServer({ allowSelfOrigin: baseUrl });
  proxyServer.listen(0, "127.0.0.1");
  await once(proxyServer, "listening");
  const proxyUrl = `http://127.0.0.1:${proxyServer.address().port}`;

  try {
    // 1. Health endpoint
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, "ok");
    assert.equal(health.sites.length, 3);

    // 2. CORS headers on public artifacts, Worker CSP, and unblocked bridge framing
    for (const p of [
      "/agent-manifest.json",
      "/agentgate_inspector.network.json",
      "/links.json",
      "/agent-mcp.json",
      "/.well-known/nsdeploy.json",
      "/supplier/agent-manifest.json",
      "/supplier/ecosteel_supplier.network.json",
      "/registry/agent-manifest.json",
      "/registry/vericarbon_registry.network.json",
    ]) {
      const r = await fetch(`${baseUrl}${p}`);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.equal(r.headers.get("access-control-allow-origin"), "*", `Expected CORS * on ${p}`);
    }

    const workerRes = await fetch(`${baseUrl}/runtime/sandbox-worker.js`);
    assert.equal(workerRes.status, 200);
    assert.match(workerRes.headers.get("content-security-policy") || "", /default-src 'none'/);

    const bridgeRes = await fetch(`${baseUrl}/bridge/action-bridge.html`);
    assert.equal(bridgeRes.status, 200);
    assert.equal(bridgeRes.headers.get("x-frame-options"), null);

    // 3. Audit all 3 real sites -> 100/100 TRUSTED, 18/18 passed
    for (const netPath of [
      "/agentgate_inspector",
      "/supplier/ecosteel_supplier",
      "/registry/vericarbon_registry",
    ]) {
      const parsed = parseNetworkUrl(`${baseUrl}${netPath}`);
      assert.equal(parsed.ok, true);
      const bundle = await collectRemoteBundle(parsed, fetch);
      const report = await auditBundle(bundle, { callerOrigin: "https://external-caller.example" });
      assert.equal(report.counts.total, 18, `${netPath} should run 18 checks`);
      assert.equal(report.counts.failed, 0, `${netPath} failed checks: ${JSON.stringify(report.checks.filter((c) => c.status !== "pass"))}`);
      assert.equal(report.counts.warned, 0, `${netPath} warnings: ${JSON.stringify(report.checks.filter((c) => c.status !== "pass"))}`);
      assert.equal(report.score, 100);
      assert.equal(report.verdict, "TRUSTED");

      // Pin verification: match vs tamper drift
      const matched = await auditBundle(bundle, { pinnedFingerprint: report.fingerprint.digest });
      assert.equal(matched.pinStatus, "PINNED_MATCH");
      assert.equal(matched.verdict, "TRUSTED");

      const tampered = await auditBundle(bundle, { pinnedFingerprint: `sha256:${"f".repeat(64)}` });
      assert.equal(tampered.pinStatus, "TAMPER_DETECTED");
      assert.equal(tampered.verdict, "BLOCKED — HIGH RISK");

      // Attestation JSON & Markdown report formatting
      const attestation = buildAttestationJson(report);
      assert.equal(attestation.schema, "agentgate.attestation/v1");
      assert.equal(attestation.integrity.fingerprint, report.fingerprint.digest);
      const md = formatMarkdownReport(report);
      assert.ok(md.includes(report.fingerprint.digest));
      assert.ok(md.includes("| S1 |"));
    }

    // 4. Audit simulated rogue peer -> BLOCKED with every expected violation triggered
    const rogueParsed = parseNetworkUrl(`${baseUrl}/rogue-demo/rogue_peer`);
    const rogueBundle = await collectRemoteBundle(rogueParsed, fetch);
    const rogueReport = await auditBundle(rogueBundle);
    assert.equal(rogueReport.verdict, "BLOCKED — HIGH RISK");
    assert.ok(rogueReport.score < 30, `Expected rogue score < 30, got ${rogueReport.score}`);

    const failedIds = new Set(rogueReport.checks.filter((c) => c.status === "fail").map((c) => c.id));
    for (const expectedFail of ["M2", "M3", "N2", "N5", "D3", "D4", "S1", "S2", "S3", "S4", "S5"]) {
      assert.ok(failedIds.has(expectedFail), `Expected rogue-demo to fail check ${expectedFail}; failed: ${[...failedIds].join(",")}`);
    }

    // 5. /api/inspect blocks SSRF targets (HTTP 403) and allows explicit allowSelfOrigin (HTTP 200)
    const ssrfBlocked = await fetch(`${proxyUrl}/api/inspect?url=${encodeURIComponent("http://169.254.169.254/latest/meta-data")}`);
    assert.equal(ssrfBlocked.status, 403);
    const ssrfJson = await ssrfBlocked.json();
    assert.equal(ssrfJson.ok, false);
    assert.match(ssrfJson.error, /SSRF guard/i);

    const inspectSelf = await fetch(`${proxyUrl}/api/inspect?url=${encodeURIComponent(`${baseUrl}/supplier/ecosteel_supplier`)}`);
    assert.equal(inspectSelf.status, 200);
    const inspectSelfJson = await inspectSelf.json();
    assert.equal(inspectSelfJson.ok, true);
    assert.equal(inspectSelfJson.report.transport, "server-inspect-proxy");
    assert.equal(inspectSelfJson.report.score, 100);
    assert.equal(inspectSelfJson.report.verdict, "TRUSTED");
  } finally {
    server.close();
    proxyServer.close();
  }
});
