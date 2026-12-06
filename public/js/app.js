// Main dashboard controller for AgentGate Trust & Conformance Inspector.
// Exports App.page so the manual executive dashboard and site-actions.js share one source of truth.

import {
  auditBundle,
  buildAttestationJson,
  collectRemoteBundle,
  formatMarkdownReport,
  parseNetworkUrl,
} from "./inspector-core.js";
import { InspectorData } from "./inspector-data.js";

const STORAGE_KEY = "agentgate.trusted_peers.v1";
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

class InspectorPage {
  constructor() {
    this.pinnedPeers = new Map(); // normalized networkUrl -> { networkUrl, label, fingerprint, pinnedAt, notes }
    this.version = 0;
    this.currentReport = null;
    this.activeFilter = "all";
    this.customFetch = null;
    this.lastActionStatus = "";
    this.loadStoredPins();
    this.bindUi();
    this.renderPresets();
    this.renderPinnedRegistry();
    if (typeof window !== "undefined") {
      this.bootInitialAudit();
    }
  }

  /**
   * Override fetch implementation (used by offline Node tests).
   */
  setFetchImpl(fn) {
    this.customFetch = typeof fn === "function" ? fn : null;
  }

  baseHref() {
    if (typeof document !== "undefined" && document.URL) {
      return document.URL;
    }
    return "https://agentgate-web-n9mk.onrender.com/";
  }

  loadStoredPins() {
    if (typeof window === "undefined" || !window.localStorage) return;
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item && item.networkUrl && SHA256_RE.test(String(item.fingerprint || ""))) {
            this.pinnedPeers.set(item.networkUrl, {
              networkUrl: item.networkUrl,
              label: String(item.label || item.networkUrl),
              fingerprint: item.fingerprint,
              pinnedAt: item.pinnedAt || new Date().toISOString(),
              notes: String(item.notes || ""),
            });
          }
        }
      }
    } catch {
      // Ignore corrupted localStorage cleanly.
    }
  }

  saveStoredPins() {
    if (typeof window === "undefined" || !window.localStorage) return;
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify([...this.pinnedPeers.values()]));
    } catch {
      // Ignore storage quota errors.
    }
  }

  bindUi() {
    const form = document.getElementById("audit-form");
    const urlInput = document.getElementById("audit-url-input");
    if (form) {
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const target = urlInput ? urlInput.value : "";
        const res = await this.auditTarget(target);
        if (!res.ok && urlInput) {
          urlInput.setCustomValidity(res.reason);
          urlInput.reportValidity();
          urlInput.focus();
        } else if (urlInput) {
          urlInput.setCustomValidity("");
        }
      });
    }
    if (urlInput) {
      urlInput.addEventListener("input", () => {
        urlInput.setCustomValidity("");
      });
    }

    const pinBtn = document.getElementById("btn-pin-current");
    if (pinBtn) {
      pinBtn.addEventListener("click", () => {
        if (!this.currentReport) return;
        const r = this.currentReport;
        const res = this.pinTrustedPeer({
          networkUrl: r.target.url,
          label: r.target.brand,
          fingerprint: r.fingerprint.digest,
          notes: `Pinned after score ${r.score}/100 (${r.verdict})`,
          expectedVersion: this.version,
        });
        this.setStatusBanner(res.ok ? `Pinned ${r.target.brand} (${r.fingerprint.shortDigest}).` : res.reason, !res.ok);
      });
    }

    const tamperBtn = document.getElementById("btn-simulate-tamper");
    if (tamperBtn) {
      tamperBtn.addEventListener("click", () => {
        this.simulateTamperAlert();
      });
    }

    const dlBtn = document.getElementById("btn-export-json");
    if (dlBtn) {
      dlBtn.addEventListener("click", () => {
        this.downloadAttestationJson();
      });
    }

    const copyBtn = document.getElementById("btn-copy-md");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        await this.copyMarkdownReport();
      });
    }

    for (const filterId of ["filter-all", "filter-fail", "filter-warn", "filter-pass"]) {
      const btn = document.getElementById(filterId);
      if (btn) {
        btn.addEventListener("click", () => {
          this.activeFilter = filterId.replace("filter-", "");
          this.renderFilterButtons();
          if (this.currentReport) {
            this.renderChecksTable(this.currentReport);
          }
        });
      }
    }
  }

  bootInitialAudit() {
    let initial = "./agentgate_inspector";
    try {
      const params = new URLSearchParams(window.location.search);
      const q = params.get("audit");
      if (q) initial = q;
    } catch {
      // Fallback to self preset.
    }
    const input = document.getElementById("audit-url-input");
    if (input) input.value = initial;
    void this.auditTarget(initial);
  }

  setStatusBanner(message, isError = false) {
    this.lastActionStatus = message;
    const el = document.getElementById("audit-feedback");
    if (!el) return;
    if (!message) {
      el.textContent = "";
      el.hidden = true;
      return;
    }
    el.textContent = message;
    el.className = isError ? "feedback-banner feedback-error" : "feedback-banner feedback-ok";
    el.hidden = false;
  }

  /**
   * Resolve a preset key ("self", "supplier", "registry", "rogue") or URL into a parsed target.
   */
  resolveTargetInput(presetOrUrl) {
    const raw = String(presetOrUrl || "").trim();
    const preset = InspectorData.findPreset(raw);
    const candidate = preset ? preset.relativeUrl : raw;
    return parseNetworkUrl(candidate, this.baseHref());
  }

  /**
   * Read-only state snapshot returned by website_get_inspector_state.
   */
  getState() {
    const pinnedList = [...this.pinnedPeers.values()].map((p) => ({ ...p }));
    const reportSummary = this.currentReport
      ? {
          auditedAt: this.currentReport.auditedAt,
          transport: this.currentReport.transport,
          networkUrl: this.currentReport.target.url,
          networkName: this.currentReport.target.networkName,
          brand: this.currentReport.target.brand,
          frontMan: this.currentReport.target.frontMan,
          peerPolicyMode: this.currentReport.target.peerPolicyMode,
          score: this.currentReport.score,
          verdict: this.currentReport.verdict,
          counts: { ...this.currentReport.counts },
          fingerprint: this.currentReport.fingerprint.digest,
          shortFingerprint: this.currentReport.fingerprint.shortDigest,
          pinStatus: this.currentReport.pinStatus,
          failedChecks: this.currentReport.checks
            .filter((c) => c.status === "fail")
            .map((c) => ({ id: c.id, title: c.title, detail: c.detail })),
          warnedChecks: this.currentReport.checks
            .filter((c) => c.status === "warn")
            .map((c) => ({ id: c.id, title: c.title, detail: c.detail })),
        }
      : null;
    return {
      ...InspectorData.publicOverview(),
      version: this.version,
      pinnedPeers: pinnedList,
      currentAudit: reportSummary,
    };
  }

  /**
   * Run a live MVP Profile 0.3 & Section 5 security audit against a preset ID or network URL.
   * Tries direct browser fetch first; automatically falls back to read-only /api/inspect when CORS blocks.
   */
  async auditTarget(presetOrUrl) {
    const parsed = this.resolveTargetInput(presetOrUrl);
    if (!parsed.ok) {
      this.setStatusBanner(parsed.reason, true);
      return { ok: false, field: "target", reason: parsed.reason };
    }

    const input = document.getElementById("audit-url-input");
    if (input) {
      input.value = parsed.targetUrl;
      input.setCustomValidity("");
    }
    this.setStatusBanner(`Auditing ${parsed.targetUrl}…`, false);

    const fetchImpl = this.customFetch || globalThis.fetch.bind(globalThis);
    const callerOrigin = new URL(this.baseHref()).origin;
    const pinned = this.pinnedPeers.get(parsed.targetUrl) || null;

    let report = null;
    try {
      const bundle = await collectRemoteBundle(parsed, fetchImpl);
      const manifestFailedFetch = bundle.manifestRes.status === 0;
      const isCrossOrigin = parsed.origin !== callerOrigin;

      if (manifestFailedFetch && isCrossOrigin && !this.customFetch) {
        // Direct browser fetch blocked by CORS or network — fall back to SSRF-guarded server proxy.
        const proxyUrl = new URL(`/api/inspect?url=${encodeURIComponent(parsed.targetUrl)}`, this.baseHref()).href;
        const proxyRes = await fetchImpl(proxyUrl, { method: "GET", cache: "no-store" });
        const proxyPayload = await proxyRes.json();
        if (!proxyRes.ok || !proxyPayload.ok) {
          const reason = proxyPayload.error || `Read-only inspect proxy failed (HTTP ${proxyRes.status}).`;
          this.setStatusBanner(reason, true);
          return { ok: false, field: "target", reason };
        }
        report = proxyPayload.report;
        if (pinned) {
          report.pinnedFingerprint = pinned.fingerprint;
          report.pinStatus = pinned.fingerprint === report.fingerprint.digest ? "PINNED_MATCH" : "TAMPER_DETECTED";
          if (report.pinStatus === "TAMPER_DETECTED") {
            report.verdict = "BLOCKED — HIGH RISK";
          }
        }
      } else {
        bundle.transport = "browser-direct";
        report = await auditBundle(bundle, {
          callerOrigin,
          pinnedFingerprint: pinned ? pinned.fingerprint : null,
        });
      }
    } catch (error) {
      const reason = `Audit error for ${parsed.targetUrl}: ${error.message}`;
      this.setStatusBanner(reason, true);
      return { ok: false, field: "target", reason };
    }

    this.currentReport = report;
    this.renderReport(report);
    this.setStatusBanner(
      `Audit complete for ${report.target.brand}: ${report.score}/100 (${report.verdict}) via ${report.transport}.`,
      report.verdict === "BLOCKED — HIGH RISK"
    );

    return {
      ok: true,
      networkUrl: report.target.url,
      brand: report.target.brand,
      score: report.score,
      verdict: report.verdict,
      counts: report.counts,
      fingerprint: report.fingerprint.digest,
      pinStatus: report.pinStatus,
      failedChecks: report.checks.filter((c) => c.status === "fail").map((c) => ({ id: c.id, title: c.title, detail: c.detail })),
    };
  }

  /**
   * Read-only precheck for pinTrustedPeer (called by both site.js reviewDetails and pinTrustedPeer).
   */
  checkPinPeer(args) {
    if (args?.expectedVersion !== this.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `Trust registry changed (expected version ${args?.expectedVersion}, current version ${this.version}). Read the inspector state again first.`,
      };
    }
    const parsed = this.resolveTargetInput(args?.networkUrl);
    if (!parsed.ok) {
      return { ok: false, field: "networkUrl", reason: parsed.reason };
    }
    const label = String(args?.label || parsed.networkName).trim();
    if (label.length < 2 || label.length > 80) {
      return { ok: false, field: "label", reason: "Peer label must be between 2 and 80 characters." };
    }
    const fingerprint = String(args?.fingerprint || "").trim().toLowerCase();
    if (!SHA256_RE.test(fingerprint)) {
      return { ok: false, field: "fingerprint", reason: "Fingerprint must be a full SHA-256 digest (sha256:<64 hex characters>)." };
    }
    const existing = this.pinnedPeers.get(parsed.targetUrl);
    if (existing && existing.fingerprint === fingerprint) {
      return { ok: false, field: "networkUrl", reason: `${parsed.targetUrl} is already pinned with that exact SHA-256 fingerprint.` };
    }
    const notes = String(args?.notes || "").trim().slice(0, 200);
    return {
      ok: true,
      normalized: {
        networkUrl: parsed.targetUrl,
        label,
        fingerprint,
        notes,
        isUpdate: Boolean(existing),
      },
    };
  }

  /**
   * Irreversible trust-pinning operation. Never moves focus.
   */
  pinTrustedPeer(args) {
    const check = this.checkPinPeer(args);
    if (!check.ok) return check;
    const entry = {
      networkUrl: check.normalized.networkUrl,
      label: check.normalized.label,
      fingerprint: check.normalized.fingerprint,
      pinnedAt: new Date().toISOString(),
      notes: check.normalized.notes,
    };
    this.pinnedPeers.set(entry.networkUrl, entry);
    this.version += 1;
    this.saveStoredPins();
    if (this.currentReport && this.currentReport.target.url === entry.networkUrl) {
      this.currentReport.pinnedFingerprint = entry.fingerprint;
      this.currentReport.pinStatus = this.currentReport.fingerprint.digest === entry.fingerprint
        ? "PINNED_MATCH"
        : "TAMPER_DETECTED";
      this.renderReport(this.currentReport);
    }
    this.renderPinnedRegistry();
    return {
      ok: true,
      version: this.version,
      pinned: { ...entry },
      totalPinned: this.pinnedPeers.size,
    };
  }

  /**
   * Read-only precheck for revokeTrustedPeer.
   */
  checkRevokePeer(args) {
    if (args?.expectedVersion !== this.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `Trust registry changed (expected version ${args?.expectedVersion}, current version ${this.version}). Read the inspector state again first.`,
      };
    }
    const parsed = this.resolveTargetInput(args?.networkUrl);
    if (!parsed.ok) {
      return { ok: false, field: "networkUrl", reason: parsed.reason };
    }
    const existing = this.pinnedPeers.get(parsed.targetUrl);
    if (!existing) {
      return { ok: false, field: "networkUrl", reason: `No pinned peer entry found for ${parsed.targetUrl}.` };
    }
    const reason = String(args?.reason || "").trim();
    if (reason.length < 3 || reason.length > 160) {
      return { ok: false, field: "reason", reason: "Provide a revocation reason between 3 and 160 characters." };
    }
    return {
      ok: true,
      existing: { ...existing },
      reason,
    };
  }

  /**
   * Irreversible trust-revocation operation. Never moves focus.
   */
  revokeTrustedPeer(args) {
    const check = this.checkRevokePeer(args);
    if (!check.ok) return check;
    this.pinnedPeers.delete(check.existing.networkUrl);
    this.version += 1;
    this.saveStoredPins();
    if (this.currentReport && this.currentReport.target.url === check.existing.networkUrl) {
      this.currentReport.pinnedFingerprint = null;
      this.currentReport.pinStatus = "UNPINNED";
      this.renderReport(this.currentReport);
    }
    this.renderPinnedRegistry();
    return {
      ok: true,
      version: this.version,
      revoked: check.existing,
      revocationReason: check.reason,
      totalPinned: this.pinnedPeers.size,
    };
  }

  /**
   * Interactive demo helper: simulates a post-pin silent instruction rug-pull on the currently
   * audited peer so judges can witness SHA-256 tamper detection in one click.
   */
  simulateTamperAlert() {
    if (!this.currentReport) return;
    const simulatedOldHash = `sha256:${"0".repeat(64)}`;
    const report = {
      ...this.currentReport,
      pinnedFingerprint: simulatedOldHash,
      pinStatus: "TAMPER_DETECTED",
      verdict: "BLOCKED — HIGH RISK",
    };
    this.currentReport = report;
    this.renderReport(report);
    this.setStatusBanner(
      `TAMPER DETECTED: Live artifact digest ${report.fingerprint.shortDigest} drifted from pinned baseline sha256:000000000000…000000. Re-consent required!`,
      true
    );
  }

  downloadAttestationJson() {
    if (!this.currentReport || typeof window === "undefined") return;
    const attestation = buildAttestationJson(this.currentReport);
    const blob = new Blob([`${JSON.stringify(attestation, null, 2)}\n`], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `agentgate-attestation-${this.currentReport.target.networkName}.json`;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    this.setStatusBanner(`Downloaded Trust Attestation JSON for ${this.currentReport.target.networkName}.`, false);
  }

  async copyMarkdownReport() {
    if (!this.currentReport) return;
    const md = formatMarkdownReport(this.currentReport);
    if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(md);
        this.setStatusBanner("Copied Markdown Audit Report to clipboard.", false);
        return;
      } catch {
        // Fall through to status hint.
      }
    }
    this.setStatusBanner("Markdown report generated (clipboard unavailable in this context).", false);
  }

  renderPresets() {
    const container = document.getElementById("preset-grid");
    if (!container) return;
    container.replaceChildren();
    for (const preset of InspectorData.PRESETS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = preset.id === "rogue" ? "preset-btn preset-danger" : "preset-btn";
      const title = document.createElement("span");
      title.className = "preset-title";
      title.textContent = preset.label;
      const desc = document.createElement("span");
      desc.className = "preset-role";
      desc.textContent = preset.role;
      btn.append(title, desc);
      btn.addEventListener("click", () => {
        void this.auditTarget(preset.id);
      });
      container.append(btn);
    }
  }

  renderFilterButtons() {
    for (const key of ["all", "fail", "warn", "pass"]) {
      const el = document.getElementById(`filter-${key}`);
      if (el) {
        el.setAttribute("data-active", String(this.activeFilter === key));
      }
    }
  }

  renderReport(report) {
    const setText = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(text);
    };

    setText("score-value", report.score);
    setText("verdict-badge", report.verdict);
    const verdictEl = document.getElementById("verdict-badge");
    if (verdictEl) {
      verdictEl.className = report.verdict === "TRUSTED"
        ? "verdict-badge verdict-trusted"
        : (report.verdict === "REVIEW REQUIRED" ? "verdict-badge verdict-warn" : "verdict-badge verdict-blocked");
    }

    setText("meta-brand", report.target.brand);
    setText("meta-url", report.target.url);
    setText("meta-front", report.target.frontMan || "—");
    setText("meta-policy", report.target.peerPolicyMode);
    setText("meta-transport", report.transport);
    setText("meta-fingerprint", report.fingerprint.digest);
    setText("meta-counts", `${report.counts.passed} pass · ${report.counts.warned} warn · ${report.counts.failed} fail`);

    const pinBadge = document.getElementById("pin-status-badge");
    if (pinBadge) {
      if (report.pinStatus === "PINNED_MATCH") {
        pinBadge.textContent = "VERIFIED — MATCHES PINNED SHA-256";
        pinBadge.className = "badge badge-pass";
      } else if (report.pinStatus === "TAMPER_DETECTED") {
        pinBadge.textContent = "TAMPER DETECTED — FINGERPRINT DRIFT";
        pinBadge.className = "badge badge-fail";
      } else {
        pinBadge.textContent = "UNPINNED PEER";
        pinBadge.className = "badge badge-neutral";
      }
    }

    const tamperBanner = document.getElementById("tamper-alert-banner");
    if (tamperBanner) {
      if (report.pinStatus === "TAMPER_DETECTED") {
        tamperBanner.textContent = `ALERT: Live artifact SHA-256 (${report.fingerprint.shortDigest}) does not match pinned fingerprint (${String(report.pinnedFingerprint).slice(0, 19)}…). Reject silent instruction changes until re-approved.`;
        tamperBanner.hidden = false;
      } else {
        tamperBanner.textContent = "";
        tamperBanner.hidden = true;
      }
    }

    this.renderTopologySvg(report);
    this.renderChecksTable(report);
    this.renderFilterButtons();
  }

  renderChecksTable(report) {
    const tbody = document.getElementById("checks-table-body");
    if (!tbody) return;
    tbody.replaceChildren();
    const visible = report.checks.filter((c) => this.activeFilter === "all" || c.status === this.activeFilter);
    for (const check of visible) {
      const tr = document.createElement("tr");
      tr.setAttribute("data-status", check.status);

      const tdId = document.createElement("td");
      tdId.textContent = check.id;

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = check.status === "pass"
        ? "badge badge-pass"
        : (check.status === "warn" ? "badge badge-warn" : "badge badge-fail");
      badge.textContent = check.status.toUpperCase();
      tdStatus.append(badge);

      const tdCheck = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = check.title;
      const specMeta = document.createElement("div");
      specMeta.className = "check-meta";
      specMeta.textContent = `${check.category} · Spec ${check.spec} · ${check.severity}`;
      tdCheck.append(strong, specMeta);

      const tdDetail = document.createElement("td");
      tdDetail.textContent = check.detail;
      if (check.remediation) {
        const rem = document.createElement("div");
        rem.className = "check-remediation";
        rem.textContent = `Fix: ${check.remediation}`;
        tdDetail.append(rem);
      }

      tr.append(tdId, tdStatus, tdCheck, tdDetail);
      tbody.append(tr);
    }
  }

  renderTopologySvg(report) {
    const host = document.getElementById("topology-canvas");
    if (!host) return;
    host.replaceChildren();

    const makeSvg = (tag, attrs = {}) => {
      const el = typeof document.createElementNS === "function"
        ? document.createElementNS("http://www.w3.org/2000/svg", tag)
        : document.createElement(tag);
      for (const [k, v] of Object.entries(attrs)) {
        el.setAttribute(k, String(v));
      }
      return el;
    };

    const { nodes, edges } = report.topology;
    const cols = {
      front: nodes.filter((n) => n.kind === "front"),
      specialist: nodes.filter((n) => n.kind === "specialist"),
      action: nodes.filter((n) => n.kind === "action"),
      peer: nodes.filter((n) => n.kind === "peer" || n.kind === "mcp"),
    };

    const maxRows = Math.max(1, cols.front.length, cols.specialist.length, cols.action.length, cols.peer.length);
    const width = 920;
    const height = Math.max(250, 76 + maxRows * 68);
    const svg = makeSvg("svg", {
      viewBox: `0 0 ${width} ${height}`,
      class: "topology-svg",
      role: "img",
      "aria-label": `Agent topology graph for ${report.target.networkName}`,
    });

    const colX = { front: 30, specialist: 260, action: 490, peer: 710 };
    const colTitles = [
      { x: 30, text: "FRONT AGENT" },
      { x: 260, text: "SPECIALISTS" },
      { x: 490, text: "LOCAL ACTIONS" },
      { x: 710, text: "LINKED PEERS / MCP" },
    ];
    for (const hdr of colTitles) {
      const label = makeSvg("text", { x: hdr.x, y: 24, fill: "#94a3b8", "font-size": "11", "font-weight": "700", "letter-spacing": "0.08em" });
      label.textContent = hdr.text;
      svg.append(label);
    }

    const pos = new Map();
    for (const [colName, list] of Object.entries(cols)) {
      list.forEach((node, idx) => {
        const x = colX[colName];
        const y = 46 + idx * 66;
        pos.set(node.id, { x, y, w: 185, h: 48 });
      });
    }

    // Draw edges first
    for (const edge of edges) {
      const a = pos.get(edge.from);
      const b = pos.get(edge.to);
      if (!a || !b) continue;
      const x1 = a.x + a.w;
      const y1 = a.y + a.h / 2;
      const x2 = b.x;
      const y2 = b.y + b.h / 2;
      const midX = Math.round((x1 + x2) / 2);
      const targetNode = nodes.find((n) => n.id === edge.to);
      const stroke = targetNode?.trust === "danger"
        ? "#ef4444"
        : (edge.kind === "remote" ? "#06b6d4" : (edge.kind === "delegate" ? "#a855f7" : "#10b981"));
      const path = makeSvg("path", {
        d: `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`,
        fill: "none",
        stroke,
        "stroke-width": "2",
        "stroke-dasharray": edge.kind === "remote" ? "6 4" : "none",
        opacity: "0.85",
      });
      svg.append(path);
    }

    // Draw nodes
    for (const node of nodes) {
      const p = pos.get(node.id);
      if (!p) continue;
      const border = node.trust === "danger"
        ? "#ef4444"
        : (node.kind === "front" ? "#38bdf8" : (node.kind === "specialist" ? "#c084fc" : (node.kind === "peer" ? "#22d3ee" : "#10b981")));
      const fill = node.trust === "danger" ? "#2a1215" : "#131e33";

      const rect = makeSvg("rect", {
        x: p.x,
        y: p.y,
        width: p.w,
        height: p.h,
        rx: 10,
        fill,
        stroke: border,
        "stroke-width": "1.6",
      });
      const title = makeSvg("text", {
        x: p.x + 12,
        y: p.y + 21,
        fill: "#f8fafc",
        "font-size": "12",
        "font-weight": "700",
      });
      title.textContent = node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label;

      const sub = makeSvg("text", {
        x: p.x + 12,
        y: p.y + 37,
        fill: node.trust === "danger" ? "#fca5a5" : "#94a3b8",
        "font-size": "10",
      });
      const subText = node.trust === "danger" ? "POLICY VIOLATION" : node.subtitle;
      sub.textContent = subText.length > 26 ? `${subText.slice(0, 25)}…` : subText;

      svg.append(rect, title, sub);
    }

    host.append(svg);
  }

  renderPinnedRegistry() {
    const versionEl = document.getElementById("registry-version");
    if (versionEl) versionEl.textContent = `v${this.version}`;
    const list = document.getElementById("pinned-list");
    if (!list) return;
    list.replaceChildren();
    if (this.pinnedPeers.size === 0) {
      const li = document.createElement("li");
      li.className = "empty-note";
      li.textContent = "No peers pinned yet. Audit a trusted site and click Pin Fingerprint to guard against silent rug-pulls.";
      list.append(li);
      return;
    }
    for (const pin of this.pinnedPeers.values()) {
      const li = document.createElement("li");
      li.className = "pin-row";
      const info = document.createElement("div");
      const name = document.createElement("strong");
      name.textContent = pin.label;
      const hash = document.createElement("div");
      hash.className = "mono-sub";
      hash.textContent = `${pin.networkUrl} · ${pin.fingerprint.slice(0, 22)}…${pin.fingerprint.slice(-6)}`;
      info.append(name, hash);

      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn-secondary btn-sm";
      revokeBtn.textContent = "Revoke";
      revokeBtn.addEventListener("click", () => {
        const res = this.revokeTrustedPeer({
          networkUrl: pin.networkUrl,
          reason: "Operator revoked pinned peer via dashboard",
          expectedVersion: this.version,
        });
        this.setStatusBanner(res.ok ? `Revoked trust pin for ${pin.label}.` : res.reason, !res.ok);
      });
      li.append(info, revokeBtn);
      list.append(li);
    }
  }
}

export class App {
  static page = new InspectorPage();
}
