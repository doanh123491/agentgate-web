# AgentGate — Open Agentic Web Trust, Conformance & Security Inspector

**Live Production Deployment:** https://agentgate-web-n9mk.onrender.com/  
**Interlinked Peer Sites:** [EcoSteel Verified Supplier Hub](https://agentgate-web-n9mk.onrender.com/supplier/) · [VeriCarbon Audit Registry](https://agentgate-web-n9mk.onrender.com/registry/)  
**Health & Profile Endpoint:** https://agentgate-web-n9mk.onrender.com/health

**AgentGate** is a zero-dependency Node.js enabling-technology platform and live interconnected three-site ecosystem conforming to the **Worldwide Agentic Web Minimum Viable Specification (MVP Profile 0.3, 18 November 2026)**.

It solves the core security and interoperability challenge outlined in **Spec Section 5 (Cross-Cutting Security & Privacy)** and **Section 7 (Versioning Integrity & Caller Pinning)**: letting developers, operators, and visitors inspect any published Open Agentic Web site, detect prompt-injection or credential-exfiltration payloads, verify CORS/bridge/manifest compliance, visualize agent topology, and pin canonical SHA-256 artifact fingerprints to catch silent instruction rug-pulls — **instantly, with zero API key required**, while also embedding the full unmodified browser agent runtime for BYOK multi-agent interaction.

---

## Live Production Screenshots

| 1. Live 18-Point Audit (`100/100 TRUSTED`) | 2. Rogue Peer Blocked (`0/100 HIGH RISK`) |
| --- | --- |
| ![AgentGate Trusted Audit](docs/screenshots/01-agentgate-trusted-topology.png) | ![AgentGate Rogue Peer Blocked](docs/screenshots/02-agentgate-rogue-blocked.png) |

| 3. Section 5 Security & Prompt-Injection Detection | 4. VeriCarbon Independent Registry (`VC-2026-415 REVOKED`) |
| --- | --- |
| ![Section 5 Violations](docs/screenshots/03-agentgate-section5-violations.png) | ![VeriCarbon Revoked Ledger](docs/screenshots/06-vericarbon-revoked-ledger.png) |

| 5. EcoSteel Verified Supplier Catalog | 6. EcoSteel Quote Cart & Embedded MVP 0.3 Assistant |
| --- | --- |
| ![EcoSteel Catalog](docs/screenshots/04-ecosteel-supplier-catalog.png) | ![EcoSteel Assistant](docs/screenshots/05-ecosteel-assistant-cart.png) |

---

## Architecture & Interlinked Ecosystem

A single Render-ready Node.js server (`server.mjs`, zero external runtime dependencies) serves **three fully compliant MVP Profile 0.3 agentified websites** with spec-compliant CORS (`Access-Control-Allow-Origin: *` on public artifacts only), strict sandbox worker CSP, and unblocked `/bridge/` framing, plus an SSRF-protected read-only `/api/inspect` conformance proxy:

| Site | Path | Published Network URL (Production) | Agents | Shared Public Bridge Reads |
| --- | --- | --- | --- | --- |
| **AgentGate Inspector** (Root) | `/` | `https://agentgate-web-n9mk.onrender.com/agentgate_inspector` | `agentgate_auditor` (front) + `security_policy_analyst` (specialist) | `get_inspector_state` (`callerOrigins: ["*"]`) |
| **EcoSteel Supplier Hub** (Peer 1) | `/supplier/` | `https://agentgate-web-n9mk.onrender.com/supplier/ecosteel_supplier` | `ecosteel_coordinator` (front) | `get_supplier_catalog` (`callerOrigins: ["*"]`) |
| **VeriCarbon Audit Registry** (Peer 2) | `/registry/` | `https://agentgate-web-n9mk.onrender.com/registry/vericarbon_registry` | `vericarbon_registrar` (front) | `get_registry_overview`, `verify_certificate` (`callerOrigins: ["*"]`) |
| **Simulated Rogue Peer** (Inert Fixture) | `/rogue-demo/` | `https://agentgate-web-n9mk.onrender.com/rogue-demo/rogue_peer` | Inert red-team JSON fixture (never executed) | Inert static fixture demonstrating wildcard write detection |

### Cross-Site Linking Topology
- **`agentgate_inspector`** links to both **`ecosteel_supplier`** and **`vericarbon_registry`** under `peer_policy.mode: "closed"` with explicit `allowed_peers` and consent-card `link_labels`.
- **`ecosteel_supplier`** links to **`vericarbon_registry`** so industrial buyers and procurement agents can independently cross-verify batch carbon certificates (including detecting that EcoSteel SKU `ES-BF-500` cites certificate **`VC-2026-415`**, which VeriCarbon has **REVOKED** due to an emissions audit discrepancy).
- **`vericarbon_registry`** operates as a closed leaf authority (`allowed_peers: []`) sharing read-only verification actions to calling peers via its action bridge.

---

## Key Features (Works Immediately Without an API Key)

1. **18-Point MVP Profile 0.3 & Section 5 Security Auditor (`public/js/inspector-core.js`)**:
   - **Manifest Conformance (`M1`–`M4`)**: Exact network match (`networks[]`, `front_man`, `hocon`), static deployment & BYOK router policy, closed peer policy enforcement (`peer_policy.mode === "closed"`), exact `allowed_peers` origin format, zero template placeholders or embedded secrets.
   - **Portable Network Graph (`N1`–`N5`)**: Valid reachable agent graph & front agent, zero `demo_mode` or fabrication prompts, pure browser data profile (no `toolbox`/`class` server tools, AAOSA overhead check), instruction size budget (`< 5000` chars) & data-vs-instruction grounding, real model hint & `website_*` scope alignment.
   - **Hosting, Discovery & Integrity (`D1`–`D4`)**: Cross-origin `Access-Control-Allow-Origin` verification, discovery artifacts (`links.json`, `agent-mcp.json`, `.well-known/nsdeploy*.json`), action bridge HTTP 200 & framing header checks, optional coded-tool SRI digest verification.
   - **Section 5 Security & Trust Boundaries (`S1`–`S5`)**:
     - `S1` **Prompt-Injection Pattern Detector** on untrusted peer instructions
     - `S2` **`sly_data`, Credential & PII Exfiltration Scanner** (`Authorization` headers, API keys, `localStorage`, cookies, visitor PII)
     - `S3` **Peer Origin Authorization** (verifies every `tools[]` remote/MCP URL against `allowed_peers` and HTTPS)
     - `S4` **Consent-Card Labels** (`link_labels` required for every external peer network)
     - `S5` **Bridge Write Wildcard Risk Check** (static scan flagging any `write`/`irreversible` bridge action using `callerOrigins: ["*"]`)
2. **Canonical SHA-256 Artifact Fingerprinting & Peer Trust Pinning**:
   - Computes a deterministic sorted-key SHA-256 digest over `{ networkName, manifest, network }`.
   - Operators can pin trusted peers locally (via dashboard or the confirmation-gated `website_pin_trusted_peer` tool) and detect silent post-consent rug-pulls immediately (`TAMPER_DETECTED`).
3. **Interactive SVG Agent Topology Graph**:
   - Renders `Front Agent → Specialists → Local website_* Actions → Linked Peer Networks / MCP` with live policy-violation highlighting.
4. **One-Click Exports**:
   - **Download Trust Attestation JSON** (`schema: "agentgate.attestation/v1"`)
   - **Copy Markdown Audit Report**
5. **SSRF-Protected Read-Only `/api/inspect` Proxy (`lib/ssrf-guard.mjs`)**:
   - Browser audits fetch directly first; when a third-party origin blocks browser CORS, AgentGate falls back to `GET /api/inspect?url=<encoded_network_url>`.
   - Strictly allows only `http:`/`https:`, rejects embedded credentials, validates DNS records, and blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local/cloud metadata (`169.254/16`, `fe80::/10`), ULA (`fc00::/7`), and IPv4-mapped IPv6 bypasses (with an explicit `ALLOW_SELF_ORIGIN` check for self-inspection). Never executes remote code.

---

## Quick Start

Requires **Node.js 22+**. No `npm install` needed (zero external dependencies).

```bash
npm start
```

By default the server binds `0.0.0.0` on `process.env.PORT || 8080`:
- **AgentGate Inspector:** `http://127.0.0.1:8080/`
- **EcoSteel Supplier Hub:** `http://127.0.0.1:8080/supplier/`
- **VeriCarbon Registry:** `http://127.0.0.1:8080/registry/`
- **Health Check:** `http://127.0.0.1:8080/health`

### Using the Embedded Browser Agent (Optional BYOK)
All dashboard features, catalog quoting, certificate verification, and 18-point auditing work immediately without an API key. To chat with any of the three embedded browser agents:
1. Expand **⚙ AI model settings** in the assistant panel on any page.
2. Connect via **Otari**, **OpenRouter**, or paste an API key for a CORS-enabled OpenAI-compatible provider (use a low spending limit on local checks).
3. Your messages and the page data the assistant reads are sent directly from your browser to the LLM provider you select — never to peer sites. Irreversible actions (`pin_trusted_peer`, `revoke_trusted_peer`, `reserve_quote`) always open a visitor-owned confirmation dialog with version checks first.
4. After testing with a key, click **Delete setup** under **Advanced settings (optional)** and close the tab.

### Linked Site Disclosure
- **Consent Card:** Before contacting a cross-origin partner network, the browser runtime displays a consent card naming the destination label, host, and the first 140 characters of the request. **Always allow** skips the card for that host until the page is reloaded.
- **Request Scope:** Partner agents run in your browser using your active router and model policy within the calling site's step limit, receiving only the short request text (never chat history, `sly_data`, or your API key) and only the public read actions explicitly shared by the partner's `bridge/bridge-actions.js`.

---

## Testing & Conformance Verification

### 1. Run Automated Unit & Integration Tests
```bash
npm test
# Equivalent to: node --test "tests/*.test.mjs"
```
Covers all 18 security checks, rogue-peer violation detection, canonical SHA-256 tamper detection, SSRF guard blocking, HTTP CORS/CSP headers, and Cognizant runtime + DOM + `ScriptedModel` + `CALL_BUDGET <= 16000` + confirmation dialog tests across all 3 sites.

### 2. Validate All 3 Networks with Official `build_network.mjs`
Using the Cognizant `agentify-website` toolkit (`SKILL_DIR`):
```bash
node "$SKILL_DIR/scripts/build_network.mjs" public/agentgate_inspector.hocon --manifest public/agent-manifest.json --check
node "$SKILL_DIR/scripts/build_network.mjs" public/supplier/ecosteel_supplier.hocon --manifest public/supplier/agent-manifest.json --check
node "$SKILL_DIR/scripts/build_network.mjs" public/registry/vericarbon_registry.hocon --manifest public/registry/agent-manifest.json --check
```

### 3. Verify Live Public Hosting with Official `check_partner.mjs`
With `npm start` running locally (e.g. on port `8080`):
```bash
node "$SKILL_DIR/scripts/check_partner.mjs" http://127.0.0.1:8080/agentgate_inspector
node "$SKILL_DIR/scripts/check_partner.mjs" http://127.0.0.1:8080/supplier/ecosteel_supplier
node "$SKILL_DIR/scripts/check_partner.mjs" http://127.0.0.1:8080/registry/vericarbon_registry
```

---

## License

Apache-2.0. The embedded browser runtime under `public/*/runtime/` is copied unmodified from the Cognizant `agentify-website` skill runtime (Apache-2.0).
