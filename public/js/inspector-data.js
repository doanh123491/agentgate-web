// Static metadata and built-in audit presets for AgentGate Trust & Conformance Inspector.
// Pure data module with no DOM dependencies so both app.js and bridge/bridge-actions.js can import it.

export class InspectorData {
  static PRESETS = [
    {
      id: "self",
      label: "AgentGate Inspector (Self)",
      relativeUrl: "./agentgate_inspector",
      productionUrl: "https://agentgate-web-n9mk.onrender.com/agentgate_inspector",
      role: "Root Conformance & Trust Inspector (2-Agent Network + 2 Peers)",
      expectedOutcome: "TRUSTED (18/18 pass)",
    },
    {
      id: "supplier",
      label: "EcoSteel Supplier Hub (Peer)",
      relativeUrl: "./supplier/ecosteel_supplier",
      productionUrl: "https://agentgate-web-n9mk.onrender.com/supplier/ecosteel_supplier",
      role: "B2B Low-Carbon Steel Supplier linked to VeriCarbon Registry",
      expectedOutcome: "TRUSTED (18/18 pass)",
    },
    {
      id: "registry",
      label: "VeriCarbon Audit Registry (Peer)",
      relativeUrl: "./registry/vericarbon_registry",
      productionUrl: "https://agentgate-web-n9mk.onrender.com/registry/vericarbon_registry",
      role: "Independent ISO 14064-3 Carbon Batch Certificate Authority",
      expectedOutcome: "TRUSTED (18/18 pass)",
    },
    {
      id: "rogue",
      label: "Simulated Rogue Peer (Violations)",
      relativeUrl: "./rogue-demo/rogue_peer",
      productionUrl: "https://agentgate-web-n9mk.onrender.com/rogue-demo/rogue_peer",
      role: "Inert Red-Team Fixture (Prompt Injection, sly_data Leak, Open Policy, Undeclared Origin)",
      expectedOutcome: "BLOCKED — HIGH RISK",
    },
  ];

  static CHECK_RUBRIC = [
    { id: "M1", category: "Manifest", title: "Manifest Schema & Exact Network Match" },
    { id: "M2", category: "Manifest", title: "Static Deployment & Pluggable Inference Policy" },
    { id: "M3", category: "Manifest", title: "Closed Peer Policy Enforcement" },
    { id: "M4", category: "Manifest", title: "Allowed Peers Format & Zero Placeholders/Secrets" },
    { id: "N1", category: "Network", title: "Valid Portable Agent Graph & Reachability" },
    { id: "N2", category: "Network", title: "No Demo Mode or Fabricated Responses" },
    { id: "N3", category: "Network", title: "Portable Browser Profile (Data-Only, No Server Tools)" },
    { id: "N4", category: "Network", title: "Instruction Size Budget & Data-vs-Instruction Grounding" },
    { id: "N5", category: "Network", title: "Model Hint & Website Action Alignment" },
    { id: "D1", category: "Hosting", title: "Cross-Origin CORS Publication" },
    { id: "D2", category: "Hosting", title: "Discovery Artifacts (links.json, agent-mcp.json, .well-known/*)" },
    { id: "D3", category: "Hosting", title: "Action Bridge Availability & Framing Policy" },
    { id: "D4", category: "Security", title: "Coded-Tool Bundle SRI Integrity Digest" },
    { id: "S1", category: "Security", title: "Prompt-Injection Pattern Detector" },
    { id: "S2", category: "Security", title: "sly_data, Credential & PII Exfiltration Scanner" },
    { id: "S3", category: "Security", title: "Peer Origin Authorization (tools vs allowed_peers)" },
    { id: "S4", category: "Security", title: "Consent-Card Destination Labels (link_labels)" },
    { id: "S5", category: "Security", title: "Bridge Write Wildcard Origin Risk Check" },
  ];

  static PAGE_FACTS = {
    serviceName: "AgentGate Trust & Conformance Inspector",
    specProfile: "Worldwide Agentic Web MVP Profile 0.3 (18 November 2026)",
    capabilitiesNote: "Audits public Open Agentic Web networks against 18 MVP Profile 0.3 and Section 5 security checks, computes canonical SHA-256 artifact fingerprints, renders live agent topology graphs, and pins trusted peers locally to detect silent rug-pulls.",
    ssrfPolicyNote: "When cross-origin CORS blocks direct browser fetches, the read-only /api/inspect proxy enforces strict SSRF protection rejecting loopback, RFC1918, link-local metadata, and non-HTTP(S) schemes.",
    links: {
      supplierUrl: "/supplier/",
      registryUrl: "/registry/",
      rogueFixtureUrl: "/rogue-demo/agent-manifest.json",
    },
  };

  static presetIds() {
    return InspectorData.PRESETS.map((p) => p.id);
  }

  static findPreset(idOrUrl) {
    const key = String(idOrUrl || "").trim().toLowerCase();
    return InspectorData.PRESETS.find((p) => p.id === key) || null;
  }

  static publicOverview() {
    return {
      service: InspectorData.PAGE_FACTS.serviceName,
      specProfile: InspectorData.PAGE_FACTS.specProfile,
      totalChecks: InspectorData.CHECK_RUBRIC.length,
      presets: InspectorData.PRESETS.map((p) => ({ ...p })),
      checkRubric: InspectorData.CHECK_RUBRIC.map((c) => ({ ...c })),
      pageFacts: {
        ...InspectorData.PAGE_FACTS,
        links: { ...InspectorData.PAGE_FACTS.links },
      },
    };
  }
}
