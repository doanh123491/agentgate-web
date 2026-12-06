// Registers AgentGate Trust & Conformance Inspector site actions with the browser runtime.
import { App } from "./js/app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getStateAction());
    actions.register(SiteActions.auditSiteAction());
    actions.register(SiteActions.pinPeerAction());
    actions.register(SiteActions.revokePeerAction());
  }

  static getStateAction() {
    return {
      name: "get_inspector_state",
      description: "Read the latest MVP Profile 0.3 audit report (target, score, verdict, SHA-256 fingerprint, failing checks), pinned trust registry with version, built-in presets (self, supplier, registry, rogue), and page links. Call again in each turn that needs current state.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static auditSiteAction() {
    return {
      name: "audit_agent_site",
      description: "Call it only when the visitor asks to audit or scan an Open Agentic Web site. Accepts a preset ID (self, supplier, registry, rogue) or full network URL ending in /<network_name>, runs all 18 MVP 0.3 & Section 5 checks, updates the dashboard, and returns the score, verdict, SHA-256 fingerprint, and failed checks.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["target"],
        properties: {
          target: {
            type: "string",
            minLength: 2,
            maxLength: 500,
            description: "Preset ID (self, supplier, registry, rogue) or full Open Agentic Web network URL.",
          },
        },
      },
      execute: (args) => App.page.auditTarget(args.target),
    };
  }

  static pinPeerAction() {
    return {
      name: "pin_trusted_peer",
      description: "Pin an audited peer's SHA-256 artifact fingerprint into the local trust registry to detect future tampering. In the turn you call it, first call website_get_inspector_state and wait for its result to read the exact fingerprint and current version. The browser asks the visitor to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["networkUrl", "label", "fingerprint", "expectedVersion"],
        properties: {
          networkUrl: {
            type: "string",
            minLength: 4,
            maxLength: 500,
            description: "Exact audited peer network URL from website_get_inspector_state.",
          },
          label: {
            type: "string",
            minLength: 2,
            maxLength: 80,
            description: "Human-readable peer name.",
          },
          fingerprint: {
            type: "string",
            minLength: 71,
            maxLength: 71,
            description: "Full SHA-256 fingerprint (sha256:<64 hex chars>) from the audit report.",
          },
          notes: {
            type: "string",
            maxLength: 200,
            description: "Optional audit rationale.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Latest trust registry version from website_get_inspector_state in this turn.",
          },
        },
      },
      execute: (args) => App.page.pinTrustedPeer(args),
    };
  }

  static revokePeerAction() {
    return {
      name: "revoke_trusted_peer",
      description: "Revoke and remove a previously pinned peer fingerprint from the local trust registry. First ask for a short revocation reason. In the turn you call it, first call website_get_inspector_state to get the pinned networkUrl and current version. The browser asks the visitor to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["networkUrl", "reason", "expectedVersion"],
        properties: {
          networkUrl: {
            type: "string",
            minLength: 4,
            maxLength: 500,
            description: "Exact network URL of the pinned peer to revoke.",
          },
          reason: {
            type: "string",
            minLength: 3,
            maxLength: 160,
            description: "Reason for revoking trust.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Latest trust registry version from website_get_inspector_state in this turn.",
          },
        },
      },
      execute: (args) => App.page.revokeTrustedPeer(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
