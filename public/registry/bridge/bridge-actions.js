// Shared public reads exposed through VeriCarbon Registry's action bridge.
// Other agent sites (such as EcoSteel Supplier Hub and AgentGate Inspector) can invoke
// these public read-only lookups in a hidden frame on this site's origin.

import { RegistryData } from "../js/registry-data.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_registry_overview",
      description: "Read the public VeriCarbon batch certificate directory, VALID/REVOKED counts, and verification standards. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => RegistryData.overview(),
    });

    actions.register({
      name: "verify_certificate",
      description: "Verify one batch carbon certificate by ID (such as VC-2026-101 or VC-2026-415). Returns VALID or REVOKED status, verified carbon intensity, auditor, facility, and any revocation reason. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["certificateId"],
        properties: {
          certificateId: {
            type: "string",
            minLength: 3,
            maxLength: 40,
            description: "Certificate ID to verify, e.g. VC-2026-415.",
          },
        },
      },
      execute: (args) => RegistryData.verifyCertificate(args.certificateId),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
