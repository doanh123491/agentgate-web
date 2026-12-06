// Registers VeriCarbon Independent Certificate Registry site actions with the browser runtime.
import { App } from "./js/app.js";
import { RegistryData } from "./js/registry-data.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getRegistryOverviewAction());
    actions.register(SiteActions.verifyCertificateAction());
    actions.register(SiteActions.showCertificateAction());
  }

  static getRegistryOverviewAction() {
    return {
      name: "get_registry_overview",
      description: "Read the public VeriCarbon batch certificate directory, counts of VALID and REVOKED certificates, authority standards, and page links. Changes nothing. Call before summarizing all certificates.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getOverview(),
    };
  }

  static verifyCertificateAction() {
    return {
      name: "verify_certificate",
      description: "Verify one batch carbon certificate by ID (such as VC-2026-101 or VC-2026-415). Returns VALID or REVOKED status, verified carbon intensity, auditor, facility, and any revocation reason. Changes nothing.",
      effect: "read",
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
      execute: (args) => App.page.verifyCertificate(args.certificateId),
    };
  }

  static showCertificateAction() {
    return {
      name: "show_certificate_on_page",
      description: "Call it only when the visitor asks to display or highlight a specific certificate in the page lookup panel. Accepts a valid certificateId from website_get_registry_overview.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["certificateId"],
        properties: {
          certificateId: {
            type: "string",
            enum: RegistryData.CERTIFICATES.map((c) => c.certificateId),
            description: "Certificate ID to display in the verification panel.",
          },
        },
      },
      execute: (args) => App.page.selectCertificateOnPage(args.certificateId),
    };
  }
}

export const registerActions = SiteActions.registerActions;
