// Shared public read exposed through AgentGate Inspector's action bridge.
// Returns public preset URLs, the 18-check MVP Profile 0.3 security rubric, and ecosystem links.
// Never exposes visitor-local trust pins or private session state.

import { InspectorData } from "../js/inspector-data.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_inspector_state",
      description: "Read AgentGate's public 18-check MVP Profile 0.3 & Section 5 security rubric, built-in demo preset URLs, and links to EcoSteel Supplier Hub and VeriCarbon Certificate Registry. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => InspectorData.publicOverview(),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
