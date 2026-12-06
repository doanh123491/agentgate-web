// Shared public catalog read exposed through EcoSteel's action bridge.
// Returns only public product specifications, prices, lead times, and certificate IDs —
// never visitor cart state or reservations.

import { SupplierData } from "../js/supplier-data.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_supplier_catalog",
      description: "Read EcoSteel's public catalog of 5 low-carbon steel SKUs (price/ton, lead time, declared kg CO2/t, and VeriCarbon certificate IDs) plus public procurement terms and links. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => SupplierData.publicCatalog(),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
