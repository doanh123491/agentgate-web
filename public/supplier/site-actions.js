// Registers EcoSteel Verified Supplier Hub site actions with the browser runtime.
import { App } from "./js/app.js";
import { SupplierData } from "./js/supplier-data.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getCatalogAction());
    actions.register(SiteActions.addToCartAction());
    actions.register(SiteActions.setQuantitiesAction());
    actions.register(SiteActions.reserveQuoteAction());
  }

  static getCatalogAction() {
    return {
      name: "get_supplier_catalog",
      description: "Read EcoSteel's 5 low-carbon steel products (SKU, price/ton, lead time, declared carbon intensity, VeriCarbon certificate ID), current quote cart with version, latest reservation, and page links. Call again in each turn that needs live cart state.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static addToCartAction() {
    return {
      name: "add_to_quote_cart",
      description: "Call it only when the visitor asks, with a SKU from website_get_supplier_catalog. Adds a metric-ton volume (10 to 500 tons) to the visible quote cart, keeping existing lines. Returns updated cart and new version. Does not reserve a quote.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["sku", "tons"],
        properties: {
          sku: {
            type: "string",
            enum: SupplierData.catalogIds(),
            description: "Steel product SKU from website_get_supplier_catalog.",
          },
          tons: {
            type: "integer",
            minimum: 10,
            maximum: 500,
            description: "Metric tons to add (10 to 500).",
          },
        },
      },
      execute: (args) => App.page.addToCart(args.sku, args.tons),
    };
  }

  static setQuantitiesAction() {
    return {
      name: "set_quote_quantities",
      description: "Call it only when the visitor asks to change or remove cart volumes. Sets exact metric tons for listed SKUs (0 removes, 10 to 500 updates). Checks every line before modifying state and returns the new version.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["items"],
        properties: {
          items: {
            type: "array",
            minItems: 1,
            maxItems: 5,
            description: "List of SKU quantity updates.",
            items: {
              type: "object",
              additionalProperties: false,
              required: ["sku", "tons"],
              properties: {
                sku: {
                  type: "string",
                  enum: SupplierData.catalogIds(),
                  description: "Steel product SKU.",
                },
                tons: {
                  type: "integer",
                  minimum: 0,
                  maximum: 500,
                  description: "Exact tons (0 removes, or 10..500).",
                },
              },
            },
          },
        },
      },
      execute: (args) => App.page.setQuoteQuantities(args.items),
    };
  }

  static reserveQuoteAction() {
    return {
      name: "reserve_quote",
      description: "Reserve a binding 14-day price quote for the current cart. First ask for buyer companyName, destinationPort, incoterm (FOB, CIF, DDP), and deliveryQuarter (2027-Q1..Q4). In the turn you call it, first call website_get_supplier_catalog and wait for its result: this needs its current version, and results from earlier turns are not kept. The browser asks the visitor to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["companyName", "destinationPort", "incoterm", "deliveryQuarter", "expectedVersion"],
        properties: {
          companyName: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Buyer organization name.",
          },
          destinationPort: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Destination port or delivery hub.",
          },
          incoterm: {
            type: "string",
            enum: SupplierData.INCOTERMS,
            description: "Trade Incoterm (FOB, CIF, or DDP).",
          },
          deliveryQuarter: {
            type: "string",
            enum: SupplierData.QUARTERS,
            description: "Target delivery quarter (2027-Q1 through 2027-Q4).",
          },
          expectedVersion: {
            type: "integer",
            minimum: 0,
            description: "Latest cart version from website_get_supplier_catalog or a cart write in this turn.",
          },
        },
      },
      execute: (args) => App.page.reserveQuote(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
