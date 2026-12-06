// Public product catalog and pricing rules for EcoSteel Verified Supplier Hub.
// Pure module with no DOM dependencies so both the page and bridge/bridge-actions.js can import it.

export class SupplierData {
  static PRODUCTS = [
    {
      sku: "ES-ARC-355",
      name: "EcoBeam S355 EAF Structural Steel",
      grade: "EN 10025 S355J2",
      pricePerTonUsd: 780,
      leadTimeDays: 14,
      declaredCarbonKgCo2PerTon: 420,
      certificateId: "VC-2026-101",
      minTons: 10,
      maxTons: 500,
    },
    {
      sku: "ES-H2-420",
      name: "HydroCoil H2-DRI Hot-Rolled Sheet",
      grade: "S420MC Direct-Reduced H2",
      pricePerTonUsd: 940,
      leadTimeDays: 18,
      declaredCarbonKgCo2PerTon: 290,
      certificateId: "VC-2026-204",
      minTons: 10,
      maxTons: 500,
    },
    {
      sku: "ES-REC-275",
      name: "ReCycle S275 Cold-Rolled Strip",
      grade: "100% Post-Consumer Scrap EAF",
      pricePerTonUsd: 710,
      leadTimeDays: 10,
      declaredCarbonKgCo2PerTon: 365,
      certificateId: "VC-2026-309",
      minTons: 10,
      maxTons: 500,
    },
    {
      sku: "ES-BF-500",
      name: "DanubeFlex S500 Heavy Plate",
      grade: "EN 10025 S500Q Hybrid Blend",
      pricePerTonUsd: 695,
      leadTimeDays: 12,
      declaredCarbonKgCo2PerTon: 480,
      certificateId: "VC-2026-415",
      minTons: 10,
      maxTons: 500,
    },
    {
      sku: "ES-HYD-500B",
      name: "AlpineGreen B500B Hydro Rebar",
      grade: "Hydro-Powered EAF Reinforcing Bar",
      pricePerTonUsd: 820,
      leadTimeDays: 9,
      declaredCarbonKgCo2PerTon: 245,
      certificateId: "VC-2026-502",
      minTons: 10,
      maxTons: 500,
    },
  ];

  static INCOTERMS = ["FOB", "CIF", "DDP"];
  static QUARTERS = ["2027-Q1", "2027-Q2", "2027-Q3", "2027-Q4"];

  static PAGE_FACTS = {
    supplierName: "EcoSteel Verified Supplier Hub",
    currency: "USD",
    quoteValidityNote: "Reserved quotes lock ex-mill pricing for 14 calendar days with zero upfront payment. Final contract execution, freight invoicing, and customs clearance happen offline.",
    verificationNote: "All batch carbon claims reference independent VeriCarbon certificate IDs. Buyers should verify certificate validity at VeriCarbon Registry before finalizing ESG-sensitive quotes.",
    links: {
      registryUrl: "/registry/",
      inspectorUrl: "/",
    },
  };

  static catalogIds() {
    return SupplierData.PRODUCTS.map((p) => p.sku);
  }

  static findProduct(sku) {
    return SupplierData.PRODUCTS.find((p) => p.sku === sku) || null;
  }

  static formatUsd(amount) {
    return `$${Number(amount).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  static publicCatalog() {
    return {
      supplier: SupplierData.PAGE_FACTS.supplierName,
      currency: SupplierData.PAGE_FACTS.currency,
      incoterms: [...SupplierData.INCOTERMS],
      deliveryQuarters: [...SupplierData.QUARTERS],
      products: SupplierData.PRODUCTS.map((p) => ({
        ...p,
        priceFormatted: `${SupplierData.formatUsd(p.pricePerTonUsd)} / ton`,
      })),
      pageFacts: {
        ...SupplierData.PAGE_FACTS,
        links: { ...SupplierData.PAGE_FACTS.links },
      },
    };
  }
}
