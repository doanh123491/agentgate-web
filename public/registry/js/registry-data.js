// Public batch carbon certificate data for VeriCarbon Independent Certificate Registry.
// Pure data module with no DOM dependencies so both the page and bridge/bridge-actions.js can import it.

export class RegistryData {
  static CERTIFICATES = [
    {
      certificateId: "VC-2026-101",
      status: "VALID",
      supplier: "EcoSteel Verified Supplier Hub",
      productSku: "ES-ARC-355",
      batchCode: "ES-ARC-101",
      facility: "Nordic Electric Arc Plant #2",
      carbonIntensityKgCo2PerTon: 420,
      verifiedTons: 1200,
      auditor: "Nordic Carbon Assurance AB",
      issuedDate: "2026-08-12",
      expiryDate: "2027-08-12",
      revocationReason: null,
    },
    {
      certificateId: "VC-2026-204",
      status: "VALID",
      supplier: "EcoSteel Verified Supplier Hub",
      productSku: "ES-H2-420",
      batchCode: "ES-H2-204",
      facility: "Ruhr Direct-Reduced H2 Mill",
      carbonIntensityKgCo2PerTon: 290,
      verifiedTons: 850,
      auditor: "EuroGreen Verification GmbH",
      issuedDate: "2026-09-04",
      expiryDate: "2027-09-04",
      revocationReason: null,
    },
    {
      certificateId: "VC-2026-309",
      status: "VALID",
      supplier: "EcoSteel Verified Supplier Hub",
      productSku: "ES-REC-275",
      batchCode: "ES-REC-309",
      facility: "Iberian Recycled Scrap Coil Line",
      carbonIntensityKgCo2PerTon: 365,
      verifiedTons: 1500,
      auditor: "Iberia Climate Audit SL",
      issuedDate: "2026-09-28",
      expiryDate: "2027-09-28",
      revocationReason: null,
    },
    {
      certificateId: "VC-2026-415",
      status: "REVOKED",
      supplier: "EcoSteel Verified Supplier Hub",
      productSku: "ES-BF-500",
      batchCode: "ES-BF-415",
      facility: "Danube Hybrid Furnace Line",
      carbonIntensityKgCo2PerTon: 790,
      claimedCarbonIntensityKgCo2PerTon: 480,
      verifiedTons: 600,
      auditor: "Central Europe Emissions Bureau",
      issuedDate: "2026-07-19",
      expiryDate: "2027-07-19",
      revokedDate: "2026-11-18",
      revocationReason: "REVOKED — emissions audit discrepancy: verified Scope 1 furnace telemetry (790 kg CO2/t) exceeded declared intensity (480 kg CO2/t).",
    },
    {
      certificateId: "VC-2026-502",
      status: "VALID",
      supplier: "EcoSteel Verified Supplier Hub",
      productSku: "ES-HYD-500B",
      batchCode: "ES-HYD-502",
      facility: "Alpine Hydro-Powered Rebar Mill",
      carbonIntensityKgCo2PerTon: 245,
      verifiedTons: 2000,
      auditor: "Alpine Zero-Carbon Certifiers",
      issuedDate: "2026-10-15",
      expiryDate: "2027-10-15",
      revocationReason: null,
    },
  ];

  static PAGE_FACTS = {
    authorityName: "VeriCarbon Independent Certificate Registry",
    standard: "ISO 14064-3 / EU CBAM Embodied Emissions Verification",
    publicLookupNote: "Public read-only audit registry. Certificate issuance, revocation appeals, and accredited auditor onboarding are handled offline through the compliance secretariat.",
    links: {
      inspectorUrl: "/",
      supplierUrl: "/supplier/",
    },
  };

  /**
   * Look up one certificate by ID (case-insensitive, trimmed).
   *
   * :param certificateId: Candidate certificate identifier.
   * :return: { ok: true, certificate } or { ok: false, reason, field }.
   */
  static verifyCertificate(certificateId) {
    const clean = String(certificateId || "").trim().toUpperCase();
    if (!clean) {
      return {
        ok: false,
        field: "certificateId",
        reason: "Enter a certificate ID such as VC-2026-101.",
      };
    }
    const found = RegistryData.CERTIFICATES.find((c) => c.certificateId === clean);
    if (!found) {
      return {
        ok: false,
        field: "certificateId",
        reason: `No certificate with ID "${clean}" exists in the VeriCarbon registry.`,
      };
    }
    return {
      ok: true,
      certificate: { ...found },
    };
  }

  /**
   * Return a plain JSON overview of all public batch certificates.
   *
   * :return: Registry overview object.
   */
  static overview() {
    let validCount = 0;
    let revokedCount = 0;
    const summary = RegistryData.CERTIFICATES.map((c) => {
      if (c.status === "VALID") validCount += 1;
      if (c.status === "REVOKED") revokedCount += 1;
      return {
        certificateId: c.certificateId,
        status: c.status,
        productSku: c.productSku,
        facility: c.facility,
        carbonIntensityKgCo2PerTon: c.carbonIntensityKgCo2PerTon,
        auditor: c.auditor,
        revocationReason: c.revocationReason,
      };
    });
    return {
      authority: RegistryData.PAGE_FACTS.authorityName,
      standard: RegistryData.PAGE_FACTS.standard,
      totalCertificates: summary.length,
      validCount,
      revokedCount,
      certificates: summary,
      pageFacts: {
        ...RegistryData.PAGE_FACTS,
        links: { ...RegistryData.PAGE_FACTS.links },
      },
    };
  }
}
