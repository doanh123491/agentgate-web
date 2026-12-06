// Page controller for VeriCarbon Independent Certificate Registry.
// Exports App.page so both the manual UI and site-actions.js share one set of rules.

import { RegistryData } from "./registry-data.js";

class RegistryPage {
  constructor() {
    this.selectedId = "VC-2026-415";
    this.lastError = "";
    this.bindUi();
    this.renderTable();
    this.renderDetail(RegistryData.verifyCertificate(this.selectedId).certificate);
  }

  bindUi() {
    const form = document.getElementById("lookup-form");
    const input = document.getElementById("cert-input");
    if (form) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        const res = this.selectCertificateOnPage(input ? input.value : "");
        if (!res.ok && input) {
          input.setCustomValidity(res.reason);
          input.reportValidity();
          input.focus();
        } else if (input) {
          input.setCustomValidity("");
        }
      });
    }
    if (input) {
      input.addEventListener("input", () => {
        input.setCustomValidity("");
      });
    }
  }

  /**
   * Read-only registry overview plus current visible selection.
   */
  getOverview() {
    const base = RegistryData.overview();
    return {
      ...base,
      currentlyDisplayedCertificateId: this.selectedId,
    };
  }

  /**
   * Read-only certificate verification that changes nothing on the page.
   */
  verifyCertificate(certificateId) {
    return RegistryData.verifyCertificate(certificateId);
  }

  /**
   * Highlight a certificate in the page's lookup detail panel.
   * Does not move focus so an assistant call never interrupts typing.
   */
  selectCertificateOnPage(certificateId) {
    const res = RegistryData.verifyCertificate(certificateId);
    const errorEl = document.getElementById("lookup-error");
    if (!res.ok) {
      this.lastError = res.reason;
      if (errorEl) {
        errorEl.textContent = res.reason;
        errorEl.hidden = false;
      }
      return res;
    }
    this.lastError = "";
    this.selectedId = res.certificate.certificateId;
    if (errorEl) {
      errorEl.textContent = "";
      errorEl.hidden = true;
    }
    const input = document.getElementById("cert-input");
    if (input) {
      input.value = res.certificate.certificateId;
      input.setCustomValidity("");
    }
    this.renderDetail(res.certificate);
    this.renderTable();
    return {
      ok: true,
      certificate: res.certificate,
    };
  }

  renderTable() {
    const tbody = document.getElementById("cert-table-body");
    if (!tbody) return;
    tbody.replaceChildren();
    for (const cert of RegistryData.CERTIFICATES) {
      const tr = document.createElement("tr");
      if (cert.certificateId === this.selectedId) {
        tr.setAttribute("data-selected", "true");
      }
      const tdId = document.createElement("td");
      tdId.textContent = cert.certificateId;

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = cert.status === "VALID" ? "badge badge-pass" : "badge badge-fail";
      badge.textContent = cert.status;
      tdStatus.append(badge);

      const tdSku = document.createElement("td");
      tdSku.textContent = cert.productSku;

      const tdCo2 = document.createElement("td");
      tdCo2.textContent = `${cert.carbonIntensityKgCo2PerTon} kg CO2/t`;

      const tdAuditor = document.createElement("td");
      tdAuditor.textContent = cert.auditor;

      const tdBtn = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-secondary btn-sm";
      btn.textContent = "Inspect";
      btn.addEventListener("click", () => {
        this.selectCertificateOnPage(cert.certificateId);
      });
      tdBtn.append(btn);

      tr.append(tdId, tdStatus, tdSku, tdCo2, tdAuditor, tdBtn);
      tbody.append(tr);
    }
  }

  renderDetail(cert) {
    if (!cert) return;
    const setText = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(text);
    };
    setText("detail-id", cert.certificateId);
    setText("detail-status", cert.status);
    const statusEl = document.getElementById("detail-status");
    if (statusEl) {
      statusEl.className = cert.status === "VALID" ? "badge badge-pass" : "badge badge-fail";
    }
    setText("detail-sku", cert.productSku);
    setText("detail-facility", cert.facility);
    setText("detail-co2", `${cert.carbonIntensityKgCo2PerTon} kg CO2/t`);
    setText("detail-tons", `${cert.verifiedTons.toLocaleString("en-US")} metric tons`);
    setText("detail-auditor", cert.auditor);
    setText("detail-dates", `${cert.issuedDate} -> ${cert.expiryDate}`);

    const banner = document.getElementById("detail-revocation");
    if (banner) {
      if (cert.status === "REVOKED" && cert.revocationReason) {
        banner.textContent = cert.revocationReason;
        banner.hidden = false;
      } else {
        banner.textContent = "";
        banner.hidden = true;
      }
    }
  }
}

export class App {
  static page = new RegistryPage();
}
