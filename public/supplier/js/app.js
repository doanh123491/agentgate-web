// Page controller for EcoSteel Verified Supplier Hub.
// Exports App.page so manual buttons/forms and site-actions.js share identical rules.

import { SupplierData } from "./supplier-data.js";

class SupplierPage {
  constructor() {
    this.cart = new Map(); // sku -> tons
    this.version = 0;
    this.reservationCounter = 100;
    this.latestReservation = null;
    this.bindUi();
    this.renderCatalog();
    this.renderCart();
    this.renderLatestReservation();
  }

  bindUi() {
    const form = document.getElementById("quote-form");
    if (form) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        const companyEl = document.getElementById("company-name");
        const portEl = document.getElementById("destination-port");
        const incotermEl = document.getElementById("incoterm");
        const quarterEl = document.getElementById("delivery-quarter");
        const res = this.reserveQuote({
          companyName: companyEl ? companyEl.value : "",
          destinationPort: portEl ? portEl.value : "",
          incoterm: incotermEl ? incotermEl.value : "FOB",
          deliveryQuarter: quarterEl ? quarterEl.value : "2027-Q1",
          expectedVersion: this.version,
        });
        if (!res.ok) {
          this.showFormError(res.reason);
          const fieldMap = {
            companyName: companyEl,
            destinationPort: portEl,
            incoterm: incotermEl,
            deliveryQuarter: quarterEl,
          };
          const target = fieldMap[res.field];
          if (target) {
            target.setCustomValidity(res.reason);
            target.reportValidity();
            target.focus();
          }
        } else {
          if (companyEl) companyEl.setCustomValidity("");
          if (portEl) portEl.setCustomValidity("");
          if (form.elements && Object.keys(form.elements).length) {
            form.reset();
          }
        }
      });
    }
    const clearBtn = document.getElementById("clear-cart-btn");
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        const removals = [];
        for (const sku of this.cart.keys()) {
          removals.push({ sku, tons: 0 });
        }
        if (removals.length) {
          this.setQuoteQuantities(removals);
        }
      });
    }
  }

  catalogIds() {
    return SupplierData.catalogIds();
  }

  clearFormError() {
    const err = document.getElementById("quote-error");
    if (err) {
      err.textContent = "";
      err.hidden = true;
    }
  }

  showFormError(message) {
    const err = document.getElementById("quote-error");
    if (err) {
      err.textContent = message;
      err.hidden = false;
    }
  }

  cartSummary() {
    const items = [];
    let totalTons = 0;
    let totalUsd = 0;
    let totalCo2Kg = 0;
    let maxLeadDays = 0;
    for (const [sku, tons] of this.cart.entries()) {
      const prod = SupplierData.findProduct(sku);
      if (!prod || tons <= 0) continue;
      const lineUsd = prod.pricePerTonUsd * tons;
      totalTons += tons;
      totalUsd += lineUsd;
      totalCo2Kg += prod.declaredCarbonKgCo2PerTon * tons;
      maxLeadDays = Math.max(maxLeadDays, prod.leadTimeDays);
      items.push({
        sku: prod.sku,
        name: prod.name,
        tons,
        pricePerTonUsd: prod.pricePerTonUsd,
        lineTotalUsd: lineUsd,
        lineTotalFormatted: SupplierData.formatUsd(lineUsd),
        declaredCarbonKgCo2PerTon: prod.declaredCarbonKgCo2PerTon,
        certificateId: prod.certificateId,
      });
    }
    const avgCarbonKgCo2PerTon = totalTons > 0 ? Math.round(totalCo2Kg / totalTons) : 0;
    return {
      version: this.version,
      items,
      totalTons,
      totalUsd,
      totalFormatted: SupplierData.formatUsd(totalUsd),
      avgCarbonKgCo2PerTon,
      maxLeadDays,
    };
  }

  getState() {
    return {
      ...SupplierData.publicCatalog(),
      cart: this.cartSummary(),
      version: this.version,
      latestReservation: this.latestReservation ? { ...this.latestReservation } : null,
    };
  }

  addToCart(sku, tons) {
    const product = SupplierData.findProduct(sku);
    if (!product) {
      return { ok: false, field: "sku", reason: `Unknown steel SKU "${sku}".` };
    }
    if (!Number.isInteger(tons) || tons < product.minTons || tons > product.maxTons) {
      return {
        ok: false,
        field: "tons",
        reason: `Order volume for ${sku} must be an integer between ${product.minTons} and ${product.maxTons} metric tons.`,
      };
    }
    const nextTotal = (this.cart.get(sku) || 0) + tons;
    if (nextTotal > product.maxTons) {
      return {
        ok: false,
        field: "tons",
        reason: `Total volume for ${sku} cannot exceed ${product.maxTons} metric tons (currently ${this.cart.get(sku) || 0} t in cart).`,
      };
    }
    this.cart.set(sku, nextTotal);
    this.version += 1;
    this.clearFormError();
    this.renderCart();
    return {
      ok: true,
      version: this.version,
      cart: this.cartSummary(),
    };
  }

  setQuoteQuantities(entries) {
    if (!Array.isArray(entries) || entries.length === 0) {
      return { ok: false, field: "items", reason: "Provide at least one SKU and ton quantity." };
    }
    // Validate every line before changing anything.
    const updates = [];
    for (const entry of entries) {
      const product = SupplierData.findProduct(entry?.sku);
      if (!product) {
        return { ok: false, field: "sku", reason: `Unknown steel SKU "${entry?.sku}".` };
      }
      const tons = entry?.tons;
      if (!Number.isInteger(tons) || (tons !== 0 && (tons < product.minTons || tons > product.maxTons))) {
        return {
          ok: false,
          field: "tons",
          reason: `Volume for ${product.sku} must be 0 (to remove) or an integer between ${product.minTons} and ${product.maxTons} tons.`,
        };
      }
      updates.push({ sku: product.sku, tons });
    }
    for (const u of updates) {
      if (u.tons === 0) {
        this.cart.delete(u.sku);
      } else {
        this.cart.set(u.sku, u.tons);
      }
    }
    this.version += 1;
    this.clearFormError();
    this.renderCart();
    return {
      ok: true,
      version: this.version,
      cart: this.cartSummary(),
    };
  }

  /**
   * Read-only precheck for reserveQuote. Called by both site.js reviewDetails() and reserveQuote().
   */
  checkReservation(args) {
    const summary = this.cartSummary();
    if (summary.items.length === 0) {
      return { ok: false, field: "cart", reason: "Your quote cart is empty. Add at least one steel SKU before reserving a quote." };
    }
    if (args?.expectedVersion !== this.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `Quote cart changed (expected version ${args?.expectedVersion}, current version ${this.version}). Read the latest cart before confirming.`,
      };
    }
    const companyName = String(args?.companyName || "").trim();
    if (companyName.length < 2 || companyName.length > 80) {
      return { ok: false, field: "companyName", reason: "Enter a buyer organization name between 2 and 80 characters." };
    }
    const destinationPort = String(args?.destinationPort || "").trim();
    if (destinationPort.length < 2 || destinationPort.length > 80) {
      return { ok: false, field: "destinationPort", reason: "Enter a destination port or city between 2 and 80 characters." };
    }
    const incoterm = String(args?.incoterm || "").trim().toUpperCase();
    if (!SupplierData.INCOTERMS.includes(incoterm)) {
      return { ok: false, field: "incoterm", reason: `Incoterm must be one of: ${SupplierData.INCOTERMS.join(", ")}.` };
    }
    const deliveryQuarter = String(args?.deliveryQuarter || "").trim().toUpperCase();
    if (!SupplierData.QUARTERS.includes(deliveryQuarter)) {
      return { ok: false, field: "deliveryQuarter", reason: `Delivery quarter must be one of: ${SupplierData.QUARTERS.join(", ")}.` };
    }
    return {
      ok: true,
      normalized: {
        companyName,
        destinationPort,
        incoterm,
        deliveryQuarter,
      },
      summary,
    };
  }

  /**
   * Irreversible quote reservation. Calls checkReservation() first; never moves focus.
   */
  reserveQuote(args) {
    const check = this.checkReservation(args);
    if (!check.ok) {
      return check;
    }
    this.reservationCounter += 1;
    const referenceCode = `ESQ-2026-${this.reservationCounter}`;
    const receipt = {
      ok: true,
      referenceCode,
      companyName: check.normalized.companyName,
      destinationPort: check.normalized.destinationPort,
      incoterm: check.normalized.incoterm,
      deliveryQuarter: check.normalized.deliveryQuarter,
      items: check.summary.items,
      totalTons: check.summary.totalTons,
      totalUsd: check.summary.totalUsd,
      totalFormatted: check.summary.totalFormatted,
      avgCarbonKgCo2PerTon: check.summary.avgCarbonKgCo2PerTon,
      maxLeadDays: check.summary.maxLeadDays,
      validDays: 14,
      paymentDueNow: "$0.00",
    };
    this.latestReservation = receipt;
    this.cart.clear();
    this.version += 1;
    this.clearFormError();
    this.renderCart();
    this.renderLatestReservation();
    return receipt;
  }

  renderCatalog() {
    const tbody = document.getElementById("catalog-body");
    if (!tbody) return;
    tbody.replaceChildren();
    for (const p of SupplierData.PRODUCTS) {
      const tr = document.createElement("tr");

      const tdSku = document.createElement("td");
      tdSku.textContent = p.sku;

      const tdName = document.createElement("td");
      tdName.textContent = `${p.name} (${p.grade})`;

      const tdPrice = document.createElement("td");
      tdPrice.textContent = `${SupplierData.formatUsd(p.pricePerTonUsd)}/t`;

      const tdLead = document.createElement("td");
      tdLead.textContent = `${p.leadTimeDays} days`;

      const tdCo2 = document.createElement("td");
      tdCo2.textContent = `${p.declaredCarbonKgCo2PerTon} kg CO2/t`;

      const tdCert = document.createElement("td");
      const link = document.createElement("a");
      link.setAttribute("href", `/registry/#${p.certificateId}`);
      link.textContent = p.certificateId;
      tdCert.append(link);

      const tdAction = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-secondary btn-sm";
      btn.textContent = "+ 50 tons";
      btn.addEventListener("click", () => {
        this.addToCart(p.sku, 50);
      });
      tdAction.append(btn);

      tr.append(tdSku, tdName, tdPrice, tdLead, tdCo2, tdCert, tdAction);
      tbody.append(tr);
    }
  }

  renderCart() {
    const summary = this.cartSummary();
    const list = document.getElementById("cart-list");
    if (list) {
      list.replaceChildren();
      if (summary.items.length === 0) {
        const li = document.createElement("li");
        li.className = "empty-note";
        li.textContent = "Quote cart is empty. Add steel lots from the catalog.";
        list.append(li);
      } else {
        for (const item of summary.items) {
          const li = document.createElement("li");
          li.textContent = `${item.sku} — ${item.tons} t × ${SupplierData.formatUsd(item.pricePerTonUsd)} = ${item.lineTotalFormatted} (Cert: ${item.certificateId})`;
          list.append(li);
        }
      }
    }
    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    setText("cart-tons", `${summary.totalTons} t`);
    setText("cart-total", summary.totalFormatted);
    setText("cart-co2", `${summary.avgCarbonKgCo2PerTon} kg CO2/t`);
    setText("cart-version", `v${this.version}`);
  }

  renderLatestReservation() {
    const panel = document.getElementById("reservation-receipt");
    if (!panel) return;
    if (!this.latestReservation) {
      panel.hidden = true;
      return;
    }
    panel.hidden = false;
    const r = this.latestReservation;
    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    setText("receipt-code", r.referenceCode);
    setText("receipt-summary", `${r.companyName} · ${r.totalTons} tons (${r.totalFormatted}) · ${r.incoterm} ${r.destinationPort} · ${r.deliveryQuarter}`);
  }
}

export class App {
  static page = new SupplierPage();
}
