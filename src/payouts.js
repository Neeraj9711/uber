const crypto = require("crypto");

function stripeConfigured() {
  return Boolean(process.env.STRIPE_SECRET_KEY);
}

function providerName() {
  return stripeConfigured() ? "stripe_connect" : "pop_demo";
}

function emptyAccount() {
  return {
    provider: providerName(),
    accountId: null,
    status: "not_started",
    bankLast4: null,
    bankName: null,
    routingLast4: null,
    legalName: null,
    onboardingUrl: null,
    tokenHash: null,
    verifiedAt: null,
    updatedAt: null,
  };
}

function publicAccount(account, pending) {
  const row = account && account.accountId ? account : emptyAccount();
  return {
    provider: row.provider || providerName(),
    accountId: row.accountId || null,
    status: row.status || "not_started",
    bankLast4: row.bankLast4 || null,
    bankName: row.bankName || null,
    routingLast4: row.routingLast4 || null,
    legalName: row.legalName || null,
    onboardingUrl: row.onboardingUrl || null,
    verifiedAt: row.verifiedAt || null,
    pending: pending || null,
    demo: !stripeConfigured(),
  };
}

async function startOnboarding(driver, { returnUrl, refreshUrl } = {}) {
  if (!stripeConfigured()) {
    const accountId = driver.payoutAccount?.accountId || `acct_demo_${driver.id}`;
    return {
      provider: "pop_demo",
      accountId,
      status: "requires_onboarding",
      onboardingUrl: null,
      message: "Finish payout setup in the app. Pop-Drivers never stores a full account or routing number.",
    };
  }

  const secret = process.env.STRIPE_SECRET_KEY;
  let accountId = driver.payoutAccount?.accountId;
  if (!accountId) {
    const created = await stripeRequest(secret, "POST", "/v1/accounts", {
      type: "express",
      country: process.env.STRIPE_COUNTRY || "US",
      email: driver.email || undefined,
      capabilities: { transfers: { requested: true } },
      business_type: "individual",
      metadata: { driver_id: driver.id },
    });
    if (created.error) return { error: created.error, status: created.status || 502 };
    accountId = created.id;
  }

  const base = process.env.PUBLIC_APP_URL || "https://popdrivers.example";
  const link = await stripeRequest(secret, "POST", "/v1/account_links", {
    account: accountId,
    refresh_url: refreshUrl || `${base}/driver/payouts?refresh=1`,
    return_url: returnUrl || `${base}/driver/payouts?return=1`,
    type: "account_onboarding",
  });
  if (link.error) return { error: link.error, status: link.status || 502 };

  return {
    provider: "stripe_connect",
    accountId,
    status: "requires_onboarding",
    onboardingUrl: link.url,
    message: "Continue payout setup with the payouts provider.",
  };
}

function completeDemoOnboarding({ legalName, bankName, accountLast4, routingLast4 }) {
  const name = String(legalName || "").trim().slice(0, 80);
  const bank = String(bankName || "").trim().slice(0, 60);
  const last4 = String(accountLast4 || "").replace(/\D/g, "");
  const routing = String(routingLast4 || "").replace(/\D/g, "");
  if (name.length < 2) return { error: "Enter the legal name on the payout account.", status: 400 };
  if (bank.length < 2) return { error: "Enter the bank name.", status: 400 };
  if (!/^\d{4}$/.test(last4)) return { error: "Enter the account last 4 digits only.", status: 400 };
  if (!/^\d{4}$/.test(routing)) return { error: "Enter the routing last 4 digits only.", status: 400 };

  const tokenHash = crypto
    .createHash("sha256")
    .update(`pop-payout|${name}|${bank}|${routing}|${last4}|${process.env.JWT_SECRET || "pop"}`)
    .digest("hex");

  return {
    account: {
      provider: "pop_demo",
      accountId: `acct_demo_${tokenHash.slice(0, 12)}`,
      status: "verified",
      bankLast4: last4,
      bankName: bank,
      routingLast4: routing,
      legalName: name,
      onboardingUrl: null,
      tokenHash,
      verifiedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    },
  };
}

async function refreshStripeStatus(driver) {
  if (!stripeConfigured() || !driver.payoutAccount?.accountId) {
    return publicAccount(driver.payoutAccount, driver.pendingPayout);
  }
  const secret = process.env.STRIPE_SECRET_KEY;
  const remote = await stripeRequest(secret, "GET", `/v1/accounts/${driver.payoutAccount.accountId}`);
  if (remote.error) return { error: remote.error, status: remote.status || 502 };
  const ready = Boolean(remote.charges_enabled && remote.payouts_enabled);
  const details = remote.requirements?.currently_due?.length > 0 ? "requires_onboarding" : ready ? "verified" : "pending_review";
  return {
    patch: {
      status: details,
      bankLast4: driver.payoutAccount.bankLast4 || null,
      bankName: driver.payoutAccount.bankName || "Stripe Express",
      verifiedAt: ready ? driver.payoutAccount.verifiedAt || new Date().toISOString() : null,
      updatedAt: new Date().toISOString(),
    },
  };
}

function emptyTax() {
  return {
    w9: {
      status: "missing",
      legalName: null,
      tinLast4: null,
      entityType: null,
      certifiedAt: null,
      addressLine: null,
      city: null,
      state: null,
      postalCode: null,
    },
    forms: [],
  };
}

function publicTax(tax, yearly) {
  const profile = tax || emptyTax();
  const w9 = profile.w9 || emptyTax().w9;
  return {
    w9: {
      status: w9.status || "missing",
      legalName: w9.legalName || null,
      tinLast4: w9.tinLast4 || null,
      entityType: w9.entityType || null,
      certifiedAt: w9.certifiedAt || null,
      addressLine: w9.addressLine || null,
      city: w9.city || null,
      state: w9.state || null,
      postalCode: w9.postalCode || null,
    },
    forms: Array.isArray(yearly) ? yearly : profile.forms || [],
    note: "Pop-Drivers stores a W-9 attestation and TIN last 4 only. It does not store a full Social Security number.",
  };
}

function submitW9(body) {
  const legalName = String(body.legalName || "").trim().slice(0, 80);
  const tinLast4 = String(body.tinLast4 || "").replace(/\D/g, "");
  const entityType = ["individual", "llc", "corp", "other"].includes(body.entityType) ? body.entityType : "";
  const addressLine = String(body.addressLine || "").trim().slice(0, 120);
  const city = String(body.city || "").trim().slice(0, 60);
  const state = String(body.state || "").trim().toUpperCase().slice(0, 2);
  const postalCode = String(body.postalCode || "").replace(/\D/g, "").slice(0, 10);
  const certified = Boolean(body.certified);

  if (legalName.length < 2) return { error: "Enter the legal name for the W-9.", status: 400 };
  if (!/^\d{4}$/.test(tinLast4)) return { error: "Enter the TIN last 4 digits only.", status: 400 };
  if (!entityType) return { error: "Choose how you file taxes.", status: 400 };
  if (addressLine.length < 3 || city.length < 2 || !/^[A-Z]{2}$/.test(state) || postalCode.length < 5) {
    return { error: "Enter a complete mailing address for tax forms.", status: 400 };
  }
  if (!certified) return { error: "Confirm the W-9 certification before submitting.", status: 400 };

  return {
    w9: {
      status: "submitted",
      legalName,
      tinLast4,
      entityType,
      addressLine,
      city,
      state,
      postalCode,
      certifiedAt: new Date().toISOString(),
    },
  };
}

function yearFormsForDriver(db, driverId) {
  const byYear = new Map();
  for (const order of db.orders || []) {
    if (order.driverId !== driverId || !["delivered", "returned"].includes(order.status)) continue;
    const at = order.deliveredAt || order.createdAt;
    const year = String(at || "").slice(0, 4);
    if (!/^\d{4}$/.test(year)) continue;
    const pay = Number(order.pay?.driverTotal || 0) + Number(order.returnPay || 0);
    const row = byYear.get(year) || { year: Number(year), type: "1099-NEC", gross: 0, deliveries: 0 };
    row.gross += pay;
    row.deliveries += 1;
    byYear.set(year, row);
  }
  return [...byYear.values()]
    .sort((a, b) => b.year - a.year)
    .map((row) => ({
      year: row.year,
      type: "1099-NEC",
      status: row.gross >= 600 ? "available" : "below_threshold",
      gross: Math.round(row.gross * 100) / 100,
      deliveries: row.deliveries,
    }));
}

function taxFormCsv(db, driver, year) {
  const forms = yearFormsForDriver(db, driver.id);
  const form = forms.find((item) => Number(item.year) === Number(year));
  if (!form) return { error: "No tax summary for that year.", status: 404 };
  const w9 = driver.taxProfile?.w9 || {};
  const lines = [
    "form,year,recipient,tin_last4,entity,gross,deliveries,status",
    [
      form.type,
      form.year,
      csvCell(w9.legalName || driver.name || ""),
      w9.tinLast4 || "",
      w9.entityType || "",
      form.gross,
      form.deliveries,
      form.status,
    ].join(","),
  ];
  return {
    csv: lines.join("\n"),
    filename: `pop-drivers-${form.type}-${form.year}.csv`,
    form,
  };
}

function csvCell(value) {
  const text = String(value || "").replace(/"/g, '""');
  return /[",\n]/.test(text) ? `"${text}"` : text;
}

async function stripeRequest(secret, method, pathName, form) {
  try {
    const body = form ? new URLSearchParams(flattenStripe(form)).toString() : undefined;
    const response = await fetch(`https://api.stripe.com${pathName}`, {
      method,
      headers: {
        Authorization: `Bearer ${secret}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      return {
        error: data?.error?.message || "Payouts provider request failed.",
        status: response.status,
      };
    }
    return data;
  } catch {
    return { error: "Could not reach the payouts provider.", status: 502 };
  }
}

function flattenStripe(input, prefix = "", out = {}) {
  for (const [key, value] of Object.entries(input || {})) {
    const next = prefix ? `${prefix}[${key}]` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) flattenStripe(value, next, out);
    else if (value !== undefined && value !== null && value !== "") out[next] = String(value);
  }
  return out;
}

module.exports = {
  stripeConfigured,
  providerName,
  emptyAccount,
  publicAccount,
  startOnboarding,
  completeDemoOnboarding,
  refreshStripeStatus,
  emptyTax,
  publicTax,
  submitW9,
  yearFormsForDriver,
  taxFormCsv,
};
