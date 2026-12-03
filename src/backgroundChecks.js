const crypto = require("crypto");

function providerConfigured() {
  return Boolean(process.env.BACKGROUND_CHECK_PROVIDER_URL || process.env.CHECKR_API_KEY);
}

function emptyCheck() {
  return {
    status: "not_started",
    provider: providerConfigured() ? "external" : "pop_demo",
    sessionId: null,
    invitationUrl: null,
    startedAt: null,
    completedAt: null,
    note: null,
  };
}

function publicCheck(check) {
  const row = check || emptyCheck();
  return {
    status: row.status || "not_started",
    provider: row.provider || (providerConfigured() ? "external" : "pop_demo"),
    invitationUrl: row.invitationUrl || null,
    startedAt: row.startedAt || null,
    completedAt: row.completedAt || null,
    note: row.note || null,
    demo: !providerConfigured(),
    // Never expose SSN or candidate PII from the provider.
  };
}

function allowsReview(check) {
  const status = check?.status;
  return status === "clear" || status === "pending_review";
}

function start(driver) {
  const sessionId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  if (providerConfigured()) {
    const base = process.env.BACKGROUND_CHECK_PROVIDER_URL || "https://apply.checkr.com";
    const invitationUrl = `${base}${base.includes("?") ? "&" : "?"}ref=${encodeURIComponent(driver.id)}&session=${sessionId}`;
    return {
      check: {
        status: "pending_provider",
        provider: "external",
        sessionId,
        invitationUrl,
        startedAt,
        completedAt: null,
        note: "Continue on the background-check provider site. Pop-Drivers never sees your Social Security number.",
      },
    };
  }
  return {
    check: {
      status: "pending_provider",
      provider: "pop_demo",
      sessionId: `bg_demo_${sessionId.slice(0, 8)}`,
      invitationUrl: null,
      startedAt,
      completedAt: null,
      note: "Finish the demo background check in the app. Pop-Drivers never stores a Social Security number.",
    },
  };
}

function complete(check, { result } = {}) {
  const current = check || emptyCheck();
  if (!["pending_provider", "pending_review", "not_started"].includes(current.status)) {
    if (current.status === "clear") return { check: current };
  }
  if (current.status === "not_started") {
    return { error: "Start the background check before finishing it.", status: 400 };
  }
  const outcome = ["clear", "consider", "failed"].includes(result) ? result : "clear";
  return {
    check: {
      ...current,
      status: outcome === "clear" ? "clear" : outcome === "consider" ? "pending_review" : "failed",
      completedAt: new Date().toISOString(),
      invitationUrl: null,
      note:
        outcome === "clear"
          ? "Background check cleared. Pop-Drivers never stored an SSN."
          : outcome === "consider"
            ? "Background check needs a manual review. Pop-Drivers never stored an SSN."
            : "Background check did not clear. Contact support. Pop-Drivers never stored an SSN.",
    },
  };
}

function applyWebhook(check, body = {}) {
  const statusRaw = String(body.status || body.result || "").toLowerCase();
  const map = {
    clear: "clear",
    complete: "clear",
    completed: "clear",
    consider: "pending_review",
    pending: "pending_review",
    suspended: "failed",
    dispute: "pending_review",
    canceled: "failed",
    cancelled: "failed",
    failed: "failed",
  };
  const status = map[statusRaw];
  if (!status) return { error: "Unknown background-check status.", status: 400 };
  return complete(check || emptyCheck(), {
    result: status === "clear" ? "clear" : status === "pending_review" ? "consider" : "failed",
  });
}

module.exports = {
  providerConfigured,
  emptyCheck,
  publicCheck,
  allowsReview,
  start,
  complete,
  applyWebhook,
};
