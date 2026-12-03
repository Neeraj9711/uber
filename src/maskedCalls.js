const crypto = require("crypto");

const PROXY_NUMBER = process.env.TWILIO_PROXY_NUMBER || process.env.MASKED_PROXY_NUMBER || "4155550148";
const CUSTOMER_PROXY_NUMBER = process.env.TWILIO_CUSTOMER_PROXY_NUMBER || process.env.MASKED_CUSTOMER_PROXY_NUMBER || "4155550136";
const SESSION_TTL_MS = Number(process.env.MASKED_CALL_TTL_MS || 4 * 60 * 60 * 1000);

function twilioConfigured() {
  return Boolean(process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN && process.env.TWILIO_PROXY_NUMBER);
}

function digitsOnly(value) {
  return String(value || "").replace(/\D/g, "");
}

function toE164(value) {
  const raw = String(value || "").trim();
  const digits = digitsOnly(raw);
  if (digits.length < 10) return "";
  if (raw.startsWith("+")) return `+${digits}`;
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits.startsWith("1")) return `+${digits}`;
  return `+${digits}`;
}

function formatDisplay(value) {
  const digits = digitsOnly(value);
  const local = digits.length === 11 && digits.startsWith("1") ? digits.slice(1) : digits;
  if (local.length === 10) {
    return `(${local.slice(0, 3)}) ${local.slice(3, 6)}-${local.slice(6)}`;
  }
  const e164 = toE164(value);
  return e164 || String(value || "");
}

function telUri(value) {
  const e164 = toE164(value);
  return e164 ? `tel:${e164}` : "";
}

function phoneKey(value) {
  return digitsOnly(toE164(value) || value);
}

function proxyForPurpose(purpose) {
  return purpose === "customer" ? CUSTOMER_PROXY_NUMBER : PROXY_NUMBER;
}

function pruneSessions(db, now = Date.now()) {
  db.callSessions = (db.callSessions || []).filter((item) => {
    const expires = new Date(item.expiresAt).getTime();
    return Number.isFinite(expires) && expires > now;
  });
}

function createMaskedCallSession(db, {
  orderId,
  callerPhone,
  calleePhone,
  purpose,
  actorId,
}) {
  const caller = toE164(callerPhone);
  const callee = toE164(calleePhone);
  if (!callee) {
    return { error: purpose === "restaurant" ? "This restaurant has no business phone yet." : "This order has no customer phone.", status: 400 };
  }
  if (!caller) {
    return { error: "Your driver account needs a phone number before calling.", status: 400 };
  }

  pruneSessions(db);
  const purposeKey = purpose === "customer" ? "customer" : "restaurant";
  const proxyNumber = proxyForPurpose(purposeKey);
  const masked = twilioConfigured();
  const session = {
    id: crypto.randomUUID(),
    orderId,
    purpose: purposeKey,
    callerPhone: caller,
    calleePhone: callee,
    proxyNumber: toE164(proxyNumber) || proxyNumber,
    actorId,
    masked,
    provider: masked ? "twilio" : "direct-demo",
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + SESSION_TTL_MS).toISOString(),
  };
  db.callSessions = db.callSessions || [];
  db.callSessions.push(session);

  // With Twilio, the driver dials the platform proxy; Twilio bridges to the real callee.
  // Without Twilio, dial the real destination so demos still connect, but the app UI only
  // shows the proxy display number and never returns the raw callee in `display`.
  const dialTarget = masked ? session.proxyNumber : session.calleePhone;
  return {
    session,
    response: {
      display: formatDisplay(session.proxyNumber),
      dial: telUri(dialTarget),
      masked,
      provider: session.provider,
      sessionId: session.id,
      expiresAt: session.expiresAt,
    },
  };
}

function findSessionForInbound(db, fromPhone, toPhone) {
  pruneSessions(db);
  const fromKey = phoneKey(fromPhone);
  const toKey = phoneKey(toPhone);
  const sessions = (db.callSessions || [])
    .filter((item) => phoneKey(item.callerPhone) === fromKey)
    .filter((item) => !toKey || phoneKey(item.proxyNumber) === toKey)
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  return sessions[0] || null;
}

function escapeXml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function twimlDial(calleePhone, callerId) {
  const number = escapeXml(toE164(calleePhone));
  const from = escapeXml(toE164(callerId) || callerId);
  return `<?xml version="1.0" encoding="UTF-8"?>
<Response>
  <Dial callerId="${from}" timeout="30">
    <Number>${number}</Number>
  </Dial>
</Response>`;
}

function twimlReject(message) {
  const say = escapeXml(message || "This Pop Drivers line is not available.");
  return `<?xml version="1.0" encoding="UTF-8"?>
<Response>
  <Say>${say}</Say>
  <Hangup/>
</Response>`;
}

function validateTwilioSignature(req) {
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  if (!authToken) return true;
  if (process.env.TWILIO_VALIDATE_SIGNATURE === "false") return true;
  const signature = req.get("x-twilio-signature");
  if (!signature) return false;
  const proto = String(req.get("x-forwarded-proto") || req.protocol || "https").split(",")[0].trim();
  const host = String(req.get("x-forwarded-host") || req.get("host") || "").split(",")[0].trim();
  const url = `${proto}://${host}${req.originalUrl}`;
  const params = req.body || {};
  const data = Object.keys(params)
    .sort()
    .reduce((sum, key) => sum + key + params[key], url);
  const expected = crypto.createHmac("sha1", authToken).update(Buffer.from(data, "utf8")).digest("base64");
  try {
    return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(String(signature)));
  } catch {
    return false;
  }
}

module.exports = {
  twilioConfigured,
  toE164,
  formatDisplay,
  telUri,
  createMaskedCallSession,
  findSessionForInbound,
  twimlDial,
  twimlReject,
  validateTwilioSignature,
  PROXY_NUMBER,
  CUSTOMER_PROXY_NUMBER,
};
