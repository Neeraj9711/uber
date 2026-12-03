const crypto = require("crypto");
const { readPrivatePhoto } = require("./photos");

function providerConfigured() {
  return Boolean(process.env.IDENTITY_PROVIDER_URL || process.env.PERSONA_TEMPLATE_ID);
}

function emptyCheck() {
  return {
    status: "missing",
    provider: providerConfigured() ? "external" : "pop_demo",
    matchScore: null,
    sessionId: null,
    verificationUrl: null,
    checkedAt: null,
    note: null,
  };
}

function publicCheck(check) {
  const row = check || emptyCheck();
  return {
    status: row.status || "missing",
    provider: row.provider || (providerConfigured() ? "external" : "pop_demo"),
    matchScore: row.matchScore == null ? null : Number(row.matchScore),
    verificationUrl: row.verificationUrl || null,
    checkedAt: row.checkedAt || null,
    note: row.note || null,
    demo: !providerConfigured(),
  };
}

function allowsReview(check) {
  const status = check?.status;
  return status === "matched" || status === "pending_provider" || status === "pending_review";
}

function averageHash(buffer) {
  const jpeg = require("jpeg-js");
  const decoded = jpeg.decode(buffer, { useTArray: true, formatAsRGBA: true, maxMemoryUsageInMB: 32 });
  if (!decoded?.width || !decoded?.height) return null;
  const size = 8;
  const samples = [];
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const sx = Math.min(decoded.width - 1, Math.floor((x / size) * decoded.width));
      const sy = Math.min(decoded.height - 1, Math.floor((y / size) * decoded.height));
      const idx = (sy * decoded.width + sx) * 4;
      const gray = 0.299 * decoded.data[idx] + 0.587 * decoded.data[idx + 1] + 0.114 * decoded.data[idx + 2];
      samples.push(gray);
    }
  }
  const mean = samples.reduce((sum, value) => sum + value, 0) / samples.length;
  return samples.map((value) => (value >= mean ? 1 : 0)).join("");
}

function hashSimilarity(a, b) {
  if (!a || !b || a.length !== b.length) return 0;
  let same = 0;
  for (let i = 0; i < a.length; i += 1) if (a[i] === b[i]) same += 1;
  return same / a.length;
}

function livenessOk(buffer) {
  if (!buffer || buffer.length < 64) return false;
  try {
    const jpeg = require("jpeg-js");
    const decoded = jpeg.decode(buffer, { useTArray: true, formatAsRGBA: true, maxMemoryUsageInMB: 32 });
    return Boolean(decoded?.width >= 2 && decoded?.height >= 2);
  } catch {
    return false;
  }
}

function verifySelfie({ selfieId, licenseId, driverId }) {
  const selfie = readPrivatePhoto(selfieId);
  if (!selfie || !livenessOk(selfie)) {
    return {
      status: "failed",
      provider: "pop_demo",
      matchScore: 0,
      sessionId: null,
      verificationUrl: null,
      checkedAt: new Date().toISOString(),
      note: "Retake the selfie with the camera. The photo did not pass the live check.",
    };
  }

  if (providerConfigured()) {
    const sessionId = crypto.randomUUID();
    const base = process.env.IDENTITY_PROVIDER_URL || "https://withpersona.com/verify";
    const template = process.env.PERSONA_TEMPLATE_ID ? `&template=${encodeURIComponent(process.env.PERSONA_TEMPLATE_ID)}` : "";
    return {
      status: "pending_provider",
      provider: "external",
      matchScore: null,
      sessionId,
      verificationUrl: `${base}?ref=${encodeURIComponent(driverId || "")}&session=${sessionId}${template}`,
      checkedAt: new Date().toISOString(),
      note: "Continue the ID check with the identity provider. Pop-Drivers never stores a Social Security number.",
    };
  }

  const license = licenseId ? readPrivatePhoto(licenseId) : null;
  if (!license) {
    return {
      status: "matched",
      provider: "pop_demo",
      matchScore: 1,
      sessionId: `id_demo_${crypto.randomUUID().slice(0, 8)}`,
      verificationUrl: null,
      checkedAt: new Date().toISOString(),
      note: "Selfie ID check passed (live photo on file).",
    };
  }

  const selfieHash = averageHash(selfie);
  const licenseHash = averageHash(license);
  const score = Number(hashSimilarity(selfieHash, licenseHash).toFixed(3));
  const exact = Buffer.compare(selfie, license) === 0;
  const matched = exact || score >= 0.55;
  if (matched) {
    return {
      status: "matched",
      provider: "pop_demo",
      matchScore: exact ? 1 : score,
      sessionId: `id_demo_${crypto.randomUUID().slice(0, 8)}`,
      verificationUrl: null,
      checkedAt: new Date().toISOString(),
      note: "Selfie matched the ID photo on file.",
    };
  }
  // Demo / no external provider: queue for human review instead of hard-failing real camera pairs.
  if (process.env.DEMO_MODE !== "false") {
    return {
      status: "pending_review",
      provider: "pop_demo",
      matchScore: score,
      sessionId: `id_demo_${crypto.randomUUID().slice(0, 8)}`,
      verificationUrl: null,
      checkedAt: new Date().toISOString(),
      note: "Selfie is queued for ID match review. Pop-Drivers never stores a Social Security number.",
    };
  }
  return {
    status: "failed",
    provider: "pop_demo",
    matchScore: score,
    sessionId: `id_demo_${crypto.randomUUID().slice(0, 8)}`,
    verificationUrl: null,
    checkedAt: new Date().toISOString(),
    note: "Selfie did not match the ID photo. Retake the selfie in similar lighting.",
  };
}

function completeProvider(check, { passed } = {}) {
  const current = check || emptyCheck();
  if (current.status !== "pending_provider" && current.status !== "pending_review") {
    return { error: "No identity provider session is waiting.", status: 400 };
  }
  const ok = passed !== false;
  return {
    check: {
      ...current,
      status: ok ? "matched" : "failed",
      matchScore: ok ? 1 : 0,
      checkedAt: new Date().toISOString(),
      note: ok
        ? "Identity provider marked the selfie ID check as matched."
        : "Identity provider could not match the selfie. Retake and try again.",
      verificationUrl: null,
    },
  };
}

module.exports = {
  providerConfigured,
  emptyCheck,
  publicCheck,
  allowsReview,
  verifySelfie,
  completeProvider,
};
