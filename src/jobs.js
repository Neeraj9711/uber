const crypto = require("crypto");
const rules = require("./rules");

const DOC_MILESTONES = [30, 7, 1];

function applyDocumentReminders(db, now = new Date()) {
  const today = now.toISOString().slice(0, 10);
  let sent = 0;
  db.inbox = db.inbox || [];
  for (const driver of db.drivers || []) {
    if (!driver || driver.status === "deleted") continue;
    if (driver.vehicle === "bicycle") continue;
    for (const doc of driver.documents || []) {
      if (!doc || !doc.expiresAt) continue;
      const expires = new Date(doc.expiresAt).getTime();
      if (!Number.isFinite(expires)) continue;
      const daysLeft = Math.ceil((expires - now.getTime()) / (24 * 60 * 60 * 1000));
      doc.remindersSent = Array.isArray(doc.remindersSent) ? doc.remindersSent : [];

      for (const milestone of DOC_MILESTONES) {
        if (daysLeft > milestone || daysLeft < 0) continue;
        if (doc.remindersSent.includes(milestone)) continue;
        doc.remindersSent.push(milestone);
        db.inbox.push({
          id: crypto.randomUUID(),
          driverId: driver.id,
          title: "Document expiry reminder",
          body: `Your ${doc.type} expires in ${Math.max(daysLeft, 0)} day${daysLeft === 1 ? "" : "s"}. Renew it in Documents & Vehicle.`,
          kind: "alert",
          at: now.toISOString(),
          meta: { type: doc.type, milestone, daysLeft },
        });
        sent += 1;
      }

      if (daysLeft < 0 && !doc.remindersSent.includes(0)) {
        doc.remindersSent.push(0);
        driver.online = false;
        db.inbox.push({
          id: crypto.randomUUID(),
          driverId: driver.id,
          title: "Document expired",
          body: `Your ${doc.type} has expired. You stay offline until it is renewed.`,
          kind: "alert",
          at: now.toISOString(),
          meta: { type: doc.type, milestone: 0, daysLeft },
        });
        sent += 1;
      }
    }
  }
  db.lastDocumentReminder = today;
  return { sent, day: today };
}

function applyMonthlyReview(db, now = new Date(), syncDriverEntities) {
  if (!rules.isMonthlyReviewDay(now)) return { ran: false, reason: "Quality is reviewed on the 1st of each month." };
  const period = now.toISOString().slice(0, 7);
  if (db.lastQualityReview === period) return { ran: false, reason: "This month was already reviewed.", period };
  let changes = 0;
  db.qualitySnapshots = db.qualitySnapshots || [];
  db.levelEvents = db.levelEvents || [];
  db.inbox = db.inbox || [];
  for (const driver of db.drivers || []) {
    if (!driver || driver.status === "deleted") continue;
    const next = rules.standing(driver, db.orders, now.getTime());
    driver.level = next.level;
    driver.atRiskSince = next.atRiskSince;
    driver.paused = next.paused;
    driver.pausedAt = next.pausedAt;
    driver.qualityStatus = next.quality.status;
    driver.ratingAvg = next.quality.ratingCount ? next.quality.ratingAvg : driver.ratingAvg;
    driver.ratingCount = next.quality.ratingCount || driver.ratingCount;
    driver.onTimePct = next.quality.onTimePct;
    driver.cancelPct = next.quality.cancelPct;
    if (typeof syncDriverEntities === "function") syncDriverEntities(db, driver);
    if (!db.qualitySnapshots.some((item) => item.driverId === driver.id && item.period === period)) {
      db.qualitySnapshots.push({ driverId: driver.id, period, ...next.quality, at: now.toISOString() });
    }
    if (next.event) {
      changes += 1;
      db.levelEvents.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        from: next.event.from,
        to: next.event.to,
        reason: next.event.reason,
        actorId: "server",
        note: next.event.note,
        at: now.toISOString(),
      });
      db.inbox.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        title: "Level review",
        body: next.event.note,
        kind: "level",
        at: now.toISOString(),
      });
    }
  }
  db.lastQualityReview = period;
  return { ran: true, period, changes };
}

function startSchedulers({ update, syncDriverEntities, intervalMs }) {
  const ms = Number(intervalMs || process.env.JOBS_INTERVAL_MS || 60 * 60 * 1000);
  const run = () => {
    try {
      update((db) => {
        const docs = applyDocumentReminders(db, new Date());
        const review = applyMonthlyReview(db, new Date(), syncDriverEntities);
        return { docs, review, at: new Date().toISOString() };
      });
    } catch (error) {
      console.error("[jobs]", error);
    }
  };
  run();
  const timer = setInterval(run, ms);
  if (timer.unref) timer.unref();
  return { timer, intervalMs: ms };
}

module.exports = {
  DOC_MILESTONES,
  applyDocumentReminders,
  applyMonthlyReview,
  startSchedulers,
};
