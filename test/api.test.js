const assert = require("assert");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

process.env.DATA_PATH = path.join(os.tmpdir(), `pop-drivers-${Date.now()}.json`);
process.env.JWT_SECRET = "test-secret";
process.env.DEMO_MODE = "true";

const { createApp } = require("../src/index");

async function main() {
  const server = createApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;

  async function call(urlPath, { method = "GET", token, body, headers } = {}) {
    const response = await fetch(base + urlPath, {
      method,
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    const text = await response.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    return { status: response.status, data };
  }

  async function restaurant(email, pin) {
    const login = await call("/auth/restaurant/login", {
      method: "POST",
      body: { email, password: "PopDrivers123!" },
    });
    assert.strictEqual(login.status, 200);
    const unlocked = await call("/auth/restaurant/pin", {
      method: "POST",
      body: { loginTicket: login.data.loginTicket, pin },
    });
    assert.strictEqual(unlocked.status, 200);
    return unlocked.data.token;
  }

  const owner = await restaurant("owner@papas.example", "1111");
  const counter = await restaurant("counter@papas.example", "3333");
  const noodle = await restaurant("owner@noodle.example", "4444");

  const billing = await call("/restaurant/billing", { token: counter });
  assert.strictEqual(billing.status, 403);

  const hidden = await call("/restaurant/orders/ord_open", { token: noodle });
  assert.strictEqual(hidden.status, 404);

  const created = await call("/restaurant/orders", {
    method: "POST",
    token: owner,
    body: {
      customerName: "Alex Kim",
      phone: "4155550199",
      address: "18 Oak Street, San Francisco",
      bags: 2,
      tip: 4,
      restaurantFee: 999,
      driverTotal: 999,
    },
  });
  assert.strictEqual(created.status, 201);
  assert.strictEqual(created.data.order.pay.restaurantFee, 7.25);
  assert.strictEqual(created.data.order.pay.driverTotal, 9.26);
  assert.strictEqual(created.data.order.status, "created");
  assert.strictEqual(created.data.order.payType, "online");
  assert.match(created.data.order.pickupPin, /^\d{4}$/);
  const invoice = await call("/restaurant/billing", { token: owner });
  assert.strictEqual(invoice.status, 200);
  assert.ok(invoice.data.invoice.number);
  assert.ok(Array.isArray(invoice.data.invoice.lines));
  assert.strictEqual(typeof invoice.data.invoice.totalOwed, "number");
  assert.ok(invoice.data.invoice.csv.startsWith("type,restaurant,order_number"));
  const kitchen = await call(`/restaurant/orders/${created.data.order.id}/ready`, { method: "POST", token: owner });
  assert.strictEqual(kitchen.status, 200);
  assert.strictEqual(kitchen.data.order.kitchenReady, true);

  const cancel = await call(`/restaurant/orders/${created.data.order.id}/cancel`, {
    method: "POST",
    token: counter,
  });
  assert.strictEqual(cancel.status, 403);

  const raw = JSON.stringify({
    restaurantId: "rest_papas",
    externalId: "pos-1",
    sentAt: new Date().toISOString(),
    nonce: crypto.randomUUID(),
    customerName: "Pos Guest",
    phone: "4155550188",
    address: "12 Market Street, San Francisco",
    tip: 3,
    bags: 1,
  });
  const bad = await call("/pos/webhook", {
    method: "POST",
    body: raw,
    headers: { "x-pop-signature": "nope" },
  });
  assert.strictEqual(bad.status, 401);
  const signature = crypto.createHmac("sha256", "papas-demo-secret").update(raw).digest("hex");
  const imported = await call("/pos/webhook", {
    method: "POST",
    body: raw,
    headers: { "x-pop-signature": signature },
  });
  assert.strictEqual(imported.status, 201);
  assert.strictEqual(imported.data.order.source, "pos");
  assert.match(imported.data.order.pickupPin, /^\d{4}$/);
  const replay = await call("/pos/webhook", {
    method: "POST",
    body: raw,
    headers: { "x-pop-signature": signature },
  });
  assert.strictEqual(replay.status, 409);

  const otp = await call("/auth/driver/otp/request", {
    method: "POST",
    body: { phone: "+15551230001" },
  });
  assert.strictEqual(otp.status, 200);
  const signed = await call("/auth/driver/otp/verify", {
    method: "POST",
    body: { phone: "+15551230001", code: otp.data.devCode, deviceId: "phone-a" },
  });
  assert.strictEqual(signed.status, 200);
  const driver = signed.data.token;

  const online = await call("/driver/online", {
    method: "POST",
    token: driver,
    body: { online: true, location: { lat: 37.7749, lng: -122.4194 } },
  });
  assert.strictEqual(online.status, 200);
  assert.ok(online.data.offer);
  assert.strictEqual(online.data.offer.order.area, "San Francisco");
  assert.strictEqual(online.data.offer.order.address, undefined);
  assert.strictEqual(online.data.offer.order.pay.driverTotal, 9.26);

  const declined = await call(`/driver/offers/${online.data.offer.offerId}/decline`, {
    method: "POST",
    token: driver,
  });
  assert.strictEqual(declined.status, 200);
  assert.strictEqual(declined.data.lifetimeCompleted, 112);
  assert.strictEqual(declined.data.level, "silver");

  const accepted = await call("/driver/open/ord_open/accept", { method: "POST", token: driver });
  assert.strictEqual(accepted.status, 200);
  assert.strictEqual(accepted.data.delivery.stop.label, "Domino's Pizza");
  assert.strictEqual(accepted.data.delivery.pickupPin, undefined);
  assert.strictEqual(accepted.data.delivery.items, undefined);
  assert.strictEqual(accepted.data.delivery.customerLabel, undefined);

  const far = await call("/driver/delivery/arrived", {
    method: "POST",
    token: driver,
    body: { lat: 0, lng: 0 },
  });
  // DEMO snaps the stop to the courier GPS, so arrival still confirms.
  assert.strictEqual(far.status, 200);

  const arrived = await call("/driver/delivery/arrived", {
    method: "POST",
    token: driver,
    body: { lat: 37.7749, lng: -122.4194 },
  });
  assert.strictEqual(arrived.status, 200);
  assert.match(arrived.data.delivery.pickupPin, /^\d{4}$/);
  assert.strictEqual(arrived.data.delivery.customerLabel, "Sam R.");
  assert.strictEqual(arrived.data.delivery.orderCode, "OPEN");
  assert.deepStrictEqual(arrived.data.delivery.items, []);
  assert.strictEqual(arrived.data.delivery.notes, undefined);
  const ticket = await call("/restaurant/orders/ord_open", { token: owner });
  assert.strictEqual(ticket.status, 200);
  assert.strictEqual(ticket.data.order.pickupPin, arrived.data.delivery.pickupPin);

  const picked = await call("/driver/delivery/pickup", {
    method: "POST",
    token: driver,
    body: { orderChecked: true, bagsChecked: true, drinksChecked: true },
  });
  assert.strictEqual(picked.status, 200);
  assert.ok(picked.data.delivery.stop.label.includes("Oak Street"));

  const proofFar = await call("/driver/delivery/proof", {
    method: "POST",
    token: driver,
    body: { type: "photo", lat: 0, lng: 0 },
  });
  assert.strictEqual(proofFar.status, 400);

  const jpeg = require("jpeg-js");
  const door = jpeg.encode({ data: Buffer.alloc(16, 200), width: 2, height: 2 }, 60);
  const proof = await call("/driver/delivery/proof", {
    method: "POST",
    token: driver,
    body: { type: "photo", photoBase64: Buffer.from(door.data).toString("base64"), ...picked.data.delivery.stop.point },
  });
  assert.strictEqual(proof.status, 200);
  assert.ok(!JSON.stringify(proof.data).includes("privateId"));
  assert.strictEqual(proof.data.level.lifetimeCompleted, 113);
  assert.strictEqual(proof.data.delivery.area, "Hidden");

  const itemized = await call("/restaurant/orders", {
    method: "POST",
    token: owner,
    body: {
      customerName: "Alex Kim",
      phone: "4155550198",
      address: "40 Valencia Street, San Francisco",
      bags: 2,
      tip: 4,
      utensils: true,
      items: [
        { name: "Pepperoni pizza", qty: 1, note: "Well done" },
        { name: "Coke", qty: 2 },
      ],
    },
  });
  assert.strictEqual(itemized.status, 201);
  assert.match(itemized.data.order.pickupPin, /^\d{4}$/);
  const itemRequested = await call(`/restaurant/orders/${itemized.data.order.id}/request-driver`, {
    method: "POST",
    token: owner,
  });
  assert.strictEqual(itemRequested.status, 200);
  await new Promise((resolve) => setTimeout(resolve, 11000));
  const itemAccepted = await call(`/driver/open/${itemized.data.order.id}/accept`, { method: "POST", token: driver });
  assert.strictEqual(itemAccepted.status, 200);
  assert.strictEqual(itemAccepted.data.delivery.items, undefined);
  const itemArrived = await call("/driver/delivery/arrived", {
    method: "POST",
    token: driver,
    body: { lat: 37.7749, lng: -122.4194 },
  });
  assert.strictEqual(itemArrived.status, 200);
  assert.strictEqual(itemArrived.data.delivery.pickupPin, itemized.data.order.pickupPin);
  assert.strictEqual(itemArrived.data.delivery.customerLabel, "Alex K.");
  assert.strictEqual(itemArrived.data.delivery.utensils, true);
  assert.deepStrictEqual(itemArrived.data.delivery.items, [
    { name: "Pepperoni pizza", qty: 1, note: "Well done" },
    { name: "Coke", qty: 2, note: "" },
  ]);
  const skipped = await call("/driver/delivery/pickup", {
    method: "POST",
    token: driver,
    body: { orderChecked: true, bagsChecked: true, drinksChecked: true, itemChecks: [true] },
  });
  assert.strictEqual(skipped.status, 400);
  const itemPicked = await call("/driver/delivery/pickup", {
    method: "POST",
    token: driver,
    body: { orderChecked: true, bagsChecked: true, drinksChecked: true, itemChecks: [true, true] },
  });
  assert.strictEqual(itemPicked.status, 200);
  assert.strictEqual(itemPicked.data.delivery.status, "picked_up");
  assert.ok(itemPicked.data.delivery.stop.label.includes("Valencia"));
  const itemCancel = await call(`/restaurant/orders/${itemized.data.order.id}/cancel`, {
    method: "POST",
    token: owner,
  });
  assert.strictEqual(itemCancel.status, 200);

  const track = await call("/track/trk_open_oak_street_demo", {
    headers: { accept: "application/json" },
  });
  assert.strictEqual(track.status, 404);

  const badPassword = await call("/auth/driver/login", {
    method: "POST",
    body: { email: "neerajmshr98@gmail.com", password: "wrong-password" },
  });
  assert.strictEqual(badPassword.status, 401);

  const emailLogin = await call("/auth/driver/login", {
    method: "POST",
    body: { email: "neerajmshr98@gmail.com", password: "PopDrivers123!", deviceId: "phone-email" },
  });
  assert.strictEqual(emailLogin.status, 200);
  assert.strictEqual(emailLogin.data.driver.email, "neerajmshr98@gmail.com");
  assert.strictEqual(emailLogin.data.driver.level, "silver");

  const shortPassword = await call("/auth/driver/signup", {
    method: "POST",
    body: { name: "Ada", email: "ada@example.com", password: "short" },
  });
  assert.strictEqual(shortPassword.status, 400);

  const signedUp = await call("/auth/driver/signup", {
    method: "POST",
    body: { name: "Ada Lovelace", email: "ada@example.com", password: "PopDrivers123!", deviceId: "phone-ada" },
  });
  assert.strictEqual(signedUp.status, 201);
  assert.strictEqual(signedUp.data.driver.status, "action_needed");
  assert.strictEqual(signedUp.data.driver.trainingComplete, false);
  assert.strictEqual(signedUp.data.driver.name, "Ada Lovelace");

  const duplicate = await call("/auth/driver/signup", {
    method: "POST",
    body: { name: "Ada", email: "ada@example.com", password: "PopDrivers123!" },
  });
  assert.strictEqual(duplicate.status, 409);

  const shortRestaurant = await call("/auth/restaurant/signup", {
    method: "POST",
    body: { name: "Ada", restaurantName: "Ada Cafe", email: "ada-cafe@example.com", password: "short" },
  });
  assert.strictEqual(shortRestaurant.status, 400);

  const cafe = await call("/auth/restaurant/signup", {
    method: "POST",
    body: { name: "Ada Lovelace", restaurantName: "Ada Cafe", email: "ada-cafe@example.com", password: "PopDrivers123!" },
  });
  assert.strictEqual(cafe.status, 201);
  assert.strictEqual(cafe.data.staff.role, "owner");
  assert.strictEqual(cafe.data.staff.restaurantName, "Ada Cafe");

  const duplicateCafe = await call("/auth/restaurant/signup", {
    method: "POST",
    body: { name: "Ada", restaurantName: "Ada Cafe", email: "ada-cafe@example.com", password: "PopDrivers123!" },
  });
  assert.strictEqual(duplicateCafe.status, 409);

  const badCafe = await call("/auth/restaurant/email-login", {
    method: "POST",
    body: { email: "ada-cafe@example.com", password: "PopDrivers999!" },
  });
  assert.strictEqual(badCafe.status, 401);

  const cafeLogin = await call("/auth/restaurant/email-login", {
    method: "POST",
    body: { email: "owner@papas.example", password: "PopDrivers123!" },
  });
  assert.strictEqual(cafeLogin.status, 200);
  assert.strictEqual(cafeLogin.data.staff.restaurantName, "Domino's Pizza");
  assert.strictEqual(cafeLogin.data.staff.role, "owner");

  const forced = await call("/app/release?version=0.9.0&deviceId=phone");
  assert.strictEqual(forced.status, 200);
  assert.strictEqual(forced.data.updateRequired, true);
  const currentRelease = await call("/app/release?version=1.0.0&deviceId=phone");
  assert.strictEqual(currentRelease.data.updateRequired, false);

  const token = emailLogin.data.token;
  const mocked = await call("/driver/online", {
    method: "POST",
    token,
    body: { online: true, mocked: true, location: { lat: 37.7749, lng: -122.4194 } },
  });
  assert.strictEqual(mocked.status, 403);

  const earnings = await call("/driver/earnings", { token });
  assert.strictEqual(earnings.status, 200);
  assert.strictEqual(typeof earnings.data.today, "number");
  assert.ok(Array.isArray(earnings.data.pastWeeks));
  assert.strictEqual(typeof earnings.data.miles, "number");

  const level = await call("/driver/level", { token });
  assert.strictEqual(level.status, 200);
  assert.ok(Array.isArray(level.data.history));
  assert.ok(level.data.rolling);

  const thumbOrder = await call("/restaurant/orders", {
    method: "POST",
    token: cafeLogin.data.token,
    body: { customerName: "Thumb", phone: "4155550100", address: "18 Oak Street, San Francisco", bags: 1, tip: 0 },
  });
  assert.strictEqual(thumbOrder.status, 201);
  const requested = await call(`/restaurant/orders/${thumbOrder.data.order.id}/request-driver`, {
    method: "POST",
    token: cafeLogin.data.token,
  });
  assert.strictEqual(requested.status, 200);
  await new Promise((resolve) => setTimeout(resolve, 11000));
  const onlineAgain = await call("/driver/online", {
    method: "POST",
    token,
    body: { online: true, location: { lat: 37.7749, lng: -122.4194 } },
  });
  assert.strictEqual(onlineAgain.status, 200);
  assert.ok(onlineAgain.data.offer);
  assert.strictEqual(typeof onlineAgain.data.offer.order.estimatedMinutes, "number");
  const taken = await call(`/driver/offers/${onlineAgain.data.offer.offerId}/accept`, { method: "POST", token });
  assert.strictEqual(taken.status, 200);
  const settingsBeforeCall = await call("/restaurant/settings", { token: cafeLogin.data.token });
  assert.strictEqual(settingsBeforeCall.status, 200);
  assert.ok(settingsBeforeCall.data.settings.phone);
  const savedPhone = await call("/restaurant/settings", {
    method: "PUT",
    token: cafeLogin.data.token,
    body: { phone: "4155550100" },
  });
  assert.strictEqual(savedPhone.status, 200);
  assert.strictEqual(savedPhone.data.settings.phone, "+14155550100");
  const restaurantCall = await call("/driver/delivery/call-restaurant", { method: "POST", token });
  assert.strictEqual(restaurantCall.status, 200);
  assert.ok(String(restaurantCall.data.dial).startsWith("tel:"));
  assert.strictEqual(restaurantCall.data.display, "(415) 555-0148");
  assert.strictEqual(restaurantCall.data.masked, false);
  assert.ok(String(restaurantCall.data.dial).includes("4155550100"));
  assert.ok(!String(restaurantCall.data.display).includes("0100"));
  const supportCall = await call("/driver/support/call", { method: "POST", token });
  assert.strictEqual(supportCall.status, 200);
  assert.strictEqual(supportCall.data.display, "(415) 555-0199");
  assert.strictEqual(supportCall.data.priority, false);
  const payIssue = await call("/driver/support/payment", {
    method: "POST",
    token,
    body: { note: "Thursday payout is short", amount: 4 },
  });
  assert.strictEqual(payIssue.status, 200);
  assert.strictEqual(payIssue.data.message, "Dispatch has this payment report.");
  const cardNote = await call("/driver/support/payment", {
    method: "POST",
    token,
    body: { note: "card 4111 1111 1111 1111" },
  });
  assert.strictEqual(cardNote.status, 400);
  const share = await call("/driver/safety/report", { method: "POST", token, body: { type: "share", note: "" } });
  assert.strictEqual(share.status, 200);
  assert.ok(share.data.sharePath);
  const thumb = await call(`${share.data.sharePath}/thumb?vote=up`);
  assert.strictEqual(thumb.status, 200);

  const skippedReview = await call("/jobs/monthly-review", { method: "POST", body: { now: "2026-11-25T12:00:00" } });
  assert.strictEqual(skippedReview.status, 200);
  assert.strictEqual(skippedReview.data.ran, false);
  const monthReview = await call("/jobs/monthly-review", { method: "POST", body: { now: "2026-12-01T12:00:00" } });
  assert.strictEqual(monthReview.status, 200);
  assert.strictEqual(monthReview.data.ran, true);
  const levelView = await call("/driver/level", { token });
  assert.ok(Array.isArray(levelView.data.ratings));
  assert.ok(Array.isArray(levelView.data.latePickups));

  const spanish = await call("/auth/driver/login", {
    method: "POST",
    headers: { "accept-language": "es" },
    body: { email: "missing@example.com", password: "nope" },
  });
  assert.strictEqual(spanish.status, 401);
  assert.strictEqual(spanish.data.error, "No se pudo entrar.");
  const chinese = await call("/driver/level", { token, headers: { "accept-language": "zh" } });
  assert.ok(chinese.data.rewards.some((item) => String(item).includes("周四")));

  const chatSignup = await call("/auth/driver/signup", {
    method: "POST",
    body: { name: "Chat Driver", email: "chat-driver@example.com", password: "PopDrivers123!", deviceId: "chat-phone" },
  });
  assert.strictEqual(chatSignup.status, 201);
  const chatToken = chatSignup.data.token;
  const posted = await call("/driver/dispatch/chat", {
    method: "POST",
    token: chatToken,
    body: { text: "Where is the restaurant door?" },
  });
  assert.strictEqual(posted.status, 200);
  assert.strictEqual(posted.data.messages[0].from, "driver");
  assert.strictEqual(posted.data.messages[0].text, "Where is the restaurant door?");
  const emergency = await call("/driver/safety/report", {
    method: "POST",
    token: chatToken,
    body: { type: "emergency", note: "Emergency call", lat: 37.77, lng: -122.42 },
  });
  assert.strictEqual(emergency.status, 200);
  assert.strictEqual(emergency.data.dial, "tel:911");
  assert.ok(emergency.data.reportedAt);
  assert.strictEqual(emergency.data.location.lat, 37.77);
  const starterLine = await call("/driver/support/call", { method: "POST", token: chatToken });
  assert.strictEqual(starterLine.data.priority, false);
  const admin = await call("/auth/admin/login", {
    method: "POST",
    body: { email: "admin@popdrivers.example", password: "PopDrivers123!" },
  });
  assert.strictEqual(admin.status, 200);
  const who = await call("/me", { token: chatToken });
  const raised = await call(`/admin/drivers/${who.data.driver.id}/level`, {
    method: "POST",
    token: admin.data.token,
    body: { level: "gold", reason: "priority line check" },
  });
  assert.strictEqual(raised.status, 200);
  const goldLine = await call("/driver/support/call", { method: "POST", token: chatToken });
  assert.strictEqual(goldLine.status, 200);
  assert.strictEqual(goldLine.data.display, "(415) 555-0188");
  assert.strictEqual(goldLine.data.priority, true);
  const desk = await call("/admin/payment-issues", { token: admin.data.token });
  assert.ok(desk.data.issues.some((item) => item.note === "Thursday payout is short"));
  const removed = await call("/driver/account/delete", { method: "POST", token: chatToken, body: { confirm: "DELETE" } });
  assert.strictEqual(removed.status, 200);
  assert.strictEqual(removed.data.deleted, true);
  const signedOut = await call("/driver/dispatch/chat", { token: chatToken });
  assert.strictEqual(signedOut.status, 401);

  const fs = require("fs");
  const photoPath = require("path");
  const { storePrivatePhoto, reencode, privateDir } = require("../src/photos");
  const photoRaw = jpeg.encode({ data: Buffer.alloc(16, 255), width: 2, height: 2 }, 50);
  const exif = Buffer.from([0xff, 0xe1, 0x00, 0x08, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00]);
  const marked = Buffer.concat([Buffer.from(photoRaw.data).subarray(0, 2), exif, Buffer.from(photoRaw.data).subarray(2)]);
  assert.ok(marked.includes(Buffer.from("Exif")));
  const clean = reencode(marked);
  assert.ok(!clean.includes(Buffer.from("Exif")));
  const tiny = jpeg.encode({ data: Buffer.alloc(16, 180), width: 2, height: 2 }, 50);
  const photo64 = Buffer.from(tiny.data).toString("base64");
  const noProfile = await call("/driver/profile/photo", { method: "POST", token, body: {} });
  assert.strictEqual(noProfile.status, 400);
  const profile = await call("/driver/profile/photo", { method: "POST", token, body: { photoBase64: photo64 } });
  assert.strictEqual(profile.status, 200);
  assert.strictEqual(profile.data.photoRecheck, true);
  assert.ok(profile.data.identity);
  assert.ok(["matched", "pending_review", "pending_provider", "failed"].includes(profile.data.identity.status));
  assert.ok(!JSON.stringify(profile.data).includes("privateId"));
  const savedPhoto = await call("/driver/profile/photo", { token });
  assert.strictEqual(savedPhoto.status, 200);
  assert.ok(savedPhoto.data.photoBase64.length > 20);
  assert.ok(!JSON.stringify(savedPhoto.data).includes("privateId"));
  const filed = await call("/driver/documents", { token });
  assert.strictEqual(filed.data.documents.find((item) => item.type === "insurance").state, "expiring");
  const updated = await call("/driver/documents/insurance", { method: "POST", token, body: { photoBase64: photo64 } });
  assert.strictEqual(updated.status, 200);
  assert.strictEqual(updated.data.documents.find((item) => item.type === "insurance").state, "in_review");
  assert.ok(!JSON.stringify(updated.data).includes("privateId"));
  const unknownDoc = await call("/driver/documents/passport", { method: "POST", token, body: { photoBase64: photo64 } });
  assert.strictEqual(unknownDoc.status, 400);

  const { update: updateStore } = require("../src/store");
  updateStore((db) => {
    const shift = db.shifts.find((item) => item.id === "shift_soon");
    shift.start = new Date(Date.now() + 20 * 60 * 60 * 1000).toISOString();
    shift.end = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    shift.bookedBy = null;
  });
  const openShifts = await call("/driver/shifts", { token });
  assert.strictEqual(openShifts.status, 200);
  assert.strictEqual(openShifts.data.shifts.find((item) => item.id === "shift_soon").open, true);
  const booked = await call("/driver/shifts/shift_soon/book", { method: "POST", token });
  assert.strictEqual(booked.status, 200);
  assert.strictEqual(booked.data.shift.bookedByMe, true);
  const cancelled = await call("/driver/shifts/shift_soon/cancel", { method: "POST", token });
  assert.strictEqual(cancelled.status, 200);
  assert.strictEqual(cancelled.data.shift.bookedByMe, false);
  assert.strictEqual(cancelled.data.shift.open, true);

  const reminders = await call("/jobs/document-reminders", { method: "POST", body: { now: new Date().toISOString() } });
  assert.strictEqual(reminders.status, 200);
  assert.ok(reminders.data.sent >= 1);
  const inboxAfterReminders = await call("/driver/inbox", { token });
  assert.ok((inboxAfterReminders.data.messages || []).some((item) => String(item.title || "").toLowerCase().includes("document")));
  const jobsStatus = await call("/jobs/status");
  assert.strictEqual(jobsStatus.status, 200);
  assert.ok(jobsStatus.data.lastDocumentReminder);

  const payoutView = await call("/driver/payout", { token });
  assert.strictEqual(payoutView.status, 200);
  assert.strictEqual(payoutView.data.account.status, "verified");
  assert.strictEqual(payoutView.data.account.bankLast4, "4242");
  assert.ok(payoutView.data.tax.w9.status === "accepted" || payoutView.data.tax.w9.status === "submitted");
  assert.ok(Array.isArray(payoutView.data.tax.forms));
  const bgStartSeed = await call("/driver/background-check/start", { method: "POST", token });
  assert.strictEqual(bgStartSeed.status, 200);
  assert.strictEqual(bgStartSeed.data.backgroundCheck.status, "clear");
  const funnelSignup = await call("/auth/driver/signup", {
    method: "POST",
    body: { name: "Funnel Driver", email: "funnel-driver@example.com", password: "PopDrivers123!", deviceId: "funnel-phone" },
  });
  assert.strictEqual(funnelSignup.status, 201);
  const funnelToken = funnelSignup.data.token;
  const onboardPixels = Buffer.alloc(64 * 64 * 4, 140);
  const tinyOnboard = jpeg.encode({ data: onboardPixels, width: 64, height: 64 }, 70);
  const selfie64 = Buffer.from(tinyOnboard.data).toString("base64");
  const blockedOnboard = await call("/driver/onboarding", {
    method: "POST",
    token: funnelToken,
    body: { name: "Funnel Driver", vehicle: "bicycle", trainingComplete: true, selfieBase64: selfie64, documents: [] },
  });
  assert.strictEqual(blockedOnboard.status, 400);
  assert.ok(String(blockedOnboard.data.error).toLowerCase().includes("background"));
  const bgStart = await call("/driver/background-check/start", { method: "POST", token: funnelToken });
  assert.strictEqual(bgStart.status, 200);
  assert.strictEqual(bgStart.data.backgroundCheck.status, "pending_provider");
  assert.ok(!JSON.stringify(bgStart.data).toLowerCase().includes("ssn"));
  const bgDone = await call("/driver/background-check/complete", { method: "POST", token: funnelToken, body: { result: "clear" } });
  assert.strictEqual(bgDone.status, 200);
  assert.strictEqual(bgDone.data.backgroundCheck.status, "clear");
  const stillBlocked = await call("/driver/onboarding", {
    method: "POST",
    token: funnelToken,
    body: { name: "Funnel Driver", vehicle: "bicycle", trainingComplete: true, selfieBase64: selfie64, documents: [] },
  });
  assert.strictEqual(stillBlocked.status, 400);
  assert.ok(String(stillBlocked.data.error).toLowerCase().includes("payout"));
  await call("/driver/payout/onboard", { method: "POST", token: funnelToken, body: {} });
  const funnelPay = await call("/driver/payout/onboard/complete", {
    method: "POST",
    token: funnelToken,
    body: { legalName: "Funnel Driver", bankName: "Demo Bank", accountLast4: "1111", routingLast4: "2222" },
  });
  assert.strictEqual(funnelPay.status, 200);
  const submitted = await call("/driver/onboarding", {
    method: "POST",
    token: funnelToken,
    body: { name: "Funnel Driver", vehicle: "bicycle", trainingComplete: true, selfieBase64: selfie64, documents: [] },
  });
  assert.strictEqual(submitted.status, 200);
  assert.strictEqual(submitted.data.driver.status, "in_review");
  assert.strictEqual(submitted.data.checklist.backgroundCheck, true);
  assert.strictEqual(submitted.data.checklist.payout, true);

  const payoutSignup = await call("/auth/driver/signup", {
    method: "POST",
    body: { name: "Pay Driver", email: "pay-driver@example.com", password: "PopDrivers123!", deviceId: "pay-phone" },
  });
  assert.strictEqual(payoutSignup.status, 201);
  const payToken = payoutSignup.data.token;
  const emptyPayout = await call("/driver/payout", { token: payToken });
  assert.strictEqual(emptyPayout.status, 200);
  assert.strictEqual(emptyPayout.data.account.status, "not_started");
  const startedPay = await call("/driver/payout/onboard", { method: "POST", token: payToken, body: {} });
  assert.strictEqual(startedPay.status, 200);
  assert.strictEqual(startedPay.data.account.status, "requires_onboarding");
  const finishedPay = await call("/driver/payout/onboard/complete", {
    method: "POST",
    token: payToken,
    body: { legalName: "Pay Driver", bankName: "Demo Bank", accountLast4: "9988", routingLast4: "0210" },
  });
  assert.strictEqual(finishedPay.status, 200);
  assert.strictEqual(finishedPay.data.account.status, "verified");
  assert.strictEqual(finishedPay.data.account.bankLast4, "9988");
  assert.ok(!JSON.stringify(finishedPay.data).includes("tokenHash"));
  const w9 = await call("/driver/tax/w9", {
    method: "POST",
    token: payToken,
    body: {
      legalName: "Pay Driver",
      tinLast4: "4321",
      entityType: "individual",
      addressLine: "10 Mission St",
      city: "San Francisco",
      state: "CA",
      postalCode: "94105",
      certified: true,
    },
  });
  assert.strictEqual(w9.status, 200);
  assert.strictEqual(w9.data.w9.status, "submitted");
  assert.strictEqual(w9.data.w9.tinLast4, "4321");
  assert.ok(!JSON.stringify(w9.data).includes("ssn"));
  const taxYear = await call("/driver/tax/forms/2026?format=json", { token });
  assert.ok([200, 404].includes(taxYear.status));
  if (taxYear.status === 200) {
    assert.ok(String(taxYear.data.csv).includes("1099-NEC"));
    assert.ok(!String(taxYear.data.csv).includes("Social Security"));
  }
  const safetyHome = await call("/driver/safety", { token: payToken });
  assert.strictEqual(safetyHome.status, 200);
  assert.deepStrictEqual(safetyHome.data.contacts, []);
  const addedContact = await call("/driver/safety/contacts", {
    method: "POST",
    token: payToken,
    body: { name: "Casey Friend", phone: "+15555550222", relationship: "friend" },
  });
  assert.strictEqual(addedContact.status, 200);
  assert.strictEqual(addedContact.data.contacts.length, 1);
  assert.strictEqual(addedContact.data.contacts[0].name, "Casey Friend");
  assert.ok(String(addedContact.data.contacts[0].dial).startsWith("tel:"));
  const contactId = addedContact.data.contacts[0].id;
  const removedContact = await call(`/driver/safety/contacts/${contactId}`, { method: "DELETE", token: payToken });
  assert.strictEqual(removedContact.status, 200);
  assert.strictEqual(removedContact.data.contacts.length, 0);

  const stored = storePrivatePhoto(marked.toString("base64"));
  assert.ok(stored.sha256);
  const saved = fs.readFileSync(photoPath.join(privateDir(), `${stored.id}.jpg`));
  assert.ok(!saved.includes(Buffer.from("Exif")));
  assert.ok(!JSON.stringify(stored).includes("photoBase64"));

  const ownerFresh = await restaurant("owner@papas.example", "1111");
  const counterFresh = await restaurant("counter@papas.example", "3333");
  const restaurantShifts = await call("/restaurant/shifts", { token: ownerFresh });
  assert.strictEqual(restaurantShifts.status, 200);
  assert.ok(Array.isArray(restaurantShifts.data.shifts));
  const postedShift = await call("/restaurant/shifts", {
    method: "POST",
    token: ownerFresh,
    body: {
      start: new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString(),
      end: new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString(),
      hourlyGuarantee: 24,
    },
  });
  assert.strictEqual(postedShift.status, 201);
  assert.strictEqual(postedShift.data.shift.hourlyGuarantee, 24);
  assert.strictEqual(postedShift.data.shift.status, "open");
  assert.ok(postedShift.data.shift.booking_opens_at_by_level.gold);
  const counterShiftDenied = await call("/restaurant/shifts", { token: counterFresh });
  assert.strictEqual(counterShiftDenied.status, 403);
  const cancelPosted = await call(`/restaurant/shifts/${postedShift.data.shift.id}/cancel`, {
    method: "POST",
    token: ownerFresh,
  });
  assert.strictEqual(cancelPosted.status, 200);
  assert.strictEqual(cancelPosted.data.cancelled, true);

  const trackingOrder = await call("/restaurant/orders", {
    method: "POST",
    token: ownerFresh,
    body: {
      customerName: "Taylor Guest",
      phone: "4155550177",
      address: "22 Market Street, San Francisco",
      bags: 1,
      tip: 3,
    },
  });
  assert.strictEqual(trackingOrder.status, 201);
  assert.ok(trackingOrder.data.order.trackingUrl.includes("/track/"));
  const sentTracking = await call(`/restaurant/orders/${trackingOrder.data.order.id}/send-tracking`, {
    method: "POST",
    token: ownerFresh,
  });
  assert.strictEqual(sentTracking.status, 200);
  assert.strictEqual(sentTracking.data.sent, true);
  assert.ok(sentTracking.data.order.trackingSentAt);
  assert.strictEqual(sentTracking.data.order.trackingSmsCount, 1);
  assert.ok(String(sentTracking.data.preview || "").includes("/track/"));

  server.close();
  console.log("api ok");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
