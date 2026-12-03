const crypto = require("crypto");
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const { ensure, update } = require("./store");
const rules = require("./rules");
const { localize } = require("./messages");
const { storePrivatePhoto, readPrivatePhoto } = require("./photos");
const maskedCalls = require("./maskedCalls");
const payouts = require("./payouts");
const identity = require("./identity");
const backgroundChecks = require("./backgroundChecks");
const jobs = require("./jobs");

const DEMO = process.env.DEMO_MODE !== "false";
const SECRET = process.env.JWT_SECRET || "pop-drivers-dev-secret";
const SUPPORT_DIAL = "4155550199";
const PRIORITY_DIAL = "4155550188";

function createApp() {
  ensure();
  const app = express();
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Pop-Signature, Accept-Language");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS");
    if (req.method === "OPTIONS") return res.sendStatus(204);
    const send = res.json.bind(res);
    res.json = (body) => send(localize(req, body));
    next();
  });
  app.use(
    express.json({
      limit: "6mb",
      verify: (req, _res, buf) => {
        req.rawBody = buf;
      },
    })
  );
  app.use((err, _req, res, next) => {
    if (err && err.type === "entity.parse.failed") {
      return res.status(400).json({ error: "That request could not be read." });
    }
    return next(err);
  });

  app.get("/health", (_req, res) => res.json({ ok: true }));

  app.get("/app/release", (req, res) => {
    const client = String(req.query.version || "0.0.0");
    const deviceId = String(req.query.deviceId || "device");
    const platform = String(req.query.platform || "").toLowerCase();
    const release = {
      version: process.env.APP_VERSION || "1.0.0",
      minVersion: process.env.APP_MIN_VERSION || "1.0.0",
      rolloutPercent: Number(process.env.APP_ROLLOUT_PERCENT || 100),
    };
    const inCohort = rules.inRollout(deviceId, release.rolloutPercent);
    const androidStoreUrl = process.env.ANDROID_STORE_URL || "https://play.google.com/store/apps/details?id=com.popdrivers.driver";
    const iosStoreUrl = process.env.IOS_STORE_URL || "https://apps.apple.com/app/id0000000000";
    res.json({
      ...release,
      inCohort,
      updateRequired: rules.versionBelow(client, release.minVersion) && inCohort,
      storeUrl: platform === "ios" ? iosStoreUrl : androidStoreUrl,
      androidStoreUrl,
      iosStoreUrl,
    });
  });

  app.post("/auth/driver/otp/request", (req, res) => {
    const phone = normalizePhone(req.body.phone);
    if (!phone) return res.status(400).json({ error: "Enter a phone number." });
    const result = update((db) => {
      const recent = db.otps.filter(
        (item) => item.phone === phone && Date.now() - new Date(item.sentAt).getTime() < 15 * 60 * 1000
      );
      if (recent.length >= 5) return { error: "Please wait and try again.", status: 429 };
      let driver = db.drivers.find((item) => item.phone === phone);
      if (!driver) {
        driver = newDriver(phone);
        db.drivers.push(driver);
      }
      const code = String(crypto.randomInt(100000, 999999));
      db.otps.push({
        phone,
        codeHash: bcrypt.hashSync(code, 6),
        sentAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
        attempts: 0,
      });
      audit(db, { actorId: driver.id, action: "driver_otp_sent", phoneLast4: phone.slice(-4) });
      return { devCode: DEMO ? code : undefined };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json({ ok: true, message: "If the number can be used, a code was sent.", ...result });
  });

  app.post("/auth/driver/otp/verify", (req, res) => {
    const phone = normalizePhone(req.body.phone);
    const code = String(req.body.code || "");
    const deviceId = String(req.body.deviceId || "device");
    const result = update((db) => {
      const otp = [...db.otps].reverse().find((item) => item.phone === phone);
      const driver = db.drivers.find((item) => item.phone === phone);
      const generic = { error: "Could not sign in.", status: 401 };
      if (driver && driver.status === "deleted") return { error: "This account was deleted.", status: 401 };
      if (!otp || !driver) return generic;
      if (new Date(otp.expiresAt).getTime() < Date.now() || otp.attempts >= 5) return generic;
      otp.attempts += 1;
      if (!bcrypt.compareSync(code, otp.codeHash)) return generic;
      const previous = driver.deviceId;
      const switched = Boolean(previous && previous !== deviceId);
      bindDriverDevice(db, driver, deviceId, switched);
      audit(db, { actorId: driver.id, action: "driver_sign_in" });
      return {
        token: signToken(driverToken(driver)),
        driver: publicDriver(driver),
        newDevice: switched,
        message: switched ? "A new phone signed in. Other phones were signed out." : undefined,
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/auth/driver/signup", (req, res) => {
    const email = normalizeEmail(req.body.email);
    const password = String(req.body.password || "");
    const name = String(req.body.name || "").trim();
    if (!email) return res.status(400).json({ error: "Enter an email address." });
    if (password.length < 8) return res.status(400).json({ error: "Use a password of at least 8 characters." });
    if (!name) return res.status(400).json({ error: "Enter your name." });
    const result = update((db) => {
      if (db.drivers.some((item) => item.email && item.email.toLowerCase() === email)) {
        return { error: "That email is already in use.", status: 409 };
      }
      const driver = newDriver(placeholderPhone(db));
      driver.name = name;
      driver.firstName = name.split(/\s+/)[0] || name;
      driver.email = email;
      driver.passwordHash = bcrypt.hashSync(password, 8);
      driver.status = "action_needed";
      driver.trainingComplete = false;
      driver.vehicle = "bicycle";
      bindDriverDevice(db, driver, String(req.body.deviceId || "device"), false);
      db.drivers.push(driver);
      syncDriverEntities(db, driver);
      audit(db, { actorId: driver.id, action: "driver_email_signup" });
      return { token: signToken(driverToken(driver)), driver: publicDriver(driver) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.status(201).json(result);
  });

  app.post("/auth/driver/login", (req, res) => {
    const email = normalizeEmail(req.body.email);
    const password = String(req.body.password || "");
    const deviceId = String(req.body.deviceId || "device");
    if (!email || !password) return res.status(400).json({ error: "Enter your email and password." });
    const result = update((db) => {
      const driver = db.drivers.find((item) => item.email && item.email.toLowerCase() === email);
      if (driver && driver.status === "deleted") return { error: "This account was deleted.", status: 401 };
      if (!driver || !driver.passwordHash || !bcrypt.compareSync(password, driver.passwordHash)) {
        return { error: "Could not sign in.", status: 401 };
      }
      const previous = driver.deviceId;
      const switched = Boolean(previous && previous !== deviceId);
      bindDriverDevice(db, driver, deviceId, switched);
      audit(db, { actorId: driver.id, action: "driver_email_sign_in" });
      return {
        token: signToken(driverToken(driver)),
        driver: publicDriver(driver),
        newDevice: switched,
        message: switched ? "A new phone signed in. Other phones were signed out." : undefined,
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/auth/restaurant/signup", (req, res) => {
    const email = normalizeEmail(req.body.email);
    const password = String(req.body.password || "");
    const name = String(req.body.name || "").trim();
    const restaurantName = String(req.body.restaurantName || "").trim();
    const passwordError = restaurantPasswordError(password);
    if (!email) return res.status(400).json({ error: "Enter an email address." });
    if (passwordError) return res.status(400).json({ error: passwordError });
    if (!name) return res.status(400).json({ error: "Enter your name." });
    if (restaurantName.length < 2) return res.status(400).json({ error: "Enter the restaurant name." });
    const result = update((db) => {
      if (db.staff.some((item) => item.email === email)) {
        return { error: "That email is already in use.", status: 409 };
      }
      const businessPhone = normalizePhone(req.body.phone);
      const restaurant = {
        id: crypto.randomUUID(),
        name: restaurantName.slice(0, 80),
        zone: "mission",
        location: { lat: 37.7749, lng: -122.4194 },
        address: "San Francisco",
        phone: businessPhone,
        posSecret: crypto.randomBytes(16).toString("hex"),
        posConnected: false,
        posProvider: null,
      };
      const person = {
        id: crypto.randomUUID(),
        restaurantId: restaurant.id,
        name: name.slice(0, 80),
        email,
        role: "owner",
        pinHash: bcrypt.hashSync("1111", 8),
        passwordHash: bcrypt.hashSync(password, 8),
        sessionVersion: 1,
        active: true,
      };
      db.restaurants.push(restaurant);
      db.staff.push(person);
      audit(db, { actorId: person.id, action: "restaurant_email_signup", restaurantId: restaurant.id });
      return { token: signToken(staffToken(person)), staff: publicStaff(person, db) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.status(201).json(result);
  });

  app.post("/auth/restaurant/email-login", (req, res) => {
    const email = normalizeEmail(req.body.email);
    const password = String(req.body.password || "");
    if (!email || !password) return res.status(400).json({ error: "Enter your email and password." });
    const passwordError = restaurantPasswordError(password);
    if (passwordError) return res.status(400).json({ error: passwordError });
    const result = update((db) => {
      const person = db.staff.find((item) => item.email === email && item.active);
      if (!person || !bcrypt.compareSync(password, person.passwordHash)) {
        return { error: "Could not sign in.", status: 401 };
      }
      person.sessionVersion += 1;
      audit(db, { actorId: person.id, action: "restaurant_email_sign_in", restaurantId: person.restaurantId });
      return { token: signToken(staffToken(person)), staff: publicStaff(person, db) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/auth/restaurant/login", (req, res) => {
    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");
    const passwordError = restaurantPasswordError(password);
    if (passwordError) return res.status(400).json({ error: passwordError });
    const result = update((db) => {
      const person = db.staff.find((item) => item.email === email && item.active);
      if (!person || !bcrypt.compareSync(password, person.passwordHash)) {
        return { error: "Could not sign in.", status: 401 };
      }
      const ticket = crypto.randomUUID();
      db.pinTickets.push({
        id: ticket,
        staffId: person.id,
        expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      });
      return {
        pinRequired: true,
        loginTicket: ticket,
        name: person.name,
        restaurantName: db.restaurants.find((item) => item.id === person.restaurantId).name,
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/auth/restaurant/pin", (req, res) => {
    const result = update((db) => {
      const ticket = db.pinTickets.find((item) => item.id === req.body.loginTicket);
      if (!ticket || new Date(ticket.expiresAt).getTime() < Date.now()) {
        return { error: "Could not sign in.", status: 401 };
      }
      const person = db.staff.find((item) => item.id === ticket.staffId && item.active);
      if (!person || !bcrypt.compareSync(String(req.body.pin || ""), person.pinHash)) {
        return { error: "Could not sign in.", status: 401 };
      }
      db.pinTickets = db.pinTickets.filter((item) => item.id !== ticket.id);
      audit(db, { actorId: person.id, action: "restaurant_sign_in", restaurantId: person.restaurantId });
      return { token: signToken(staffToken(person)), staff: publicStaff(person, db) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/auth/admin/login", (req, res) => {
    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");
    const db = ensure();
    const admin = db.admins.find((item) => item.email === email);
    if (!admin || !bcrypt.compareSync(password, admin.passwordHash)) {
      return res.status(401).json({ error: "Could not sign in." });
    }
    res.json({ token: signToken({ sub: admin.id, role: "admin", sv: admin.sessionVersion }) });
  });

  app.get("/me", auth(), (req, res) => {
    if (req.user.role === "driver") return res.json({ role: "driver", driver: publicDriver(req.driver) });
    if (req.user.role === "admin") return res.json({ role: "admin" });
    res.json({ role: req.staff.role, staff: publicStaff(req.staff, ensure()) });
  });

  app.post("/driver/online", auth("driver"), (req, res) => {
    const online = Boolean(req.body.online);
    const result = update((db) => {
      const driver = fresh(db, req);
      if (online && driver.status !== "approved") {
        return { error: "Your account is not approved yet.", status: 403 };
      }
      if (online && expiredDoc(driver)) {
        return { error: "A required document has expired. You have been kept offline.", status: 403 };
      }
      const blocked = online ? rules.deviceProblem(req.body) : "";
      if (blocked) return { error: blocked, status: 403 };
      if (online && req.body.location) {
        const here = point(req.body.location);
        if (here) {
          if (!DEMO) {
            const jump = rules.locationJumpProblem(lastDriverLocation(driver), here);
            if (jump) return { error: jump, status: 403 };
          }
          rememberDriverLocation(driver, here);
          driver.location = here;
        }
      }
      driver.online = online;
      audit(db, { actorId: driver.id, action: online ? "driver_online" : "driver_offline" });
      const offer = online ? matchWaiting(db, driver) : null;
      return { online: driver.online, offer: offer ? offerPayload(db, offer) : null };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/offers", auth("driver"), (req, res) => {
    const payload = update((db) => {
      expireOffers(db);
      reopenSampleRequest(db);
      const driver = fresh(db, req);
      if (!driver.online) return { offers: [], openRequests: [] };
      const direct = db.offers.find(
        (item) => item.driverId === driver.id && item.status === "pending" && new Date(item.expiresAt) > new Date()
      );
      return {
        offers: direct ? [offerPayload(db, direct)] : [],
        openRequests: openRequestsFor(db, driver),
      };
    });
    res.json(payload);
  });

  app.post("/driver/offers/:id/accept", auth("driver"), (req, res) => {
    const result = update((db) => acceptOffer(db, fresh(db, req), req.params.id));
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/offers/:id/decline", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const offer = db.offers.find((item) => item.id === req.params.id && item.driverId === driver.id);
      if (!offer || offer.status !== "pending") return { error: "That offer is no longer available.", status: 409 };
      offer.status = "declined";
      const order = db.orders.find((item) => item.id === offer.orderId);
      order.declines.push(driver.id);
      audit(db, { actorId: driver.id, action: "offer_declined", orderId: order.id });
      return { ok: true, level: driver.level, lifetimeCompleted: driver.lifetimeCompleted };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/open/:orderId/accept", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const order = db.orders.find((item) => item.id === req.params.orderId);
      if (!order || order.status !== "requested" || order.driverId) {
        return { error: "That delivery is no longer open.", status: 409 };
      }
      if (!rules.canSeeOpenRequest(driver.level, order.requestedAt)) {
        return { error: "Gold drivers are still in their head start.", status: 403 };
      }
      if (!allows(driver, order)) return { error: "This delivery is outside your preferences.", status: 403 };
      const offer = {
        id: crypto.randomUUID(),
        orderId: order.id,
        driverId: driver.id,
        status: "pending",
        expiresAt: new Date(Date.now() + 30 * 1000).toISOString(),
      };
      db.offers.push(offer);
      return acceptOffer(db, driver, offer.id);
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/delivery/active", auth("driver"), (req, res) => {
    const db = ensure();
    const order = activeOrder(db, req.driver.id);
    res.json({ delivery: order ? driverView(db, order, true) : null });
  });

  app.post("/driver/delivery/arrived", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const order = mustActive(db, driver.id);
      if (order.error) return order;
      const blocked = rules.deviceProblem(req.body);
      if (blocked) return { error: blocked, status: 403 };
      const here = point(req.body);
      if (!here) return { error: "You need to be at the stop before this can be confirmed.", status: 400 };
      if (!DEMO) {
        const jump = rules.locationJumpProblem(lastDriverLocation(driver), here);
        if (jump) return { error: jump, status: 403 };
      }
      rememberDriverLocation(driver, here);
      let target = order.status === "picked_up" ? order.dropoff : order.restaurantLocation;
      const which = order.status === "picked_up" ? "dropoff" : "pickup";
      // Demo seed restaurants are in SF; always snap the stop to the courier phone GPS for testing.
      if (DEMO) {
        if (which === "pickup") {
          order.restaurantLocation = { lat: here.lat, lng: here.lng };
          target = order.restaurantLocation;
        } else {
          order.dropoff = { lat: here.lat, lng: here.lng };
          target = order.dropoff;
        }
      } else if (!rules.near(here, target)) {
        return { error: "You need to be at the stop before this can be confirmed.", status: 400 };
      }
      order.locationChecks[which] = true;
      if (which === "pickup") {
        order.status = "at_pickup";
        order.arrivedAt = new Date().toISOString();
      }
      audit(db, { actorId: order.driverId, action: "arrived", orderId: order.id, stop: which });
      return { delivery: driverView(db, order, true) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/not-ready", auth("driver"), (req, res) => {
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      if (order.status !== "at_pickup") return { error: "Arrive at the restaurant first.", status: 400 };
      if (order.kitchenLate) {
        return { delivery: driverView(db, order, true), note: "Wait pay is already on this order." };
      }
      const readyAt = new Date(order.readyAt || Date.now()).getTime();
      const graceEnds = readyAt + 10 * 60 * 1000;
      const now = Date.now();
      if (now < graceEnds && !(DEMO && req.body.force)) {
        const left = Math.max(1, Math.ceil((graceEnds - now) / 60000));
        return { error: `Wait pay starts ${left} minute(s) after the ready time.`, status: 400 };
      }
      const waitedAfterGrace = Math.max(0, Math.round((now - graceEnds) / 60000));
      const billable = DEMO && waitedAfterGrace === 0 ? 6 : waitedAfterGrace;
      order.pay.wait = rules.round(billable * 0.2);
      order.pay.driverTotal = rules.round(order.pay.driverBase + order.pay.driverMiles + order.pay.boost + order.pay.tip + order.pay.wait);
      order.pay.restaurantFee = rules.round(order.pay.restaurantFee + order.pay.wait);
      order.kitchenLate = true;
      order.waitPayStartedAt = new Date(graceEnds).toISOString();
      audit(db, { actorId: order.driverId, action: "kitchen_late", orderId: order.id, billableMinutes: billable });
      return { delivery: driverView(db, order, true), note: "Late food is not counted against your on-time record." };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/report-problem", auth("driver"), (req, res) => {
    const note = String(req.body.note || "").trim();
    if (note.length < 3) return res.status(400).json({ error: "Describe the restaurant problem." });
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      if (order.status !== "accepted" && order.status !== "at_pickup") {
        return { error: "Report a restaurant problem during pickup.", status: 400 };
      }
      db.safetyReports = db.safetyReports || [];
      const report = {
        id: crypto.randomUUID(),
        driverId: order.driverId,
        orderId: order.id,
        type: "restaurant",
        note: note.slice(0, 240),
        lat: Number(req.body.lat),
        lng: Number(req.body.lng),
        at: new Date().toISOString(),
      };
      db.safetyReports.push(report);
      audit(db, { actorId: order.driverId, action: "pickup_problem", orderId: order.id, note: report.note });
      return { ok: true, message: "Dispatch has the restaurant problem report.", delivery: driverView(db, order, true) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/pickup", auth("driver"), (req, res) => {
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      if (!order.locationChecks.pickup) return { error: "Confirm that you are at the restaurant first.", status: 400 };
      const items = cleanItems(order.items || []);
      if (items.length) {
        const selected = Array.isArray(req.body.itemChecks) ? req.body.itemChecks : [];
        const all = items.every((_, index) => selected[index] === true);
        if (!all) return { error: "Select each item that matches the bag.", status: 400 };
      } else if (!req.body.orderChecked) {
        return { error: "Complete the pickup checklist.", status: 400 };
      }
      if (!req.body.bagsChecked || !req.body.drinksChecked) {
        return { error: "Complete the pickup checklist.", status: 400 };
      }
      order.status = "picked_up";
      order.pickedUpAt = new Date().toISOString();
      audit(db, { actorId: order.driverId, action: "picked_up", orderId: order.id });
      return { delivery: driverView(db, order, true) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/call", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const order = mustActive(db, driver.id);
      if (order.error) return order;
      if (order.status !== "picked_up" && order.status !== "waiting_customer") {
        return { error: "Call the customer after pickup.", status: 400 };
      }
      const created = maskedCalls.createMaskedCallSession(db, {
        orderId: order.id,
        callerPhone: driver.phone,
        calleePhone: order.phone,
        purpose: "customer",
        actorId: driver.id,
      });
      if (created.error) return created;
      audit(db, {
        actorId: driver.id,
        action: "masked_call",
        orderId: order.id,
        sessionId: created.session.id,
        provider: created.session.provider,
      });
      return created.response;
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/call-restaurant", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const order = mustActive(db, driver.id);
      if (order.error) return order;
      if (order.status !== "accepted" && order.status !== "at_pickup") {
        return { error: "Call the restaurant during pickup.", status: 400 };
      }
      const restaurant = restaurantById(db, order.restaurantId);
      if (!restaurant) return { error: "Restaurant not found.", status: 404 };
      const created = maskedCalls.createMaskedCallSession(db, {
        orderId: order.id,
        callerPhone: driver.phone,
        calleePhone: restaurant.phone,
        purpose: "restaurant",
        actorId: driver.id,
      });
      if (created.error) return created;
      audit(db, {
        actorId: driver.id,
        action: "masked_restaurant_call",
        orderId: order.id,
        restaurantId: restaurant.id,
        sessionId: created.session.id,
        provider: created.session.provider,
      });
      return created.response;
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/twilio/voice", express.urlencoded({ extended: false }), (req, res) => {
    if (!maskedCalls.validateTwilioSignature(req)) {
      return res.status(403).type("text/plain").send("Forbidden");
    }
    const db = ensure();
    const session = maskedCalls.findSessionForInbound(db, req.body.From, req.body.To);
    if (!session) {
      return res.type("text/xml").send(maskedCalls.twimlReject("No active Pop Drivers call was found for this number."));
    }
    update((current) => {
      audit(current, {
        actorId: session.actorId,
        action: "masked_call_bridged",
        orderId: session.orderId,
        sessionId: session.id,
        purpose: session.purpose,
      });
    });
    res.type("text/xml").send(maskedCalls.twimlDial(session.calleePhone, session.proxyNumber));
  });

  app.get("/driver/support", auth("driver"), (req, res) => {
    const driver = ensure().drivers.find((item) => item.id === req.driver.id);
    res.json(supportLine(driver));
  });

  app.post("/driver/support/call", auth("driver"), (req, res) => {
    const driver = ensure().drivers.find((item) => item.id === req.driver.id);
    const line = supportLine(driver);
    update((current) => audit(current, { actorId: req.driver.id, action: line.priority ? "priority_support_call" : "support_call" }));
    res.json(line);
  });

  app.get("/driver/support/payment", auth("driver"), (req, res) => {
    const mine = (ensure().paymentIssues || []).filter((item) => item.driverId === req.driver.id).slice(-8).reverse();
    res.json({ reports: mine.map((item) => ({ id: item.id, note: item.note, amount: item.amount, at: item.at })) });
  });

  app.post("/driver/support/payment", auth("driver"), (req, res) => {
    const note = String(req.body.note || "").trim();
    if (note.length < 3) return res.status(400).json({ error: "Describe the payment problem." });
    if (hasAccountNumber(note)) {
      return res.status(400).json({ error: "Leave out card and bank numbers. Dispatch already has your account." });
    }
    let amount = null;
    if (req.body.amount !== undefined && req.body.amount !== null && req.body.amount !== "") {
      amount = Number(req.body.amount);
      if (!Number.isFinite(amount) || amount < 0 || amount > 10000) {
        return res.status(400).json({ error: "Enter the amount as a number." });
      }
      amount = rules.round(amount);
    }
    const db = ensure();
    let orderId = null;
    if (req.body.orderId) {
      const order = (db.orders || []).find((item) => item.id === req.body.orderId && item.driverId === req.driver.id);
      if (!order) return res.status(404).json({ error: "That delivery was not found." });
      orderId = order.id;
    }
    const report = {
      id: crypto.randomUUID(),
      driverId: req.driver.id,
      note: note.slice(0, 240),
      amount,
      orderId,
      at: new Date().toISOString(),
    };
    update((current) => {
      current.paymentIssues = current.paymentIssues || [];
      current.paymentIssues.push(report);
      audit(current, { actorId: req.driver.id, action: "payment_issue", note: report.note, orderId: orderId || undefined });
    });
    res.json({
      ok: true,
      message: "Dispatch has this payment report.",
      report: { id: report.id, note: report.note, amount: report.amount, at: report.at },
    });
  });

  app.post("/driver/delivery/text", auth("driver"), (req, res) => {
    const message = String(req.body.message || "").trim();
    if (message.length < 1) return res.status(400).json({ error: "Write a message first." });
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      order.texts = order.texts || [];
      order.texts.push({ at: new Date().toISOString(), body: message.slice(0, 240) });
      audit(db, { actorId: order.driverId, action: "masked_text", orderId: order.id });
      return { display: maskedCalls.formatDisplay(maskedCalls.CUSTOMER_PROXY_NUMBER), sent: true };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/mentor", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const bonus = rules.mentorBonus(driver.level);
      if (!bonus) return { error: "Mentoring pay is for Diamond drivers.", status: 403 };
      const order = mustActive(db, driver.id);
      if (order.error) return order;
      if (order.pay.mentorBonus) return { delivery: driverView(db, order, true, driver), note: "Mentoring pay is already on this order." };
      order.pay.mentorBonus = bonus;
      order.pay.driverTotal = rules.round(order.pay.driverTotal + bonus);
      audit(db, { actorId: driver.id, action: "mentor_bonus", orderId: order.id });
      return { delivery: driverView(db, order, true, driver), note: "Mentoring pay was added." };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/proof", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const order = mustActive(db, driver.id);
      if (order.error) return order;
      if (order.status !== "picked_up" && order.status !== "waiting_customer") {
        return { error: "Pick up the order before completing it.", status: 400 };
      }
      const here = point(req.body);
      if (!here) return { error: "You need to be near the drop-off to finish.", status: 400 };
      if (!DEMO) {
        const jump = rules.locationJumpProblem(lastDriverLocation(driver), here);
        if (jump) return { error: jump, status: 403 };
      }
      rememberDriverLocation(driver, here);
      if (DEMO) {
        order.dropoff = { lat: here.lat, lng: here.lng };
      } else if (!rules.near(here, order.dropoff)) {
        return { error: "You need to be near the drop-off to finish.", status: 400 };
      }
      if (needsDeliveryPin(order) && String(req.body.pin || "") !== String(order.pin || "")) {
        return { error: "Enter the customer PIN for this alcohol or high-value order.", status: 400 };
      }
      const blocked = rules.deviceProblem(req.body);
      if (blocked) return { error: blocked, status: 403 };
      const type = req.body.type === "handoff" ? "handoff" : "photo";
      let stored = null;
      if (type === "photo") {
        stored = storePrivatePhoto(req.body.photoBase64);
        if (stored.error) return { error: stored.error, status: 400 };
      }
      order.proof = {
        type,
        metadataStripped: true,
        reencoded: type === "photo",
        storedPrivately: type === "photo",
        sha256: stored ? stored.sha256 : null,
        privateId: stored ? stored.id : null,
      };
      order.locationChecks.dropoff = true;
      order.status = "delivered";
      order.deliveredAt = new Date().toISOString();
      if (!order.countedForLevel && order.locationChecks.pickup && order.locationChecks.dropoff) {
        order.countedForLevel = true;
        driver.lifetimeCompleted += 1;
        const previous = driver.level;
        driver.level = rules.levelFor(driver.lifetimeCompleted);
        if (driver.level !== previous) {
          driver.levelReachedAt = new Date().toISOString();
          db.levelEvents.push({
            id: crypto.randomUUID(),
            driverId: driver.id,
            from: previous,
            to: driver.level,
            reason: "milestone",
            actorId: "server",
            note: "Verified delivery with proof and location checks",
            at: new Date().toISOString(),
          });
          db.inbox.push({
            id: crypto.randomUUID(),
            driverId: driver.id,
            title: `You reached ${titleCase(driver.level)}`,
            body: "Your level is calculated on the server from finished deliveries only.",
            at: new Date().toISOString(),
          });
        }
        syncDriverEntities(db, driver);
      }
      driver.online = true;
      audit(db, { actorId: driver.id, action: "delivered", orderId: order.id });
      return { delivery: driverView(db, order, true), level: publicLevel(driver) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/unreachable", auth("driver"), (req, res) => {
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      if (order.status !== "picked_up") return { error: "This step is available after pickup.", status: 400 };
      order.status = "waiting_customer";
      order.waitingSince = new Date().toISOString();
      order.dispatchNotified = false;
      audit(db, { actorId: order.driverId, action: "customer_unreachable", orderId: order.id });
      return {
        delivery: driverView(db, order, true),
        waitMinutes: unreachableWaitMinutes(),
        note: "Wait with the order, then contact dispatch before returning.",
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/contact-dispatch", auth("driver"), (req, res) => {
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      if (order.status !== "waiting_customer") {
        return { error: "Start the can't-reach wait before contacting dispatch.", status: 400 };
      }
      order.dispatchNotified = true;
      order.dispatchNotifiedAt = new Date().toISOString();
      db.dispatchMessages = db.dispatchMessages || [];
      db.dispatchMessages.push({
        id: crypto.randomUUID(),
        driverId: order.driverId,
        from: "driver",
        text: `Can't reach customer on order ${orderCode(order.id)}. Waiting at drop-off.`,
        at: new Date().toISOString(),
        orderId: order.id,
      });
      audit(db, { actorId: order.driverId, action: "unreachable_dispatch", orderId: order.id });
      return {
        delivery: driverView(db, order, true),
        message: "Dispatch has the wait and your location for this delivery.",
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/delivery/return", auth("driver"), (req, res) => {
    const result = update((db) => {
      const order = mustActive(db, fresh(db, req).id);
      if (order.error) return order;
      if (order.status !== "waiting_customer") return { error: "Contact the customer before returning the order.", status: 400 };
      const waited = Date.now() - new Date(order.waitingSince || 0).getTime();
      const needMs = unreachableWaitMs();
      const demoBypass = DEMO && req.body.demo;
      if (!demoBypass && waited < needMs) {
        const left = Math.max(1, Math.ceil((needMs - waited) / 60000));
        return { error: `Wait ${left} more minute(s), then contact dispatch before returning.`, status: 400 };
      }
      if (!demoBypass && !order.dispatchNotified) {
        return { error: "Contact dispatch before returning the order.", status: 400 };
      }
      order.status = "returned";
      order.returnPay = 4;
      order.countedForLevel = false;
      audit(db, { actorId: order.driverId, action: "returned", orderId: order.id });
      return { delivery: driverView(db, order, true), paidReturn: 4 };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/earnings", auth("driver"), (req, res) => {
    const db = ensure();
    const detailed = db.orders
      .filter((item) => item.driverId === req.driver.id && ["delivered", "returned"].includes(item.status))
      .map((item) => ({
        id: item.id,
        restaurantName: restaurantById(db, item.restaurantId).name,
        status: item.status,
        at: item.deliveredAt || item.createdAt,
        pay: item.pay,
        returnPay: item.returnPay || 0,
        distanceMiles: item.distanceMiles || 0,
      }));
    const split = rules.earningsSplit(detailed);
    res.json({
      payday: "Thursday",
      today: split.today,
      week: split.week,
      miles: split.miles,
      pastWeeks: split.pastWeeks,
      deliveries: detailed,
      cashOutFee: rules.cashOutFee(req.driver.level, req.driver.cashoutsThisWeek),
      payouts: payoutHistory(db, req.driver.id),
    });
  });

  app.get("/driver/earnings/export", auth("driver"), (req, res) => {
    const db = ensure();
    const lines = ["date,restaurant,miles,pay,status"];
    db.orders
      .filter((item) => item.driverId === req.driver.id && ["delivered", "returned"].includes(item.status))
      .forEach((item) => {
        const pay = rules.round((item.pay?.driverTotal || 0) + (item.returnPay || 0));
        const name = restaurantById(db, item.restaurantId).name.replace(/,/g, " ");
        lines.push(`${item.deliveredAt || item.createdAt},${name},${item.distanceMiles || 0},${pay},${item.status}`);
      });
    const csv = lines.join("\n");
    const filename = `pop-drivers-mileage-${new Date().toISOString().slice(0, 10)}.csv`;
    if (String(req.get("accept") || "").includes("text/csv") && !req.query.format) {
      res.setHeader("content-disposition", `attachment; filename="${filename}"`);
      return res.type("text/csv").send(csv);
    }
    res.json({ csv, filename, rows: lines.length - 1 });
  });

  app.get("/driver/map", auth("driver"), (req, res) => {
    const db = ensure();
    const driver = req.driver;
    const rows = db.orders
      .filter((item) => item.driverId === driver.id && ["delivered", "returned"].includes(item.status))
      .map((item) => ({
        at: item.deliveredAt || item.createdAt,
        pay: item.pay,
        returnPay: item.returnPay || 0,
        distanceMiles: item.distanceMiles || 0,
      }));
    const split = rules.earningsSplit(rows);
    const here = driver.location || { lat: 37.7749, lng: -122.4194 };
    res.json({
      earningsToday: split.today,
      zone: { name: "Your zone", lat: here.lat, lng: here.lng, radiusMiles: 2 },
      restaurants: db.restaurants.map((item) => ({ name: item.name, lat: item.location.lat, lng: item.location.lng })),
      rushAreas: [{ name: "Downtown rush", lat: here.lat + 0.01, lng: here.lng + 0.01, radiusMiles: 0.6, boost: 1 }],
    });
  });

  app.post("/driver/cashout", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      if (!driver.bankLast4 && driver.payoutAccount?.status !== "verified") {
        return { error: "Finish payout setup before cash-out.", status: 400 };
      }
      if (driver.pendingPayout && new Date(driver.pendingPayout.holdUntil).getTime() > Date.now()) {
        return { error: "The new payout account is still on the 48-hour hold.", status: 400 };
      }
      const fee = rules.cashOutFee(driver.level, driver.cashoutsThisWeek);
      if (fee === 0 && driver.level === "silver") driver.cashoutsThisWeek += 1;
      else if (fee > 0) driver.cashoutsThisWeek += 1;
      const amount = rules.round(Math.max(0, Number(req.body.amount) || rules.earningsSplit(
        (db.orders || [])
          .filter((item) => item.driverId === driver.id && ["delivered", "returned"].includes(item.status))
          .map((item) => ({
            at: item.deliveredAt || item.createdAt,
            pay: item.pay,
            returnPay: item.returnPay || 0,
            distanceMiles: item.distanceMiles || 0,
          }))
      ).week));
      db.payoutEvents = db.payoutEvents || [];
      const event = {
        id: crypto.randomUUID(),
        driverId: driver.id,
        type: "instant_cashout",
        amount: rules.round(Math.max(0, amount - fee)),
        fee,
        bankLast4: driver.bankLast4 || null,
        at: new Date().toISOString(),
      };
      db.payoutEvents.push(event);
      audit(db, { actorId: driver.id, action: "cashout", fee, amount: event.amount });
      return {
        fee,
        amount: event.amount,
        payout: event,
        message: fee === 0 ? "Instant cash-out is free at your level." : `Instant cash-out fee is $${fee.toFixed(2)}.`,
      };
    });
    if (result.error) return res.status(result.status || 400).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/level", auth("driver"), (req, res) => {
    const db = ensure();
    const quality = rules.reviewQuality(req.driver, db.orders);
    const lines = qualityLines(db, req.driver);
    res.json({ ...publicLevel(req.driver, db, quality), ratings: lines.ratings, latePickups: lines.latePickups });
  });

  app.post("/jobs/monthly-review", (req, res) => {
    const now = DEMO && req.body && req.body.now ? new Date(req.body.now) : new Date();
    const result = update((db) => jobs.applyMonthlyReview(db, now, syncDriverEntities));
    res.json(result);
  });

  app.post("/jobs/document-reminders", (req, res) => {
    const now = DEMO && req.body && req.body.now ? new Date(req.body.now) : new Date();
    const result = update((db) => jobs.applyDocumentReminders(db, now));
    res.json(result);
  });

  app.get("/jobs/status", (_req, res) => {
    const db = ensure();
    res.json({
      lastQualityReview: db.lastQualityReview || null,
      lastDocumentReminder: db.lastDocumentReminder || null,
      intervalMs: Number(process.env.JOBS_INTERVAL_MS || 60 * 60 * 1000),
      scheduler: Boolean(app.locals.jobsStarted),
    });
  });

  app.post("/driver/level/dispute", auth("driver"), (req, res) => {
    const note = String(req.body.note || "").trim();
    const targetId = String(req.body.targetId || "").trim();
    const targetType = req.body.targetType === "late" ? "late" : "rating";
    if (note.length < 5) return res.status(400).json({ error: "Tell us what should be reviewed." });
    if (!targetId) return res.status(400).json({ error: "Choose the rating or late pickup to dispute." });
    const result = update((db) => {
      const driver = fresh(db, req);
      const lines = qualityLines(db, driver);
      const target = targetType === "late"
        ? lines.latePickups.find((item) => item.id === targetId)
        : lines.ratings.find((item) => item.id === targetId);
      if (!target) return { error: "That rating or late pickup was not found.", status: 404 };
      const age = Date.now() - new Date(target.at).getTime();
      if (age > 7 * 24 * 60 * 60 * 1000) {
        return { error: "You can dispute an item within 7 days of when it counted.", status: 400 };
      }
      const already = (db.disputes || []).find(
        (item) => item.driverId === driver.id && item.targetId === targetId && item.targetType === targetType
      );
      if (already) return { error: "That item was already disputed.", status: 409 };
      db.disputes.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        note,
        targetId,
        targetType,
        targetAt: target.at,
        at: new Date().toISOString(),
      });
      audit(db, { actorId: driver.id, action: "level_dispute", targetId, targetType });
      return { ok: true, message: "Dispatch has your dispute for that item." };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/shifts", auth("driver"), (req, res) => {
    const db = ensure();
    res.json({
      shifts: (db.shifts || [])
        .filter((shift) => !shift.cancelledAt)
        .map((shift) => shiftView(shift, req.driver, db)),
    });
  });

  app.post("/driver/shifts/:id/book", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const shift = ensureShiftBookingWindows(
        (db.shifts || []).find((item) => item.id === req.params.id && !item.cancelledAt)
      );
      if (!shift) return { error: "Shift not found.", status: 404 };
      if (shift.bookedBy) return { error: "That shift is already booked.", status: 409 };
      const opensAt = shift.booking_opens_at_by_level?.[driver.level];
      if (!opensAt) return { error: "Restaurant shifts open at Silver.", status: 403 };
      if (Date.now() < new Date(opensAt).getTime()) {
        return { error: "This shift is not open for your level yet.", status: 403 };
      }
      shift.bookedBy = driver.id;
      audit(db, { actorId: driver.id, action: "shift_booked", shiftId: shift.id });
      return { shift: shiftView(shift, driver, db) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/shifts/:id/cancel", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const shift = db.shifts.find((item) => item.id === req.params.id);
      if (!shift) return { error: "Shift not found.", status: 404 };
      if (shift.bookedBy !== driver.id) return { error: "That shift is not on your bookings.", status: 403 };
      if (new Date(shift.start).getTime() <= Date.now()) {
        return { error: "This shift has already started.", status: 409 };
      }
      shift.bookedBy = null;
      audit(db, { actorId: driver.id, action: "shift_cancelled", shiftId: shift.id });
      return { shift: shiftView(shift, driver, db) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/inbox", auth("driver"), (req, res) => {
    const db = ensure();
    res.json({
      messages: db.inbox
        .filter((item) => item.driverId === req.driver.id)
        .sort((a, b) => new Date(b.at) - new Date(a.at)),
    });
  });

  app.get("/driver/preferences", auth("driver"), (req, res) => {
    res.json(preferenceView(ensure(), req.driver));
  });

  app.get("/driver/account/devices", auth("driver"), (req, res) => {
    const driver = req.driver;
    res.json({
      currentDeviceId: driver.deviceId || null,
      devices: (driver.devices || []).slice().reverse().map((item) => ({
        deviceId: item.deviceId,
        label: item.label || "Phone",
        lastSeenAt: item.lastSeenAt,
        current: item.deviceId === driver.deviceId,
      })),
    });
  });

  app.post("/driver/account/sign-out-everywhere", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.sessionVersion += 1;
      driver.deviceId = null;
      driver.devices = [];
      syncDriverEntities(db, driver);
      audit(db, { actorId: driver.id, action: "sign_out_everywhere" });
      return { ok: true, message: "Every phone was signed out." };
    });
    res.json(result);
  });

  app.put("/driver/preferences", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const body = req.body || {};
      const favorites = Array.isArray(body.favorites) ? body.favorites.map(String).slice(0, 3) : driver.preferences.favorites || [];
      if (["car", "motorcycle", "bicycle"].includes(body.vehicle)) driver.vehicle = body.vehicle;
      driver.preferences = {
        maxDistance: driver.preferences.maxDistance,
        alcoholOk: Boolean(body.alcoholOk),
        largeOk: Boolean(body.largeOk),
        zones: Array.isArray(body.zones) ? body.zones.map(String).slice(0, 5) : driver.preferences.zones,
        favorites: rules.LEVEL_RANK[driver.level] >= rules.LEVEL_RANK.platinum ? favorites : [],
      };
      syncDriverEntities(db, driver);
      audit(db, { actorId: driver.id, action: "preferences_saved" });
      return preferenceView(db, driver);
    });
    res.json(result);
  });

  app.get("/driver/payout", auth("driver"), async (req, res) => {
    if (payouts.stripeConfigured() && req.driver.payoutAccount?.accountId) {
      const refreshed = await payouts.refreshStripeStatus(req.driver);
      if (refreshed.error) return res.status(refreshed.status || 502).json({ error: refreshed.error });
      if (refreshed.patch) {
        update((db) => {
          const driver = fresh(db, req);
          driver.payoutAccount = { ...(driver.payoutAccount || {}), ...refreshed.patch };
          if (refreshed.patch.status === "verified" && refreshed.patch.bankLast4) {
            driver.bankLast4 = refreshed.patch.bankLast4;
          }
        });
      }
    }
    const db = ensure();
    const driver = db.drivers.find((item) => item.id === req.driver.id) || req.driver;
    res.json({
      account: payouts.publicAccount(driver.payoutAccount, driver.pendingPayout),
      tax: payouts.publicTax(driver.taxProfile, payouts.yearFormsForDriver(db, driver.id)),
    });
  });

  app.post("/driver/payout/onboard", auth("driver"), async (req, res) => {
    const started = await payouts.startOnboarding(req.driver, {
      returnUrl: req.body.returnUrl,
      refreshUrl: req.body.refreshUrl,
    });
    if (started.error) return res.status(started.status || 502).json({ error: started.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.payoutAccount = {
        ...(driver.payoutAccount || payouts.emptyAccount()),
        provider: started.provider,
        accountId: started.accountId,
        status: started.status,
        onboardingUrl: started.onboardingUrl || null,
        updatedAt: new Date().toISOString(),
      };
      audit(db, { actorId: driver.id, action: "payout_onboard_started", note: started.provider });
      return {
        account: payouts.publicAccount(driver.payoutAccount, driver.pendingPayout),
        message: started.message,
      };
    });
    res.json(result);
  });

  app.post("/driver/payout/onboard/complete", auth("driver"), (req, res) => {
    if (payouts.stripeConfigured()) {
      return res.status(400).json({ error: "Finish payout setup with the provider link, then refresh status." });
    }
    const completed = payouts.completeDemoOnboarding(req.body || {});
    if (completed.error) return res.status(completed.status).json({ error: completed.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      const previous = driver.bankLast4;
      const holdUntil = previous
        ? new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString()
        : null;
      driver.payoutAccount = completed.account;
      if (previous && previous !== completed.account.bankLast4) {
        driver.pendingPayout = {
          last4: completed.account.bankLast4,
          holdUntil,
          previousLast4: previous,
          bankName: completed.account.bankName,
        };
        db.inbox.push({
          id: crypto.randomUUID(),
          driverId: driver.id,
          title: "Payout account change",
          body: "A new payout account was requested. The first payout waits 48 hours. If this was not you, call support.",
          at: new Date().toISOString(),
        });
      } else {
        driver.bankLast4 = completed.account.bankLast4;
        driver.pendingPayout = null;
      }
      maybeAdvanceOnboarding(driver);
      audit(db, { actorId: driver.id, action: previous ? "payout_change_completed" : "payout_onboard_completed" });
      return {
        account: payouts.publicAccount(driver.payoutAccount, driver.pendingPayout),
        driver: publicDriver(driver),
        checklist: onboardingChecklist(driver),
      };
    });
    res.json(result);
  });

  app.post("/driver/payout/change", auth("driver"), (req, res) => {
    const phone = req.driver.phone;
    const code = String(req.body.code || "");
    const last4 = String(req.body.last4 || "");
    const bankName = String(req.body.bankName || "").trim().slice(0, 60);
    if (!/^\d{4}$/.test(last4)) return res.status(400).json({ error: "Enter the last 4 digits only." });
    const result = update((db) => {
      const driver = fresh(db, req);
      const otp = [...db.otps].reverse().find((item) => item.phone === phone);
      if (!otp || new Date(otp.expiresAt).getTime() < Date.now() || !bcrypt.compareSync(code, otp.codeHash)) {
        return { error: "Enter a current code from your phone.", status: 401 };
      }
      const holdUntil = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
      driver.pendingPayout = { last4, holdUntil, previousLast4: driver.bankLast4, bankName: bankName || null };
      if (driver.payoutAccount) {
        driver.payoutAccount = {
          ...driver.payoutAccount,
          status: "pending_change",
          updatedAt: new Date().toISOString(),
        };
      }
      audit(db, { actorId: driver.id, action: "payout_change_requested" });
      db.inbox.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        title: "Payout account change",
        body: "A new payout account was requested. The first payout waits 48 hours. If this was not you, call support.",
        at: new Date().toISOString(),
      });
      return {
        pending: driver.pendingPayout,
        account: payouts.publicAccount(driver.payoutAccount, driver.pendingPayout),
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/driver/tax", auth("driver"), (req, res) => {
    const db = ensure();
    const driver = db.drivers.find((item) => item.id === req.driver.id) || req.driver;
    res.json(payouts.publicTax(driver.taxProfile, payouts.yearFormsForDriver(db, driver.id)));
  });

  app.post("/driver/tax/w9", auth("driver"), (req, res) => {
    const submitted = payouts.submitW9(req.body || {});
    if (submitted.error) return res.status(submitted.status).json({ error: submitted.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.taxProfile = {
        ...(driver.taxProfile || payouts.emptyTax()),
        w9: submitted.w9,
      };
      audit(db, { actorId: driver.id, action: "tax_w9_submitted" });
      db.inbox.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        title: "W-9 received",
        body: "Your W-9 attestation is on file. Year-end forms use this legal name and TIN last 4 only.",
        at: new Date().toISOString(),
      });
      return payouts.publicTax(driver.taxProfile, payouts.yearFormsForDriver(db, driver.id));
    });
    res.json(result);
  });

  app.get("/driver/tax/forms/:year", auth("driver"), (req, res) => {
    const db = ensure();
    const exported = payouts.taxFormCsv(db, req.driver, req.params.year);
    if (exported.error) return res.status(exported.status).json({ error: exported.error });
    if (String(req.get("accept") || "").includes("text/csv") && !req.query.format) {
      res.setHeader("content-disposition", `attachment; filename="${exported.filename}"`);
      return res.type("text/csv").send(exported.csv);
    }
    res.json(exported);
  });

  app.get("/driver/documents", auth("driver"), (req, res) => {
    res.json({ documents: documentViews(req.driver), vehicle: req.driver.vehicle });
  });

  app.get("/driver/profile/photo", auth("driver"), (req, res) => {
    const file = readPrivatePhoto(req.driver.photoPrivateId || req.driver.profilePhotoId);
    if (!file) return res.status(404).json({ error: "No profile photo yet." });
    res.json({ photoBase64: file.toString("base64") });
  });

  app.post("/driver/profile/photo", auth("driver"), (req, res) => {
    const stored = storePrivatePhoto(req.body.photoBase64, "Take a profile photo with the camera.");
    if (stored.error) return res.status(400).json({ error: stored.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.photoPrivateId = stored.id;
      driver.profilePhotoId = stored.id;
      const license = (driver.documents || []).find((item) => item.type === "license" && item.privateId);
      const check = identity.verifySelfie({
        selfieId: stored.id,
        licenseId: license?.privateId || null,
        driverId: driver.id,
      });
      driver.identityCheck = check;
      // Photo changes always need a selfie re-check before restaurants see the new photo.
      driver.photoRecheck = true;
      audit(db, { actorId: driver.id, action: "photo_recheck", note: check.status });
      return {
        photoRecheck: driver.photoRecheck,
        identity: identity.publicCheck(check),
        driver: publicDriver(driver),
      };
    });
    res.json(result);
  });

  app.get("/driver/identity", auth("driver"), (req, res) => {
    res.json({ identity: identity.publicCheck(req.driver.identityCheck) });
  });

  app.post("/driver/identity/complete", auth("driver"), (req, res) => {
    const completed = identity.completeProvider(req.driver.identityCheck, { passed: req.body.passed !== false });
    if (completed.error) return res.status(completed.status).json({ error: completed.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.identityCheck = completed.check;
      driver.photoRecheck = completed.check.status !== "matched";
      maybeAdvanceOnboarding(driver);
      audit(db, { actorId: driver.id, action: "identity_provider_complete", note: completed.check.status });
      return { identity: identity.publicCheck(driver.identityCheck), driver: publicDriver(driver) };
    });
    res.json(result);
  });

  app.post("/driver/documents/:type", auth("driver"), (req, res) => {
    const type = String(req.params.type || "");
    if (!["license", "registration", "insurance"].includes(type)) {
      return res.status(400).json({ error: "That document is not on file." });
    }
    const stored = storePrivatePhoto(req.body.photoBase64, "Take a photo of the document with the camera.");
    if (stored.error) return res.status(400).json({ error: stored.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.documents = driver.documents || [];
      let doc = driver.documents.find((item) => item.type === type);
      if (!doc) {
        doc = {
          type,
          expiresAt: new Date(Date.now() + 200 * 24 * 60 * 60 * 1000).toISOString(),
          status: "in_review",
          remindersSent: [],
        };
        driver.documents.push(doc);
      }
      doc.status = "in_review";
      doc.privateId = stored.id;
      doc.remindersSent = [];
      audit(db, { actorId: driver.id, action: "document_submitted", note: type });
      return { documents: documentViews(driver), vehicle: driver.vehicle };
    });
    res.json(result);
  });

  app.get("/driver/background-check", auth("driver"), (req, res) => {
    res.json({ backgroundCheck: backgroundChecks.publicCheck(req.driver.backgroundCheck) });
  });

  app.post("/driver/background-check/start", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      if (driver.backgroundCheck?.status === "clear") {
        return { backgroundCheck: backgroundChecks.publicCheck(driver.backgroundCheck), driver: publicDriver(driver) };
      }
      const started = backgroundChecks.start(driver);
      driver.backgroundCheck = started.check;
      audit(db, { actorId: driver.id, action: "background_check_started", note: started.check.provider });
      return {
        backgroundCheck: backgroundChecks.publicCheck(driver.backgroundCheck),
        driver: publicDriver(driver),
      };
    });
    res.json(result);
  });

  app.post("/driver/background-check/complete", auth("driver"), (req, res) => {
    const completed = backgroundChecks.complete(req.driver.backgroundCheck, { result: req.body.result || "clear" });
    if (completed.error) return res.status(completed.status).json({ error: completed.error });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.backgroundCheck = completed.check;
      maybeAdvanceOnboarding(driver);
      audit(db, { actorId: driver.id, action: "background_check_completed", note: completed.check.status });
      return {
        backgroundCheck: backgroundChecks.publicCheck(driver.backgroundCheck),
        driver: publicDriver(driver),
      };
    });
    res.json(result);
  });

  app.post("/webhooks/background-check", (req, res) => {
    const driverId = String(req.body.driverId || req.body.ref || "");
    if (!driverId) return res.status(400).json({ error: "Missing driver reference." });
    const result = update((db) => {
      const driver = db.drivers.find((item) => item.id === driverId);
      if (!driver) return { error: "Driver not found.", status: 404 };
      const applied = backgroundChecks.applyWebhook(driver.backgroundCheck, req.body);
      if (applied.error) return applied;
      driver.backgroundCheck = applied.check;
      maybeAdvanceOnboarding(driver);
      audit(db, { actorId: "provider", action: "background_check_webhook", targetId: driver.id, note: applied.check.status });
      // Never persist SSN from provider payloads.
      return { ok: true, status: applied.check.status };
    });
    if (result.error) return res.status(result.status || 400).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/onboarding", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      if (driver.status === "approved") return { driver: publicDriver(driver), checklist: onboardingChecklist(driver) };
      driver.name = String(req.body.name || driver.name || "").slice(0, 80) || driver.name;
      driver.firstName = driver.name.split(" ")[0] || "Driver";
      driver.vehicle = ["car", "motorcycle", "bicycle"].includes(req.body.vehicle) ? req.body.vehicle : driver.vehicle;
      driver.trainingComplete = Boolean(req.body.trainingComplete);
      if (driver.vehicle !== "bicycle") {
        const uploads = Array.isArray(req.body.documents) ? req.body.documents : [];
        const byType = {};
        for (const item of uploads) {
          const type = ["license", "registration", "insurance"].includes(item.type) ? item.type : null;
          if (!type || !item.photoBase64) continue;
          const stored = storePrivatePhoto(item.photoBase64, `Upload your ${type}.`);
          if (stored.error) return { error: stored.error, status: 400 };
          byType[type] = {
            type,
            expiresAt: item.expiresAt || daysFromNow(200),
            status: "in_review",
            privateId: stored.id,
            sha256: stored.sha256,
            uploadedAt: new Date().toISOString(),
            remindersSent: [],
          };
        }
        const existing = (driver.documents || []).filter((doc) => !byType[doc.type]);
        driver.documents = [...existing, ...Object.values(byType)];
        const needed = ["license", "registration", "insurance"];
        const have = needed.every((type) => (driver.documents || []).some((doc) => doc.type === type && (doc.privateId || doc.status)));
        if (driver.trainingComplete && !have) {
          return { error: "Upload license, registration, and insurance photos for this vehicle.", status: 400 };
        }
      } else {
        driver.documents = [];
      }
      if (req.body.selfieBase64) {
        const stored = storePrivatePhoto(req.body.selfieBase64, "Take a profile selfie with the camera.");
        if (stored.error) return { error: stored.error, status: 400 };
        driver.profilePhotoId = stored.id;
        driver.photoPrivateId = stored.id;
        const license = (driver.documents || []).find((item) => item.type === "license" && item.privateId);
        const check = identity.verifySelfie({
          selfieId: stored.id,
          licenseId: license?.privateId || null,
          driverId: driver.id,
        });
        driver.identityCheck = check;
        driver.photoRecheck = true;
      }
      if (driver.trainingComplete && !driver.profilePhotoId && !req.body.selfieBase64) {
        return { error: "Take a profile selfie before submitting.", status: 400 };
      }
      if (driver.trainingComplete) {
        const blocked = onboardingBlockReason(driver);
        if (blocked) {
          driver.status = "action_needed";
          return {
            error: blocked,
            status: 400,
            driver: publicDriver(driver),
            identity: identity.publicCheck(driver.identityCheck),
            backgroundCheck: backgroundChecks.publicCheck(driver.backgroundCheck),
            payout: payouts.publicAccount(driver.payoutAccount, driver.pendingPayout),
            checklist: onboardingChecklist(driver),
          };
        }
        driver.status = "in_review";
      } else {
        driver.status = "action_needed";
      }
      syncDriverEntities(db, driver);
      audit(db, { actorId: driver.id, action: "onboarding_saved", status: driver.status });
      return {
        driver: publicDriver(driver),
        identity: identity.publicCheck(driver.identityCheck),
        backgroundCheck: backgroundChecks.publicCheck(driver.backgroundCheck),
        payout: payouts.publicAccount(driver.payoutAccount, driver.pendingPayout),
        checklist: onboardingChecklist(driver),
      };
    });
    if (result.error) {
      return res.status(result.status).json({
        error: result.error,
        driver: result.driver,
        identity: result.identity,
        backgroundCheck: result.backgroundCheck,
        payout: result.payout,
        checklist: result.checklist,
      });
    }
    res.json(result);
  });

  app.get("/driver/safety", auth("driver"), (req, res) => {
    res.json({
      actions: ["Call emergency services", "Share this trip with dispatch", "Report an unsafe address", "Report a restaurant problem"],
      tips: [
        "Share the trip before a late drop-off.",
        "Call emergency services first if you are in danger, then tell dispatch.",
        "Keep at least one emergency contact current.",
      ],
      contacts: emergencyContactViews(req.driver),
    });
  });

  app.post("/driver/safety/contacts", auth("driver"), (req, res) => {
    const name = String(req.body.name || "").trim().slice(0, 60);
    const phone = String(req.body.phone || "").replace(/[^\d+]/g, "").slice(0, 20);
    const relationship = ["family", "friend", "partner", "other"].includes(req.body.relationship)
      ? req.body.relationship
      : "other";
    if (name.length < 2) return res.status(400).json({ error: "Enter a contact name." });
    if (phone.replace(/\D/g, "").length < 10) return res.status(400).json({ error: "Enter a valid phone number." });
    const result = update((db) => {
      const driver = fresh(db, req);
      driver.emergencyContacts = Array.isArray(driver.emergencyContacts) ? driver.emergencyContacts : [];
      if (driver.emergencyContacts.length >= 5) {
        return { error: "You can save up to 5 emergency contacts.", status: 400 };
      }
      driver.emergencyContacts.push({
        id: crypto.randomUUID(),
        name,
        phone,
        relationship,
      });
      audit(db, { actorId: driver.id, action: "emergency_contact_added" });
      return { contacts: emergencyContactViews(driver) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.delete("/driver/safety/contacts/:id", auth("driver"), (req, res) => {
    const result = update((db) => {
      const driver = fresh(db, req);
      const before = Array.isArray(driver.emergencyContacts) ? driver.emergencyContacts.length : 0;
      driver.emergencyContacts = (driver.emergencyContacts || []).filter((item) => item.id !== req.params.id);
      if (driver.emergencyContacts.length === before) {
        return { error: "That contact was not found.", status: 404 };
      }
      audit(db, { actorId: driver.id, action: "emergency_contact_removed" });
      return { contacts: emergencyContactViews(driver) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/driver/safety/report", auth("driver"), (req, res) => {
    const note = String(req.body.note || "").trim();
    const kind = ["incident", "unsafe_address", "restaurant", "share", "emergency"].includes(req.body.type) ? req.body.type : "incident";
    if (kind !== "share" && kind !== "emergency" && note.length < 3) {
      return res.status(400).json({ error: "Tell dispatch what happened." });
    }
    const db = ensure();
    const order = activeOrder(db, req.driver.id);
    const here = point(req.body);
    const reportedAt = new Date().toISOString();
    update((current) => {
      current.safetyReports = current.safetyReports || [];
      current.safetyReports.push({
        id: crypto.randomUUID(),
        driverId: req.driver.id,
        type: kind,
        note: note.slice(0, 240),
        at: reportedAt,
        location: here,
        orderId: order ? order.id : null,
      });
      audit(current, { actorId: req.driver.id, action: `safety_${kind}`, note: note.slice(0, 240), orderId: order ? order.id : undefined });
    });
    res.json({
      ok: true,
      type: kind,
      reportedAt,
      location: here,
      dial: kind === "emergency" ? "tel:911" : null,
      message: kind === "share"
        ? "Trip share is ready."
        : kind === "emergency"
          ? "Emergency services can be called from this phone. Dispatch has the time and place."
          : "Dispatch has the time and your report.",
      sharePath: order ? `/track/${order.trackingToken}` : null,
    });
  });

  app.get("/driver/dispatch/chat", auth("driver"), (req, res) => {
    const db = ensure();
    res.json({ messages: chatFor(db, req.driver.id) });
  });

  app.post("/driver/dispatch/chat", auth("driver"), (req, res) => {
    const text = String(req.body.text || "").trim();
    if (text.length < 1) return res.status(400).json({ error: "Write a message first." });
    const result = update((db) => {
      const driver = fresh(db, req);
      db.dispatchMessages = db.dispatchMessages || [];
      db.dispatchMessages.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        from: "driver",
        text: text.slice(0, 500),
        at: new Date().toISOString(),
      });
      audit(db, { actorId: driver.id, action: "dispatch_message" });
      return { messages: chatFor(db, driver.id) };
    });
    res.json(result);
  });

  app.post("/driver/account/delete", auth("driver"), (req, res) => {
    if (String(req.body.confirm || "") !== "DELETE") {
      return res.status(400).json({ error: "Type DELETE to confirm." });
    }
    const result = update((db) => {
      const driver = fresh(db, req);
      if (activeOrder(db, driver.id)) {
        return { error: "Finish or return the active delivery before deleting the account.", status: 409 };
      }
      driver.status = "deleted";
      driver.deletedAt = new Date().toISOString();
      driver.email = `deleted+${driver.id}@pop-drivers.invalid`;
      driver.phone = "";
      driver.name = "Deleted driver";
      driver.firstName = "Deleted";
      driver.passwordHash = "";
      driver.online = false;
      driver.sessionVersion += 1;
      driver.bankLast4 = null;
      driver.pendingPayout = null;
      driver.payoutAccount = null;
      driver.backgroundCheck = null;
      driver.emergencyContacts = [];
      driver.taxProfile = null;
      audit(db, { actorId: driver.id, action: "account_deleted" });
      return { deleted: true };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/restaurant/orders", auth("owner", "manager", "counter"), (req, res) => {
    const db = ensure();
    const baseUrl = publicBaseUrl(req);
    const orders = db.orders
      .filter((item) => item.restaurantId === req.staff.restaurantId)
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
      .map((item) => restaurantOrder(db, item, { baseUrl }));
    res.json({ orders });
  });

  app.post("/restaurant/orders", auth("owner", "manager", "counter"), (req, res) => {
    const result = update((db) => createOrder(db, req.staff, req.body || {}, { baseUrl: publicBaseUrl(req) }));
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.status(201).json(result);
  });

  app.get("/restaurant/orders/:id", auth("owner", "manager", "counter"), (req, res) => {
    const db = ensure();
    const order = ownedOrder(db, req);
    if (!order) return res.status(404).json({ error: "Order not found." });
    res.json({ order: restaurantOrder(db, order, { baseUrl: publicBaseUrl(req) }) });
  });

  app.post("/restaurant/orders/:id/request-driver", auth("owner", "manager", "counter"), (req, res) => {
    const result = update((db) => {
      const staff = freshStaff(db, req);
      const order = ownedOrder(db, req);
      if (!order) return { error: "Order not found.", status: 404 };
      if (order.status !== "created") return { error: "A driver has already been requested.", status: 409 };
      order.status = "requested";
      order.requestedAt = new Date().toISOString();
      audit(db, { actorId: staff.id, action: "driver_requested", orderId: order.id, restaurantId: staff.restaurantId });
      matchWaiting(db, null);
      return { order: restaurantOrder(db, order, { baseUrl: publicBaseUrl(req) }) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/restaurant/orders/:id/ready", auth("owner", "manager", "counter"), (req, res) => {
    const result = update((db) => {
      const order = ownedOrder(db, req);
      if (!order) return { error: "Order not found.", status: 404 };
      if (["delivered", "returned", "cancelled"].includes(order.status)) {
        return { error: "This order can no longer be marked ready.", status: 409 };
      }
      order.kitchenReady = true;
      if (new Date(order.readyAt).getTime() > Date.now()) order.readyAt = new Date().toISOString();
      audit(db, { actorId: req.staff.id, action: "kitchen_ready", orderId: order.id });
      return { order: restaurantOrder(db, order, { baseUrl: publicBaseUrl(req) }) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/restaurant/orders/:id/cancel", auth("owner", "manager"), (req, res) => {
    const result = update((db) => {
      const order = ownedOrder(db, req);
      if (!order) return { error: "Order not found.", status: 404 };
      if (["delivered", "returned", "cancelled"].includes(order.status)) {
        return { error: "This order can no longer be cancelled.", status: 409 };
      }
      order.status = "cancelled";
      db.offers.forEach((offer) => {
        if (offer.orderId === order.id && offer.status === "pending") offer.status = "cancelled";
      });
      audit(db, { actorId: req.staff.id, action: "order_cancelled", orderId: order.id });
      return { order: restaurantOrder(db, order, { baseUrl: publicBaseUrl(req) }) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/restaurant/orders/:id/rate", auth("owner", "manager", "counter"), (req, res) => {
    const stars = Number(req.body.stars);
    if (!(stars >= 1 && stars <= 5)) return res.status(400).json({ error: "Choose a rating from 1 to 5." });
    const result = update((db) => {
      const order = ownedOrder(db, req);
      if (!order) return { error: "Order not found.", status: 404 };
      if (order.status !== "delivered") return { error: "Rate the driver after delivery.", status: 400 };
      order.rating = stars;
      audit(db, { actorId: req.staff.id, action: "driver_rated", orderId: order.id });
      return { order: restaurantOrder(db, order, { baseUrl: publicBaseUrl(req) }) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/restaurant/orders/:id/send-tracking", auth("owner", "manager", "counter"), (req, res) => {
    const result = update((db) => {
      const staff = freshStaff(db, req);
      const order = ownedOrder(db, req);
      if (!order) return { error: "Order not found.", status: 404 };
      if (["cancelled", "returned"].includes(order.status)) {
        return { error: "This order can no longer send a tracking text.", status: 409 };
      }
      const restaurant = restaurantById(db, staff.restaurantId);
      const trackingUrl = `${publicBaseUrl(req)}/track/${order.trackingToken}`;
      const custom = String(req.body.message || "").trim();
      const body =
        custom.slice(0, 200) ||
        `Pop-Drivers: Track your delivery from ${restaurant.name}: ${trackingUrl}`;
      order.trackingSms = order.trackingSms || [];
      const recent = order.trackingSms.filter((item) => Date.now() - new Date(item.at).getTime() < 60 * 1000);
      if (recent.length >= 3) return { error: "Please wait a minute before sending another tracking text.", status: 429 };
      const entry = {
        id: crypto.randomUUID(),
        at: new Date().toISOString(),
        body: body.slice(0, 320),
        toLast4: String(order.phone || "").replace(/\D/g, "").slice(-4),
        byStaffId: staff.id,
        channel: "sms-demo",
      };
      order.trackingSms.push(entry);
      order.trackingSentAt = entry.at;
      audit(db, { actorId: staff.id, action: "tracking_sms_sent", orderId: order.id, restaurantId: staff.restaurantId });
      return {
        order: restaurantOrder(db, order, { baseUrl: publicBaseUrl(req) }),
        sent: true,
        message: "Tracking text queued for the customer.",
        preview: entry.body,
      };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/restaurant/shifts", auth("owner", "manager"), (req, res) => {
    const db = ensure();
    const shifts = (db.shifts || [])
      .filter((item) => item.restaurantId === req.staff.restaurantId && !item.cancelledAt)
      .sort((a, b) => new Date(a.start) - new Date(b.start))
      .map((item) => restaurantShiftView(db, item));
    res.json({
      shifts,
      rules: {
        silverOpensHoursEarly: 24,
        goldOpensHoursEarly: 48,
        note: "Drivers at Silver and above can book. Gold and higher get a 48-hour head start.",
      },
    });
  });

  app.post("/restaurant/shifts", auth("owner", "manager"), (req, res) => {
    const start = new Date(req.body.start || "").getTime();
    const end = new Date(req.body.end || "").getTime();
    const hourlyGuarantee = Number(req.body.hourlyGuarantee);
    if (!Number.isFinite(start) || !Number.isFinite(end)) {
      return res.status(400).json({ error: "Choose a valid shift start and end time." });
    }
    if (end <= start) return res.status(400).json({ error: "Shift end must be after the start." });
    if (start < Date.now() - 5 * 60 * 1000) {
      return res.status(400).json({ error: "Shift start must be in the future." });
    }
    if (!(hourlyGuarantee >= 10 && hourlyGuarantee <= 80)) {
      return res.status(400).json({ error: "Hourly guarantee must be between $10 and $80." });
    }
    if (end - start > 12 * 60 * 60 * 1000) {
      return res.status(400).json({ error: "Keep a shift to 12 hours or less." });
    }
    const result = update((db) => {
      const staff = freshStaff(db, req);
      const shift = {
        id: `shift_${crypto.randomBytes(6).toString("hex")}`,
        restaurantId: staff.restaurantId,
        start: new Date(start).toISOString(),
        end: new Date(end).toISOString(),
        hourlyGuarantee: rules.round(hourlyGuarantee),
        bookedBy: null,
        booking_opens_at_by_level: rules.bookingOpensAtByLevel(new Date(start).toISOString()),
        createdBy: staff.id,
        createdAt: new Date().toISOString(),
        cancelledAt: null,
      };
      db.shifts = db.shifts || [];
      db.shifts.push(shift);
      audit(db, { actorId: staff.id, action: "shift_created", shiftId: shift.id, restaurantId: staff.restaurantId });
      return { shift: restaurantShiftView(db, shift) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.status(201).json(result);
  });

  app.post("/restaurant/shifts/:id/cancel", auth("owner", "manager"), (req, res) => {
    const result = update((db) => {
      const staff = freshStaff(db, req);
      const shift = (db.shifts || []).find(
        (item) => item.id === req.params.id && item.restaurantId === staff.restaurantId && !item.cancelledAt
      );
      if (!shift) return { error: "Shift not found.", status: 404 };
      if (new Date(shift.start).getTime() <= Date.now()) {
        return { error: "This shift has already started.", status: 409 };
      }
      shift.cancelledAt = new Date().toISOString();
      shift.bookedBy = null;
      audit(db, { actorId: staff.id, action: "shift_cancelled_by_restaurant", shiftId: shift.id, restaurantId: staff.restaurantId });
      return { shift: restaurantShiftView(db, shift), cancelled: true };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/restaurant/billing", auth("owner", "manager"), (req, res) => {
    const db = ensure();
    const restaurant = restaurantById(db, req.staff.restaurantId);
    const owner = db.staff.find((item) => item.restaurantId === restaurant.id && item.role === "owner" && item.active);
    const week = invoiceWeek(new Date());
    const lines = db.orders
      .filter((item) => item.restaurantId === restaurant.id && item.status === "delivered" && item.pay)
      .filter((item) => {
        const day = laDayKey(new Date(item.deliveredAt || item.createdAt));
        return day >= week.start && day <= week.end;
      })
      .sort((a, b) => new Date(a.deliveredAt || a.createdAt) - new Date(b.deliveredAt || b.createdAt))
      .map((item) => {
        const deliveryFee = item.pay.restaurantFee;
        const tip = item.tip || 0;
        return {
          id: item.id,
          orderNumber: orderCode(item.id),
          at: item.deliveredAt || item.createdAt,
          requestedLabel: invoiceStamp(item.deliveredAt || item.createdAt),
          type: item.payType || "online",
          address: item.address,
          deliveryFee,
          tip,
          total: rules.round(deliveryFee + tip),
        };
      });
    const deliveryFees = rules.round(lines.reduce((sum, line) => sum + line.deliveryFee, 0));
    const tips = rules.round(lines.reduce((sum, line) => sum + line.tip, 0));
    const totalOwed = rules.round(deliveryFees + tips);
    const csv = invoiceCsv(restaurant.name, lines);
    res.json({
      invoice: {
        number: invoiceCode(restaurant.id, week.start),
        restaurantName: restaurant.name,
        restaurantAddress: restaurant.address,
        restaurantEmail: owner ? owner.email : req.staff.email,
        periodLabel: `${longDay(week.start)} to ${longDay(week.end)}`,
        dueLabel: longDay(week.due),
        createdLabel: invoiceStamp(new Date().toISOString()),
        deliveries: lines.length,
        deliveryFees,
        tips,
        totalOwed,
        lines,
        csv,
      },
      note: "Tips are paid in full to the driver. Card numbers are not stored.",
    });
  });

  app.get("/restaurant/staff", auth("owner"), (req, res) => {
    const db = ensure();
    res.json({
      staff: db.staff
        .filter((item) => item.restaurantId === req.staff.restaurantId)
        .map((item) => ({ id: item.id, name: item.name, email: item.email, role: item.role, active: item.active })),
    });
  });

  app.post("/restaurant/staff", auth("owner"), (req, res) => {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").toLowerCase().trim();
    const role = req.body.role;
    if (!name || !email.includes("@")) return res.status(400).json({ error: "Name and email are required." });
    if (!["manager", "counter"].includes(role)) return res.status(400).json({ error: "Choose manager or counter staff." });
    const result = update((db) => {
      if (db.staff.some((item) => item.email === email)) return { error: "That email is already in use.", status: 409 };
      const person = {
        id: crypto.randomUUID(),
        restaurantId: req.staff.restaurantId,
        name,
        email,
        role,
        pinHash: bcrypt.hashSync("3333", 8),
        passwordHash: bcrypt.hashSync("PopDrivers123!", 8),
        sessionVersion: 1,
        active: true,
      };
      db.staff.push(person);
      audit(db, { actorId: req.staff.id, action: "staff_invited", targetId: person.id, role });
      return { staff: { id: person.id, name, email, role, temporaryPassword: "PopDrivers123!", pin: "3333" } };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.status(201).json(result);
  });

  app.delete("/restaurant/staff/:id", auth("owner"), (req, res) => {
    const result = update((db) => {
      const person = db.staff.find((item) => item.id === req.params.id && item.restaurantId === req.staff.restaurantId);
      if (!person) return { error: "Staff member not found.", status: 404 };
      if (person.role === "owner") return { error: "The owner account cannot be removed here.", status: 400 };
      person.active = false;
      person.sessionVersion += 1;
      audit(db, { actorId: req.staff.id, action: "staff_removed", targetId: person.id });
      return { ok: true };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/restaurant/pos/connect", auth("owner"), (req, res) => {
    const provider = String(req.body.provider || "").slice(0, 40);
    if (!provider) return res.status(400).json({ error: "Choose the POS your restaurant uses." });
    const result = update((db) => {
      const restaurant = db.restaurants.find((item) => item.id === req.staff.restaurantId);
      restaurant.posConnected = true;
      restaurant.posProvider = provider;
      audit(db, { actorId: req.staff.id, action: "pos_connected", provider });
      return { posConnected: true, posProvider: provider };
    });
    res.json(result);
  });

  app.get("/restaurant/settings", auth("owner", "manager", "counter"), (req, res) => {
    const db = ensure();
    const restaurant = restaurantById(db, req.staff.restaurantId);
    if (!restaurant) return res.status(404).json({ error: "Restaurant not found." });
    res.json({
      settings: restaurantSettingsView(restaurant),
      canEdit: req.staff.role === "owner" || req.staff.role === "manager",
      masking: {
        twilioConfigured: maskedCalls.twilioConfigured(),
        proxyDisplay: maskedCalls.formatDisplay(maskedCalls.PROXY_NUMBER),
      },
    });
  });

  app.put("/restaurant/settings", auth("owner", "manager"), (req, res) => {
    const phone = normalizePhone(req.body.phone);
    if (!phone) return res.status(400).json({ error: "Enter a valid business phone number." });
    const result = update((db) => {
      const restaurant = restaurantById(db, req.staff.restaurantId);
      if (!restaurant) return { error: "Restaurant not found.", status: 404 };
      restaurant.phone = phone;
      if (req.body.address !== undefined) {
        const address = String(req.body.address || "").trim().slice(0, 160);
        if (address) restaurant.address = address;
      }
      audit(db, { actorId: req.staff.id, action: "restaurant_settings_updated", restaurantId: restaurant.id, phoneLast4: phone.slice(-4) });
      return { settings: restaurantSettingsView(restaurant) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/pos/webhook", (req, res) => {
    const result = update((db) => {
      const restaurant = db.restaurants.find((item) => item.id === req.body.restaurantId);
      if (!restaurant) {
        audit(db, { actorId: "pos", action: "pos_unknown_restaurant" });
        return { error: "Unknown restaurant.", status: 404 };
      }
      const expected = crypto.createHmac("sha256", restaurant.posSecret).update(req.rawBody).digest("hex");
      const given = String(req.get("x-pop-signature") || "");
      if (!safeEqual(expected, given)) {
        audit(db, { actorId: "pos", action: "pos_bad_signature", restaurantId: restaurant.id });
        return { error: "Webhook could not be verified.", status: 401 };
      }
      const sentAt = new Date(req.body.sentAt).getTime();
      if (!sentAt || Math.abs(Date.now() - sentAt) > 5 * 60 * 1000) {
        return { error: "Webhook is too old.", status: 401 };
      }
      if (!req.body.nonce || db.nonces.includes(req.body.nonce)) {
        audit(db, { actorId: "pos", action: "pos_replay", restaurantId: restaurant.id });
        return { error: "Webhook was already used.", status: 409 };
      }
      db.nonces.push(req.body.nonce);
      const created = createOrder(db, { id: "pos", restaurantId: restaurant.id }, req.body);
      if (created.error) return created;
      created.order.source = "pos";
      audit(db, { actorId: "pos", action: "pos_order_imported", orderId: created.order.id, restaurantId: restaurant.id });
      return created;
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.status(201).json(result);
  });

  app.get("/track/:token", (req, res) => {
    const db = ensure();
    const order = db.orders.find((item) => item.trackingToken === req.params.token);
    if (!order || ["delivered", "cancelled", "returned"].includes(order.status)) {
      return res.status(404).send(trackPage("This tracking link has expired."));
    }
    const restaurant = restaurantById(db, order.restaurantId);
    const driver = db.drivers.find((item) => item.id === order.driverId);
    const payload = {
      restaurantName: restaurant.name,
      driverFirstName: driver ? driver.firstName : "A driver",
      status: order.status,
    };
    if (req.accepts(["html", "json"]) === "html") {
      return res.send(
        trackPage(
          `${payload.restaurantName}. Driver: ${payload.driverFirstName}. Status: ${payload.status}.`,
          order.trackingToken
        )
      );
    }
    res.json(payload);
  });

  app.get("/track/:token/thumb", (req, res) => {
    const vote = req.query.vote === "down" ? "down" : "up";
    const result = update((db) => {
      const order = db.orders.find((item) => item.trackingToken === req.params.token);
      if (!order || ["delivered", "cancelled", "returned"].includes(order.status)) {
        return { error: "This tracking link has expired.", status: 404 };
      }
      order.customerThumb = vote;
      audit(db, { actorId: "customer", action: "customer_thumb", orderId: order.id, note: vote });
      return { ok: true };
    });
    if (result.error) return res.status(result.status).send(trackPage(result.error));
    res.send(trackPage(vote === "up" ? "Thanks. The restaurant can see your thumbs-up." : "Thanks. Dispatch can see your thumbs-down."));
  });

  app.get("/admin", (_req, res) => {
    res.type("html").send(adminPage());
  });

  app.get("/admin/drivers", auth("admin"), (_req, res) => {
    const db = ensure();
    res.json({
      drivers: db.drivers.map((driver) => ({
        id: driver.id,
        name: driver.name,
        phoneLast4: String(driver.phone || "").slice(-4),
        status: driver.status,
        level: driver.level,
        lifetimeCompleted: driver.lifetimeCompleted,
        maxDistance: driver.preferences && driver.preferences.maxDistance,
      })),
    });
  });

  app.post("/admin/drivers/:id/miles", auth("admin"), (req, res) => {
    const miles = Number(req.body.maxDistance);
    if (!Number.isFinite(miles) || miles < 1 || miles > 30) {
      return res.status(400).json({ error: "Enter a distance from 1 to 30 miles." });
    }
    const result = update((db) => {
      const driver = db.drivers.find((item) => item.id === req.params.id);
      if (!driver) return { error: "Driver not found.", status: 404 };
      driver.preferences = driver.preferences || {};
      driver.preferences.maxDistance = miles;
      audit(db, { actorId: req.user.sub, action: "max_distance_set", targetId: driver.id, note: String(miles) });
      return { ok: true, maxDistance: miles };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/admin/drivers/:id/approve", auth("admin"), (req, res) => {
    const result = update((db) => {
      const driver = db.drivers.find((item) => item.id === req.params.id);
      if (!driver) return { error: "Driver not found.", status: 404 };
      driver.status = "approved";
      audit(db, { actorId: req.user.sub, action: "driver_approved", targetId: driver.id });
      return { driver: { id: driver.id, status: driver.status } };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/admin/drivers/:id/dispatch", auth("admin"), (req, res) => {
    const text = String(req.body.text || "").trim();
    if (text.length < 1) return res.status(400).json({ error: "Write a message first." });
    const result = update((db) => {
      const driver = db.drivers.find((item) => item.id === req.params.id);
      if (!driver) return { error: "Driver not found.", status: 404 };
      db.dispatchMessages = db.dispatchMessages || [];
      db.dispatchMessages.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        from: "dispatch",
        text: text.slice(0, 500),
        at: new Date().toISOString(),
      });
      audit(db, { actorId: req.user.sub, action: "dispatch_reply", targetId: driver.id });
      return { messages: chatFor(db, driver.id) };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.post("/admin/drivers/:id/level", auth("admin"), (req, res) => {
    const reason = String(req.body.reason || "").trim();
    const level = String(req.body.level || "");
    if (reason.length < 5) return res.status(400).json({ error: "A reason is required." });
    if (!Object.hasOwn(rules.LEVEL_RANK, level)) return res.status(400).json({ error: "Unknown level." });
    const result = update((db) => {
      const driver = db.drivers.find((item) => item.id === req.params.id);
      if (!driver) return { error: "Driver not found.", status: 404 };
      const from = driver.level;
      driver.level = level;
      db.levelEvents.push({
        id: crypto.randomUUID(),
        driverId: driver.id,
        from,
        to: level,
        reason: "admin",
        actorId: req.user.sub,
        note: reason,
        at: new Date().toISOString(),
      });
      audit(db, { actorId: req.user.sub, action: "level_override", targetId: driver.id });
      return { level };
    });
    if (result.error) return res.status(result.status).json({ error: result.error });
    res.json(result);
  });

  app.get("/admin/payment-issues", auth("admin"), (_req, res) => {
    const db = ensure();
    const issues = (db.paymentIssues || []).slice(-30).reverse().map((item) => {
      const driver = db.drivers.find((row) => row.id === item.driverId);
      return {
        id: item.id,
        driverName: driver ? driver.name : "Driver",
        level: driver ? driver.level : "",
        note: item.note,
        amount: item.amount,
        at: item.at,
      };
    });
    res.json({ issues });
  });

  app.get("/admin/audit", auth("admin"), (_req, res) => {
    const db = ensure();
    res.json({ audit: db.audit.slice(-50).reverse() });
  });

  app.use((req, res) => {
    if (req.path === "/admin") return res.redirect("/admin/");
    res.status(404).json({ error: "Not found." });
  });

  app.use((err, _req, res, _next) => {
    console.error(err);
    res.status(500).json({ error: "Something went wrong." });
  });

  return app;

  function auth(...roles) {
    return (req, res, next) => {
      const header = req.get("authorization") || "";
      const token = header.startsWith("Bearer ") ? header.slice(7) : "";
      let payload;
      try {
        payload = jwt.verify(token, SECRET);
      } catch {
        return res.status(401).json({ error: "Please sign in again." });
      }
      const db = ensure();
      if (payload.role === "driver") {
        const driver = db.drivers.find((item) => item.id === payload.sub);
        if (!driver || driver.sessionVersion !== payload.sv) {
          return res.status(401).json({ error: "This phone was signed out." });
        }
        if (payload.did && driver.deviceId && payload.did !== driver.deviceId) {
          return res.status(401).json({ error: "This phone was signed out." });
        }
        req.user = payload;
        req.driver = driver;
      } else if (payload.role === "admin") {
        const admin = db.admins.find((item) => item.id === payload.sub);
        if (!admin || admin.sessionVersion !== payload.sv) return res.status(401).json({ error: "Please sign in again." });
        req.user = payload;
      } else {
        const person = db.staff.find((item) => item.id === payload.sub && item.active);
        if (!person || person.sessionVersion !== payload.sv) {
          return res.status(401).json({ error: "This sign-in has ended." });
        }
        req.user = payload;
        req.staff = person;
      }
      if (roles.length && !roles.includes(req.user.role)) {
        return res.status(403).json({ error: "You cannot do that." });
      }
      next();
    };
  }
}

function signToken(payload) {
  return jwt.sign(payload, SECRET, { expiresIn: "12h" });
}

function driverToken(driver) {
  return { sub: driver.id, role: "driver", sv: driver.sessionVersion, did: driver.deviceId || null };
}

function staffToken(person) {
  return { sub: person.id, role: person.role, sv: person.sessionVersion, restaurantId: person.restaurantId };
}

function fresh(db, req) {
  return db.drivers.find((item) => item.id === req.driver.id);
}

function freshStaff(db, req) {
  return db.staff.find((item) => item.id === req.staff.id);
}

function normalizePhone(value) {
  return maskedCalls.toE164(value);
}

function restaurantPasswordError(password) {
  if (password.length < 12) return "Use a password of at least 12 characters.";
  if (password.toLowerCase() === "password123456") return "Choose a password that is not a known breach.";
  return "";
}

function normalizeEmail(value) {
  const email = String(value || "").toLowerCase().trim();
  if (!email.includes("@") || email.startsWith("@") || email.endsWith("@")) return "";
  return email;
}

function placeholderPhone(db) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const phone = `+1555${crypto.randomInt(1000000, 9999999)}`;
    if (!db.drivers.some((item) => item.phone === phone)) return phone;
  }
  return `+1${Date.now()}`;
}

function newDriver(phone) {
  return {
    id: crypto.randomUUID(),
    name: "New driver",
    firstName: "New",
    phone,
    email: "",
    status: "action_needed",
    sessionVersion: 1,
    deviceId: null,
    online: false,
    vehicle: "bicycle",
    lifetimeCompleted: 0,
    level: "starter",
    levelReachedAt: null,
    qualityStatus: "ok",
    atRiskSince: null,
    paused: false,
    ratingAvg: 0,
    ratingCount: 0,
    onTimePct: 100,
    cancelPct: 0,
    cashoutsThisWeek: 0,
    bankLast4: null,
    pendingPayout: null,
    payoutAccount: null,
    backgroundCheck: null,
    emergencyContacts: [],
    taxProfile: null,
    photoRecheck: false,
    identityCheck: null,
    preferences: { maxDistance: 8, alcoholOk: true, largeOk: true, zones: [] },
    documents: [],
    trainingComplete: false,
    location: { lat: 37.7749, lng: -122.4194 },
  };
}

function payoutReady(driver) {
  return driver.payoutAccount?.status === "verified" || Boolean(driver.bankLast4);
}

function onboardingChecklist(driver) {
  return {
    selfie: Boolean(driver.profilePhotoId || driver.photoPrivateId),
    identity: identity.allowsReview(driver.identityCheck),
    documents: driver.vehicle === "bicycle" || ["license", "registration", "insurance"].every((type) =>
      (driver.documents || []).some((doc) => doc.type === type && (doc.privateId || doc.status))
    ),
    backgroundCheck: backgroundChecks.allowsReview(driver.backgroundCheck),
    payout: payoutReady(driver),
    training: Boolean(driver.trainingComplete),
  };
}

function onboardingBlockReason(driver) {
  if (!identity.allowsReview(driver.identityCheck)) {
    return driver.identityCheck?.note || "Selfie ID check did not match. Retake the selfie.";
  }
  if (!backgroundChecks.allowsReview(driver.backgroundCheck)) {
    return "Finish the background check on the provider site. Pop-Drivers never stores a Social Security number.";
  }
  if (!payoutReady(driver)) {
    return "Set up your payout account before submitting for review.";
  }
  return null;
}

function maybeAdvanceOnboarding(driver) {
  if (driver.status === "approved" || driver.status === "deleted") return;
  if (!driver.trainingComplete) {
    driver.status = "action_needed";
    return;
  }
  if (onboardingBlockReason(driver)) {
    driver.status = "action_needed";
    return;
  }
  driver.status = "in_review";
}

function publicDriver(driver) {
  return {
    id: driver.id,
    name: driver.name,
    firstName: driver.firstName,
    phone: driver.phone,
    phoneLast4: String(driver.phone || "").slice(-4),
    email: driver.email || "",
    status: driver.status,
    level: driver.level,
    lifetimeCompleted: driver.lifetimeCompleted,
    online: driver.online,
    vehicle: driver.vehicle,
    bankLast4: driver.bankLast4,
    pendingPayout: driver.pendingPayout,
    payoutStatus: driver.payoutAccount?.status || (driver.bankLast4 ? "verified" : "not_started"),
    taxStatus: driver.taxProfile?.w9?.status || "missing",
    photoRecheck: driver.photoRecheck,
    identityStatus: driver.identityCheck?.status || "missing",
    identity: identity.publicCheck(driver.identityCheck),
    backgroundStatus: driver.backgroundCheck?.status || "not_started",
    backgroundCheck: backgroundChecks.publicCheck(driver.backgroundCheck),
    trainingComplete: driver.trainingComplete,
    checklist: onboardingChecklist(driver),
  };
}

function emergencyContactViews(driver) {
  return (driver.emergencyContacts || []).map((item) => ({
    id: item.id,
    name: item.name,
    phone: item.phone,
    phoneDisplay: maskedCalls.formatDisplay(item.phone),
    relationship: item.relationship || "other",
    dial: `tel:${String(item.phone || "").replace(/[^\d+]/g, "")}`,
  }));
}

function publicStaff(person, db) {
  const restaurant = db.restaurants.find((item) => item.id === person.restaurantId);
  return {
    id: person.id,
    name: person.name,
    role: person.role,
    restaurantId: person.restaurantId,
    restaurantName: restaurant.name,
    restaurantPhone: restaurant.phone || "",
    restaurantPhoneLast4: String(restaurant.phone || "").replace(/\D/g, "").slice(-4),
    posConnected: restaurant.posConnected,
    posProvider: restaurant.posProvider,
  };
}

function restaurantSettingsView(restaurant) {
  const phone = restaurant.phone || "";
  return {
    name: restaurant.name,
    address: restaurant.address || "",
    phone,
    phoneDisplay: phone ? maskedCalls.formatDisplay(phone) : "",
    phoneLast4: String(phone).replace(/\D/g, "").slice(-4),
    posConnected: Boolean(restaurant.posConnected),
    posProvider: restaurant.posProvider || null,
  };
}

function publicLevel(driver, db, rolling) {
  const events = db && db.levelEvents ? db.levelEvents.filter((item) => item.driverId === driver.id) : [];
  return {
    level: driver.level,
    lifetimeCompleted: driver.lifetimeCompleted,
    next: rules.nextLevel(driver.lifetimeCompleted),
    paused: Boolean(driver.paused),
    atRiskSince: driver.atRiskSince || null,
    advisorySeat: driver.level === "diamond",
    rolling: rolling || null,
    history: events.slice(-8).reverse(),
    quality: {
      ratingAvg: driver.ratingAvg,
      ratingCount: driver.ratingCount,
      onTimePct: driver.onTimePct,
      cancelPct: driver.cancelPct,
      status: driver.qualityStatus,
    },
    acceptanceRateUsed: false,
    rewards: rewardsFor(driver.level),
  };
}

function supportLine(driver) {
  const priority = rules.LEVEL_RANK[driver.level] >= rules.LEVEL_RANK.gold;
  if (priority) return { display: "(415) 555-0188", dial: `tel:${PRIORITY_DIAL}`, priority: true };
  return { display: "(415) 555-0199", dial: `tel:${SUPPORT_DIAL}`, priority: false };
}

function hasAccountNumber(text) {
  return String(text).replace(/[^\d]/g, "").length >= 13;
}

function rewardsFor(level) {
  const all = [
    ["starter", "Full pay, 100% of tips, Thursday payout"],
    ["bronze", "Badge, cap and bag, cheaper instant cash-out"],
    ["silver", "Book shifts 24 hours early, 2 free instant cash-outs a week"],
    ["gold", "Book shifts 48 hours early, first look at open requests, free instant cash-out, priority support line"],
    ["platinum", "Extra $0.25 per delivery and up to 3 favorite restaurants"],
    ["diamond", "Extra $0.50 per delivery, a $2 mentoring bonus, and a driver advisory seat"],
  ];
  const rank = rules.LEVEL_RANK[level];
  return all.filter((_, index) => index <= rank).map((item) => item[1]);
}

function documentViews(driver) {
  return (driver.documents || []).map((doc) => {
    const expires = new Date(doc.expiresAt).getTime();
    const days = Number.isFinite(expires) ? Math.ceil((expires - Date.now()) / (24 * 60 * 60 * 1000)) : null;
    let state = "valid";
    if (doc.status === "in_review") state = "in_review";
    else if (days != null && days < 0) state = "expired";
    else if (days != null && days <= 30) state = "expiring";
    return {
      type: doc.type,
      daysLeft: days,
      reminder: state === "expiring",
      state,
    };
  });
}

function expiredDoc(driver) {
  if (driver.vehicle === "bicycle") return false;
  return (driver.documents || []).some((doc) => new Date(doc.expiresAt).getTime() < Date.now());
}

function point(body) {
  const lat = Number(body?.lat);
  const lng = Number(body?.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng)) return null;
  const speed = Number(body?.speedMph || 0);
  if (speed > 90) return null;
  return { lat, lng };
}

function restaurantById(db, id) {
  return db.restaurants.find((item) => item.id === id);
}

function allows(driver, order) {
  const prefs = driver.preferences;
  if (order.distanceMiles > prefs.maxDistance) return false;
  if (order.alcohol && !prefs.alcoholOk) return false;
  if (order.large && !prefs.largeOk) return false;
  if (prefs.zones.length && !prefs.zones.includes(order.zone)) return false;
  if (driver.status !== "approved" || expiredDoc(driver)) return false;
  return true;
}

function expireOffers(db) {
  const now = Date.now();
  db.offers.forEach((offer) => {
    if (offer.status === "pending" && new Date(offer.expiresAt).getTime() <= now) offer.status = "expired";
  });
}

function matchWaiting(db, preferred) {
  expireOffers(db);
  const waiting = db.orders
    .filter((order) => order.status === "requested" && !order.driverId)
    .filter((order) => !db.offers.some((offer) => offer.orderId === order.id && offer.status === "pending"));
  let created = null;
  for (const order of waiting) {
    const pool = db.drivers.filter(
      (driver) =>
        driver.online &&
        allows(driver, order) &&
        !(order.declines || []).includes(driver.id) &&
        rules.canSeeOpenRequest(driver.level, order.requestedAt)
    );
    pool.sort((a, b) => {
      const rank = rules.LEVEL_RANK[b.level] - rules.LEVEL_RANK[a.level];
      if (rank) return rank;
      const favorite = (person) => ((person.preferences && person.preferences.favorites) || []).includes(order.restaurantId) ? 1 : 0;
      return favorite(b) - favorite(a);
    });
    const chosen = preferred && pool.some((driver) => driver.id === preferred.id) ? preferred : pool[0];
    if (!chosen) continue;
    if (db.offers.some((offer) => offer.driverId === chosen.id && offer.status === "pending")) continue;
    const offer = {
      id: crypto.randomUUID(),
      orderId: order.id,
      driverId: chosen.id,
      status: "pending",
      expiresAt: new Date(Date.now() + 30 * 1000).toISOString(),
    };
    db.offers.push(offer);
    if (preferred && chosen.id === preferred.id) created = offer;
  }
  return created;
}

function acceptOffer(db, driver, offerId) {
  expireOffers(db);
  const offer = db.offers.find((item) => item.id === offerId);
  if (!offer || offer.status !== "pending" || offer.driverId !== driver.id) {
    return { error: "That offer is no longer available.", status: 409 };
  }
  const order = db.orders.find((item) => item.id === offer.orderId);
  if (!order || order.driverId || order.status !== "requested") {
    offer.status = "expired";
    return { error: "That delivery was already taken.", status: 409 };
  }
  if (!allows(driver, order)) return { error: "This delivery is outside your preferences.", status: 403 };
  offer.status = "accepted";
  order.driverId = driver.id;
  order.status = "accepted";
  if (DEMO && driver.location && Number.isFinite(driver.location.lat) && Number.isFinite(driver.location.lng)) {
    const here = driver.location;
    order.restaurantLocation = { lat: here.lat + 0.0009, lng: here.lng + 0.0007 };
    order.dropoff = { lat: here.lat - 0.01, lng: here.lng + 0.008 };
  }
  if (order.pay.levelBonus == null) {
    order.pay.levelBonus = rules.levelBonus(driver.level);
    order.pay.driverTotal = rules.round(order.pay.driverTotal + order.pay.levelBonus);
  }
  db.offers.forEach((item) => {
    if (item.orderId === order.id && item.id !== offer.id && item.status === "pending") item.status = "cancelled";
  });
  audit(db, { actorId: driver.id, action: "offer_accepted", orderId: order.id });
  return { delivery: driverView(db, order, true) };
}

function reopenSampleRequest(db) {
  if (!DEMO) return;
  const order = db.orders.find((item) => item.id === "ord_open");
  if (!order || !["delivered", "returned"].includes(order.status)) return;
  const driver = db.drivers.find((item) => item.id === order.driverId);
  if (driver && order.countedForLevel && driver.lifetimeCompleted > 0) {
    driver.lifetimeCompleted -= 1;
    driver.level = rules.levelFor(driver.lifetimeCompleted);
  }
  order.status = "requested";
  order.driverId = null;
  order.proof = null;
  order.rating = null;
  order.locationChecks = { pickup: false, dropoff: false };
  order.countedForLevel = false;
  order.declines = [];
  delete order.arrivedAt;
  delete order.pickedUpAt;
  delete order.deliveredAt;
  delete order.waitingSince;
  delete order.returnPay;
  if (order.pay && order.pay.levelBonus) {
    order.pay.driverTotal = rules.round(order.pay.driverTotal - order.pay.levelBonus);
    delete order.pay.levelBonus;
  }
  order.requestedAt = new Date(Date.now() - 60 * 1000).toISOString();
  order.readyAt = new Date(Date.now() + 20 * 60 * 1000).toISOString();
  db.offers.forEach((offer) => {
    if (offer.orderId === order.id && (offer.status === "pending" || offer.status === "accepted")) offer.status = "expired";
  });
}

function openRequestsFor(db, driver) {
  return db.orders
    .filter((order) => order.status === "requested" && !order.driverId)
    .filter((order) => !db.offers.some((offer) => offer.orderId === order.id && offer.status === "pending"))
    .filter((order) => rules.canSeeOpenRequest(driver.level, order.requestedAt))
    .filter((order) => allows(driver, order))
    .map((order) => ({
      orderId: order.id,
      ...driverView(db, order, false, driver),
    }));
}

function offerPayload(db, offer) {
  const order = db.orders.find((item) => item.id === offer.orderId);
  const driver = db.drivers.find((item) => item.id === offer.driverId);
  return {
    offerId: offer.id,
    expiresAt: offer.expiresAt,
    order: driverView(db, order, false, driver),
  };
}

function payFor(order, driver) {
  if (!driver) return order.pay;
  const bonus = rules.levelBonus(driver.level);
  const already = Number(order.pay.levelBonus || 0);
  const extra = Math.max(0, rules.round(bonus - already));
  return {
    ...order.pay,
    levelBonus: Math.max(already, bonus),
    driverTotal: rules.round(order.pay.driverTotal + extra),
  };
}

function driverView(db, order, active, driver) {
  const restaurant = restaurantById(db, order.restaurantId);
  const revealed = active && ["picked_up", "waiting_customer", "delivered", "returned"].includes(order.status);
  const view = {
    id: order.id,
    status: order.status,
    restaurantName: restaurant.name,
    restaurantAddress: restaurant.address,
    stop: revealed
      ? { label: order.address, point: order.dropoff }
      : { label: restaurant.name, point: order.restaurantLocation, area: order.area },
    area: order.area,
    bags: order.bags,
    alcohol: order.alcohol,
    large: order.large,
    readyAt: order.readyAt || null,
    kitchenReady: Boolean(order.kitchenReady),
    distanceMiles: order.distanceMiles,
    estimatedMinutes: rules.estimateMinutes(order.distanceMiles),
    pay: payFor(order, driver),
    kitchenLate: Boolean(order.kitchenLate),
    notes: revealed ? order.notes : undefined,
    customerFirstName: revealed ? order.customerName.split(" ")[0] : undefined,
    ...(active && order.status === "at_pickup" ? pickupDetails(order) : {}),
    pinRequired: needsDeliveryPin(order),
    pinReason: pinReason(order),
    waitPayStartsAt: order.readyAt
      ? new Date(new Date(order.readyAt).getTime() + 10 * 60 * 1000).toISOString()
      : null,
    waitPayActive: Boolean(order.readyAt) && Date.now() >= new Date(order.readyAt).getTime() + 10 * 60 * 1000,
    waitingSince: order.waitingSince || null,
    waitEndsAt: order.waitingSince
      ? new Date(new Date(order.waitingSince).getTime() + unreachableWaitMs()).toISOString()
      : null,
    waitMinutes: unreachableWaitMinutes(),
    dispatchNotified: Boolean(order.dispatchNotified),
    canReturn: order.status === "waiting_customer"
      && Boolean(order.dispatchNotified)
      && Date.now() - new Date(order.waitingSince || 0).getTime() >= unreachableWaitMs(),
  };
  if (["delivered", "returned", "cancelled"].includes(order.status)) {
    delete view.notes;
    delete view.customerFirstName;
    view.stop = { label: "Address hidden after delivery", point: null };
    view.area = "Hidden";
  }
  return view;
}

function unreachableWaitMs() {
  return DEMO ? 30 * 1000 : 8 * 60 * 1000;
}

function unreachableWaitMinutes() {
  return DEMO ? 0.5 : 8;
}

function needsDeliveryPin(order) {
  if (!order) return false;
  if (order.alcohol || order.large) return true;
  const tip = Number(order.tip || order.pay?.tip || 0);
  const total = Number(order.pay?.driverTotal || 0);
  return tip >= 15 || total >= 40;
}

function pinReason(order) {
  if (!needsDeliveryPin(order)) return null;
  if (order.alcohol) return "alcohol";
  if (order.large) return "high_value";
  return "high_value";
}

function bindDriverDevice(db, driver, deviceId, switched) {
  driver.deviceId = deviceId;
  driver.sessionVersion = Number(driver.sessionVersion || 0) + 1;
  driver.devices = Array.isArray(driver.devices) ? driver.devices : [];
  const existing = driver.devices.find((item) => item.deviceId === deviceId);
  const now = new Date().toISOString();
  if (existing) {
    existing.lastSeenAt = now;
  } else {
    driver.devices.push({
      deviceId,
      label: String(deviceId).startsWith("dev_ios") ? "iPhone" : String(deviceId).startsWith("dev_android") ? "Android" : "Phone",
      lastSeenAt: now,
      addedAt: now,
    });
  }
  driver.devices = driver.devices.slice(-8);
  if (switched) {
    audit(db, { actorId: driver.id, action: "driver_new_device", deviceId });
    db.inbox = db.inbox || [];
    db.inbox.push({
      id: crypto.randomUUID(),
      driverId: driver.id,
      title: "New phone signed in",
      body: "Another phone signed in to your Pop-Drivers account. If that was not you, open Account and sign out everywhere.",
      at: now,
    });
  }
  syncDriverEntities(db, driver);
}

function lastDriverLocation(driver) {
  const history = driver.locationHistory || [];
  if (history.length) return history[history.length - 1];
  if (driver.location && Number.isFinite(driver.location.lat)) {
    return { ...driver.location, at: driver.locationAt || null };
  }
  return null;
}

function rememberDriverLocation(driver, here) {
  if (!here || !Number.isFinite(here.lat) || !Number.isFinite(here.lng)) return;
  driver.location = { lat: here.lat, lng: here.lng };
  driver.locationAt = new Date().toISOString();
  driver.locationHistory = Array.isArray(driver.locationHistory) ? driver.locationHistory : [];
  driver.locationHistory.push({ lat: here.lat, lng: here.lng, at: driver.locationAt });
  driver.locationHistory = driver.locationHistory.slice(-20);
}

function syncDriverEntities(db, driver) {
  if (!driver) return;
  db.driverLevels = db.driverLevels || [];
  let level = db.driverLevels.find((item) => item.driver_id === driver.id);
  if (!level) {
    level = { driver_id: driver.id };
    db.driverLevels.push(level);
  }
  level.level = driver.level;
  level.lifetime_completed = driver.lifetimeCompleted;
  level.level_reached_at = driver.levelReachedAt || null;
  level.quality_status = driver.qualityStatus || "ok";
  level.at_risk_since = driver.atRiskSince || null;
  level.paused = Boolean(driver.paused);

  db.deliveryPreferences = db.deliveryPreferences || [];
  let prefs = db.deliveryPreferences.find((item) => item.driver_id === driver.id);
  if (!prefs) {
    prefs = { driver_id: driver.id };
    db.deliveryPreferences.push(prefs);
  }
  const source = driver.preferences || {};
  prefs.max_distance = source.maxDistance;
  prefs.vehicle_id = driver.vehicle;
  prefs.alcohol_ok = Boolean(source.alcoholOk);
  prefs.large_orders_ok = Boolean(source.largeOk);
  prefs.zones = Array.isArray(source.zones) ? source.zones : [];
  prefs.favorites = Array.isArray(source.favorites) ? source.favorites : [];
}

function payoutHistory(db, driverId) {
  return (db.payoutEvents || [])
    .filter((item) => item.driverId === driverId)
    .sort((a, b) => new Date(b.at) - new Date(a.at))
    .slice(0, 40)
    .map((item) => ({
      id: item.id,
      type: item.type,
      amount: item.amount,
      fee: item.fee || 0,
      bankLast4: item.bankLast4 || null,
      at: item.at,
    }));
}

function chatFor(db, driverId) {
  return (db.dispatchMessages || [])
    .filter((item) => item.driverId === driverId)
    .sort((a, b) => new Date(a.at) - new Date(b.at))
    .map((item) => ({ id: item.id, from: item.from, text: item.text, at: item.at }));
}

function activeOrder(db, driverId) {
  return db.orders.find(
    (order) =>
      order.driverId === driverId &&
      ["accepted", "at_pickup", "picked_up", "waiting_customer"].includes(order.status)
  );
}

function mustActive(db, driverId) {
  return activeOrder(db, driverId) || { error: "No active delivery.", status: 404 };
}

function laDayKey(date) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Los_Angeles",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(date);
}

function addDays(key, days) {
  const [year, month, day] = key.split("-").map(Number);
  const utc = new Date(Date.UTC(year, month - 1, day));
  utc.setUTCDate(utc.getUTCDate() + days);
  return utc.toISOString().slice(0, 10);
}

function invoiceWeek(now) {
  const weekday = new Intl.DateTimeFormat("en-US", { timeZone: "America/Los_Angeles", weekday: "short" }).format(now);
  const back = { Thu: 0, Fri: 1, Sat: 2, Sun: 3, Mon: 4, Tue: 5, Wed: 6 }[weekday] || 0;
  const start = addDays(laDayKey(now), -back);
  const end = addDays(start, 6);
  return { start, end, due: addDays(end, 1) };
}

function longDay(key) {
  const [year, month, day] = key.split("-").map(Number);
  return new Intl.DateTimeFormat("en-US", {
    weekday: "short",
    month: "long",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  }).format(new Date(Date.UTC(year, month - 1, day, 12)));
}

function invoiceStamp(iso) {
  return new Intl.DateTimeFormat("en-US", {
    timeZone: "America/Los_Angeles",
    weekday: "short",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(iso));
}

function invoiceCode(restaurantId, start) {
  let hash = 0;
  const raw = `${restaurantId}:${start}`;
  for (let index = 0; index < raw.length; index += 1) hash = (hash * 33 + raw.charCodeAt(index)) >>> 0;
  return hash.toString(36).toUpperCase().padStart(5, "0").slice(-5);
}

function orderCode(id) {
  return String(id || "").replace(/-/g, "").slice(-5).toUpperCase();
}

function ticketCode(id) {
  const raw = String(id || "");
  const piece = raw.includes("_") ? raw.split("_").filter(Boolean).pop() : raw.replace(/-/g, "");
  const clean = String(piece || raw).replace(/[^a-zA-Z0-9]/g, "");
  return (clean.length > 5 ? clean.slice(-5) : clean).toUpperCase();
}

function customerLabel(name) {
  const parts = String(name || "").trim().split(/\s+/).filter(Boolean);
  if (parts.length < 2) return parts[0] || "Guest";
  return `${parts[0]} ${parts[1].slice(0, 1).toUpperCase()}.`;
}

function ensurePickupPin(order) {
  if (order && /^\d{4}$/.test(String(order.pickupPin || ""))) return String(order.pickupPin);
  let hash = 2166136261;
  const raw = `pickup:${order.id}`;
  for (let index = 0; index < raw.length; index += 1) {
    hash ^= raw.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  const pin = String(1000 + ((hash >>> 0) % 9000));
  order.pickupPin = pin;
  return pin;
}

function pickupDetails(order) {
  return {
    pickupPin: ensurePickupPin(order),
    orderCode: ticketCode(order.id),
    customerLabel: customerLabel(order.customerName),
    items: cleanItems(order.items || []),
    utensils: Boolean(order.utensils),
  };
}

function csvCell(value) {
  const text = String(value ?? "");
  if (/[",\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

function invoiceCsv(restaurantName, lines) {
  const header = "type,restaurant,order_number,requested,delivery_fee,tip,total,address";
  const rows = lines.map((line) => [line.type, restaurantName, line.orderNumber, line.requestedLabel, line.deliveryFee, line.tip, line.total, line.address].map(csvCell).join(","));
  return [header, ...rows].join("\n");
}

function cleanItems(items) {
  if (!Array.isArray(items)) return [];
  return items.slice(0, 20).map((item) => ({
    name: String(item.name || "").trim().slice(0, 80),
    qty: Math.min(20, Math.max(1, Number(item.qty) || 1)),
    note: String(item.note || "").trim().slice(0, 120),
  })).filter((item) => item.name);
}

function createOrder(db, actor, body, opts = {}) {
  const address = String(body.address || "").trim();
  const customerName = String(body.customerName || "").trim();
  const phone = normalizePhone(body.phone) || String(body.phone || "").replace(/\D/g, "");
  if (customerName.length < 2 || address.length < 5 || String(phone).replace(/\D/g, "").length < 10) {
    return { error: "Customer name, phone, and address are required.", status: 400 };
  }
  const restaurant = restaurantById(db, actor.restaurantId);
  const distanceMiles = rules.distanceMilesForAddress(address);
  const tip = rules.round(Math.max(0, Number(body.tip) || 0));
  const alcohol = Boolean(body.alcohol);
  const large = Boolean(body.large) || Number(body.bags) >= 6;
  const pay = rules.quoteDelivery({
    distanceMiles,
    tip,
    alcohol,
    large,
    rush: Boolean(body.rush),
  });
  const readyMinutes = Math.min(180, Math.max(0, Number(body.readyInMinutes) || 15));
  const order = {
    id: crypto.randomUUID(),
    restaurantId: restaurant.id,
    customerName: customerName.slice(0, 80),
    phone,
    address: address.slice(0, 160),
    area: rules.areaFromAddress(address),
    notes: String(body.notes || "").slice(0, 240),
    bags: Math.min(20, Math.max(1, Number(body.bags) || 1)),
    alcohol,
    large,
    tip,
    payType: ["cash", "card", "online"].includes(body.payType) ? body.payType : "online",
    utensils: Boolean(body.utensils),
    items: cleanItems(body.items),
    pickupPin: String(crypto.randomInt(1000, 9999)),
    kitchenReady: false,
    readyAt: body.readyAt || new Date(Date.now() + readyMinutes * 60 * 1000).toISOString(),
    distanceMiles,
    zone: restaurant.zone,
    status: "created",
    driverId: null,
    pay,
    proof: null,
    pin: needsDeliveryPin({ alcohol, large, tip, pay }) ? String(crypto.randomInt(1000, 9999)) : null,
    trackingToken: crypto.randomBytes(24).toString("hex"),
    trackingSentAt: null,
    trackingSms: [],
    createdAt: new Date().toISOString(),
    requestedAt: null,
    restaurantLocation: restaurant.location,
    dropoff: { lat: restaurant.location.lat - 0.02, lng: restaurant.location.lng - 0.02 },
    declines: [],
    rating: null,
    locationChecks: { pickup: false, dropoff: false },
    countedForLevel: false,
    source: actor.id === "pos" ? "pos" : "app",
  };
  db.orders.push(order);
  audit(db, { actorId: actor.id, action: "order_created", orderId: order.id, restaurantId: restaurant.id });
  return { order: restaurantOrder(db, order, opts) };
}

function ownedOrder(db, req) {
  return db.orders.find((item) => item.id === req.params.id && item.restaurantId === req.staff.restaurantId);
}

function publicBaseUrl(req) {
  const configured = String(process.env.PUBLIC_BASE_URL || "").trim().replace(/\/$/, "");
  if (configured) return configured;
  if (req) {
    const host = req.get("x-forwarded-host") || req.get("host");
    const proto = req.get("x-forwarded-proto") || req.protocol || "http";
    if (host) return `${proto}://${host}`;
  }
  return "https://uber-li65.onrender.com";
}

function restaurantOrder(db, order, opts = {}) {
  const driver = db.drivers.find((item) => item.id === order.driverId);
  const base = String(opts.baseUrl || publicBaseUrl()).replace(/\/$/, "");
  const trackingPath = `/track/${order.trackingToken}`;
  const sms = Array.isArray(order.trackingSms) ? order.trackingSms : [];
  return {
    id: order.id,
    status: order.status,
    customerName: order.customerName,
    phone: order.phone,
    address: order.address,
    area: order.area,
    notes: order.notes,
    bags: order.bags,
    items: order.items || [],
    pickupPin: ensurePickupPin(order),
    utensils: Boolean(order.utensils),
    kitchenReady: Boolean(order.kitchenReady),
    alcohol: order.alcohol,
    large: order.large,
    tip: order.tip,
    payType: order.payType || "online",
    readyAt: order.readyAt,
    distanceMiles: order.distanceMiles,
    pay: order.pay,
    pin: order.pin,
    trackingPath,
    trackingUrl: `${base}${trackingPath}`,
    trackingSentAt: order.trackingSentAt || null,
    trackingSmsCount: sms.length,
    trackingSms: sms.slice(-5).map((item) => ({
      id: item.id,
      at: item.at,
      body: item.body,
      toLast4: item.toLast4 || null,
    })),
    customerThumb: order.customerThumb || null,
    driverFirstName: driver ? driver.firstName : null,
    rating: order.rating,
    source: order.source || "app",
    createdAt: order.createdAt,
  };
}

function restaurantShiftView(db, shift) {
  const row = ensureShiftBookingWindows(shift);
  const driver = row.bookedBy ? db.drivers.find((item) => item.id === row.bookedBy) : null;
  const startMs = new Date(row.start).getTime();
  const endMs = new Date(row.end).getTime();
  const now = Date.now();
  let status = "open";
  if (row.cancelledAt) status = "cancelled";
  else if (row.bookedBy) status = "booked";
  else if (endMs <= now) status = "ended";
  else if (startMs <= now) status = "in_progress";
  return {
    id: row.id,
    start: row.start,
    end: row.end,
    hourlyGuarantee: row.hourlyGuarantee,
    status,
    booked: Boolean(row.bookedBy),
    bookedDriverName: driver ? `${driver.firstName || ""} ${String(driver.lastName || "").slice(0, 1)}.`.trim() : null,
    booking_opens_at_by_level: row.booking_opens_at_by_level,
    canCancel: !row.cancelledAt && startMs > now,
    cancelledAt: row.cancelledAt || null,
  };
}

function ensureShiftBookingWindows(shift) {
  if (!shift) return null;
  const next = rules.bookingOpensAtByLevel(shift.start);
  const current = shift.booking_opens_at_by_level;
  if (!current || current.gold !== next.gold || current.silver !== next.silver) {
    shift.booking_opens_at_by_level = next;
  }
  return shift;
}

function shiftView(shift, driver, db) {
  const row = ensureShiftBookingWindows(shift);
  const lead = rules.shiftLeadHours(driver.level);
  const opensAt = row.booking_opens_at_by_level?.[driver.level] || null;
  const restaurant = restaurantById(db, row.restaurantId);
  return {
    id: row.id,
    restaurantName: restaurant.name,
    start: row.start,
    end: row.end,
    hourlyGuarantee: row.hourlyGuarantee,
    bookedByMe: row.bookedBy === driver.id,
    booked: Boolean(row.bookedBy),
    open: Boolean(opensAt) && Date.now() >= new Date(opensAt).getTime() && !row.bookedBy,
    opensAt,
    leadHours: lead,
    booking_opens_at_by_level: row.booking_opens_at_by_level,
  };
}

function audit(db, entry) {
  db.audit.push({ id: crypto.randomUUID(), at: new Date().toISOString(), ...entry });
}

function safeEqual(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function titleCase(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function daysFromNow(days) {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function adminPage() {
  return `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Pop-Drivers dispatch</title>
<style>body{font-family:Georgia,serif;background:#f3f0e8;color:#1c2b24;margin:0;padding:32px}button,input{font:inherit;padding:8px 12px;margin:4px 0}table{border-collapse:collapse;width:100%;background:#fffdf8}td,th{border-bottom:1px solid #e4ddd0;text-align:left;padding:8px}</style></head>
<body><h1>Dispatch</h1><p>Approve drivers and record a reason for any level change.</p>
<div id="login"><input id="email" value="admin@popdrivers.example"><br><input id="password" type="password" value="PopDrivers123!"><br><button id="go">Sign in</button></div>
<div id="app" hidden><button id="out">Sign out</button><h2>Drivers</h2><table id="rows"></table><h2>Payment issues</h2><pre id="pay"></pre><h2>Recent activity</h2><pre id="log"></pre></div>
<script>
let token = sessionStorage.getItem('pop_admin') || '';
const api = (path, opts={}) => fetch(path, { ...opts, headers: { 'Content-Type':'application/json', ...(token?{Authorization:'Bearer '+token}:{}) , ...(opts.headers||{}) }, body: opts.body ? JSON.stringify(opts.body) : undefined }).then(async r => { const d = await r.json(); if(!r.ok) throw new Error(d.error||'Error'); return d; });
async function show(){ if(!token) return; document.getElementById('login').hidden = true; document.getElementById('app').hidden = false; const data = await api('/admin/drivers'); const audit = await api('/admin/audit'); const pays = await api('/admin/payment-issues'); document.getElementById('pay').textContent = pays.issues.map(i => i.at+' '+i.driverName+' '+(i.amount==null?'':'$'+i.amount+' ')+i.note).join('\\n'); document.getElementById('rows').innerHTML = '<tr><th>Name</th><th>Status</th><th>Level</th><th>Miles</th><th></th></tr>' + data.drivers.map(d => '<tr><td>'+d.name+'</td><td>'+d.status+'</td><td>'+d.level+' · '+d.lifetimeCompleted+'</td><td><input data-miles-for="'+d.id+'" value="'+(d.maxDistance == null ? 8 : d.maxDistance)+'" style="width:64px"></td><td><button data-miles="'+d.id+'">Save miles</button> <button data-reply="'+d.id+'">Reply</button>'+(d.status!=='approved'?' <button data-id="'+d.id+'">Approve</button>':'')+'</td></tr>').join(''); document.getElementById('log').textContent = audit.audit.map(a => a.at+' '+a.action).join('\\n'); document.querySelectorAll('button[data-id]').forEach(btn => btn.onclick = async () => { await api('/admin/drivers/'+btn.dataset.id+'/approve', { method:'POST', body:{} }); show(); }); document.querySelectorAll('button[data-reply]').forEach(btn => btn.onclick = async () => { const text = prompt('Message to this driver'); if (!text) return; await api('/admin/drivers/'+btn.dataset.reply+'/dispatch', { method:'POST', body:{ text } }); }); document.querySelectorAll('button[data-miles]').forEach(btn => btn.onclick = async () => { const input = document.querySelector('input[data-miles-for="'+btn.dataset.miles+'"]'); const maxDistance = Number(input && input.value); await api('/admin/drivers/'+btn.dataset.miles+'/miles', { method:'POST', body:{ maxDistance } }); show(); }); }
document.getElementById('go').onclick = async () => { const data = await api('/auth/admin/login', { method:'POST', body:{ email: email.value, password: password.value } }); token = data.token; sessionStorage.setItem('pop_admin', token); show(); };
document.getElementById('out').onclick = () => { token=''; sessionStorage.removeItem('pop_admin'); location.reload(); };
if (token) show();
</script></body></html>`;
}

function trackPage(message, token) {
  const safe = String(message).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
  const buttons = token
    ? `<p><a href="/track/${token}/thumb?vote=up">Thumbs up</a> · <a href="/track/${token}/thumb?vote=down">Thumbs down</a></p>`
    : "";
  return `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Pop-Drivers tracking</title></head><body style="font-family:Georgia,serif;background:#f3f0e8;color:#1c2b24;padding:32px"><h1>Pop-Drivers</h1><p>${safe}</p>${buttons}</body></html>`;
}

function preferenceView(db, driver) {
  const zoneChoices = [...new Set((db.restaurants || []).map((item) => item.zone).filter(Boolean))];
  return {
    ...driver.preferences,
    favorites: driver.preferences.favorites || [],
    zones: driver.preferences.zones || [],
    vehicle: driver.vehicle,
    zoneChoices,
  };
}

function qualityLines(db, driver, now = Date.now()) {
  const start = now - 90 * 24 * 60 * 60 * 1000;
  const recent = db.orders.filter((order) => order.driverId === driver.id && new Date(order.deliveredAt || order.createdAt).getTime() >= start);
  const name = (order) => restaurantById(db, order.restaurantId).name;
  const ratings = recent
    .filter((order) => Number(order.rating) >= 1)
    .map((order) => ({ id: order.id, restaurantName: name(order), rating: order.rating, at: order.deliveredAt || order.createdAt }));
  const latePickups = recent
    .filter((order) => order.status === "delivered" && !order.kitchenLate && order.arrivedAt && order.readyAt)
    .filter((order) => new Date(order.arrivedAt).getTime() - new Date(order.readyAt).getTime() > 5 * 60 * 1000)
    .map((order) => ({
      id: order.id,
      restaurantName: name(order),
      minutesLate: Math.round((new Date(order.arrivedAt).getTime() - new Date(order.readyAt).getTime()) / 60000),
      at: order.deliveredAt || order.arrivedAt,
    }));
  return { ratings, latePickups };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4000);
  const app = createApp();
  if (process.env.ENABLE_JOBS !== "false") {
    const started = jobs.startSchedulers({ update, syncDriverEntities });
    app.locals.jobsStarted = true;
    console.log(`Pop-Drivers jobs scheduler every ${started.intervalMs}ms`);
  }
  app.listen(port, () => {
    console.log(`Pop-Drivers API listening on http://localhost:${port}`);
  });
}

module.exports = { createApp };
