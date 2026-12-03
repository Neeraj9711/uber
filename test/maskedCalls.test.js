const assert = require("assert");
const maskedCalls = require("../src/maskedCalls");

function main() {
  assert.strictEqual(maskedCalls.toE164("4155550100"), "+14155550100");
  assert.strictEqual(maskedCalls.toE164("+14155550100"), "+14155550100");
  assert.strictEqual(maskedCalls.formatDisplay("4155550148"), "(415) 555-0148");

  const db = { callSessions: [] };
  const created = maskedCalls.createMaskedCallSession(db, {
    orderId: "ord_1",
    callerPhone: "+15551230001",
    calleePhone: "4155550100",
    purpose: "restaurant",
    actorId: "drv_1",
  });
  assert.ok(!created.error);
  assert.strictEqual(created.response.display, "(415) 555-0148");
  assert.strictEqual(created.response.masked, false);
  assert.ok(created.response.dial.includes("4155550100"));
  assert.strictEqual(db.callSessions.length, 1);
  assert.strictEqual(db.callSessions[0].calleePhone, "+14155550100");

  const missing = maskedCalls.createMaskedCallSession({ callSessions: [] }, {
    orderId: "ord_2",
    callerPhone: "+15551230001",
    calleePhone: "",
    purpose: "restaurant",
    actorId: "drv_1",
  });
  assert.strictEqual(missing.status, 400);

  const inbound = maskedCalls.findSessionForInbound(db, "+15551230001", created.session.proxyNumber);
  assert.ok(inbound);
  assert.strictEqual(inbound.calleePhone, "+14155550100");
  assert.ok(maskedCalls.twimlDial(inbound.calleePhone, inbound.proxyNumber).includes("+14155550100"));

  console.log("maskedCalls.test.js passed");
}

main();
