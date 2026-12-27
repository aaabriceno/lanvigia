const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../../src/lanmon/web/static/labels.js");

test("traduce tipos y deja pasar lo desconocido", () => {
  assert.equal(L.deviceType("Router/Network"), "Router");
  assert.equal(L.deviceType("Unknown"), "Sin identificar");
  assert.equal(L.deviceType("X"), "X");
  assert.equal(L.deviceType("Peer"), "Equipo de otra red");
  assert.equal(L.behavior("Web / Interactive (HTTPS)"), "Navegación web (HTTPS)");
  assert.equal(L.behavior("constructor"), "constructor");
});

test("tiempo relativo", () => {
  assert.equal(L.relativeTime(100, 160), "hace 1 min");
  assert.equal(L.relativeTime(null, 160), "—");
  assert.equal(L.relativeTime(200, 160), "ahora");
  assert.equal(L.relativeTime(0.5, 7200.5), "hace 2 h");
  assert.equal(L.relativeTime(1, 86401), "hace 1 día");
});

test("nombre visible", () => {
  assert.equal(L.deviceName({ display_name: "mi-pc (This Host)", ip: "1.1.1.1" }), "mi-pc (este equipo)");
  assert.equal(L.deviceName({ display_name: "1.1.1.1", ip: "1.1.1.1" }), "Sin nombre");
  assert.equal(L.deviceName({ display_name: "Private/Randomized MAC", ip: "1.1.1.1" }), "Sin nombre");
});

test("duración de las alertas", () => {
  assert.equal(L.duration(42), "42 s");
  assert.equal(L.duration(600), "10 min");
  assert.equal(L.duration(7500), "2 h 5 min");
  assert.equal(L.duration(3600), "1 h");
  assert.equal(L.alertSpan({ timestamp: 700, metrics: { started_at: 100 } }), "Duró 10 min");
  assert.equal(L.alertSpan({ timestamp: 700, metrics: { started_at: 700 } }), "");
  assert.equal(L.alertSpan({ timestamp: 700 }), "");
});
