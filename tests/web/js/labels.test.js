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

test("direcciones con puerto", () => {
  assert.equal(L.endpoint("192.0.2.10", 443), "192.0.2.10:443");
  assert.equal(L.endpoint("192.0.2.10", null), "192.0.2.10");
  assert.equal(L.protocol("TCP-Other"), "TCP");
  assert.equal(L.protocol("HTTPS"), "HTTPS");
});

test("pertenencia a una subred", () => {
  assert.ok(L.inSubnet("10.20.1.255", "10.20.1.0/24"));
  assert.ok(!L.inSubnet("10.20.2.1", "10.20.1.0/24"));
  assert.ok(L.inSubnet("192.168.200.7", "192.168.0.0/16"));
  assert.ok(!L.inSubnet(null, "10.0.0.0/8"));
});

test("direcciones de un sitio", () => {
  assert.equal(L.addressList([]), "—");
  assert.equal(L.addressList(["192.0.2.10"]), "192.0.2.10");
  assert.equal(L.addressList(["192.0.2.10", "192.0.2.11", "2001:db8::1"]), "192.0.2.10 y 2 más");
});

test("atajos de la ventana", () => {
  const key = (k, extra = {}) => L.windowShortcut({ key: k, ctrlKey: true, ...extra });
  assert.equal(key("w"), "hide");
  assert.equal(key("Q"), "quit"); // con Bloq Mayús
  assert.equal(key("k"), null);
  assert.equal(key("w", { ctrlKey: false }), null);
  assert.equal(key("w", { shiftKey: true }), null);
  assert.equal(key("w", { repeat: true }), null);
});

test("estado de un DNS visto", () => {
  assert.equal(L.dnsStatus(true, true)[0], "Autorizado");
  assert.equal(L.dnsStatus(false, true)[0], "No autorizado");
  assert.equal(L.dnsStatus(false, false)[0], "Sin decidir");
});

test("alertas por tipo", () => {
  const alerts = [
    { alert_type: "beaconing", source_ip: "192.0.2.5", timestamp: 1000 },
    { alert_type: "rogue_dns", source_ip: "192.0.2.5", timestamp: 100000 },
    { alert_type: "beaconing", source_ip: "192.0.2.6", timestamp: 100000 },
    { alert_type: "futura", source_ip: "192.0.2.6", timestamp: 100000 },
  ];
  assert.deepEqual(L.countByType(alerts), [["rogue_dns", 1], ["beaconing", 2], ["futura", 1]]);
  assert.deepEqual(L.deviceAlertTypes(alerts, "192.0.2.5", 100100), ["rogue_dns"]);
  assert.ok(L.kindIcon("futura"));
  assert.equal(L.severityClass("critical"), "tag tag-solid");
  assert.equal(L.severityClass("low"), "tag");
});
