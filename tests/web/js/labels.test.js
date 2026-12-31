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
  assert.equal(L.endpoint("2001:db8::1", 443), "[2001:db8::1]:443");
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

test("programas: nombres, puertos y búsqueda", () => {
  const web = { ip: "192.0.2.80", port: 443, protocol: "TCP", service: "HTTPS", domain: "ejemplo.com" };
  const mail = { ip: "192.0.2.25", port: 25, protocol: "TCP", service: null, domain: null };
  const list = [
    { name: "navegador", path: "/usr/bin/navegador", hidden: false, destinations: [web, mail], listening: [] },
    { name: "", path: null, hidden: true, destinations: [], listening: [{ port: 53, protocol: "UDP", service: "DNS" }] },
  ];
  assert.equal(L.portLabel(web), "443 · HTTPS");
  assert.equal(L.portLabel(list[1].listening[0]), "53 UDP · DNS");
  assert.equal(L.programName(list[1]), "Sin permiso para ver el programa");
  assert.equal(L.filterPrograms(list, " ").length, 2);
  assert.equal(L.filterPrograms(list, "NAVEG")[0].destinations.length, 2);
  assert.deepEqual(L.filterPrograms(list, "ejemplo")[0].destinations, [web]);
  assert.equal(L.filterPrograms(list, "dns")[0].hidden, true);
  assert.equal(L.filterPrograms(list, "nada").length, 0);
  assert.equal(L.connectionState("closing")[0], "Cerrando");
});

test("programas: resultado de la verificación", () => {
  assert.equal(L.programCheck("verified", "ejemplo")[0], "Verificado");
  assert.match(L.programCheck("modified", "ejemplo")[2], /«ejemplo»/);
  assert.match(L.programCheck("signed", null)[2], /sin nombre/);
  assert.equal(L.programCheck("unchecked", null)[0], "Sin comprobar");
  assert.equal(L.programCheck("constructor", null)[0], "Sin comprobar");
});

test("lo habitual de un equipo", () => {
  const format = (n) => `${n} B`;
  assert.equal(L.usageText({ days: 2, days_needed: 5, max_upload: 9 }, format), "Aprendiendo (2 de 5 días)");
  assert.equal(L.usageText({ days: 5, days_needed: 5, max_upload: 9 }, format), "Sube hasta 9 B por hora");
});
