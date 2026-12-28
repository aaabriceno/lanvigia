const test = require("node:test");
const assert = require("node:assert/strict");
const { allowsPort, parsePorts, togglePort, findNewDevices, matchesQuery } = require("../../../src/lanmon/web/static/settings.js");

test("lee listas y rangos de puertos", () => {
  assert.deepEqual(parsePorts("80, 443 22"), { ports: [22, 80, 443], error: null });
  assert.deepEqual(parsePorts("8000-8003,8001"), { ports: [8000, 8001, 8002, 8003], error: null });
  assert.deepEqual(parsePorts("  "), { ports: [], error: null });
});

test("explica los puertos no válidos", () => {
  for (const bad of ["abc", "0", "70000", "90-80", "80-", "1-5000", "-5", "8.5"]) {
    assert.ok(parsePorts(bad).error, bad);
  }
});

test("solo avisa de equipos nunca vistos", () => {
  const devices = [{ mac: "a" }, { mac: "b" }];
  assert.deepEqual(findNewDevices(null, devices), []);
  assert.deepEqual(findNewDevices(new Set(["a"]), devices), [{ mac: "b" }]);
  assert.deepEqual(findNewDevices(new Set(["a", "b"]), devices), []);
});

test("la búsqueda ignora mayúsculas y tildes", () => {
  assert.ok(matchesQuery("Tamaño de los botones", "tamano"));
  assert.ok(matchesQuery("Análisis de puertos", "PUERTOS analisis"));
  assert.ok(!matchesQuery("Tema", "puertos"));
});

test("elegir puertos de la lista conserva los escritos a mano", () => {
  assert.equal(togglePort("8000-8002, 22", 443, true), "22, 443, 8000, 8001, 8002");
  assert.equal(togglePort("22, 443", 22, false), "443");
  assert.equal(togglePort("", 80, true), "80");
  assert.equal(togglePort("abc", 80, true), "abc");
});

test("reconoce si un puerto ya está permitido", () => {
  const rules = [
    { direction: "out", ports: "80, 8000-8010", protocol: "tcp" },
    { direction: "internal", ports: "53", protocol: "both" },
  ];
  const allows = (direction, port, protocol) => allowsPort(rules, { direction, port, protocol });
  assert.ok(allows("out", 80, "tcp"));
  assert.ok(allows("out", 8005, "tcp"));
  assert.ok(allows("internal", 53, "udp"));
  assert.ok(!allows("out", 80, "udp"));
  assert.ok(!allows("in", 80, "tcp"));
  assert.ok(!allows("out", 8011, "tcp"));
});
