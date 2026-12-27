const test = require("node:test");
const assert = require("node:assert/strict");
const { parsePorts, findNewDevices, matchesQuery } = require("../../../src/lanmon/web/static/settings.js");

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
