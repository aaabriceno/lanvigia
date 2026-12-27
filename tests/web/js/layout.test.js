const test = require("node:test");
const assert = require("node:assert/strict");
const { clampPanel, dragToSize, stepScale, effectiveScale, fitWidths } = require("../../../src/lanmon/web/static/layout.js");

test("el arrastre compensa el zoom y la dirección del panel", () => {
  assert.equal(dragToSize(200, 115, 1.15, 1), 300);
  assert.equal(dragToSize(340, 100, 1, -1), 240);
});

test("los paneles respetan su mínimo y máximo", () => {
  const big = { w: 1920, h: 1200 };
  assert.equal(clampPanel("sidebar_w", 50, { w: 1280, h: 820 }), 170);
  assert.equal(clampPanel("sidebar_w", 9999, big), 420);
  assert.equal(clampPanel("inspector_w", 500, big), 500);
});

test("en ventanas pequeñas los paneles no tapan el contenido", () => {
  const small = { w: 960, h: 640 };
  assert.ok(clampPanel("dock_h", 700, small) <= 320);
  assert.ok(clampPanel("inspector_w", 720, small) <= 384);
  const tiny = { w: 600, h: 400 };
  const used = clampPanel("inspector_w", 720, tiny) + clampPanel("sidebar_w", 420, tiny);
  assert.ok(used < tiny.w);
});

test("el zoom avanza de 0.1 en 0.1 sin salir de sus límites", () => {
  assert.equal(stepScale(1.15, 1), 1.25);
  assert.equal(stepScale(1.6, 1), 1.6);
  assert.equal(stepScale(0.9, -1), 0.9);
});

test("el zoom se limita a lo que cabe en la ventana", () => {
  assert.ok(960 / effectiveScale(1.6, 960) >= 830);
  assert.equal(effectiveScale(1.6, 1920), 1.6);
  assert.equal(effectiveScale(1.15, 1280), 1.15);
});

test("siempre queda espacio para el contenido central", () => {
  const view = { w: 835, h: 556 };
  const fit = fitWidths({ sidebar_w: 420, inspector_w: 720 }, view);
  assert.ok(view.w - fit.sidebar_w - fit.inspector_w >= 400);
  assert.ok(fit.sidebar_w >= 170 && fit.inspector_w >= 260);
  const wide = fitWidths({ sidebar_w: 230, inspector_w: 340 }, { w: 1670, h: 1000 });
  assert.deepEqual(wide, { sidebar_w: 230, inspector_w: 340 });
});
