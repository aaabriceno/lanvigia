/* Paneles arrastrables, zoom de la interfaz e histórico ampliado. */
(() => {
  "use strict";

  const DEFAULTS = { sidebar_w: 230, inspector_w: 370, dock_h: 270, ui_scale: 1.15 };
  // share: parte máxima de la ventana que puede ocupar el panel.
  const PANELS = {
    sidebar_w: { min: 170, max: 420, share: 0.3, axis: "w", cssVar: "--sidebar-w", handle: "split-sidebar", dir: 1 },
    inspector_w: { min: 260, max: 720, share: 0.4, axis: "w", cssVar: "--inspector-w", handle: "split-inspector", dir: -1 },
    dock_h: { min: 120, max: 700, share: 0.5, axis: "h", cssVar: "--dock-h", handle: "split-dock", dir: -1 },
  };
  const SCALE = { min: 0.9, max: 1.6, step: 0.1 };
  const KEY_STEP = 16;
  const MIN_LAYOUT_W = 834;
  const MIN_CENTER_W = 400;
  const COMPACT_W = 1000;

  function clampPanel(name, value, viewport) {
    const p = PANELS[name];
    const max = Math.max(p.min, Math.min(p.max, Math.floor(viewport[p.axis] * p.share)));
    return Math.min(max, Math.max(p.min, Math.round(value)));
  }

  // El puntero se mide en píxeles de pantalla; el panel, en píxeles antes del zoom.
  function dragToSize(startSize, deltaPx, scale, direction) {
    return Math.round(startSize + (deltaPx / scale) * direction);
  }

  // El zoom nunca deja la ventana por debajo del ancho que necesita la barra superior.
  function effectiveScale(scale, windowWidth) {
    const max = Math.floor((windowWidth / MIN_LAYOUT_W) * 100) / 100;
    return Math.max(SCALE.min, Math.min(scale, max));
  }

  // Reduce primero el inspector y luego el menú hasta dejar espacio al contenido.
  function fitWidths(sizes, view) {
    let sidebar = clampPanel("sidebar_w", sizes.sidebar_w, view);
    let inspector = clampPanel("inspector_w", sizes.inspector_w, view);
    const missing = () => Math.max(0, Math.ceil(MIN_CENTER_W - (view.w - sidebar - inspector)));
    inspector = Math.max(PANELS.inspector_w.min, inspector - missing());
    sidebar = Math.max(PANELS.sidebar_w.min, sidebar - missing());
    return { sidebar_w: sidebar, inspector_w: inspector };
  }

  function stepScale(current, direction) {
    const next = Math.round((current + SCALE.step * direction) * 100) / 100;
    return Math.min(SCALE.max, Math.max(SCALE.min, next));
  }

  // prefs guarda lo que eligió el usuario; applied, lo que cabe en la ventana actual.
  let prefs = { ...DEFAULTS };
  const applied = {};
  let notify = () => {};
  let persist = () => {};

  function uiScale() {
    return effectiveScale(prefs.ui_scale, window.innerWidth);
  }

  function viewport() {
    const scale = uiScale();
    return { w: window.innerWidth / scale, h: window.innerHeight / scale };
  }

  function apply() {
    const root = document.documentElement.style;
    root.setProperty("--ui-scale", String(uiScale()));
    const view = viewport();
    document.documentElement.classList.toggle("compact", view.w < COMPACT_W);
    const widths = fitWidths(prefs, view);
    Object.entries(PANELS).forEach(([name, p]) => {
      applied[name] = widths[name] ?? clampPanel(name, prefs[name], view);
      root.setProperty(p.cssVar, `${applied[name]}px`);
      const handle = document.getElementById(p.handle);
      handle.setAttribute("aria-valuenow", String(applied[name]));
      handle.setAttribute("aria-valuemin", String(p.min));
      handle.setAttribute("aria-valuemax", String(clampPanel(name, Infinity, view)));
    });
    document.getElementById("ui-scale-readout").textContent = `${Math.round(uiScale() * 100)}%`;
    notify();
  }

  function setPref(name, value, save = true) {
    prefs[name] = PANELS[name] ? clampPanel(name, value, viewport()) : value;
    apply();
    if (save) persist({ [name]: prefs[name] });
  }

  function bindHandle(name) {
    const p = PANELS[name];
    const handle = document.getElementById(p.handle);
    let drag = null;

    handle.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      const start = p.axis === "w" ? ev.clientX : ev.clientY;
      drag = { start, size: applied[name], moved: false };
      handle.setPointerCapture(ev.pointerId);
      document.body.classList.add(p.axis === "w" ? "resizing-w" : "resizing-h");
    });
    handle.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const pos = p.axis === "w" ? ev.clientX : ev.clientY;
      if (pos !== drag.start) drag.moved = true;
      if (drag.moved) setPref(name, dragToSize(drag.size, pos - drag.start, uiScale(), p.dir), false);
    });
    const finish = () => {
      if (!drag) return;
      const moved = drag.moved;
      drag = null;
      document.body.classList.remove("resizing-w", "resizing-h");
      if (moved) persist({ [name]: prefs[name] });
    };
    handle.addEventListener("pointerup", finish);
    handle.addEventListener("pointercancel", finish);
    handle.addEventListener("lostpointercapture", finish);
    handle.addEventListener("dblclick", () => setPref(name, DEFAULTS[name]));
    handle.addEventListener("keydown", (ev) => {
      const forward = p.axis === "w" ? "ArrowRight" : "ArrowDown";
      const back = p.axis === "w" ? "ArrowLeft" : "ArrowUp";
      if (ev.key === "Home") setPref(name, DEFAULTS[name]);
      else if (ev.key === forward) setPref(name, applied[name] + KEY_STEP * p.dir);
      else if (ev.key === back) setPref(name, applied[name] - KEY_STEP * p.dir);
      else return;
      ev.preventDefault();
    });
  }

  function openChart() {
    document.getElementById("chart-modal").classList.remove("hidden");
    document.getElementById("btn-close-chart").focus();
    notify();
  }

  function closeChart() {
    const modal = document.getElementById("chart-modal");
    if (modal.classList.contains("hidden")) return;
    modal.classList.add("hidden");
    document.getElementById("btn-expand-chart").focus();
  }

  async function init({ apiFetch, onResize }) {
    notify = onResize;
    persist = (changes) => {
      apiFetch("/api/ui-prefs", { method: "POST", body: JSON.stringify(changes) }).catch((err) => {
        console.warn("No se guardó el tamaño de los paneles:", err.message);
      });
    };
    try {
      prefs = { ...DEFAULTS, ...(await apiFetch("/api/ui-prefs")) };
    } catch (err) {
      console.warn("Se usan los tamaños por defecto:", err.message);
    }

    Object.keys(PANELS).forEach(bindHandle);
    const zoom = (direction) => setPref("ui_scale", stepScale(uiScale(), direction));
    document.getElementById("btn-ui-smaller").addEventListener("click", () => zoom(-1));
    document.getElementById("btn-ui-larger").addEventListener("click", () => zoom(1));
    document.getElementById("btn-expand-chart").addEventListener("click", openChart);
    document.getElementById("btn-close-chart").addEventListener("click", closeChart);
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") closeChart();
      if (!ev.ctrlKey && !ev.metaKey) return;
      if (ev.key === "+" || ev.key === "=") zoom(1);
      else if (ev.key === "-") zoom(-1);
      else if (ev.key === "0") resetScale();
      else return;
      ev.preventDefault();
    });
    window.addEventListener("resize", apply);
    apply();
  }

  function resetScale() {
    setPref("ui_scale", DEFAULTS.ui_scale);
  }

  function usePrefs(next) {
    prefs = { ...prefs, ...next };
  }

  const api = { refresh: apply, resetScale, usePrefs, clampPanel, dragToSize, stepScale, effectiveScale, fitWidths, init, openChart, uiScale };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.LanmonLayout = api;
})();
