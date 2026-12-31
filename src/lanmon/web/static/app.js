(() => {
  "use strict";

  const metaToken = document.querySelector('meta[name="lanmon-token"]')?.getAttribute("content") || "";
  const urlParams = new URLSearchParams(window.location.search);
  const queryToken = urlParams.get("token") || "";
  const SESSION_TOKEN = metaToken && metaToken !== "__LANMON_SESSION_TOKEN__" ? metaToken : queryToken;

  if (queryToken && window.history && window.history.replaceState) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }

  const state = {
    status: null,
    dashboard: null,
    selectedIp: null,
    openSubnets: new Set(),
    subnetSignature: "",
    selectedMac: null,
    labelDraft: null, // alias a medio escribir: { mac, alias, isKnown }
    analysis: null, // último análisis pedido: { mac, running, error }
    inspectorKey: null,
    knownMacs: null,
    composing: false,
    programs: null, // última lista recibida; null mientras carga
    programsError: "",
    programsBusy: false,
    openPrograms: new Set(),
    programChecks: new Map(), // ruta -> { running, error, result }
    activeTab: "topology",
    showExternalNodes: true,
    inspectorOpen: true,
    zoomScale: 1,
    panX: 0,
    panY: 0,
    dragging: false,
    dragStartX: 0,
    dragStartY: 0,
    panStartX: 0,
    panStartY: 0,
    ws: null,
    pollTimer: null,
  };

  const labels = window.LanmonLabels;
  const settings = window.LanmonSettings;
  const $ = (id) => document.getElementById(id);

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function lineIcon(path) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    const attrs = { width: 16, height: 16, viewBox: "0 0 16 16", fill: "none", stroke: "currentColor" };
    Object.entries(attrs).forEach(([k, v]) => svg.setAttribute(k, v));
    svg.setAttribute("aria-hidden", "true");
    const line = document.createElementNS(ns, "path");
    line.setAttribute("d", path);
    line.setAttribute("stroke-width", "1.5");
    svg.appendChild(line);
    return svg;
  }

  // Icono con el color de su tipo de alerta o de evento (colores en styles.css).
  function kindIcon(kind) {
    const box = el("span", "kind-icon");
    box.dataset.kind = kind;
    box.appendChild(lineIcon(labels.kindIcon(kind)));
    return box;
  }

  function kindBadge(kind, text) {
    const badge = el("span", "kind");
    badge.append(kindIcon(kind), el("span", "", text));
    return badge;
  }

  // Tarjeta de alerta: qué pasó, qué tan grave es y, en la esquina, dónde o cuándo.
  function alertCard(a, corner) {
    const card = el("div", "alert-row");
    card.dataset.severity = a.severity;
    const top = el("div", "alert-row-top");
    const title = el("div", "alert-title");
    title.append(
      kindBadge(a.alert_type, labels.alertType(a.alert_type)),
      el("span", labels.severityClass(a.severity), labels.severity(a.severity))
    );
    top.append(title, el("span", "mono muted", corner));
    card.append(top, el("div", "", a.description));
    return card;
  }

  function formatBytes(bytes) {
    const val = Number(bytes || 0);
    if (val < 1024) return `${val} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let num = val / 1024;
    let idx = 0;
    while (num >= 1024 && idx < units.length - 1) {
      num /= 1024;
      idx++;
    }
    return `${num.toFixed(1)} ${units[idx]}`;
  }

  function formatTime(ts) {
    if (!ts) return "—";
    const d = new Date(Number(ts) * 1000);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatDateTime(ts) {
    return ts ? new Date(Number(ts) * 1000).toLocaleString([], { dateStyle: "short", timeStyle: "medium" }) : "—";
  }

  function timeCell(tag, ts) {
    const node = el(tag, "muted", labels.relativeTime(ts, Date.now() / 1000));
    node.title = formatDateTime(ts);
    return node;
  }

  // La MAC identifica al equipo; la IP puede repetirse entre un equipo activo y uno antiguo.
  function selectDevice(ip, mac) {
    state.selectedIp = ip;
    state.selectedMac = mac || null;
    renderInspector();
    renderTopology();
    renderDevicesTable();
  }

  function selectedDevice() {
    const devices = state.dashboard?.devices || [];
    if (state.selectedMac) {
      // Una MAC puede tener varias IP (repetidores): primero la fila exacta. Si ya no está,
      // el equipo cambió de IP y se sigue por su MAC.
      const sameMac = devices.filter((d) => d.mac === state.selectedMac);
      return sameMac.find((d) => d.ip === state.selectedIp) || sameMac[0] || null;
    }
    return state.selectedIp ? devices.find((d) => d.ip === state.selectedIp) || null : null;
  }

  // Explica por qué no hay datos de tráfico y ofrece la solución si falta el permiso.
  function emptyTraffic(message) {
    const box = el("div", "empty-state");
    if (state.status?.capture_mode === "l2_raw") {
      box.textContent = message;
      return box;
    }
    box.appendChild(el("div", "", "Falta permiso para ver el tráfico."));
    const btn = el("button", "link-btn", "Activar");
    btn.type = "button";
    btn.addEventListener("click", openCaptureDialog);
    box.appendChild(btn);
    return box;
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign(
      { "X-Lanmon-Token": SESSION_TOKEN },
      options.body ? { "Content-Type": "application/json" } : {},
      options.headers || {}
    );
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const data = await resp.json();
        if (data && data.detail) detail = data.detail;
      } catch (_err) {}
      throw new Error(detail);
    }
    const ctype = resp.headers.get("content-type") || "";
    if (ctype.includes("application/json")) return resp.json();
    return resp.text();
  }

  async function bootstrap() {
    document.querySelectorAll("[data-help]").forEach((node) => {
      node.title = labels.HELP[node.dataset.help];
      node.setAttribute("aria-description", node.title);
    });
    bindUIEvents();
    await window.LanmonLayout.init({ apiFetch, onResize: renderCharts });
    await settings.init({
      apiFetch,
      getStatus: () => state.status,
      refresh: refreshDashboard,
      onChange: () => {
        renderDevicesTable();
        renderCharts();
      },
      onSortChange: (sort) => {
        $("device-sort").value = sort;
        renderDevicesTable();
      },
    });
    await refreshStatus();
  }

  function bindUIEvents() {
    document.querySelectorAll("#set-alerts input").forEach((box) => box.after(kindIcon(box.value)));
    document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        const search = $("global-search");
        if (!search.disabled) search.focus();
      }
      const action = labels.windowShortcut(ev);
      if (action) {
        ev.preventDefault();
        // Al salir, el servidor puede cerrarse antes de responder.
        apiFetch("/api/window", { method: "POST", body: JSON.stringify({ action }) }).catch(() => {});
      }
    });

    document.querySelectorAll('input[name="map_view"]').forEach((r) =>
      r.addEventListener("change", () => showMapView(r.value))
    );

    $("global-search").addEventListener("input", () => {
      renderDevicesTable();
      renderDnsAndFlows();
      renderPrograms();
    });

    // Solo se consulta con la vista abierta: no gasta nada en segundo plano.
    setInterval(() => {
      if (state.activeTab === "programs" && !document.hidden) loadPrograms();
    }, 3000);

    $("btn-enable-capture").addEventListener("click", openCaptureDialog);
    $("btn-capture-allow").addEventListener("click", requestCapture);
    $("btn-capture-later").addEventListener("click", dismissCaptureDialog);
    $("priv-pill").addEventListener("click", () => {
      if (state.status?.unlocked) switchTab("security");
    });

    $("btn-auto-unlock").addEventListener("click", handleAutoUnlock);
    $("unlock-form").addEventListener("submit", handleManualUnlock);

    $("btn-scan-now").addEventListener("click", handleScanNow);
    $("btn-export").addEventListener("click", handleExport);
    $("btn-toggle-inspector").addEventListener("click", () => {
      state.inspectorOpen = !state.inspectorOpen;
      $("inspector-pane").classList.toggle("hidden", !state.inspectorOpen);
      $("split-inspector").classList.toggle("hidden", !state.inspectorOpen);
      renderCharts();
    });
    $("btn-clear-selection").addEventListener("click", () => {
      selectDevice(null, null);
    });

    $("device-status-filter").addEventListener("change", renderDevicesTable);
    $("device-sort").addEventListener("change", renderDevicesTable);
    $("toggle-external-nodes").addEventListener("change", (ev) => {
      state.showExternalNodes = ev.target.checked;
      renderTopology();
    });

    // Pan & zoom on 2D schematic canvas
    const stage = $("topology-stage");
    stage.addEventListener(
      "wheel",
      (ev) => {
        ev.preventDefault();
        const factor = ev.deltaY < 0 ? 1.12 : 0.9;
        state.zoomScale = Math.min(2.5, Math.max(0.55, state.zoomScale * factor));
        applyTopologyTransform();
      },
      { passive: false }
    );
    stage.addEventListener("mousedown", (ev) => {
      if (ev.target.closest("[data-node-ip]")) return;
      state.dragging = true;
      state.dragStartX = ev.clientX;
      state.dragStartY = ev.clientY;
      state.panStartX = state.panX;
      state.panStartY = state.panY;
    });
    window.addEventListener("mousemove", (ev) => {
      if (!state.dragging) return;
      const scale = window.LanmonLayout.uiScale();
      state.panX = state.panStartX + (ev.clientX - state.dragStartX) / scale;
      state.panY = state.panStartY + (ev.clientY - state.dragStartY) / scale;
      applyTopologyTransform();
    });
    window.addEventListener("mouseup", () => {
      state.dragging = false;
    });

    $("btn-zoom-in").addEventListener("click", () => {
      state.zoomScale = Math.min(2.5, state.zoomScale * 1.18);
      applyTopologyTransform();
    });
    $("btn-zoom-out").addEventListener("click", () => {
      state.zoomScale = Math.max(0.55, state.zoomScale * 0.85);
      applyTopologyTransform();
    });
    $("btn-reset-zoom").addEventListener("click", () => {
      state.zoomScale = 1;
      state.panX = 0;
      state.panY = 0;
      applyTopologyTransform();
    });

  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".view-pane").forEach((pane) => {
      const active = pane.id === `tab-${tabName}`;
      pane.classList.toggle("active", active);
      pane.classList.toggle("hidden", !active);
    });
    renderCharts();
    if (tabName === "programs") loadPrograms();
  }

  async function refreshStatus() {
    try {
      const status = await apiFetch("/api/status");
      state.status = status;
      updatePrivilegeUI(status.security, status.capture_mode);

      if (!status.unlocked) {
        showUnlockView(status);
      } else {
        showDashboardView();
        await refreshDashboard();
        connectWebSocket();
        startFallbackPolling();
      }
    } catch (err) {
      $("topbar-subtitle").textContent = `Error: ${err.message}`;
    }
  }

  function showUnlockView(status) {
    $("unlock-view").classList.remove("hidden");
    $("dashboard-view").classList.add("hidden");
    $("global-search").disabled = true;
    $("btn-scan-now").disabled = true;
    $("btn-export").disabled = true;
    $("btn-config").disabled = true;
    $("btn-toggle-inspector").disabled = true;
    $("topbar-subtitle").textContent = "Base de datos bloqueada";

    const dbExists = Boolean(status.db_exists);
    $("vault-title").textContent = dbExists ? "Desbloquear base de datos" : "Base de datos cifrada";
    $("vault-desc").textContent = dbExists
      ? "Ingresa la contraseña de cifrado local para iniciar el monitor."
      : "Selecciona clave automática en el llavero del sistema o define una contraseña propia.";
    $("vault-auto-box").classList.toggle("hidden", dbExists);
    $("vault-db-path").textContent = status.db_path;

    const keyringOk = Boolean(status.keyring_available);
    $("unlock-remember").disabled = !keyringOk;
    if (!keyringOk) {
      $("unlock-remember").checked = false;
      $("unlock-remember-label").textContent = "Llavero del sistema no disponible";
    }
  }

  function showDashboardView() {
    $("unlock-view").classList.add("hidden");
    $("dashboard-view").classList.remove("hidden");
    $("global-search").disabled = false;
    $("btn-scan-now").disabled = false;
    $("btn-export").disabled = false;
    $("btn-config").disabled = false;
    $("btn-toggle-inspector").disabled = false;
  }

  async function handleAutoUnlock() {
    const errBox = $("unlock-error");
    errBox.classList.add("hidden");
    $("btn-auto-unlock").disabled = true;
    try {
      await apiFetch("/api/unlock/auto", {
        method: "POST",
        body: JSON.stringify({ remember: true }),
      });
      await refreshStatus();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      $("btn-auto-unlock").disabled = false;
    }
  }

  async function handleManualUnlock(ev) {
    ev.preventDefault();
    const errBox = $("unlock-error");
    errBox.classList.add("hidden");
    const key = $("unlock-key").value;
    const remember = $("unlock-remember").checked;
    $("btn-manual-unlock").disabled = true;
    try {
      await apiFetch("/api/unlock", {
        method: "POST",
        body: JSON.stringify({ key, remember }),
      });
      $("unlock-key").value = "";
      await refreshStatus();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      $("btn-manual-unlock").disabled = false;
    }
  }

  async function handleScanNow() {
    const btn = $("btn-scan-now");
    btn.disabled = true;
    btn.textContent = "Escaneando...";
    try {
      await apiFetch("/api/scan", { method: "POST" });
      setTimeout(refreshDashboard, 900);
    } catch (err) {
      $("topbar-subtitle").textContent = err.message;
    } finally {
      setTimeout(() => {
        btn.disabled = false;
        btn.textContent = "Escanear";
      }, 900);
    }
  }

  async function handleExport() {
    try {
      const path = await settings.saveFile("report");
      if (path) settings.toast(`Reporte guardado en ${path}`);
    } catch (err) {
      settings.toast(`No se pudo exportar: ${err.message}`);
    }
  }

  // Avisa de equipos nunca vistos. Los que ya estaban en el primer escaneo no cuentan.
  function notifyNewDevices(data) {
    if (!data.unlocked || !data.last_scan_ts) return;
    const devices = data.devices || [];
    const added = settings.findNewDevices(state.knownMacs, devices);
    state.knownMacs = new Set([...(state.knownMacs || []), ...devices.map((d) => d.mac)]);
    if (!added.length || !settings.current()?.notify_new_device) return;
    settings.toast(
      added.length === 1
        ? `Equipo nuevo en la red: ${deviceTitle(added[0])} (${added[0].ip})`
        : `${added.length} equipos nuevos en la red`
    );
  }

  function deviceTitle(d) {
    const name = labels.deviceName(d);
    return name === "Sin nombre" ? labels.deviceType(d.device_type || "Unknown") : name;
  }

  function connectWebSocket() {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(SESSION_TOKEN)}`;
    const ws = new WebSocket(wsUrl);
    state.ws = ws;

    ws.onopen = () => {
      const pill = $("ws-pill");
      pill.className = "conn-indicator ok";
      $("ws-pill-text").textContent = "En vivo";
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (
          msg.type === "cycle.completed" ||
          msg.type === "device.joined" ||
          msg.type === "device.left" ||
          msg.type === "device.ip_changed" ||
          msg.type === "device.ip_conflict" ||
          msg.type === "device.identified" ||
          msg.type === "subnets.changed" ||
          msg.type === "anomaly.detected" ||
          msg.type === "alerts.updated"
        ) {
          refreshDashboard();
        }
      } catch (_err) {}
    };

    ws.onclose = () => {
      const pill = $("ws-pill");
      pill.className = "conn-indicator warn";
      $("ws-pill-text").textContent = "Reconectando";
      setTimeout(() => {
        if (state.status?.unlocked) connectWebSocket();
      }, 2500);
    };
  }

  function startFallbackPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (state.status?.unlocked) refreshDashboard();
    }, 6000);
  }

  async function refreshDashboard() {
    try {
      const data = await apiFetch("/api/state");
      state.dashboard = data;
      if (data.status) state.status = data.status;
      notifyNewDevices(data);
      renderAll();
    } catch (_err) {}
  }

  function updatePrivilegeUI(sec, captureMode) {
    if (!sec) return;
    const pill = $("priv-pill");
    const text = $("priv-pill-text");
    if (captureMode === "l2_raw") {
      pill.className = "priv-box ok";
      text.textContent = "Tráfico: activado";
      $("mode-banner").classList.add("hidden");
    } else {
      pill.className = "priv-box warn";
      text.textContent = "Tráfico: desactivado";
      $("mode-banner-text").textContent = sec.can_capture_l2
        ? "Ya tienes lo necesario: cierra y vuelve a abrir la aplicación."
        : "Ves los equipos, pero no cuánto descargan y suben.";
      $("btn-enable-capture").classList.toggle("hidden", Boolean(sec.can_capture_l2));
      $("mode-banner").classList.remove("hidden");
    }
  }

  // Pregunta una vez al abrir; «Ahora no» se recuerda y el aviso superior sigue disponible.
  let captureAsked = false;
  function offerCapture(status) {
    if (captureAsked || !status || !settings.current()) return;
    captureAsked = true;
    if (status.capture_mode !== "l2_raw" && status.security?.can_request_capture && settings.current().ask_capture) {
      openCaptureDialog();
    }
  }

  function openCaptureDialog() {
    const sec = state.status?.security || {};
    const windows = sec.platform === "win32";
    $("capture-how").textContent = windows
      ? "Windows necesita un programa gratuito llamado Npcap. Se abrirá su página oficial para que lo instales."
      : "Tu sistema te pedirá la contraseña una sola vez. El permiso es solo para la parte que mide.";
    $("btn-capture-allow").textContent = windows ? "Ir a instalar Npcap" : "Permitir";
    $("btn-capture-allow").disabled = !sec.can_request_capture;
    showCaptureMessage(sec.can_request_capture ? "" : sec.remediation_hint, true);
    $("capture-modal").classList.remove("hidden");
    (sec.can_request_capture ? $("btn-capture-allow") : $("btn-capture-later")).focus();
  }

  function showCaptureMessage(text, isError) {
    const box = $("capture-message");
    box.textContent = text || "";
    box.className = text ? (isError ? "form-error" : "form-ok") : "hidden";
    const command = state.status?.security?.manual_command;
    if (text && isError && command) box.appendChild(makeCopyPill(command));
  }

  async function dismissCaptureDialog() {
    $("capture-modal").classList.add("hidden");
    settings.setQuiet({ ask_capture: false });
  }

  async function requestCapture() {
    const btn = $("btn-capture-allow");
    btn.disabled = true;
    showCaptureMessage("Esperando tu respuesta…", false);
    try {
      const { result, message } = await apiFetch("/api/capture/enable", { method: "POST" });
      if (result === "granted") {
        $("capture-modal").classList.add("hidden");
        settings.toast(message);
        await refreshStatus();
        refreshDashboard();
      } else {
        showCaptureMessage(message, result === "failed");
      }
    } catch (err) {
      showCaptureMessage(err.message, true);
    } finally {
      btn.disabled = false;
    }
  }

  function renderAll() {
    const data = state.dashboard;
    if (!data || !data.unlocked) return;

    updatePrivilegeUI(data.status?.security, data.status?.capture_mode);
    offerCapture(data.status);
    const ifaces = (data.local_interfaces || []).map((i) => `${i.name} · ${i.subnet}`).join(" | ");
    $("topbar-subtitle").textContent = ifaces || "Sin interfaz activa";

    renderMetricsAndStatus(data);
    renderTopology();
    renderCharts();
    renderProtocolBars();
    renderTopTalkers();
    renderDevicesTable();
    renderDnsAndFlows();
    renderSubnets();
    renderEventsTable();
    renderAlertsAndSecurity();
    renderInspector();
  }

  function renderMetricsAndStatus(data) {
    const devices = data.devices || [];
    const online = devices.filter((d) => d.is_online).length;
    const randomMacs = devices.filter((d) => d.is_randomized_mac).length;
    const summary = data.summary || {};
    const alerts = data.alerts || [];
    // Las listas traen solo lo más reciente; el total viene aparte.
    const alertTotal = data.alert_total ?? alerts.length;
    const events = data.events || [];
    const subnets = (data.local_interfaces || []).map((i) => i.subnet);

    $("kpi-online").textContent = String(online);
    $("kpi-total").textContent = String(devices.length);
    $("kpi-mac-meta").textContent = String(randomMacs);
    $("kpi-rx").textContent = formatBytes(summary.rx_bytes || 0);
    $("kpi-tx").textContent = formatBytes(summary.tx_bytes || 0);
    $("kpi-packets").textContent = String(summary.total_packets || 0);

    $("tab-badge-devices").textContent = String(devices.length);
    $("tab-badge-events").textContent = String(data.event_total ?? events.length);
    $("tab-badge-alerts").textContent = String(alertTotal);
    $("sidebar-subnets").textContent = subnets.length ? subnets.join(", ") : "—";

    const modeLabel = data.status?.capture_mode === "l2_raw" ? "Completo" : "Limitado";
    $("sb-mode").textContent = `Modo: ${modeLabel}`;
    $("sb-devices").textContent = `Dispositivos: ${online} conectados de ${devices.length}`;
    $("sb-last-scan").textContent = `Último escaneo: ${formatTime(data.last_scan_ts)}`;
    $("sb-alerts").textContent = `Alertas: ${alertTotal}`;
  }

  function getDeviceGlyphPath(deviceType, role) {
    if (role === "router") {
      return "M2 9h12v3.5H2zM4.5 9V5.5M11.5 9V5.5M4.5 11h1M7.5 11h1";
    }
    if (role === "external") {
      return "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2.5 8h11M8 2c1.8 2 1.8 10 0 12";
    }
    const t = (deviceType || "").toLowerCase();
    if (t.includes("mobile") || t.includes("tablet")) {
      return "M5 2h6v12H5zM7.5 12h1";
    }
    if (t.includes("printer")) {
      return "M4 5V2h8v3M2.5 5h11v6H12M4 9h8v5H4z";
    }
    return "M2 3h12v7.5H2zM5 13h6M8 10.5V13";
  }

  const MAX_SUBNET_DEVICES = 200;

  function showMapView(view) {
    const subnets = view === "subnets";
    $("subnet-view").classList.toggle("hidden", !subnets);
    ["topology-stage", "topo-statusbar", "map-tools"].forEach((id) => $(id).classList.toggle("hidden", subnets));
    renderSubnets();
  }

  function subnetButton(text, cidr, action, primary) {
    const btn = el("button", primary ? "tb-btn tb-btn-primary" : "tb-btn", text);
    btn.type = "button";
    btn.addEventListener("click", async (ev) => {
      ev.preventDefault(); // dentro de un <summary>: no abrir ni cerrar la rama
      btn.disabled = true;
      const box = $("subnet-message");
      box.className = "hidden";
      try {
        await apiFetch("/api/subnets", { method: "POST", body: JSON.stringify({ cidr, action }) });
        await refreshDashboard();
      } catch (err) {
        box.textContent = err.message;
        box.className = "form-error";
        btn.disabled = false;
      }
    });
    return btn;
  }

  function subnetNode(node) {
    const li = el("li", "subnet-node");
    const box = document.createElement("details");
    box.open = state.openSubnets.has(node.cidr);
    const head = document.createElement("summary");
    head.appendChild(el("strong", "mono", node.exact ? node.cidr : `${node.cidr} (aprox.)`));
    const count = node.devices === 1 ? "1 equipo" : `${node.devices} equipos`;
    if (node.status === "scanned") head.appendChild(el("span", "", `${count}, ${node.online} en línea`));
    else head.appendChild(el("span", "tag", labels.subnetStatus(node.status)));
    if (node.alerts) head.appendChild(el("span", "tag tag-danger", `${node.alerts} con alerta`));
    head.appendChild(el("span", "muted", labels.subnetSource(node.source)));
    const actions = el("span", "subnet-actions");
    if (node.status === "found") {
      const time = node.source === "interface" ? "" : ` (~${node.minutes} min)`;
      actions.appendChild(subnetButton(`Escanear${time}`, node.cidr, "scan", true));
      actions.appendChild(subnetButton("Ignorar", node.cidr, "ignore"));
    } else if (node.status === "ignored") {
      actions.appendChild(subnetButton("Mostrar de nuevo", node.cidr, "restore"));
    } else if (!node.automatic && node.status !== "too_big") {
      actions.appendChild(subnetButton("Dejar de escanear", node.cidr, "stop"));
    }
    head.appendChild(actions);
    box.appendChild(head);

    const list = el("div", "subnet-devices");
    const fill = () => {
      clearEl(list);
      const devices = (state.dashboard?.devices || []).filter((d) => labels.inSubnet(d.ip, node.cidr));
      if (node.status === "too_big") {
        list.appendChild(el("span", "muted", "Añade en Ajustes > Escaneo > Otras redes la parte que te interese, de /16 o menor."));
      } else if (!devices.length) {
        list.appendChild(el("span", "muted", "Todavía no se conocen equipos aquí."));
      }
      devices.slice(0, MAX_SUBNET_DEVICES).forEach((d) => {
        const btn = el("button", "tb-btn", `${d.ip} · ${deviceTitle(d)}`);
        btn.type = "button";
        btn.addEventListener("click", () => selectDevice(d.ip, d.mac));
        list.appendChild(btn);
      });
      if (devices.length > MAX_SUBNET_DEVICES) {
        list.appendChild(el("span", "muted", `Y ${devices.length - MAX_SUBNET_DEVICES} más en Dispositivos.`));
      }
    };
    if (box.open) fill();
    box.addEventListener("toggle", () => {
      if (box.open) {
        state.openSubnets.add(node.cidr);
        fill();
      } else state.openSubnets.delete(node.cidr);
    });
    box.appendChild(list);
    li.appendChild(box);
    if (node.children.length) li.appendChild(subnetList(node.children));
    return li;
  }

  function subnetList(nodes) {
    const ul = document.createElement("ul");
    nodes.forEach((node) => {
      if (node.kind === "subnet") {
        ul.appendChild(subnetNode(node));
        return;
      }
      const li = el("li", "router-node");
      const dev = (state.dashboard?.devices || []).find((d) => d.ip === node.ip);
      const name = dev ? labels.deviceName(dev) : "Sin nombre";
      li.appendChild(el("span", "", node.ip ? "Router " : "Router sin identificar"));
      if (node.ip) li.appendChild(el("span", "mono", node.ip));
      if (name !== "Sin nombre") li.appendChild(el("span", "muted", ` ${name}`));
      li.appendChild(subnetList(node.children));
      ul.appendChild(li);
    });
    return ul;
  }

  function renderSubnets() {
    const data = state.dashboard?.subnets || { tree: [], found: 0 };
    $("map-subnets-label").textContent = data.found ? `Subredes (${data.found} por revisar)` : "Subredes";
    if ($("subnet-view").classList.contains("hidden")) return;
    // Solo se redibuja si algo cambió: así no se pierde el foco ni parpadea.
    const names = state.openSubnets.size ? (state.dashboard?.devices || []).map((d) => [d.ip, d.display_name]) : [];
    const signature = JSON.stringify([data.tree, names]);
    if (signature === state.subnetSignature) return;
    state.subnetSignature = signature;
    const box = $("subnet-tree");
    clearEl(box);
    if (data.tree.length) box.appendChild(subnetList(data.tree));
    else box.appendChild(el("div", "empty-state", "Buscando redes..."));
  }

  // Recorta por ancho real: las mayúsculas ocupan más que las minúsculas.
  const nameMeter = document.createElement("canvas").getContext("2d");
  function fitNodeName(name, width) {
    nameMeter.font = `600 13px ${getComputedStyle(document.body).fontFamily}`;
    if (nameMeter.measureText(name).width <= width) return name;
    let cut = name.length - 1;
    while (cut > 1 && nameMeter.measureText(`${name.slice(0, cut)}…`).width > width) cut--;
    return `${name.slice(0, cut)}…`;
  }

  function renderTopology() {
    const svg = $("topology-svg");
    clearEl(svg);
    const topo = state.dashboard?.topology || { nodes: [], edges: [] };
    let nodes = topo.nodes || [];
    let edges = topo.edges || [];

    if (!state.showExternalNodes) {
      const allowed = new Set(nodes.filter((n) => n.role !== "external").map((n) => n.id));
      nodes = nodes.filter((n) => allowed.has(n.id));
      edges = edges.filter((e) => allowed.has(e.source) && allowed.has(e.target));
    }

    $("topology-empty").classList.toggle("hidden", nodes.length > 0);
    if (!nodes.length) return;

    const routers = nodes.filter((n) => n.role === "router");
    const monitors = nodes.filter((n) => n.role === "monitor");
    const locals = nodes.filter((n) => n.role === "device");
    const externals = nodes.filter((n) => n.role === "external");

    const cardW = 164;
    const cardH = 54;
    const gapX = 24;
    const gapY = 26;
    const maxCols = Math.max(3, Math.min(5, Math.ceil(Math.sqrt(Math.max(1, locals.length + monitors.length)))));
    // El lienzo se ajusta al contenido para que las tarjetas se vean lo más grandes posible.
    const extCount = Math.min(6, externals.length);
    const lanCols = Math.min(maxCols, locals.length + monitors.length);
    const stageW = Math.max(
      520,
      lanCols * (cardW + gapX) + 24,
      routers.length * (cardW + gapX) + 24,
      extCount * (148 + 18) + 24
    );

    const pos = {};
    let currentY = 20;

    // Row 0: External endpoints (WAN)
    if (externals.length) {
      const extW = 148;
      const extShown = externals.slice(0, 6);
      const totalW = extShown.length * extW + Math.max(0, extShown.length - 1) * 18;
      let startX = (stageW - totalW) / 2;
      extShown.forEach((n) => {
        pos[n.id] = { x: startX, y: currentY, w: extW, h: 42 };
        startX += extW + 18;
      });
      currentY += 86;
    }

    // Row 1: Routers / Gateways
    if (routers.length) {
      const totalW = routers.length * cardW + Math.max(0, routers.length - 1) * gapX;
      let startX = (stageW - totalW) / 2;
      routers.forEach((n) => {
        pos[n.id] = { x: startX, y: currentY, w: cardW, h: cardH };
        startX += cardW + gapX;
      });
      currentY += cardH + 46;
    }

    // Subnet horizontal bus Y
    const busY = currentY;
    currentY += 32;

    // Row 2+: Monitor host + LAN devices in clean structured grid
    const lanNodes = [...monitors, ...locals];
    const cols = Math.min(maxCols, Math.max(1, lanNodes.length));
    const gridW = cols * cardW + Math.max(0, cols - 1) * gapX;
    const gridStartX = (stageW - gridW) / 2;

    lanNodes.forEach((n, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      pos[n.id] = {
        x: gridStartX + col * (cardW + gapX),
        y: currentY + row * (cardH + gapY),
        w: cardW,
        h: cardH,
      };
    });

    const totalRows = Math.max(1, Math.ceil(lanNodes.length / cols));
    const stageH = Math.max(260, currentY + totalRows * (cardH + gapY));
    svg.dataset.baseW = String(stageW);
    svg.dataset.baseH = String(stageH);

    const ns = "http://www.w3.org/2000/svg";
    const rootG = document.createElementNS(ns, "g");

    // Draw orthogonal bus trunk & drop lines (UniFi / Cisco schematic style)
    if (lanNodes.length) {
      const xs = lanNodes.map((n) => pos[n.id].x + pos[n.id].w / 2);
      const minX = Math.min(...xs);
      const maxX = Math.max(...xs);

      if (routers.length) {
        routers.forEach((r) => {
          const rp = pos[r.id];
          const rx = rp.x + rp.w / 2;
          const ry = rp.y + rp.h;
          const p = document.createElementNS(ns, "path");
          p.setAttribute("d", `M ${rx} ${ry} L ${rx} ${busY}`);
          p.setAttribute("stroke", "var(--border-strong)");
          p.setAttribute("stroke-width", "1.6");
          p.setAttribute("fill", "none");
          rootG.appendChild(p);
        });
      }

      if (minX < maxX) {
        const bus = document.createElementNS(ns, "line");
        bus.setAttribute("x1", String(minX));
        bus.setAttribute("y1", String(busY));
        bus.setAttribute("x2", String(maxX));
        bus.setAttribute("y2", String(busY));
        bus.setAttribute("stroke", "var(--border-strong)");
        bus.setAttribute("stroke-width", "1.6");
        rootG.appendChild(bus);
      }

      lanNodes.forEach((n) => {
        const np = pos[n.id];
        const cx = np.x + np.w / 2;
        const drop = document.createElementNS(ns, "path");
        drop.setAttribute("d", `M ${cx} ${busY} L ${cx} ${np.y}`);
        drop.setAttribute("stroke", "var(--border-strong)");
        drop.setAttribute("stroke-width", "1.2");
        drop.setAttribute("fill", "none");
        rootG.appendChild(drop);
      });
    }

    // Active traffic edges (only between positioned nodes)
    edges
      .filter((e) => e.kind === "traffic" && pos[e.source] && pos[e.target])
      .forEach((edge) => {
        const p1 = pos[edge.source];
        const p2 = pos[edge.target];
        const x1 = p1.x + p1.w / 2;
        const y1 = p1.y + p1.h / 2;
        const x2 = p2.x + p2.w / 2;
        const y2 = p2.y + p2.h / 2;
        const highlighted =
          state.selectedIp && (edge.source === state.selectedIp || edge.target === state.selectedIp);
        const line = document.createElementNS(ns, "line");
        line.setAttribute("x1", String(x1));
        line.setAttribute("y1", String(y1));
        line.setAttribute("x2", String(x2));
        line.setAttribute("y2", String(y2));
        line.setAttribute("stroke", highlighted ? "var(--accent)" : "var(--accent)");
        line.setAttribute("stroke-opacity", highlighted ? "0.9" : "0.35");
        line.setAttribute("stroke-width", highlighted ? "2" : "1.2");
        line.setAttribute("stroke-dasharray", highlighted ? "none" : "4 3");
        rootG.appendChild(line);
      });

    // Draw 2D Hardware Node Cards
    const maxTraffic = Math.max(1, ...nodes.map((n) => Number(n.total_bytes || 0)));
    nodes.forEach((node) => {
      const p = pos[node.id];
      if (!p) return;

      const isSelected = state.selectedIp === node.ip;
      let accentColor = "var(--ok)";
      if (!node.is_online) accentColor = "var(--offline)";
      if (node.role === "router") accentColor = "var(--accent)";
      if (node.role === "monitor") accentColor = "var(--text)";
      if (node.role === "external") accentColor = "var(--external)";
      if (node.has_alert) accentColor = "var(--danger)";

      const nodeG = document.createElementNS(ns, "g");
      nodeG.setAttribute("data-node-ip", node.ip);
      nodeG.style.cursor = "pointer";
      nodeG.addEventListener("click", () => {
        selectDevice(node.ip, node.mac);
      });

      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", String(p.x));
      rect.setAttribute("y", String(p.y));
      rect.setAttribute("width", String(p.w));
      rect.setAttribute("height", String(p.h));
      rect.setAttribute("rx", "3");
      rect.setAttribute("fill", isSelected ? "var(--bg-selected)" : "var(--bg-panel)");
      rect.setAttribute("stroke", isSelected ? "var(--accent)" : node.has_alert ? "var(--danger)" : "var(--border-strong)");
      rect.setAttribute("stroke-width", isSelected ? "1.6" : "1");
      nodeG.appendChild(rect);

      // Left role/status bar
      const stripe = document.createElementNS(ns, "rect");
      stripe.setAttribute("x", String(p.x));
      stripe.setAttribute("y", String(p.y));
      stripe.setAttribute("width", "3");
      stripe.setAttribute("height", String(p.h));
      stripe.setAttribute("rx", "1");
      stripe.setAttribute("fill", accentColor);
      nodeG.appendChild(stripe);

      // Device icon glyph
      const iconG = document.createElementNS(ns, "g");
      iconG.setAttribute("transform", `translate(${p.x + 11}, ${p.y + (p.h - 16) / 2})`);
      const iconPath = document.createElementNS(ns, "path");
      iconPath.setAttribute("d", getDeviceGlyphPath(node.device_type, node.role));
      iconPath.setAttribute("fill", "none");
      iconPath.setAttribute("stroke", "var(--text-dim)");
      iconPath.setAttribute("stroke-width", "1.3");
      iconG.appendChild(iconPath);
      nodeG.appendChild(iconG);

      // Title (hostname or vendor or role)
      const primaryName = deviceTitle(node);
      const nameTxt = document.createElementNS(ns, "text");
      nameTxt.setAttribute("x", String(p.x + 33));
      nameTxt.setAttribute("y", String(p.y + 19));
      nameTxt.setAttribute("fill", "var(--text)");
      nameTxt.setAttribute("font-size", "13");
      nameTxt.setAttribute("font-weight", "600");
      nameTxt.textContent = fitNodeName(primaryName, p.w - 39);
      nodeG.appendChild(nameTxt);

      // Línea con la IP
      const ipTxt = document.createElementNS(ns, "text");
      ipTxt.setAttribute("x", String(p.x + 33));
      ipTxt.setAttribute("y", String(p.y + 35));
      ipTxt.setAttribute("fill", "var(--text-dim)");
      ipTxt.setAttribute("font-size", "12.5");
      ipTxt.textContent = node.ip;
      nodeG.appendChild(ipTxt);

      // Bottom proportional activity bar
      if (node.total_bytes > 0) {
        const bw = Math.max(4, Math.round(((node.total_bytes || 0) / maxTraffic) * (p.w - 14)));
        const actBar = document.createElementNS(ns, "rect");
        actBar.setAttribute("x", String(p.x + 8));
        actBar.setAttribute("y", String(p.y + p.h - 5));
        actBar.setAttribute("width", String(bw));
        actBar.setAttribute("height", "2");
        actBar.setAttribute("fill", "var(--accent)");
        nodeG.appendChild(actBar);
      }

      rootG.appendChild(nodeG);
    });

    svg.appendChild(rootG);
    applyTopologyTransform();
  }

  function applyTopologyTransform() {
    const svg = $("topology-svg");
    const baseW = Number(svg.dataset.baseW || 980);
    const baseH = Number(svg.dataset.baseH || 520);
    const scale = state.zoomScale || 1;
    const w = baseW / scale;
    const h = baseH / scale;
    const x = (baseW - w) / 2 - state.panX / scale;
    const y = (baseH - h) / 2 - state.panY / scale;
    svg.setAttribute("viewBox", `${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}`);
    $("zoom-readout").textContent = `${Math.round(scale * 100)}%`;
  }

  // Dibuja con las medidas reales del contenedor para que el texto no se deforme.
  function renderCharts() {
    const small = $("history-chart");
    renderHistoryChart(small, { width: small.clientWidth, height: small.clientHeight, points: 28 });
    if (!$("chart-modal").classList.contains("hidden")) {
      const large = $("history-chart-large");
      renderHistoryChart(large, { width: large.clientWidth, height: large.clientHeight, points: Infinity });
    }
  }

  function renderHistoryChart(box, { width, height, points }) {
    clearEl(box);
    if (width < 80 || height < 40) return;
    const samples = [...(state.dashboard?.traffic_history || [])].reverse();
    if (!samples.length) {
      box.appendChild(emptyTraffic("Todavía no hay tráfico registrado."));
      return;
    }

    const buckets = new Map();
    samples.forEach((s) => {
      const k = Math.round(Number(s.timestamp || 0));
      const cur = buckets.get(k) || { ts: k, rx: 0, tx: 0 };
      cur.rx += Number(s.rx_bytes || 0);
      cur.tx += Number(s.tx_bytes || 0);
      buckets.set(k, cur);
    });
    const series = Array.from(buckets.values()).slice(points === Infinity ? 0 : -points);
    const maxVal = Math.max(1024, ...series.map((p) => Math.max(p.rx, p.tx)));

    const ns = "http://www.w3.org/2000/svg";
    const W = width;
    const H = height;
    const padL = 74;
    const padR = 8;
    const padT = 28; // espacio para la leyenda
    const padB = 22;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.style.width = "100%";
    svg.style.height = "100%";

    // Horizontal grid + Y labels
    [0, 0.5, 1].forEach((ratio) => {
      const y = padT + plotH * (1 - ratio);
      const gl = document.createElementNS(ns, "line");
      gl.setAttribute("x1", String(padL));
      gl.setAttribute("y1", String(y));
      gl.setAttribute("x2", String(W - padR));
      gl.setAttribute("y2", String(y));
      gl.setAttribute("stroke", "var(--border)");
      gl.setAttribute("stroke-width", "1");
      svg.appendChild(gl);

      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", String(padL - 5));
      lbl.setAttribute("y", String(y + 4));
      lbl.setAttribute("text-anchor", "end");
      lbl.setAttribute("fill", "var(--text-muted)");
      lbl.setAttribute("font-size", "13");
      lbl.textContent = formatBytes(Math.round(maxVal * ratio));
      svg.appendChild(lbl);
    });

    const stepX = series.length > 1 ? plotW / (series.length - 1) : plotW;
    const buildPoints = (field) =>
      series
        .map((pt, i) => {
          const x = padL + i * stepX;
          const y = padT + plotH - (pt[field] / maxVal) * plotH;
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ");

    if (series.length > 1) {
      const rxLine = document.createElementNS(ns, "polyline");
      rxLine.setAttribute("fill", "none");
      rxLine.setAttribute("stroke", "var(--series-down)");
      rxLine.setAttribute("stroke-width", "1.6");
      rxLine.setAttribute("points", buildPoints("rx"));
      svg.appendChild(rxLine);

      const txLine = document.createElementNS(ns, "polyline");
      txLine.setAttribute("fill", "none");
      txLine.setAttribute("stroke", "var(--series-up)");
      txLine.setAttribute("stroke-width", "1.4");
      txLine.setAttribute("points", buildPoints("tx"));
      svg.appendChild(txLine);
    }

    // Legend top-right inside chart
    const legRx = document.createElementNS(ns, "text");
    legRx.setAttribute("x", String(Math.max(0, W - 178)));
    legRx.setAttribute("y", "13");
    legRx.setAttribute("fill", "var(--series-down)");
    legRx.setAttribute("font-size", "13");
    legRx.textContent = "— Descarga";
    svg.appendChild(legRx);

    const legTx = document.createElementNS(ns, "text");
    legTx.setAttribute("x", String(Math.max(86, W - 80)));
    legTx.setAttribute("y", "13");
    legTx.setAttribute("fill", "var(--series-up)");
    legTx.setAttribute("font-size", "13");
    legTx.textContent = "— Subida";
    svg.appendChild(legTx);

    // Hora de inicio y fin del periodo dibujado
    [[padL, "start", series[0]], [W - padR, "end", series[series.length - 1]]].forEach(([x, anchor, pt]) => {
      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", String(x));
      lbl.setAttribute("y", String(H - 4));
      lbl.setAttribute("text-anchor", anchor);
      lbl.setAttribute("fill", "var(--text-dim)");
      lbl.setAttribute("font-size", "13");
      // Sin segundos cuando el gráfico es estrecho: las dos horas se encimarían.
      lbl.textContent = plotW < 170
        ? new Date(Number(pt.ts) * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
        : formatTime(pt.ts);
      svg.appendChild(lbl);
    });

    // Lectura al pasar el mouse: línea guía y valores del punto más cercano
    const guide = document.createElementNS(ns, "line");
    guide.setAttribute("y1", String(padT));
    guide.setAttribute("y2", String(padT + plotH));
    guide.setAttribute("stroke", "var(--text-dim)");
    guide.setAttribute("visibility", "hidden");
    svg.appendChild(guide);
    const tip = el("div", "chart-tip mono hidden");
    svg.addEventListener("mousemove", (ev) => {
      const rect = svg.getBoundingClientRect();
      const x = ((ev.clientX - rect.left) / rect.width) * W;
      const i = Math.min(series.length - 1, Math.max(0, Math.round((x - padL) / stepX)));
      const px = padL + i * stepX;
      guide.setAttribute("x1", String(px));
      guide.setAttribute("x2", String(px));
      guide.setAttribute("visibility", "visible");
      const pt = series[i];
      tip.textContent = `${formatTime(pt.ts)} · Descarga ${formatBytes(pt.rx)} · Subida ${formatBytes(pt.tx)}`;
      tip.classList.remove("hidden");
    });
    svg.addEventListener("mouseleave", () => {
      guide.setAttribute("visibility", "hidden");
      tip.classList.add("hidden");
    });

    box.appendChild(svg);
    box.appendChild(tip);
  }

  function renderProtocolBars() {
    const box = $("protocol-bars");
    clearEl(box);
    const breakdown = state.dashboard?.summary?.protocol_breakdown || {};
    const entries = Object.entries(breakdown).sort((a, b) => b[1] - a[1]).slice(0, 6);
    if (!entries.length) {
      box.appendChild(emptyTraffic("Sin tráfico en el último ciclo."));
      return;
    }
    const maxVal = Math.max(1, ...entries.map((e) => e[1]));
    entries.forEach(([proto, bytes]) => {
      const row = el("div", "bar-row");
      const meta = el("div", "bar-meta");
      meta.appendChild(el("span", "mono", proto));
      meta.appendChild(el("span", "mono muted", formatBytes(bytes)));
      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      fill.style.width = `${Math.max(4, Math.round((bytes / maxVal) * 100))}%`;
      track.appendChild(fill);
      row.appendChild(meta);
      row.appendChild(track);
      box.appendChild(row);
    });
  }

  function renderTopTalkers() {
    const box = $("top-talkers-list");
    clearEl(box);
    const talkers = (state.dashboard?.summary?.top_talkers || []).slice(0, 5);
    if (!talkers.length) {
      box.appendChild(emptyTraffic("Sin tráfico en el último ciclo."));
      return;
    }
    const maxVal = Math.max(1, ...talkers.map((t) => Number(t.bytes_count || 0)));
    talkers.forEach((t) => {
      const row = el("div", "bar-row");
      const meta = el("div", "bar-meta");
      const talker = (state.dashboard?.devices || []).find((d) => d.ip === t.ip);
      const talkerName = talker ? labels.deviceName(talker) : "Sin nombre";
      const nameEl = el("span", "ellipsis", talkerName === "Sin nombre" ? t.ip : talkerName);
      nameEl.title = t.ip;
      meta.appendChild(nameEl);
      meta.appendChild(el("span", "mono muted", formatBytes(t.bytes_count)));
      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      fill.style.width = `${Math.max(4, Math.round(((t.bytes_count || 0) / maxVal) * 100))}%`;
      track.appendChild(fill);
      row.appendChild(meta);
      row.appendChild(track);
      box.appendChild(row);
    });
  }

  function statusCell(d) {
    const td = document.createElement("td");
    const cell = el("span", "status-cell");
    const dot = el("span", "dot");
    dot.style.background = d.is_online ? "var(--ok)" : "var(--text-muted)";
    cell.appendChild(dot);
    cell.appendChild(document.createTextNode(d.is_online ? "Conectado" : "Desconectado"));
    td.appendChild(cell);
    return td;
  }

  function typeCell(d) {
    const td = el("td");
    const cell = el("span", "device-type");
    const role = /router|gateway/i.test(d.device_type || "") ? "router" : "";
    cell.append(
      lineIcon(getDeviceGlyphPath(d.device_type, role)),
      el("span", "", labels.deviceType(d.device_type || "Unknown"))
    );
    td.appendChild(cell);
    return td;
  }

  function nameCell(d) {
    const name = labels.deviceName(d);
    const td = el("td", name === "Sin nombre" ? "muted" : "", name);
    if (d.is_known) {
      td.appendChild(document.createTextNode(" "));
      td.appendChild(el("span", "tag tag-ok", "Conocido"));
    }
    const types = labels.deviceAlertTypes(state.dashboard?.alerts || [], d.ip, Date.now() / 1000);
    if (types.length) {
      const icons = el("span", "device-alerts");
      icons.title = `Alertas de las últimas 24 horas:\n${types.map(labels.alertType).join("\n")}`;
      icons.setAttribute("role", "img");
      icons.setAttribute("aria-label", icons.title);
      types.forEach((type) => icons.appendChild(kindIcon(type)));
      td.appendChild(icons);
    }
    return td;
  }

  function servicesCell(d) {
    const services = d.services || [];
    const shown = services.slice(0, 2).map((s) => s.service).join(", ");
    const extra = services.length > 2 ? ` y ${services.length - 2} más` : "";
    const td = el(
      "td",
      services.length ? "" : "muted",
      services.length ? shown + extra : d.scanned_at ? "Ninguno abierto" : "Sin analizar"
    );
    td.title = services.map((s) => `${s.port} · ${s.service}`).join("\n");
    return td;
  }

  // Los identificadores coinciden con COLUMNS en settings_store.py.
  const DEVICE_COLUMNS = [
    { id: "status", label: "Estado", cell: statusCell },
    { id: "name", label: "Nombre", cell: nameCell },
    { id: "ip", label: "IP", cell: (d) => el("td", "mono", d.ip) },
    { id: "type", label: "Tipo", cell: typeCell },
    {
      id: "vendor",
      label: "Fabricante",
      help: "vendor",
      cell: (d) => el("td", "", labels.vendor(d.manufacturer || d.vendor) || "—"),
    },
    { id: "services", label: "Servicios", help: "services", cell: servicesCell },
    { id: "download", label: "Descarga", help: "download", cell: (d) => el("td", "mono", formatBytes(d.rx_bytes)) },
    { id: "upload", label: "Subida", help: "upload", cell: (d) => el("td", "mono", formatBytes(d.tx_bytes)) },
    {
      id: "last_seen",
      label: "Última vez",
      cell: (d) => (d.is_online ? el("td", "muted", "ahora") : timeCell("td", d.last_seen)),
    },
    { id: "mac", label: "MAC", help: "mac", cell: (d) => el("td", "mono", d.mac) },
    { id: "model", label: "Modelo", cell: (d) => el("td", "", d.model || "—") },
    {
      id: "latency",
      label: "Respuesta",
      help: "latency",
      cell: (d) => el("td", "mono", Number.isFinite(d.latency_ms) ? `${d.latency_ms} ms` : "—"),
    },
  ];

  function renderDevicesTable() {
    const tbody = $("devices-tbody");
    clearEl(tbody);
    const columns = DEVICE_COLUMNS.filter((c) => !settings.current() || settings.current().columns.includes(c.id));
    const head = $("devices-head");
    clearEl(head);
    columns.forEach((c) => {
      const th = el("th", "", c.label);
      if (c.help) th.title = labels.HELP[c.help];
      head.appendChild(th);
    });
    const devices = [...(state.dashboard?.devices || [])];
    const q = ($("global-search").value || "").trim().toLowerCase();
    const statusFilter = $("device-status-filter").value;
    const sortBy = $("device-sort").value;

    const filtered = devices.filter((d) => {
      if (statusFilter === "online" && !d.is_online) return false;
      if (statusFilter === "offline" && d.is_online) return false;
      if (statusFilter === "known" && !d.is_known) return false;
      if (statusFilter === "not_known" && d.is_known) return false;
      if (statusFilter === "random_mac" && !d.is_randomized_mac) return false;
      if (!q) return true;
      const haystack = [
        d.ip,
        ...(d.ipv6 || []),
        d.mac,
        d.display_name,
        d.hostname,
        d.discovered_name,
        d.vendor,
        d.model,
        d.manufacturer,
        labels.deviceType(d.device_type),
        d.os_guess,
        (d.services || []).map((s) => `${s.port} ${s.service}`).join(" "),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    filtered.sort((a, b) => {
      if (sortBy === "ip") {
        return a.ip.localeCompare(b.ip, undefined, { numeric: true });
      }
      if (sortBy === "name") {
        return labels.deviceName(a).localeCompare(labels.deviceName(b), undefined, { numeric: true });
      }
      return (b.total_bytes || 0) - (a.total_bytes || 0);
    });

    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = el("td", "empty-state", "No hay dispositivos que coincidan con el filtro.");
      td.colSpan = columns.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    filtered.forEach((d) => {
      const tr = document.createElement("tr");
      if (d === selectedDevice()) tr.classList.add("selected");
      tr.addEventListener("click", () => selectDevice(d.ip, d.mac));

      columns.forEach((c) => tr.appendChild(c.cell(d)));
      tbody.appendChild(tr);
    });
  }

  function renderDnsAndFlows() {
    const q = ($("global-search").value || "").trim().toLowerCase();
    const emptyRows = (message) =>
      q ? el("div", "empty-state", "Nada coincide con la búsqueda.") : emptyTraffic(message);
    const dnsBody = $("dns-tbody");
    clearEl(dnsBody);
    const dns = (state.dashboard?.dns_queries || []).filter(
      (r) => !q || `${r.domain} ${(r.ips || []).join(" ")}`.toLowerCase().includes(q)
    );
    if (!dns.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.appendChild(emptyRows("Todavía no se registraron consultas."));
      td.colSpan = 4;
      tr.appendChild(td);
      dnsBody.appendChild(tr);
    } else {
      dns.forEach((row) => {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "mono", row.domain));
        const ips = row.ips || [];
        const tdIp = el("td", "mono", labels.addressList(ips));
        if (ips.length > 1) tdIp.title = ips.join("\n");
        tr.appendChild(tdIp);
        tr.appendChild(el("td", "mono", String(row.hits)));
        tr.appendChild(timeCell("td", row.last_queried));
        dnsBody.appendChild(tr);
      });
    }

    const flowsBody = $("flows-tbody");
    clearEl(flowsBody);
    // Una dirección IPv6 no dice de qué equipo es: se muestra al pasar el ratón y sirve para buscar.
    const owners = new Map();
    (state.dashboard?.devices || []).forEach((d) =>
      (d.ipv6 || []).forEach((ip) => owners.set(ip, `${labels.deviceName(d)} · ${d.ip}`))
    );
    const convs = (state.dashboard?.summary?.connections || [])
      .map((c) => ({
        originOwner: owners.get(c.src_ip) || "",
        targetOwner: owners.get(c.dst_ip) || "",
        origin: labels.endpoint(c.src_ip, c.src_port),
        target: labels.endpoint(c.dst_ip, c.dst_port),
        service: labels.protocol(c.protocol),
        bytes: c.bytes_count,
      }))
      .filter((c) => !q || `${c.origin} ${c.target} ${c.service} ${c.originOwner} ${c.targetOwner}`.toLowerCase().includes(q));
    if (!convs.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.appendChild(emptyRows("Sin conversaciones en el último ciclo."));
      td.colSpan = 4;
      tr.appendChild(td);
      flowsBody.appendChild(tr);
    } else {
      convs.forEach((c) => {
        const tr = document.createElement("tr");
        [[c.origin, c.originOwner], [c.target, c.targetOwner]].forEach(([text, owner]) => {
          const td = el("td", "mono", text);
          if (owner) td.title = owner;
          tr.appendChild(td);
        });
        tr.appendChild(el("td", "", c.service));
        tr.appendChild(el("td", "mono muted", formatBytes(c.bytes)));
        flowsBody.appendChild(tr);
      });
    }
  }

  async function loadPrograms() {
    if (state.programsBusy || !state.status?.unlocked) return;
    state.programsBusy = true;
    const before = JSON.stringify([state.programs, state.programsError]);
    try {
      state.programs = await apiFetch("/api/programs");
      state.programsError = "";
    } catch (err) {
      state.programs = null;
      state.programsError = err.message;
    } finally {
      state.programsBusy = false;
    }
    // Sin cambios no se redibuja: así se puede seleccionar texto con calma.
    if (JSON.stringify([state.programs, state.programsError]) !== before) renderPrograms();
  }

  async function verifyProgram(path) {
    if (state.programChecks.get(path)?.running) return;
    state.programChecks.set(path, { running: true });
    renderPrograms();
    try {
      const result = await apiFetch("/api/programs/verify", { method: "POST", body: JSON.stringify({ path }) });
      state.programChecks.set(path, { result });
    } catch (err) {
      state.programChecks.set(path, { error: err.message });
    }
    renderPrograms();
  }

  function programCheckDetail(check) {
    const box = el("div", "program-check");
    if (check.error) {
      box.appendChild(el("div", "", check.error));
      return box;
    }
    const { status, source, sha256, interpreter } = check.result;
    box.appendChild(el("div", "", labels.programCheck(status, source)[2]));
    if (interpreter) {
      box.appendChild(
        el("div", "", "Es un programa que ejecuta otros (un intérprete): esta comprobación no dice nada del que está ejecutando.")
      );
    }
    if (sha256) {
      const row = el("div", "", "Huella SHA-256: ");
      const pill = makeCopyPill(sha256);
      pill.title = "Pulsa para copiar. Puedes buscarla en una web como VirusTotal; la aplicación no envía nada.";
      row.appendChild(pill);
      box.appendChild(row);
    }
    return box;
  }

  function programHeader(p) {
    const tr = el("tr", "program-row");
    const td = el("td");
    td.colSpan = 2;
    td.appendChild(el("strong", "", labels.programName(p)));
    if (p.path) td.appendChild(el("div", "muted program-path", p.path));
    if (p.hidden) {
      td.appendChild(el("div", "muted program-path", "Son del sistema o de otro usuario, y el sistema no deja identificarlos."));
    }
    if (p.temporary) {
      td.appendChild(
        el(
          "div",
          "program-path",
          "Se ejecuta desde una carpeta temporal. Es normal en instaladores y en programas AppImage; si no lo reconoces, revísalo."
        )
      );
    }
    tr.appendChild(td);
    const tdState = el("td");
    if (p.temporary) tdState.appendChild(el("span", "tag tag-warn", "Revisar"));
    if (p.path) {
      const check = state.programChecks.get(p.path);
      if (check?.result) {
        const [text, className] = labels.programCheck(check.result.status, check.result.source);
        tdState.appendChild(el("span", className, text));
      }
      const button = el("button", "link-btn program-verify", check?.running ? "Verificando…" : "Verificar");
      button.type = "button";
      // Sin `disabled`: al desactivarse perdería el foco del teclado.
      button.setAttribute("aria-disabled", check?.running ? "true" : "false");
      button.dataset.program = `verify|${p.path}`;
      button.addEventListener("click", () => verifyProgram(p.path));
      tdState.appendChild(button);
      if (check?.result || check?.error) td.appendChild(programCheckDetail(check));
    }
    tr.appendChild(tdState);
    return tr;
  }

  function destinationRow(d) {
    const tr = el("tr");
    const target = el("td", "program-target", d.domain ? `${d.domain} (${d.ip})` : d.ip);
    if (d.domain) target.title = "Sitio según la última respuesta DNS. Varios sitios pueden compartir una dirección.";
    tr.appendChild(target);
    tr.appendChild(el("td", "", labels.portLabel(d)));
    const [text, className] = labels.connectionState(d.state);
    const tdState = el("td");
    tdState.appendChild(el("span", className, d.count > 1 ? `${text} ×${d.count}` : text));
    tr.appendChild(tdState);
    return tr;
  }

  function renderPrograms() {
    const tbody = $("programs-tbody");
    const message = (text) => {
      const tr = el("tr");
      const td = el("td", "empty-state", text);
      td.colSpan = 3;
      tr.appendChild(td);
      tbody.appendChild(tr);
    };
    const focused = document.activeElement?.dataset?.program;
    clearEl(tbody);
    $("programs-count").textContent = "";
    if (state.programsError) return message(state.programsError);
    if (!state.programs) return message("Leyendo los programas…");
    const query = $("global-search").value || "";
    const programs = labels.filterPrograms(state.programs, query);
    if (!programs.length) {
      return message(query.trim() ? "Nada coincide con la búsqueda." : "Ningún programa está usando la red ahora.");
    }
    const known = programs.filter((p) => !p.hidden).length;
    $("programs-count").textContent = known === 1 ? "1 programa usa la red" : `${known} programas usan la red`;

    const LIMIT = 5;
    const focusAgain = (button) => button.dataset.program === focused && button.focus({ preventScroll: true });
    programs.forEach((p) => {
      const id = `${p.name}|${p.path}`;
      const open = state.openPrograms.has(id);
      tbody.appendChild(programHeader(p));
      p.destinations.slice(0, open ? undefined : LIMIT).forEach((d) => tbody.appendChild(destinationRow(d)));
      if (p.destinations.length > LIMIT) {
        const tr = el("tr");
        const td = el("td", "program-target");
        td.colSpan = 3;
        const more = el("button", "link-btn", open ? "Ver menos" : `Ver ${p.destinations.length - LIMIT} más`);
        more.type = "button";
        more.dataset.program = id;
        more.addEventListener("click", () => {
          if (!state.openPrograms.delete(id)) state.openPrograms.add(id);
          renderPrograms();
        });
        td.appendChild(more);
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
      if (p.listening.length) {
        const tr = el("tr");
        const td = el("td", "program-target muted", `Espera conexiones en: ${p.listening.map(labels.portLabel).join(", ")}`);
        td.title = "Otros equipos podrían conectarse a estos puertos si el cortafuegos lo permite.";
        td.colSpan = 3;
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
    });
    tbody.querySelectorAll("button[data-program]").forEach(focusAgain);
  }

  function renderEventsTable() {
    const tbody = $("events-tbody");
    clearEl(tbody);
    const events = state.dashboard?.events || [];
    if (!events.length) {
      const tr = document.createElement("tr");
      const td = el("td", "empty-state", "Sin eventos registrados todavía.");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    events.forEach((ev) => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "mono muted", formatDateTime(ev.timestamp)));
      const tdType = document.createElement("td");
      tdType.appendChild(kindBadge(ev.event_type, labels.eventType(ev.event_type)));
      tr.appendChild(tdType);
      tr.appendChild(el("td", "mono", ev.ip));
      tr.appendChild(el("td", "mono", ev.mac));
      tr.appendChild(el("td", "", ev.details || "—"));
      tbody.appendChild(tr);
    });
  }

  function portAlertAction(metrics) {
    const isSingle = Boolean(metrics.port);
    if (isSingle && settings.allowsPort(settings.current().port_rules, metrics)) {
      return el("span", "muted", "Ahora está permitido");
    }
    const btn = el("button", "tb-btn", isSingle ? "Permitir este puerto" : "Ver puertos permitidos");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      if (!isSingle) {
        settings.open("ports");
        return;
      }
      btn.disabled = true;
      await settings.allowPort(metrics);
      renderAlertsAndSecurity();
    });
    return btn;
  }

  function dnsAlertAction(metrics) {
    const servers = metrics.servers || [];
    const trusted = settings.current().dns_servers;
    // Si el autorizado cambió de tarjeta de red, no hay nada que autorizar.
    const canAllow = metrics.kind !== "mac" && servers.length === 1;
    if (metrics.kind !== "mac" && servers.length && servers.every((ip) => trusted.includes(ip))) {
      return el("span", "muted", "Ahora está autorizado");
    }
    const btn = el("button", "tb-btn", canAllow ? "Autorizar este DNS" : "Ver DNS autorizados");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      if (!canAllow) {
        settings.open("dns");
        return;
      }
      btn.disabled = true;
      await settings.allowDns(servers[0]);
      renderAlertsAndSecurity();
    });
    return btn;
  }

  // Un botón por tipo, con su cuenta: sirve de leyenda y de filtro.
  function renderAlertFilter(alerts) {
    const box = $("alert-filter");
    const counts = labels.countByType(alerts);
    if (!counts.some(([type]) => type === state.alertType)) state.alertType = null;
    const focused = box.contains(document.activeElement) ? document.activeElement.dataset.type : null;
    clearEl(box);
    box.classList.toggle("hidden", counts.length < 2);
    [[null, alerts.length], ...counts].forEach(([type, count]) => {
      const btn = el("button");
      btn.type = "button";
      btn.dataset.type = type || "";
      btn.setAttribute("aria-pressed", String(state.alertType === type));
      if (type) btn.appendChild(kindIcon(type));
      // Solo el elegido lleva el nombre: así caben todos en una o dos filas.
      const name = type ? labels.alertType(type) : "Todas";
      const full = `${name} (${count})`;
      btn.appendChild(el("span", "", !type || state.alertType === type ? full : String(count)));
      btn.title = full;
      btn.setAttribute("aria-label", full);
      btn.addEventListener("click", () => {
        state.alertType = state.alertType === type ? null : type;
        renderAlertsAndSecurity();
      });
      box.appendChild(btn);
      if (focused === btn.dataset.type) btn.focus();
    });
  }

  function renderAlertsAndSecurity() {
    const alertsBox = $("alerts-list");
    clearEl(alertsBox);
    const alerts = state.dashboard?.alerts || [];
    const alertTotal = state.dashboard?.alert_total ?? alerts.length;
    $("alerts-shown").textContent =
      alertTotal > alerts.length ? `${alerts.length} de ${alertTotal}` : "";
    renderAlertFilter(alerts);
    if (!alerts.length) {
      alertsBox.appendChild(el("div", "empty-state", "Sin anomalías detectadas."));
    } else {
      const shown = alerts.filter((a) => !state.alertType || a.alert_type === state.alertType);
      shown.forEach((a) => {
        const when = formatDateTime(a.timestamp);
        const card = alertCard(a, a.source_ip ? `${a.source_ip} · ${when}` : when);
        const dev = (state.dashboard?.devices || []).find((d) => d.ip === a.source_ip);
        const span = labels.alertSpan(a);
        const isPortAlert = a.alert_type === "port_policy" && settings.current();
        const isDnsAlert = a.alert_type === "rogue_dns" && settings.current();
        if (dev || span || isPortAlert || isDnsAlert) {
          const foot = el("div", "alert-row-foot");
          foot.appendChild(el("span", "muted", span));
          if (dev) {
            const name = labels.deviceName(dev);
            const btn = el("button", "tb-btn", `Ver ${name === "Sin nombre" ? "equipo" : name}`);
            btn.type = "button";
            btn.addEventListener("click", () => selectDevice(dev.ip, dev.mac));
            foot.appendChild(btn);
          }
          if (isPortAlert) foot.appendChild(portAlertAction(a.metrics || {}));
          if (isDnsAlert) foot.appendChild(dnsAlertAction(a.metrics || {}));
          card.appendChild(foot);
        }
        alertsBox.appendChild(card);
      });
    }

    const secBox = $("security-details");
    clearEl(secBox);
    const sec = state.dashboard?.status?.security || {};
    const rows = [
      ["Plataforma", sec.platform || "—"],
      ["Modo de captura", sec.capture_mode === "l2_raw" ? "Completo (L2)" : "Limitado (L3 + caché ARP)"],
      ["Usuario privilegiado", sec.is_admin_or_root ? "Sí" : "No (estándar)"],
      ["Helper aislado", sec.has_capture_helper ? "Activo (lanmon-cap)" : "No configurado"],
      ["CAP_NET_RAW en GUI", sec.has_cap_net_raw ? "Sí" : "No (aislado)"],
      ["PR_SET_NO_NEW_PRIVS", sec.no_new_privs ? "Activo" : "Inactivo"],
      ["Base SQLCipher", state.dashboard?.status?.db_path || "—"],
    ];
    rows.forEach(([k, v]) => {
      const row = el("div", "kv-row");
      row.appendChild(el("span", "muted", k));
      row.appendChild(el("span", "mono kv-value", v));
      secBox.appendChild(row);
    });

    if (state.status?.capture_mode !== "l2_raw") {
      const btn = el("button", "tb-btn tb-btn-primary", "Activar medición de tráfico");
      btn.type = "button";
      btn.addEventListener("click", openCaptureDialog);
      secBox.appendChild(btn);
      if (sec.manual_command) {
        secBox.appendChild(el("div", "auth-hint", "O hazlo tú en una terminal (clic para copiar):"));
        secBox.appendChild(makeCopyPill(sec.manual_command));
      }
    }
  }

  async function copyText(text) {
    // Primero el método clásico: en la ventana de escritorio, navigator.clipboard se queda
    // esperando un permiso que nadie muestra.
    const box = el("textarea", "copy-source");
    box.value = text;
    document.body.appendChild(box);
    box.select();
    const copied = document.execCommand("copy");
    box.remove();
    if (copied) return true;
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }

  function makeCopyPill(value) {
    const btn = el("button", "copy-pill", value);
    btn.type = "button";
    btn.title = "Copiar al portapapeles";
    btn.addEventListener("click", async () => {
      btn.textContent = (await copyText(value)) ? "Copiado" : "No se pudo copiar";
      setTimeout(() => {
        btn.textContent = value;
      }, 900);
    });
    return btn;
  }

  function makeCopyRow(label, value, helpKey) {
    const row = el("div", "kv-row");
    const name = el("span", "muted", label);
    if (helpKey) name.title = labels.HELP[helpKey];
    row.appendChild(name);
    if (value && value !== "—") {
      row.appendChild(makeCopyPill(value));
    } else {
      row.appendChild(el("span", "mono", "—"));
    }
    return row;
  }

  function makeInfoRow(label, value, helpKey) {
    const row = el("div", "kv-row");
    const name = el("span", "muted", label);
    if (helpKey) name.title = labels.HELP[helpKey];
    row.appendChild(name);
    row.appendChild(el("span", "kv-value", value));
    return row;
  }

  function makeLabelForm(info) {
    // El borrador sobrevive a los refrescos hasta que se guarda o se elige otro equipo.
    if (state.labelDraft?.mac !== info.mac) {
      state.labelDraft = null;
    }
    const draft = state.labelDraft || { mac: info.mac, alias: info.alias || "", isKnown: info.is_known };

    const form = el("form", "label-form");
    const field = el("div", "field");
    const label = el("label", "", "Tu nombre para este equipo");
    label.htmlFor = "insp-alias";
    const input = document.createElement("input");
    input.id = "insp-alias";
    input.maxLength = 60;
    input.placeholder = "Ej.: Laptop de Ana";
    input.value = draft.alias;
    field.appendChild(label);
    field.appendChild(input);

    const check = el("label", "checkbox-row");
    const box = document.createElement("input");
    box.id = "insp-known";
    box.type = "checkbox";
    box.checked = draft.isKnown;
    check.appendChild(box);
    check.appendChild(el("span", "", "Conozco este equipo"));

    const save = el("button", "tb-btn", "Guardar");
    save.id = "insp-save";
    save.type = "submit";
    save.disabled = !state.labelDraft;
    const error = el("div", "form-error hidden");

    const onEdit = () => {
      state.labelDraft = { mac: info.mac, alias: input.value, isKnown: box.checked };
      save.disabled = false;
    };
    input.addEventListener("input", onEdit);
    input.addEventListener("compositionstart", () => (state.composing = true));
    input.addEventListener("compositionend", () => (state.composing = false));
    box.addEventListener("change", onEdit);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      save.disabled = true;
      try {
        await apiFetch("/api/devices/label", {
          method: "POST",
          body: JSON.stringify({ mac: info.mac, alias: input.value, is_known: box.checked }),
        });
        if (state.labelDraft?.mac === info.mac) state.labelDraft = null;
        input.blur();
        await refreshDashboard();
      } catch (err) {
        save.disabled = false;
        error.textContent = err.message;
        error.classList.remove("hidden");
      }
    });

    const actions = el("div", "label-actions");
    actions.appendChild(check);
    actions.appendChild(save);
    [field, actions, error].forEach((node) => form.appendChild(node));
    return form;
  }

  async function analyzeDevice(mac, ip) {
    const run = { mac, running: true, error: null };
    state.analysis = run;
    renderInspector();
    try {
      await apiFetch("/api/devices/analyze", { method: "POST", body: JSON.stringify({ mac, ip }) });
      await refreshDashboard();
    } catch (err) {
      run.error = err.message;
    }
    run.running = false;
    renderInspector();
  }

  function makeServicesSection(info) {
    const sec = el("div");
    const head = el("div", "services-head");
    const title = el("div", "insp-section-title", "Servicios abiertos");
    title.title = labels.HELP.services;
    head.appendChild(title);

    const run = state.analysis?.mac === info.mac ? state.analysis : null;
    const btn = el("button", "tb-btn", run?.running ? "Analizando…" : "Analizar");
    btn.id = "insp-analyze";
    btn.type = "button";
    btn.disabled = !info.is_online || Boolean(state.analysis?.running);
    btn.title = info.is_online
      ? "Revisa los puertos más usados de este equipo. Tarda unos segundos."
      : "El equipo debe estar conectado para analizarlo.";
    btn.addEventListener("click", () => analyzeDevice(info.mac, info.ip));
    head.appendChild(btn);
    sec.appendChild(head);

    if (run?.error) sec.appendChild(el("div", "form-error", run.error));

    const services = info.services || [];
    services.forEach((s) => {
      const row = el("div", "kv-row");
      row.appendChild(el("span", "", s.service));
      row.appendChild(el("span", "mono muted", String(s.port)));
      sec.appendChild(row);
    });
    if (info.scanned_at) {
      if (!services.length) sec.appendChild(el("div", "muted", "Ningún puerto abierto de los revisados."));
      sec.appendChild(
        el("div", "auth-hint", `Analizado ${labels.relativeTime(info.scanned_at, Date.now() / 1000)}.`)
      );
    } else if (!services.length) {
      sec.appendChild(el("div", "muted", "Sin analizar."));
    }
    return sec;
  }

  function renderInspector() {
    const body = $("drawer-body");
    const data = state.dashboard;
    const ip = state.selectedIp;
    const key = `${state.selectedMac}|${ip}`;
    const focused = body.contains(document.activeElement) ? document.activeElement : null;
    const sameDevice = state.inspectorKey === key;
    // A mitad de una tilde o tecla muerta no se puede reemplazar el campo sin perderla.
    if (focused && state.composing && sameDevice) return;
    const focusedId = sameDevice ? focused?.id : null;
    const caret = focusedId === "insp-alias" ? [focused.selectionStart, focused.selectionEnd] : null;
    state.inspectorKey = key;
    state.composing = false;
    clearEl(body);
    if (!data || !data.unlocked) return;

    const dev = selectedDevice();
    const node = ip ? (data.topology?.nodes || []).find((n) => n.ip === ip) : null;
    const info = dev || node;

    $("btn-clear-selection").classList.toggle("hidden", !info);

    if (!info) {
      $("drawer-title").textContent = "Resumen de red";
      $("drawer-subtitle").textContent = "Selecciona un dispositivo para ver su detalle";

      const netSec = el("div");
      netSec.appendChild(el("div", "insp-section-title", "Redes monitoreadas"));
      (data.local_interfaces || []).forEach((iface) => {
        const row = el("div", "kv-row");
        row.appendChild(el("span", "mono", `${iface.name} (${iface.subnet})`));
        row.appendChild(el("span", "mono muted", iface.ip));
        netSec.appendChild(row);
      });
      body.appendChild(netSec);

      const alertSec = el("div");
      alertSec.appendChild(el("div", "insp-section-title", "Últimas alertas"));
      const recentAlerts = (data.alerts || []).slice(0, 5);
      if (!recentAlerts.length) {
        alertSec.appendChild(el("div", "muted", "Sin alertas."));
      } else {
        recentAlerts.forEach((a) => {
          const card = alertCard(a, a.source_ip || "—");
          card.appendChild(el("div", "mono muted", formatDateTime(a.timestamp)));
          alertSec.appendChild(card);
        });
      }
      body.appendChild(alertSec);
      return;
    }

    if (!dev) {
      // Dirección de Internet: solo se conoce por su tráfico.
      $("drawer-title").textContent = info.ip;
      $("drawer-subtitle").textContent = info.role === "external" ? "Equipo de Internet" : "Equipo de otra red";
      const sec = el("div");
      sec.appendChild(makeCopyRow("IP", info.ip));
      sec.appendChild(makeInfoRow("Tráfico reciente", formatBytes(info.total_bytes)));
      body.appendChild(sec);
      return;
    }

    $("drawer-title").textContent = labels.deviceName(info);
    $("drawer-subtitle").textContent = `${info.ip} · ${info.is_online ? "Conectado" : "Desconectado"}`;

    body.appendChild(makeLabelForm(info));

    const idSec = el("div");
    idSec.appendChild(el("div", "insp-section-title", "Datos del equipo"));
    idSec.appendChild(makeCopyRow("IP", info.ip));
    (info.ipv6 || []).slice(0, 4).forEach((ip) => idSec.appendChild(makeCopyRow("IPv6", ip, "ipv6")));
    idSec.appendChild(makeCopyRow("MAC", info.mac));
    const announced = info.discovered_name
      ? `${info.discovered_name} (${labels.nameSource(info.name_source)})`
      : "No lo anuncia";
    [
      ["Tipo", labels.deviceType(info.device_type || "Unknown")],
      ["Nombre en la red", info.hostname || "—"],
      ["Nombre anunciado", announced],
      ["Modelo", info.model || "—"],
      ["Fabricante", labels.vendor(info.manufacturer || info.vendor) || "—", "vendor"],
      ["Sistema probable", info.os_guess || "—"],
    ].forEach((row) => idSec.appendChild(makeInfoRow(...row)));
    body.appendChild(idSec);

    const connSec = el("div");
    connSec.appendChild(el("div", "insp-section-title", "Conexión"));
    const hasLatency = info.latency_ms !== null && info.latency_ms !== undefined;
    [
      ["Red", info.subnet || "—"],
      ["Tiempo de respuesta", hasLatency ? `${info.latency_ms} ms` : "—", "latency"],
      ["Visto por primera vez", formatDateTime(info.first_seen)],
      ["Visto por última vez", formatDateTime(info.last_seen)],
    ].forEach((row) => connSec.appendChild(makeInfoRow(...row)));
    body.appendChild(connSec);

    body.appendChild(makeServicesSection(info));

    const trafSec = el("div");
    trafSec.appendChild(el("div", "insp-section-title", "Tráfico reciente"));
    if (state.status?.capture_mode === "l2_raw") {
      [
        ["Actividad", labels.behavior(info.behavior || "Idle")],
        ["Descarga", formatBytes(info.rx_bytes), "download"],
        ["Subida", formatBytes(info.tx_bytes), "upload"],
        ["Lo habitual", labels.usageText(info.usage, formatBytes), "usage"],
      ].forEach((row) => trafSec.appendChild(makeInfoRow(...row)));
    } else {
      trafSec.appendChild(emptyTraffic(""));
    }
    body.appendChild(trafSec);

    if (info.top_peers && info.top_peers.length) {
      const peersSec = el("div");
      peersSec.appendChild(el("div", "insp-section-title", "Se comunica con"));
      info.top_peers.forEach((peer) => {
        const row = el("div", "kv-row");
        row.appendChild(el("span", "mono", peer.ip));
        row.appendChild(el("span", "mono muted", formatBytes(peer.bytes)));
        peersSec.appendChild(row);
      });
      body.appendChild(peersSec);
    }
    // El refresco automático no debe interrumpir a quien está escribiendo un alias.
    if (focusedId) $(focusedId)?.focus();
    if (caret) $("insp-alias").setSelectionRange(...caret);
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
