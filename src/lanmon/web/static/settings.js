/* Ventana de ajustes: apariencia, escaneo, dispositivos, alertas y datos. */
(() => {
  "use strict";

  const MAX_PORTS = 1024;

  function parsePorts(text) {
    const fail = (error) => ({ ports: [], error });
    const ports = new Set();
    for (const part of text.split(/[\s,]+/).filter(Boolean)) {
      const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
      if (!match) return fail(`«${part}» no es un puerto. Ejemplo: 22, 80, 8000-8010.`);
      const first = Number(match[1]);
      const last = Number(match[2] ?? match[1]);
      if (first < 1 || last > 65535 || first > last) return fail(`«${part}» está fuera de rango (1 a 65535).`);
      if (last - first >= MAX_PORTS) return fail(`Se admiten hasta ${MAX_PORTS} puertos.`);
      for (let port = first; port <= last; port++) ports.add(port);
      if (ports.size > MAX_PORTS) return fail(`Se admiten hasta ${MAX_PORTS} puertos.`);
    }
    return { ports: [...ports].sort((a, b) => a - b), error: null };
  }

  // Marca o desmarca un puerto en una lista escrita a mano, sin perder los demás.
  function togglePort(text, port, on) {
    const { ports, error } = parsePorts(text);
    if (error) return text;
    const next = new Set(ports);
    if (on) next.add(port);
    else next.delete(port);
    return [...next].sort((a, b) => a - b).join(", ");
  }

  // known es null hasta el primer escaneo: lo que ya estaba no se anuncia como nuevo.
  function findNewDevices(known, devices) {
    return known ? devices.filter((d) => !known.has(d.mac)) : [];
  }

  function matchesQuery(text, query) {
    const plain = (s) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
    const haystack = plain(text);
    return plain(query).split(/\s+/).every((word) => haystack.includes(word));
  }

  // Indica si la tabla ya permite ese puerto.
  function allowsPort(rules, { direction, port, protocol }) {
    return rules.some(
      (rule) =>
        rule.direction === direction &&
        (rule.protocol === protocol || rule.protocol === "both") &&
        rule.ports.split(",").some((part) => {
          const [first, last = first] = part.split("-").map(Number);
          return port >= first && port <= last;
        })
    );
  }

  const PROFILES = {
    soft: { interval: 60, profile_ports: false },
    normal: { interval: 10, profile_ports: false },
    full: { interval: 10, profile_ports: true },
  };

  let settings = null;
  let deps = null;
  let section = "appearance";
  const $ = (id) => document.getElementById(id);
  const systemLight = () => window.matchMedia("(prefers-color-scheme: light)");

  function applyLook() {
    const root = document.documentElement.dataset;
    root.theme = settings.theme === "system" ? (systemLight().matches ? "light" : "dark") : settings.theme;
    root.accent = settings.accent;
    root.font = settings.font;
    root.density = settings.density;
    window.LanmonLayout.refresh();
  }

  function showMessage(text, isError) {
    const box = $("settings-message");
    box.textContent = text;
    box.className = isError ? "form-error" : "form-ok";
    box.scrollIntoView({ block: "nearest" });
  }

  function hideMessage() {
    $("settings-message").className = "hidden";
  }

  async function post(path, body) {
    return deps.apiFetch(path, { method: "POST", body: JSON.stringify(body) });
  }

  // Un cambio espera al anterior: si dos llegaran a la vez, el viejo podría pisar al nuevo.
  // `body` puede ser una función, para partir de lo que haya guardado el cambio anterior.
  let queue = Promise.resolve();
  let pending = 0;
  function send(path, body) {
    pending++;
    const run = queue
      .then(() => post(path, typeof body === "function" ? body() : body))
      .finally(() => pending--);
    queue = run.catch(() => {});
    return run;
  }

  // Con cambios en espera no se tocan los controles: se perdería lo recién marcado.
  function fillIfIdle() {
    if (!pending) fill();
  }

  // Devuelve true si se guardó; en caso de error lo muestra y restaura los controles.
  async function save(changes, okText) {
    hideMessage();
    try {
      settings = await send("/api/settings", changes);
    } catch (err) {
      fillIfIdle();
      showMessage(err.message, true);
      return false;
    }
    fillIfIdle();
    applyLook();
    deps.onChange();
    if (okText) showMessage(okText, false);
    return true;
  }

  // Guarda una preferencia que no se edita en esta ventana.
  async function setQuiet(changes) {
    try {
      settings = await send("/api/settings", changes);
    } catch (err) {
      console.warn("No se pudo guardar la preferencia:", err.message);
    }
  }

  const radios = (name) => [...document.querySelectorAll(`input[name="${name}"]`)];
  const checkboxes = (group) => [...document.querySelectorAll(`#${group} input[type="checkbox"]`)];

  // La casilla de texto manda; las listas solo la reflejan y la editan.
  function syncPickers() {
    document.querySelectorAll("[data-port-picker]").forEach((grid) => {
      const chosen = new Set(parsePorts($(grid.dataset.portPicker).value).ports);
      grid.querySelectorAll("input").forEach((box) => (box.checked = chosen.has(Number(box.value))));
    });
  }

  async function buildPickers() {
    let catalog;
    try {
      catalog = await deps.apiFetch("/api/ports");
    } catch (err) {
      console.warn("No se pudo cargar la lista de puertos:", err.message);
      return;
    }
    document.querySelectorAll("[data-port-picker]").forEach((grid) => {
      const input = $(grid.dataset.portPicker);
      catalog.forEach(({ port, service }) => {
        const row = document.createElement("label");
        row.className = "checkbox-row";
        const box = document.createElement("input");
        box.type = "checkbox";
        box.value = String(port);
        const text = document.createElement("span");
        text.textContent = `${port} · ${service}`;
        row.append(box, text);
        grid.appendChild(row);
        box.addEventListener("change", (ev) => {
          ev.stopPropagation();
          input.value = togglePort(input.value, port, box.checked);
          syncPickers();
          input.dispatchEvent(new Event("change"));
        });
      });
      input.addEventListener("input", syncPickers);
    });
    syncPickers();
  }

  const sameRule = (a, b) => ["direction", "ports", "protocol"].every((key) => a[key] === b[key]);

  function fillPortRules() {
    const labels = window.LanmonLabels;
    const order = ["out", "in", "internal"];
    const body = $("port-rules-tbody");
    const cell = (text, className = "") => {
      const td = document.createElement("td");
      td.textContent = text;
      td.className = className;
      return td;
    };
    const rows = order.flatMap((direction) => {
      const rules = settings.port_rules.filter((rule) => rule.direction === direction);
      if (!rules.length) {
        const tr = document.createElement("tr");
        const none = cell("Ningún puerto permitido", "muted");
        none.colSpan = 4;
        tr.append(cell(labels.direction(direction)), none);
        return [tr];
      }
      return rules.map((rule) => {
        const tr = document.createElement("tr");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "tb-btn";
        btn.textContent = "Quitar";
        btn.setAttribute("aria-label", `Quitar ${labels.direction(direction)}: ${rule.ports}`);
        btn.addEventListener("click", () => save(() => ({ port_rules: settings.port_rules.filter((r) => !sameRule(r, rule)) })));
        const action = cell("");
        action.appendChild(btn);
        tr.append(
          cell(labels.direction(direction)),
          cell(rule.ports, "mono"),
          cell(labels.ruleProtocol(rule.protocol)),
          cell(rule.note || "—"),
          action
        );
        return tr;
      });
    });
    body.replaceChildren(...rows);
  }

  // Desde una alerta: agrega el puerto a la tabla.
  async function allowPort({ direction, port, protocol }) {
    const rule = { direction, protocol, ports: String(port), note: "Permitido desde una alerta" };
    try {
      settings = await send("/api/settings", () => ({ port_rules: [...settings.port_rules, rule] }));
      fillIfIdle();
      toast(`Puerto ${port} permitido. No volverá a avisar.`);
      return true;
    } catch (err) {
      toast(err.message);
      return false;
    }
  }

  const dnsCell = (text, className = "") => {
    const td = document.createElement("td");
    td.textContent = text;
    td.className = className;
    return td;
  };

  function dnsRow(cells, label, ip, onClick) {
    const tr = document.createElement("tr");
    const action = dnsCell("");
    if (label) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "tb-btn";
      btn.textContent = label;
      btn.setAttribute("aria-label", `${label} ${ip}`);
      btn.addEventListener("click", onClick);
      action.appendChild(btn);
    }
    tr.append(...cells, action);
    return tr;
  }

  function dnsEmptyRow(text, columns) {
    const tr = document.createElement("tr");
    const td = dnsCell(text, "muted");
    td.colSpan = columns;
    tr.appendChild(td);
    return tr;
  }

  let seenDns = [];
  function fillDns() {
    const trusted = settings.dns_servers;
    const trustedRows = trusted.map((ip) =>
      dnsRow([dnsCell(ip, "mono")], "Quitar", ip, () =>
        save(() => ({ dns_servers: settings.dns_servers.filter((other) => other !== ip) }))
      )
    );
    $("dns-trusted-tbody").replaceChildren(
      ...(trustedRows.length ? trustedRows : [dnsEmptyRow("Ninguno todavía.", 2)])
    );
    $("dns-state").textContent = trusted.length
      ? "Avisos encendidos: se avisa si responde un DNS que no esté en esta lista."
      : "Avisos apagados: pulsa «Autorizar» en el DNS que uses normalmente para encenderlos.";
    $("dns-state").classList.toggle("tag-ok", trusted.length > 0);
    $("dns-state").classList.toggle("tag-warn", !trusted.length);
    const seenRows = seenDns.map((s) => {
      const known = trusted.includes(s.ip);
      const cells = [
        dnsCell(s.ip, "mono"),
        dnsCell(s.is_local ? "En tu red" : "Internet"),
        dnsCell(String(s.clients)),
      ];
      const status = document.createElement("span");
      const [text, className] = window.LanmonLabels.dnsStatus(known, trusted.length > 0);
      status.textContent = text;
      status.className = className;
      const statusCell = dnsCell("");
      statusCell.appendChild(status);
      return dnsRow([...cells, statusCell], known ? "" : "Autorizar", s.ip, () => addDns(s.ip));
    });
    $("dns-seen-tbody").replaceChildren(
      ...(seenRows.length ? seenRows : [dnsEmptyRow("Todavía no se vio ninguna respuesta DNS sin cifrar.", 5)])
    );
  }

  const addDns = (ip) => save(() => ({ dns_servers: [...settings.dns_servers, ip] }), "DNS autorizado. Los avisos de DNS están encendidos.");

  async function refreshDns() {
    try {
      seenDns = await deps.apiFetch("/api/dns");
    } catch (err) {
      console.warn("No se pudieron leer los DNS vistos:", err.message);
      return;
    }
    fillDns();
  }

  // Desde una alerta: agrega el servidor a los autorizados.
  async function allowDns(ip) {
    try {
      settings = await send("/api/settings", () => ({ dns_servers: [...settings.dns_servers, ip] }));
      fillIfIdle();
      toast(`DNS ${ip} autorizado. No volverá a avisar.`);
    } catch (err) {
      toast(err.message);
    }
  }

  async function refreshNotify() {
    let status;
    try {
      status = await deps.apiFetch("/api/notify");
    } catch (err) {
      console.warn("No se pudo leer el estado de los avisos:", err.message);
      return;
    }
    const saved = "Guardada. Escribe otra para cambiarla";
    const now = Date.now() / 1000;
    $("mail-password").placeholder = status.email.has_secret ? saved : "";
    $("hook-url").placeholder = status.webhook.has_secret ? saved : "https://…";
    $("mail-status").textContent = window.LanmonLabels.channelStatus(status.email, now);
    $("hook-status").textContent = window.LanmonLabels.channelStatus(status.webhook, now);
  }

  // Guarda la clave solo si se escribió una. Devuelve el aviso que haya que mostrar.
  async function saveSecret(channel, input) {
    if (!input.value) return "";
    const { saved } = await post("/api/notify/secret", { channel, value: input.value });
    input.value = "";
    return saved ? "" : " No hay llavero en este sistema: la clave se olvidará al cerrar la app.";
  }

  async function saveNotify(channel, input, changes, okText) {
    hideMessage();
    try {
      // El webhook valida su clave y el correo sus datos: primero lo que puede fallar.
      if (channel === "email" && !(await save(changes))) return;
      const warning = await saveSecret(channel, input);
      if (channel === "email" || (await save(changes))) showMessage(okText + warning, false);
    } catch (err) {
      showMessage(err.message, true);
    }
    refreshNotify();
  }

  // Los formularios se rellenan solo si cambió lo guardado: un error u otro ajuste
  // no debe borrar lo que se está escribiendo.
  let shownNotify = "";
  function fillNotify() {
    const mail = settings.notify_email;
    $("notify-severity").value = settings.notify_min_severity;
    $("notify-details").checked = settings.notify_details;
    const stored = JSON.stringify([mail, settings.notify_webhook]);
    if (stored === shownNotify) return;
    shownNotify = stored;
    $("mail-enabled").checked = mail.enabled;
    ["host", "port", "security", "user", "sender"].forEach((key) => ($(`mail-${key}`).value = mail[key]));
    $("mail-to").value = mail.to.join(", ");
    $("hook-enabled").checked = settings.notify_webhook;
  }

  function bindNotify() {
    $("notify-severity").addEventListener("change", (ev) => save({ notify_min_severity: ev.target.value }));
    $("notify-details").addEventListener("change", (ev) => save({ notify_details: ev.target.checked }));
    $("mail-security").addEventListener("change", (ev) => {
      $("mail-port").value = { ssl: 465, starttls: 587, none: 25 }[ev.target.value];
    });
    $("notify-email-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const text = (id) => $(id).value.trim();
      const email = {
        enabled: $("mail-enabled").checked,
        host: text("mail-host"),
        port: Number($("mail-port").value),
        security: $("mail-security").value,
        user: text("mail-user"),
        sender: text("mail-sender"),
        to: text("mail-to").split(/[\s,;]+/).filter(Boolean),
      };
      saveNotify("email", $("mail-password"), { notify_email: email }, "Correo guardado.");
    });
    $("notify-webhook-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      saveNotify("webhook", $("hook-url"), { notify_webhook: $("hook-enabled").checked }, "Webhook guardado.");
    });
    document.querySelectorAll("[data-notify-test]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        hideMessage();
        btn.disabled = true;
        btn.textContent = "Enviando…";
        try {
          await post("/api/notify/test", { channel: btn.dataset.notifyTest });
          showMessage("Prueba enviada. Revisa que haya llegado.", false);
        } catch (err) {
          showMessage(err.message, true);
        }
        btn.disabled = false;
        btn.textContent = "Enviar prueba";
      })
    );
  }

  function fill() {
    ["theme", "accent", "font", "density", "scan_profile"].forEach((name) =>
      radios(name).forEach((r) => (r.checked = r.value === settings[name]))
    );
    fillScan(settings);
    $("cfg-l3-subnets").value = settings.l3_subnets.join(", ");
    $("set-sort").value = settings.default_sort;
    $("set-ports").value = settings.analyze_ports.join(", ");
    $("cfg-scan-ports").value = settings.scan_ports.join(", ");
    syncPickers();
    $("set-notify").checked = settings.notify_new_device;
    $("set-retention").value = String(settings.retention_days);
    $("btn-retention").disabled = true;
    checkboxes("set-columns").forEach((c) => (c.checked = settings.columns.includes(c.value)));
    checkboxes("set-port-watch").forEach((c) => (c.checked = settings.port_watch.includes(c.value)));
    fillPortRules();
    fillDns();
    fillNotify();
    checkboxes("set-alerts").forEach((c) => (c.checked = !settings.muted_alerts.includes(c.value)));
  }

  function fillScan(values) {
    $("cfg-interval").value = values.interval;
    $("cfg-profile-ports").checked = values.profile_ports;
  }

  function showSection(name) {
    section = name;
    const query = $("settings-search").value.trim();
    document.querySelectorAll("[data-settings-tab]").forEach((btn) => {
      const active = !query && btn.dataset.settingsTab === name;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-current", active ? "true" : "false");
    });
    let found = 0;
    document.querySelectorAll("[data-settings-section]").forEach((panel) => {
      let visible = 0;
      panel.querySelectorAll(".setting").forEach((row) => {
        const show = !query || matchesQuery(`${row.textContent} ${row.dataset.keywords || ""}`, query);
        row.classList.toggle("hidden", !show);
        if (show) visible++;
      });
      const showPanel = query ? visible > 0 : panel.dataset.settingsSection === name;
      panel.classList.toggle("hidden", !showPanel);
      if (showPanel) found++;
    });
    $("settings-empty").classList.toggle("hidden", found > 0);
    $("btn-reset-section").classList.toggle("hidden", Boolean(query) || name === "about");
  }

  function open(name) {
    if (!settings) return;
    $("settings-search").value = "";
    hideMessage();
    resetClearButton();
    shownNotify = "";
    $("mail-password").value = "";
    $("hook-url").value = "";
    fill();
    refreshDns();
    refreshNotify();
    const status = deps.getStatus() || {};
    $("about-version").textContent = status.version || "—";
    $("about-db").textContent = status.db_path || "—";
    $("about-mode").textContent = status.capture_mode === "l2_raw" ? "Completo" : "Limitado";
    showSection(name || section);
    $("config-modal").classList.remove("hidden");
    $("settings-search").focus();
  }

  function close() {
    if ($("config-modal").classList.contains("hidden")) return;
    $("config-modal").classList.add("hidden");
    $("btn-config").focus();
  }

  function toast(text) {
    const node = document.createElement("div");
    node.className = "toast";
    node.textContent = text;
    $("toasts").appendChild(node);
    setTimeout(() => node.remove(), 8000);
  }

  function download(name, blob) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // La ventana de escritorio guarda con su diálogo nativo; el navegador descarga.
  async function saveFile(kind) {
    const result = await post("/api/save-file", { kind });
    if (result.supported) return result.path;
    const isReport = kind === "report";
    const data = await deps.apiFetch(isReport ? "/api/export" : "/api/settings/export");
    const name = isReport ? "lanmon-reporte.json" : "lanmon-ajustes.json";
    download(name, new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    return name;
  }

  async function importFile(file) {
    hideMessage();
    try {
      if (file.size > 100_000) throw new Error("El archivo es demasiado grande para ser de ajustes.");
      let document_;
      try {
        document_ = JSON.parse(await file.text());
      } catch (_err) {
        throw new Error("El archivo no es un JSON válido.");
      }
      const result = await post("/api/settings/import", document_);
      settings = result.settings;
      window.LanmonLayout.usePrefs(result.ui);
      fill();
      applyLook();
      deps.onChange();
      showMessage("Ajustes importados.", false);
    } catch (err) {
      showMessage(err.message, true);
    }
  }

  // Dos pasos en el mismo botón: borrar el historial no se puede deshacer.
  let clearArmed = false;
  function resetClearButton() {
    clearArmed = false;
    $("btn-clear-history").textContent = "Borrar historial";
    $("btn-clear-history").classList.remove("tb-btn-danger");
  }

  async function clearHistory() {
    if (!clearArmed) {
      clearArmed = true;
      $("btn-clear-history").textContent = "Sí, borrar todo";
      $("btn-clear-history").classList.add("tb-btn-danger");
      return;
    }
    resetClearButton();
    try {
      await post("/api/history/clear", { confirm: true });
      showMessage("Historial borrado.", false);
      deps.refresh();
    } catch (err) {
      showMessage(err.message, true);
    }
  }

  function bind() {
    $("btn-config").addEventListener("click", () => open());
    $("btn-close-config").addEventListener("click", close);
    $("config-modal").addEventListener("pointerdown", (ev) => {
      if (ev.target === $("config-modal")) close();
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") close();
    });
    document.querySelectorAll("[data-settings-tab]").forEach((btn) =>
      btn.addEventListener("click", () => {
        $("settings-search").value = "";
        hideMessage();
        resetClearButton();
        showSection(btn.dataset.settingsTab);
      })
    );
    $("settings-search").addEventListener("input", () => showSection(section));

    ["theme", "accent", "font", "density"].forEach((name) =>
      radios(name).forEach((r) => r.addEventListener("change", () => save({ [name]: r.value })))
    );
    systemLight().addEventListener("change", applyLook);

    radios("scan_profile").forEach((r) =>
      r.addEventListener("change", () => PROFILES[r.value] && fillScan(PROFILES[r.value]))
    );
    const toCustom = () => radios("scan_profile").forEach((r) => (r.checked = r.value === "custom"));
    $("cfg-interval").addEventListener("input", toCustom);
    $("cfg-profile-ports").addEventListener("change", toCustom);
    // Quien elige puertos espera que se revisen.
    ["input", "change"].forEach((type) =>
      $("cfg-scan-ports").addEventListener(type, () => {
        if (!$("cfg-scan-ports").value.trim() || $("cfg-profile-ports").checked) return;
        $("cfg-profile-ports").checked = true;
        toCustom();
      })
    );
    $("config-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const profile = radios("scan_profile").find((r) => r.checked).value;
      const scanPorts = parsePorts($("cfg-scan-ports").value);
      if (scanPorts.error) {
        showMessage(scanPorts.error, true);
        return;
      }
      const changes = {
        scan_profile: profile,
        scan_ports: scanPorts.ports,
        l3_subnets: $("cfg-l3-subnets").value.split(/[\s,]+/).filter(Boolean),
      };
      if (profile === "custom") {
        changes.interval = Number($("cfg-interval").value);
        changes.profile_ports = $("cfg-profile-ports").checked;
      }
      $("btn-save-scan").disabled = true;
      await save(changes, "Ajustes de escaneo guardados.");
      $("btn-save-scan").disabled = false;
      deps.refresh();
    });

    $("set-columns").addEventListener("change", () =>
      save({ columns: checkboxes("set-columns").filter((c) => c.checked).map((c) => c.value) })
    );
    $("set-sort").addEventListener("change", async (ev) => {
      if (await save({ default_sort: ev.target.value })) deps.onSortChange(settings.default_sort);
    });
    $("set-ports").addEventListener("change", (ev) => {
      const { ports, error } = parsePorts(ev.target.value);
      if (error) showMessage(error, true);
      else save({ analyze_ports: ports }, "Puertos guardados.");
    });

    $("set-alerts").addEventListener("change", async () => {
      await save({ muted_alerts: checkboxes("set-alerts").filter((c) => !c.checked).map((c) => c.value) });
      deps.refresh();
    });
    $("set-port-watch").addEventListener("change", () =>
      save({ port_watch: checkboxes("set-port-watch").filter((c) => c.checked).map((c) => c.value) })
    );
    $("port-rule-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const rule = {
        direction: $("rule-direction").value,
        ports: $("rule-ports").value,
        protocol: $("rule-protocol").value,
        note: $("rule-note").value,
      };
      if (await save(() => ({ port_rules: [...settings.port_rules, rule] }), "Puertos agregados.")) {
        $("rule-ports").value = "";
        $("rule-note").value = "";
      }
    });
    $("dns-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (await addDns($("dns-ip").value.trim())) $("dns-ip").value = "";
    });
    $("btn-dns-refresh").addEventListener("click", refreshDns);
    bindNotify();
    $("set-notify").addEventListener("change", (ev) => save({ notify_new_device: ev.target.checked }));

    $("set-retention").addEventListener("change", (ev) => {
      $("btn-retention").disabled = Number(ev.target.value) === settings.retention_days;
    });
    $("btn-retention").addEventListener("click", async () => {
      await save({ retention_days: Number($("set-retention").value) }, "Límite de historial guardado.");
      deps.refresh();
    });
    $("btn-clear-history").addEventListener("click", clearHistory);
    $("btn-export-settings").addEventListener("click", async () => {
      hideMessage();
      try {
        const path = await saveFile("settings");
        if (path) showMessage(`Ajustes guardados en ${path}`, false);
      } catch (err) {
        showMessage(err.message, true);
      }
    });
    $("btn-import-settings").addEventListener("click", () => $("import-file").click());
    $("import-file").addEventListener("change", (ev) => {
      const file = ev.target.files[0];
      ev.target.value = ""; // permite volver a elegir el mismo archivo
      if (file) importFile(file);
    });

    $("btn-reset-section").addEventListener("click", async () => {
      hideMessage();
      try {
        settings = await send("/api/settings/reset", { section });
        if (section === "notify") shownNotify = "";
        if (section === "notify") refreshNotify();
        if (section === "appearance") window.LanmonLayout.resetScale();
        fill();
        applyLook();
        deps.onChange();
        deps.onSortChange(settings.default_sort);
        deps.refresh();
        showMessage("Sección restaurada.", false);
      } catch (err) {
        showMessage(err.message, true);
      }
    });
  }

  async function init(dependencies) {
    deps = dependencies;
    try {
      settings = await deps.apiFetch("/api/settings");
    } catch (err) {
      console.warn("No se pudieron leer los ajustes:", err.message);
      return;
    }
    buildPickers();
    bind();
    fill();
    applyLook();
    deps.onSortChange(settings.default_sort);
  }

  const api = { parsePorts, togglePort, allowsPort, allowPort, allowDns, findNewDevices, matchesQuery, init, open, setQuiet, toast, saveFile, current: () => settings };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.LanmonSettings = api;
})();
