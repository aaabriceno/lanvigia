/* Textos en lenguaje simple para los valores técnicos que envía el backend. */
(() => {
  "use strict";

  const DEVICE_TYPES = new Map([
    ["Router/Network", "Router"],
    ["Gateway/Router", "Router"],
    ["Monitor Host", "Este equipo"],
    ["Printer", "Impresora"],
    ["Mobile/Tablet", "Celular o tableta"],
    ["Workstation/Apple", "Computadora Apple"],
    ["Workstation/PC", "Computadora"],
    ["Server/NAS", "Servidor o NAS"],
    ["Server/Linux", "Servidor Linux"],
    ["IoT/Smart Device", "Dispositivo inteligente"],
    ["Unknown", "Sin identificar"],
    ["Peer", "Equipo de otra red"],
    ["External", "Internet"],
    ["External Endpoint", "Internet"],
  ]);

  const BEHAVIORS = new Map([
    ["Idle", "Sin actividad"],
    ["Offline", "Desconectado"],
    ["Scanner Suspect", "Posible escaneo de puertos"],
    ["Remote Admin", "Administración remota"],
    ["Local File Transfer", "Archivos en la red local"],
    ["Heavy Upload", "Subida intensa"],
    ["Heavy Download / Streaming", "Descarga intensa o video"],
    ["Web / Interactive", "Navegación web"],
    ["Periodic Beaconing", "Conexiones periódicas"],
    ["Active", "Activo"],
  ]);

  const EVENTS = new Map([
    ["joined", "Se conectó"],
    ["left", "Se desconectó"],
    ["ip_changed", "Cambió de IP"],
    ["ip_conflict", "Conflicto de IP"],
  ]);

  const ALERTS = new Map([
    ["arp_spoofing", "Posible suplantación de equipo"],
    ["rogue_dns", "DNS no autorizado"],
    ["broadcast_storm", "Exceso de mensajes de difusión"],
    ["port_scan", "Escaneo de red"],
    ["beaconing", "Conexiones periódicas"],
    ["traffic_spike", "Pico de tráfico"],
    ["port_policy", "Puerto no permitido"],
    ["malformed_packets", "Paquetes malformados"],
    ["unusual_activity", "Actividad fuera de lo habitual"],
  ]);

  const DIRECTIONS = new Map([
    ["out", "Hacia Internet"],
    ["in", "Desde Internet"],
    ["internal", "Dentro de la red"],
  ]);

  const RULE_PROTOCOLS = new Map([
    ["tcp", "TCP"],
    ["udp", "UDP"],
    ["both", "TCP y UDP"],
  ]);

  const SEVERITIES = new Map([
    ["critical", "Crítica"],
    ["high", "Alta"],
    ["medium", "Media"],
    ["warning", "Advertencia"],
    ["low", "Baja"],
    ["info", "Informativa"],
  ]);

  const NAME_SOURCES = new Map([
    ["mdns", "mDNS"],
    ["netbios", "NetBIOS"],
    ["ssdp", "UPnP / SSDP"],
  ]);

  const RANDOM_MAC_VENDOR = "Private/Randomized MAC";

  const HELP = {
    download: "Datos que el equipo recibió en el último ciclo (Rx).",
    upload: "Datos que el equipo envió en el último ciclo (Tx).",
    packets: "Cantidad de paquetes capturados en el último ciclo.",
    random_mac: "Equipos que usan una dirección inventada para proteger su privacidad (MAC LAA). Es normal en celulares.",
    vendor: "Fabricante de la tarjeta de red según los primeros dígitos de su MAC (OUI).",
    services: "Puertos TCP abiertos y su servicio habitual. Para revisar más puertos, abre el dispositivo y pulsa Analizar.",
    registered: "Todos los equipos vistos alguna vez, conectados o no.",
    protocols: "Tipo de tráfico observado (capas 4 y 7 del modelo OSI).",
    dns: "Nombres de sitios que los equipos preguntaron por DNS sin cifrar, y la dirección IP que recibieron. Un sitio puede usar varias IP, y varios sitios pueden compartir una.",
    flows: "Conexiones del último ciclo, con sus puertos. El origen es quien la inició; el puerto del destino suele indicar el servicio.",
    external: "Direcciones fuera de tu red con las que se comunican tus equipos.",
    programs: "Programas de esta computadora que usan la red en este momento. Se actualiza cada 3 segundos mientras miras esta vista. Las conexiones muy breves pueden no aparecer. Para ver los de otros equipos haría falta un programa instalado en ellos.",
    usage: "La aplicación aprende cuánto sube este equipo en cada hora y avisa si lo supera por mucho, o si usa bastante la red a una hora en la que no solía hacerlo. Necesita 5 días distintos con tráfico medido.",
    ipv6: "Direcciones IPv6 que este equipo usó hace poco. Es normal que tenga varias y que cambien: protege la privacidad. Su tráfico se suma al de la IPv4.",
    latency: "Tiempo que tarda el equipo en responder. Menos es mejor.",
    mac: "Identificador de la tarjeta de red.",
  };

  const PROTOCOLS = new Map([
    ["TCP-Other", "TCP"],
    ["UDP-Other", "UDP"],
    ["Other", "Otro"],
  ]);

  // "192.0.2.10:443" o "[2001:db8::1]:443"; sin puerto (por ejemplo, un ping) solo la dirección.
  const endpoint = (ip, port) => {
    if (port === null || port === undefined) return ip;
    return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  };

  // Estado de un DNS visto: [texto, clase]. Sin ninguno autorizado no se juzga a nadie.
  const dnsStatus = (known, watching) => {
    if (known) return ["Autorizado", "tag tag-ok"];
    return watching ? ["No autorizado", "tag tag-danger"] : ["Sin decidir", "tag"];
  };

  // Iconos de 16×16, en trazos: el color solo no basta para distinguir los tipos.
  const KIND_ICONS = new Map([
    ["arp_spoofing", "M2 2h8v8H2z M12.5 6H14v8H6v-1.5"],
    ["rogue_dns", "M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 0 0 0-13z M1.5 8h13 M8 1.5c3 3.5 3 9.5 0 13 M8 1.5c-3 3.5-3 9.5 0 13"],
    ["port_scan", "M7 2a5 5 0 1 0 0 10a5 5 0 0 0 0-10z M10.7 10.700l3.8 3.8"],
    ["port_policy", "M3 7h10v7H3z M5 7V5a3 3 0 0 1 6 0v2"],
    ["traffic_spike", "M1 11h3.500l3-8.5 3 11 1.8-4.500H15"],
    ["beaconing", "M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 0 0 0-13z M8 4.500V8l2.5 1.5"],
    ["broadcast_storm", "M7 8h2 M5 11a4 4 0 0 1 0-6 M11 5a4 4 0 0 1 0 6 M2.8 13.200a7 7 0 0 1 0-10.4 M13.2 2.800a7 7 0 0 1 0 10.4"],
    ["malformed_packets", "M9 1.500H3v13h10V5.500L9 1.500z M9 1.500v4h4 M6 8l4 4 M10 8l-4 4"],
    ["unusual_activity", "M2 13.500h12 M4 13.500V10 M7 13.500V9 M10 13.500V2 M13 13.500v-4 M8 4l2-2 2 2"],
    ["joined", "M1.5 8H9 M6 5l3 3-3 3 M9.5 2H14v12H9.5"],
    ["left", "M6.5 2H2v12h4.5 M6 8h8.5 M11.5 5l3 3-3 3"],
    ["ip_changed", "M2 5h11 M10 2l3 3-3 3 M14 11H3 M6 8l-3 3 3 3"],
    ["ip_conflict", "M8 2l6.5 12h-13z M8 6.500v3.5 M8 11.800v.4"],
  ]);
  const kindIcon = (kind) => KIND_ICONS.get(kind) || "M8 3v6 M8 12v.4";

  const severityClass = (severity) =>
    ({ critical: "tag tag-solid", high: "tag tag-danger", medium: "tag tag-warn" })[severity] || "tag";

  // Cuántas alertas hay de cada tipo, en el orden fijo de ALERTS.
  function countByType(alerts) {
    const known = [...ALERTS.keys()];
    const types = [...new Set([...known, ...alerts.map((a) => a.alert_type)])];
    return types
      .map((type) => [type, alerts.filter((a) => a.alert_type === type).length])
      .filter(([, count]) => count > 0);
  }

  // Tipos de alerta de un equipo en las últimas 24 horas.
  function deviceAlertTypes(alerts, ip, now) {
    return countByType(alerts.filter((a) => a.source_ip === ip && now - a.timestamp < 86400)).map(([type]) => type);
  }

  // Ctrl+W: segundo plano. Ctrl+Q: salir.
  const windowShortcut = (ev) =>
    (ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && !ev.repeat
      ? { w: "hide", q: "quit" }[ev.key.toLowerCase()] || null
      : null;

  // "192.0.2.10 y 2 más"; "—" si no se vio la respuesta.
  const addressList = (ips) =>
    ips.length > 1 ? `${ips[0]} y ${ips.length - 1} más` : ips[0] || "—";

  // Estado de una conexión de un programa: [texto, clase].
  const CONNECTION_STATES = new Map([
    ["open", ["Conectado", "tag tag-ok"]],
    ["connecting", ["Conectando", "tag"]],
    ["closing", ["Cerrando", "tag"]],
  ]);
  const connectionState = (state) => CONNECTION_STATES.get(state) || [state, "tag"];

  // "443 · Página web segura (HTTPS)"; UDP se indica porque lo habitual es TCP.
  const portLabel = (p) =>
    `${p.port}${p.protocol === "UDP" ? " UDP" : ""}${p.service ? ` · ${p.service}` : ""}`;

  // Resultado de verificar un programa: [etiqueta, clase, explicación].
  const PROGRAM_CHECKS = {
    verified: (s) => ["Verificado", "tag tag-ok", `Pertenece al paquete «${s}» y no ha cambiado desde que se instaló.`],
    modified: (s) => ["Modificado", "tag tag-danger", `Pertenece al paquete «${s}», pero el archivo ya no es el que se instaló. Si no lo cambiaste tú, reinstala el paquete.`],
    packaged: (s) => ["Con paquete", "tag", `Pertenece al paquete «${s}», que no guarda datos para saber si cambió.`],
    snap: (s) => ["Snap", "tag tag-ok", `Es la aplicación Snap «${s}». El sistema no permite modificar sus archivos.`],
    unpackaged: () => ["Sin paquete", "tag tag-warn", "No lo instaló el sistema. Es normal si lo descargaste tú o se actualiza solo; si no lo reconoces, revísalo."],
    replaced: () => ["En uso", "tag", "El archivo del disco ya no es el que se está ejecutando: se actualizó hace poco o funciona dentro de un contenedor (Flatpak, Docker). Reinícialo y verifica otra vez."],
    signed: (s) => ["Firmado", "tag tag-ok", `Tiene una firma digital válida de «${s || "firmante sin nombre"}».`],
    bad_signature: (s) => ["Firma no válida", "tag tag-danger", `La firma${s ? ` de «${s}»` : ""} no es válida: el archivo cambió o el firmante no es de confianza.`],
    unsigned: () => ["Sin firma", "tag tag-warn", "No tiene firma digital. Pasa con muchos programas pequeños o gratuitos; si no lo reconoces, revísalo."],
    unreadable: () => ["Sin permiso", "tag", "El sistema no deja leer el archivo."],
  };
  const programCheck = (status, source) =>
    Object.hasOwn(PROGRAM_CHECKS, status)
      ? PROGRAM_CHECKS[status](source)
      : ["Sin comprobar", "tag", "No se pudo saber de dónde viene. Puedes comparar su huella con la que publica el autor."];

  // Lo aprendido de un equipo: "Aprendiendo (2 de 5 días)" o su subida máxima por hora.
  const usageText = (usage, formatBytes) =>
    usage.days < usage.days_needed
      ? `Aprendiendo (${usage.days} de ${usage.days_needed} días)`
      : `Sube hasta ${formatBytes(usage.max_upload)} por hora`;

  const programName = (p) => (p.hidden ? "Sin permiso para ver el programa" : p.name);

  // Si coincide el programa se ven todos sus destinos; si no, solo los que coinciden.
  function filterPrograms(programs, query) {
    const q = query.trim().toLowerCase();
    if (!q) return programs;
    const has = (...values) => values.filter(Boolean).join(" ").toLowerCase().includes(q);
    return programs
      .map((p) =>
        has(programName(p), p.path)
          ? p
          : {
              ...p,
              destinations: p.destinations.filter((d) => has(d.domain, d.ip, portLabel(d))),
              listening: p.listening.filter((l) => has(portLabel(l))),
            }
      )
      .filter((p) => p.destinations.length || p.listening.length);
  }

  const SUBNET_STATUS = new Map([
    ["scanned", "Se escanea"],
    ["pending", "Primer escaneo en curso"],
    ["found", "Sin escanear"],
    ["ignored", "Ignorada"],
    ["too_big", "Demasiado grande"],
  ]);

  const SUBNET_SOURCES = new Map([
    ["interface", "Conectada a este equipo"],
    ["route", "En las rutas del sistema"],
    ["traffic", "Vista en el tráfico"],
    ["manual", "Añadida por ti"],
  ]);

  const ipNumber = (ip) => ip.split(".").reduce((total, part) => total * 256 + Number(part), 0);

  function inSubnet(ip, cidr) {
    if (!/^\d+(\.\d+){3}$/.test(ip || "")) return false;
    const [base, prefix] = cidr.split("/");
    const size = 2 ** (32 - Number(prefix));
    return Math.floor(ipNumber(ip) / size) === Math.floor(ipNumber(base) / size);
  }

  const lookup = (map) => (value) => map.get(value) ?? value;

  function behavior(value) {
    if (BEHAVIORS.has(value)) return BEHAVIORS.get(value);
    // "Active (TCP)" → se traduce el texto y se conserva el protocolo.
    const match = /^(.+) \(([^)]+)\)$/.exec(value || "");
    return match && BEHAVIORS.has(match[1]) ? `${BEHAVIORS.get(match[1])} (${match[2]})` : value;
  }

  function relativeTime(ts, now) {
    if (ts === null || ts === undefined) return "—";
    const secs = Math.floor(now - ts);
    if (secs < 5) return "ahora";
    if (secs < 60) return `hace ${secs} s`;
    if (secs < 3600) return `hace ${Math.floor(secs / 60)} min`;
    if (secs < 86400) return `hace ${Math.floor(secs / 3600)} h`;
    const days = Math.floor(secs / 86400);
    return `hace ${days} ${days === 1 ? "día" : "días"}`;
  }

  function duration(secs) {
    const s = Math.round(secs);
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min`;
    const min = Math.floor((s % 3600) / 60);
    return min ? `${Math.floor(s / 3600)} h ${min} min` : `${Math.floor(s / 3600)} h`;
  }

  // Cuánto lleva un aviso que se repite; vacío si fue puntual.
  function alertSpan(alert) {
    const start = alert.metrics?.started_at;
    if (typeof start !== "number") return "";
    const secs = alert.timestamp - start;
    return secs >= 1 ? `Duró ${duration(secs)}` : "";
  }

  // Estado de un canal de avisos (correo o webhook).
  function channelStatus(channel, now) {
    if (channel.last_error) return `Último intento fallido: ${channel.last_error}`;
    if (channel.last_sent) return `Último envío correcto ${relativeTime(channel.last_sent, now)}.`;
    return channel.has_secret ? "Clave guardada. Todavía no se ha enviado ningún aviso." : "";
  }

  function vendor(value) {
    return value === RANDOM_MAC_VENDOR ? "Oculto (MAC aleatoria)" : value;
  }

  function deviceName(dev) {
    const name = dev.display_name || dev.label;
    if (!name || name === dev.ip || name === RANDOM_MAC_VENDOR) return "Sin nombre";
    if (name === "External" || name === "External Endpoint") return "Internet";
    return name.replace("(This Host)", "(este equipo)");
  }

  const api = {
    deviceType: lookup(DEVICE_TYPES),
    eventType: lookup(EVENTS),
    alertType: lookup(ALERTS),
    severity: lookup(SEVERITIES),
    protocol: lookup(PROTOCOLS),
    direction: lookup(DIRECTIONS),
    ruleProtocol: lookup(RULE_PROTOCOLS),
    endpoint,
    subnetStatus: lookup(SUBNET_STATUS),
    subnetSource: lookup(SUBNET_SOURCES),
    inSubnet,
    nameSource: lookup(NAME_SOURCES),
    behavior,
    relativeTime,
    duration,
    alertSpan,
    addressList,
    connectionState,
    portLabel,
    programName,
    programCheck,
    usageText,
    filterPrograms,
    dnsStatus,
    kindIcon,
    severityClass,
    countByType,
    deviceAlertTypes,
    windowShortcut,
    channelStatus,
    vendor,
    deviceName,
    HELP,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.LanmonLabels = api;
})();
