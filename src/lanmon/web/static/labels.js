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
    latency: "Tiempo que tarda el equipo en responder. Menos es mejor.",
    mac: "Identificador de la tarjeta de red.",
  };

  const PROTOCOLS = new Map([
    ["TCP-Other", "TCP"],
    ["UDP-Other", "UDP"],
    ["Other", "Otro"],
  ]);

  // "192.0.2.10:443"; sin puerto (por ejemplo, un ping) solo la dirección.
  const endpoint = (ip, port) => (port === null || port === undefined ? ip : `${ip}:${port}`);

  // Estado de un DNS visto: [texto, clase]. Sin ninguno autorizado no se juzga a nadie.
  const dnsStatus = (known, watching) => {
    if (known) return ["Autorizado", "tag tag-ok"];
    return watching ? ["No autorizado", "tag tag-danger"] : ["Sin decidir", "tag"];
  };

  // Ctrl+W: segundo plano. Ctrl+Q: salir.
  const windowShortcut = (ev) =>
    (ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && !ev.repeat
      ? { w: "hide", q: "quit" }[ev.key.toLowerCase()] || null
      : null;

  // "192.0.2.10 y 2 más"; "—" si no se vio la respuesta.
  const addressList = (ips) =>
    ips.length > 1 ? `${ips[0]} y ${ips.length - 1} más` : ips[0] || "—";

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
    dnsStatus,
    windowShortcut,
    channelStatus,
    vendor,
    deviceName,
    HELP,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.LanmonLabels = api;
})();
