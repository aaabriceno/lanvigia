# Interfaz amigable e información de dispositivos: plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Paneles ajustables, textos comprensibles y más datos por dispositivo, sin rehacer la interfaz actual.

**Architecture:** El frontend sigue siendo HTML/JS sin compilación; la lógica nueva va en archivos JS pequeños con funciones puras probables con Node. La identificación de dispositivos corre en su propio hilo, separada del ciclo de escaneo, y guarda en columnas que el escaneo nunca escribe.

**Tech Stack:** Python 3.12, FastAPI, SQLCipher, scapy, pywebview/PyQt6, JavaScript sin framework, pytest, `node --test`.

**Spec:** [2026-12-26-friendlier-ui-and-device-info-design.md](../specs/2026-12-26-friendlier-ui-and-device-info-design.md)

## Global Constraints

- **Sin commits ni push:** los hace el usuario. Cada tarea termina actualizando `notas internas` y avisando qué quedó listo.
- Sin dependencias nuevas de Python ni de JavaScript.
- Pruebas sin red real: sockets sustituidos o respuestas en bytes fijos.
- Los datos de red se muestran con `textContent`, nunca `innerHTML`.
- Las rutas nuevas quedan bajo `/api/`, protegidas por el token actual; la CSP no cambia.
- Un fallo de identificación se registra y no detiene el ciclo.
- Comandos: `.venv/bin/python -m pytest -q` (línea base: 59 pruebas) y `node --test tests/web/js/`.

## Review Focus

1. **Puerto distinto en cada arranque:** el escritorio usa un puerto aleatorio y pywebview arranca en modo privado, así que `localStorage` se pierde. Los tamaños deben conservarse (Tarea 2).
2. **Archivo de preferencias dañado o ventana más pequeña que la anterior:** la aplicación abre y ningún panel tapa el contenido (Tareas 2 y 3).
3. **Un equipo cambia de IP entre la selección y el análisis:** se analiza la IP actual de esa MAC, no la antigua (Tarea 7).
4. **Respuesta de red malformada o maliciosa:** se descarta sin excepción y sin contactar otro equipo (Tarea 6).
5. **El refresco periódico redibuja el inspector mientras se escribe un alias:** el texto y el foco se conservan (Tarea 8).

## Archivos

| Archivo | Responsabilidad |
|---|---|
| `src/lanmon/__init__.py` | Filtro del aviso FFDH |
| `src/lanmon/desktop/app.py` | Sandbox condicional y cierre de Qt |
| `src/lanmon/web/ui_prefs.py` (nuevo) | Leer, validar y guardar preferencias visuales |
| `src/lanmon/web/static/layout.js` (nuevo) | Divisores, zoom, histórico ampliado |
| `src/lanmon/web/static/labels.js` (nuevo) | Textos en lenguaje simple |
| `src/lanmon/discovery/services.py` (nuevo) | Puertos del análisis y nombres de servicio |
| `src/lanmon/discovery/identity.py` (nuevo) | mDNS, NetBIOS, SSDP |
| `src/lanmon/core/identity_service.py` (nuevo) | Hilo de identificación y análisis bajo demanda |
| `src/lanmon/storage/db.py`, `schema.sql` | Columnas y métodos nuevos |
| `src/lanmon/web/server.py` | Rutas y estado enriquecido |
| `src/lanmon/web/static/{index.html,app.js,styles.css}` | Integración visual |

---

### Task 1: Terminal y cierre limpios

**Files:** Modify `src/lanmon/__init__.py`, `src/lanmon/desktop/app.py`. Test `tests/main/test_warnings.py`, `tests/desktop/test_desktop_app.py`.

**Interfaces — Produces:** `_chromium_sandbox_blocked() -> bool`, `_configure_linux_qt_runtime() -> None`, `_flush_qt_deletions() -> None` en `desktop/app.py`.

- [ ] **Step 1: Pruebas que fallan**
  - `test_scapy_import_does_not_print_ffdh_warning`: subproceso `[sys.executable, "-c", "import lanmon.discovery.scanner"]`; `"Diffie-Hellman" not in result.stderr`.
  - `test_other_warnings_still_visible`: subproceso que importa `lanmon` y emite `warnings.warn("otro aviso")`; el texto aparece en stderr.
  - `test_sandbox_kept_when_system_allows_it`: con `_chromium_sandbox_blocked` → `False`, `QTWEBENGINE_DISABLE_SANDBOX` no queda en `os.environ`.
  - `test_sandbox_disabled_only_when_blocked`: con `True`, vale `"1"`.
  - `test_sandbox_blocked_reads_kernel_flags`: bloqueado si `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` es `1`, si `/proc/sys/kernel/unprivileged_userns_clone` es `0`, o si se ejecuta como root; archivos ausentes significan permitido.
- [ ] **Step 2:** Ejecutar ambos archivos. Expected: FAIL.
- [ ] **Step 3: Implementar.** En `lanmon/__init__.py`, `warnings.filterwarnings("ignore", message="Diffie-Hellman over finite fields")`. Al desactivar el sandbox, imprimir una línea en español con el motivo.
- [ ] **Step 4: Cierre de Qt.** pywebview pide borrar la página con `deleteLater()` y el perfil muere antes. Conservar una referencia al perfil mientras la ventana está abierta; al volver de `webview.start()`, `_flush_qt_deletions()` ejecuta `QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)` y solo después se suelta el perfil. No hace nada con otros motores y nunca impide `shutdown()`.
- [ ] **Step 5:** Pruebas en PASS. Abrir y cerrar `lanmon-desktop`: no aparecen el aviso FFDH ni `Release of profile requested`. El aviso de OpenGL puede depender del driver; anotar el resultado real. En este equipo AppArmor restringe los namespaces (valor `1`), por lo que el sandbox seguirá apagado, ahora con explicación.

### Task 2: Preferencias visuales persistentes

**Files:** Create `src/lanmon/web/ui_prefs.py`. Modify `src/lanmon/web/server.py`. Test `tests/web/test_ui_prefs.py`.

**Interfaces — Produces:**
- `DEFAULT_PREFS = {"sidebar_w": 230, "inspector_w": 340, "dock_h": 220, "ui_scale": 1.15}`
- `LIMITS`: `sidebar_w` 170-420, `inspector_w` 260-720, `dock_h` 120-700, `ui_scale` 0.9-1.6
- `UiPrefsStore(path: Path)` con `load() -> dict[str, float]` y `save(changes: dict[str, float]) -> dict[str, float]`
- `GET /api/ui-prefs` y `POST /api/ui-prefs` (campos opcionales; ambos devuelven las preferencias completas)

- [ ] **Step 1: Pruebas que fallan:** `load()` sin archivo devuelve los valores por defecto; `save({"dock_h": 300})` conserva los demás y otra instancia lee 300; JSON dañado, lista en vez de objeto, `NaN` y texto vuelven al valor por defecto; 99999 se ajusta al máximo; claves desconocidas se ignoran; ruta sin token devuelve 401; funciona con la base bloqueada.
- [ ] **Step 2:** Ejecutar. Expected: FAIL.
- [ ] **Step 3: Implementar.** Archivo `ui_prefs.json` junto a `config.db_path`, escrito en un temporal y movido con `os.replace`. Si no se puede escribir, se registra y se responde con los valores en memoria.
- [ ] **Step 4:** Ejecutar. Expected: PASS.

### Task 3: Paneles arrastrables, zoom e histórico ampliado

**Files:** Create `src/lanmon/web/static/layout.js`, `tests/web/js/layout.test.js`. Modify `index.html`, `app.js`, `styles.css`.

**Interfaces**
- Consumes: `/api/ui-prefs`.
- Produces: `window.LanmonLayout`, también en `module.exports`: `clampPanel(name, value, viewport) -> number`, `dragToSize(startSize, deltaPx, scale, direction) -> number`, `init({ apiFetch, onResize })`, `openChart()`.

- [ ] **Step 1: Pruebas que fallan**

```js
assert.equal(dragToSize(200, 115, 1.15, 1), 300);   // compensa el zoom
assert.equal(dragToSize(340, 100, 1, -1), 240);     // el inspector crece hacia la izquierda
assert.equal(clampPanel("sidebar_w", 50, { w: 1280, h: 820 }), 170);
assert.ok(clampPanel("dock_h", 700, { w: 960, h: 640 }) <= 320); // máximo 50 % del alto
assert.ok(clampPanel("inspector_w", 720, { w: 960, h: 640 }) <= 384); // máximo 40 % del ancho
```

- [ ] **Step 2:** `node --test tests/web/js/`. Expected: FAIL.
- [ ] **Step 3: Divisores.** Tres elementos `role="separator"` con `tabindex="0"`, `aria-valuenow` y zona de agarre de 8 px. Usan Pointer Events con captura. Flechas mueven 16 px; doble clic o `Home` restauran. Los tamaños son variables CSS (`--sidebar-w`, `--inspector-w`, `--dock-h`). Se guarda al soltar, no durante el arrastre. Al cambiar la ventana se vuelve a limitar lo visible sin sobrescribir lo guardado.
- [ ] **Step 4: Zoom.** Botones A− / A+ y `Ctrl` `+` `-` `0`, pasos de 0.1. `.desktop-frame` usa `zoom: var(--ui-scale)` y divide `100vw` y `100dvh` entre esa escala. El arrastre de la topología también se compensa.
- [ ] **Step 5: Histórico.** Botón "Ampliar" abre un modal al 90 % de la ventana; `Esc` lo cierra. `renderHistoryChart(box, { width, height, points })` dibuja con las medidas reales del contenedor: 28 puntos en el panel, todos los recibidos en el modal, con hora y valor al pasar el mouse.
- [ ] **Step 6:** Quitar las reglas `@media` que ocultan el inspector o la tercera columna; el panel inferior usa desplazamiento horizontal si falta espacio. "Inspector" oculta también su divisor.
- [ ] **Step 7:** Pruebas en PASS. Revisar capturas a 1280×800, 1920×1200 y 960×640; reiniciar y comprobar que los tamaños vuelven.

### Task 4: Columnas de identidad

**Files:** Modify `schema.sql`, `db.py`. Test `tests/storage/test_db_identity.py`.

**Interfaces — Produces** (columnas de `devices`: `alias TEXT`, `is_known INTEGER NOT NULL DEFAULT 0`, `discovered_name TEXT`, `name_source TEXT`, `model TEXT`, `manufacturer TEXT`, `scanned_ports TEXT`, `scanned_at REAL`):
- `set_device_label(mac: str, alias: Optional[str], is_known: bool) -> bool`
- `save_identity(mac: str, name: Optional[str], source: Optional[str], model: Optional[str], manufacturer: Optional[str]) -> None`
- `save_port_scan(mac: str, ports: list[int], scanned_at: float) -> None`

- [ ] **Step 1: Pruebas que fallan:** una base con el esquema anterior se abre y conserva sus filas; `save_snapshot` posterior no altera ninguna columna nueva; `set_device_label` devuelve `False` si la MAC no existe; `save_identity` con `None` conserva el valor previo; `save_port_scan(mac, [], ts)` guarda una lista vacía.
- [ ] **Step 2:** Ejecutar. Expected: FAIL.
- [ ] **Step 3:** Implementar con `_MIGRATIONS` y `_run_with_retry`.
- [ ] **Step 4:** Ejecutar. Expected: PASS.

### Task 5: Puertos y servicios

**Files:** Create `src/lanmon/discovery/services.py`. Test `tests/discovery/test_services.py`.

**Interfaces — Produces:** `SERVICE_NAMES: dict[int, str]`, `DEEP_SCAN_PORTS: tuple[int, ...]`, `service_name(port: int) -> str`, `scan_ports(ip: str, ports=DEEP_SCAN_PORTS, timeout: float = 0.5, max_workers: int = 32) -> list[int]`.

- [ ] **Step 1: Pruebas que fallan:** `service_name(22) == "SSH"`, `service_name(445) == "Archivos compartidos (SMB)"`, `service_name(54321) == "Desconocido"`; `DEEP_SCAN_PORTS` incluye todo `COMMON_PROFILE_PORTS`, no tiene repetidos y no supera 100; `scan_ports` contra un servidor temporal en `127.0.0.1` devuelve su puerto, ordenado, y omite uno cerrado.
- [ ] **Step 2:** Ejecutar. Expected: FAIL.
- [ ] **Step 3:** Implementar con `ThreadPoolExecutor` y `connect_ex`. Solo conexión TCP, sin enviar datos.
- [ ] **Step 4:** Ejecutar. Expected: PASS.

### Task 6: Identificación por mDNS, NetBIOS y SSDP

**Files:** Create `src/lanmon/discovery/identity.py`. Test `tests/discovery/test_identity.py`.

**Interfaces — Produces:**
- `DeviceIdentity(name, source, model, manufacturer)`, dataclass inmutable, todos `Optional[str] = None`
- `parse_mdns_ptr(data: bytes) -> Optional[str]`, `parse_netbios_status(data: bytes) -> Optional[str]`
- `parse_ssdp_location(data: bytes, sender_ip: str) -> Optional[str]`, `parse_ssdp_description(xml: bytes) -> DeviceIdentity`
- `identify_device(ip: str, timeout: float = 0.8) -> DeviceIdentity`

- [ ] **Step 1: Pruebas que fallan:** respuestas válidas en bytes fijos devuelven `"MacBook-Ana"` (sin `.local`), `"PC-SALA"` y `friendlyName`/`modelName`/`manufacturer`. Devuelven `None` o identidad vacía, sin excepción: bytes vacíos, truncados y aleatorios; XML con `<!DOCTYPE` o `<!ENTITY`; `LOCATION` con otra IP, con nombre de host o con esquema distinto de `http`. Los textos pierden caracteres de control y se cortan a 120. `identify_device` conserva los datos de un protocolo aunque los otros fallen.
- [ ] **Step 2:** Ejecutar. Expected: FAIL.
- [ ] **Step 3: Implementar.** Consultas unicast: PTR inverso a UDP 5353, NBSTAT a UDP 137, `M-SEARCH` a UDP 1900. Solo se aceptan respuestas de la IP consultada. La descripción SSDP se descarga con `http.client` (no sigue redirecciones ni usa proxy), máximo 64 KiB. Prioridad del nombre: mDNS, NetBIOS, SSDP.
- [ ] **Step 4:** Ejecutar. Expected: PASS.

### Task 7: Servicio de identificación, rutas y estado

**Files:** Create `src/lanmon/core/identity_service.py`. Modify `src/lanmon/web/server.py`. Test `tests/core/test_identity_service.py`, `tests/web/test_device_routes.py`.

**Interfaces**
- Consumes: Tareas 4, 5 y 6.
- Produces:
  - `IdentityService(db, event_bus, audit_logger=None, identify=identify_device, scan=scan_ports, retry_after=21600.0)` con `start()`, `stop()`, `submit(devices: list[Device])`, `analyze(mac: str, ip: str) -> dict`
  - `POST /api/devices/analyze` `{mac}` → `{mac, ip, services, scanned_at, identity}`
  - `POST /api/devices/label` `{mac, alias, is_known}`; alias máximo 60 caracteres, vacío equivale a quitarlo
  - Cada dispositivo del estado añade `display_name`, `alias`, `is_known`, `name_source`, `model`, `manufacturer`, `services: [{port, service}]`, `scanned_at`

- [ ] **Step 1: Pruebas del servicio que fallan:** un equipo se identifica una vez y no se repite antes de `retry_after`; una excepción de `identify` se registra y el siguiente equipo se procesa; `stop()` termina en menos de 3 s con trabajo en cola; `device.identified` se publica solo si hubo datos.
- [ ] **Step 2: Pruebas de rutas que fallan:** MAC desconocida, 404; equipo desconectado, 409; segundo análisis simultáneo del mismo equipo, 409; motor bloqueado, 409; sin token, 401; tras cambiar de IP, `scan` recibe la IP del último ciclo; equipo fuera de las subredes monitorizadas, 409; `display_name` sigue alias → hostname → `discovered_name` → modelo → fabricante → IP; la topología usa ese nombre; `open_ports` se mantiene como lista de enteros que une sondeo y análisis.
- [ ] **Step 3:** Ejecutar. Expected: FAIL.
- [ ] **Step 4: Implementar.** La sesión crea y detiene el servicio junto al motor, y lo detiene antes de cerrar la base. Encola tras `cycle.completed`. La ruta de análisis se declara con `def`, no `async def`, y no retiene `manager._lock` mientras sondea. Cada análisis queda en el registro de auditoría.
- [ ] **Step 5:** Suite completa. Expected: PASS.

### Task 8: Dispositivos e inspector

**Files:** Modify `index.html`, `app.js`, `styles.css`. Create `tests/web/js/labels.test.js`, `src/lanmon/web/static/labels.js`.

**Interfaces — Produces:** `window.LanmonLabels` y `module.exports`: `deviceType(value)`, `behavior(value)`, `eventType(value)`, `alertType(value)`, `relativeTime(ts, now)`, `HELP: Record<string, string>`. Un valor sin traducción se devuelve igual.

- [ ] **Step 1: Pruebas que fallan:** `deviceType("Router/Network") === "Router"`, `deviceType("Unknown") === "Sin identificar"`, `deviceType("X") === "X"`, `relativeTime(100, 160) === "hace 1 min"`, `relativeTime(null, 160) === "—"`. Comprobar que cada valor emitido por `classify_device`, `Tracker` y `TrafficAnalyzer` tiene traducción.
- [ ] **Step 2:** Ejecutar. Expected: FAIL.
- [ ] **Step 3: Tabla.** Columnas: Estado, Nombre, IP, Tipo, Fabricante, Servicios, Descarga, Subida, Última vez. La MAC pasa al inspector y sigue siendo buscable. Filtros nuevos: conocidos y no conocidos. La búsqueda incluye alias, modelo y servicios.
- [ ] **Step 4: Inspector.** Orden: identidad editable (alias, conocido), datos del equipo, conexión con latencia y fechas, servicios, tráfico. "Analizar" muestra progreso y resultado; se desactiva en equipos desconectados. Distinguir "Sin analizar" de "Analizado: ningún puerto abierto de los revisados". Si un campo del inspector tiene el foco, el refresco no lo reemplaza.
- [ ] **Step 5:** Pruebas en PASS. Comprobar en la aplicación: escribir un alias durante dos ciclos de refresco sin perder texto, guardar, analizar y reiniciar.

### Task 9: Textos claros y documentación

**Files:** Modify `index.html`, `app.js`, `styles.css`, `README.md`.

- [ ] **Step 1: Textos.** "Rx/Tx" → "Descarga/Subida", "Topología 2D" → "Mapa de red", "Peers externos" → "Equipos de Internet", "MAC LAA" → "MAC aleatoria", "Fabricante OUI" → "Fabricante", "Telemetría de ventana" → "Tráfico reciente". El término técnico queda en la ayuda (`title` y `aria-label`) desde `LanmonLabels.HELP`.
- [ ] **Step 2: Estados vacíos.** Tráfico, DNS y flujos indican, si `capture_mode` no es `l2_raw`, "Falta permiso para ver el tráfico", con botón a Seguridad. Con permiso: "Todavía no hay tráfico registrado".
- [ ] **Step 3: Ajustes.** El texto del sondeo lista los 12 puertos reales, no 5.
- [ ] **Step 4:** Actualizar README (uso y límites), notas internas (módulos nuevos; ya existe interfaz web) y notas internas.
- [ ] **Step 5:** `pytest` y `node --test` en PASS; recorrer las cinco vistas a 1280×800 sin textos cortados. Reconstruir con `.venv/bin/python packaging/build.py` y abrir el binario.
