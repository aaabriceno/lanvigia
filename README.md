# LanVigía

En pantalla, la aplicación se llama **LAN Monitor**.

Aplicación de escritorio y terminal para el monitoreo de la red local: descubre los dispositivos conectados a la LAN, trackea cuándo se conectan/desconectan, y mide el tráfico por dispositivo. Proyecto de aprendizaje que combina redes, programación de sistemas y desarrollo web.

## Qué hace

- **Descubrimiento**: escanea la red local (ARP scan) y detecta IP, MAC, hostname y fabricante (vendor) de cada dispositivo conectado.
- **Tracking de estado**: detecta cuándo un dispositivo se une o abandona la red, y guarda el historial.
- **Tráfico por dispositivo**: mide bytes y paquetes transmitidos por cada dispositivo mediante captura pasiva.
- **Identificación**: pregunta a cada equipo su nombre y modelo por mDNS, NetBIOS y SSDP. Puedes ponerle un nombre propio y marcarlo como conocido.
- **Análisis de servicios**: el botón "Analizar" revisa los puertos más usados del equipo elegido.
- **Interfaces**: ventana de escritorio (`lanmon-desktop`), navegador local y tabla en vivo en la terminal (`lanmon`).

## Instalación

Los ejecutables para Linux y Windows se generan en GitHub: pestaña **Actions** → última ejecución de *Build Desktop Executables* → **Artifacts**.

| | Ventana | Terminal |
|---|---|---|
| Linux | `lanmon-desktop.bin` | `lanmon` |
| Windows | `lanmon-desktop.exe` | `lanmon.exe` |

Para ejecutarlo desde el código (Python 3.10 o superior):

```bash
git clone <url-del-repositorio>
cd lanvigia
python -m venv .venv
source .venv/bin/activate        # en Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e . --no-deps
lanmon-desktop                   # o lanmon para la terminal
```

`python packaging/build.py` crea los ejecutables en `dist/`, siempre para el sistema en el que se ejecuta.

### Medir el tráfico

Sin permiso de captura la aplicación funciona en modo limitado: encuentra equipos, pero no mide su tráfico.

- **Linux:** `sudo setcap cap_net_raw=eip dist/lanmon-cap`, con `lanmon-cap` en la misma carpeta que los ejecutables.
- **Windows:** instala [Npcap](https://npcap.com) sin restringirlo a administradores. La ventana necesita Microsoft Edge WebView2, incluido en Windows 11.

## Uso en la terminal

```bash
lanmon                              # tabla en vivo; Ctrl+C para salir
lanmon --once                       # un solo escaneo
lanmon --interval 30 --subnets 192.168.1.0/24
lanmon --help
```

La primera vez pide una clave para cifrar los datos. Es la misma que usa la ventana. Para automatizarlo, defínela en `LANMON_DB_KEY`.

## Dónde se guardan los datos

Cada usuario tiene los suyos y nunca se envían a ningún servidor:

- **Linux:** `~/.local/share/lanmon`
- **Windows:** `%LOCALAPPDATA%\LanMonitor`

Para usar otra carpeta define `LANMON_DATA_DIR`, o indica los archivos con `--db-path` y `--audit-log`. No publiques esa carpeta ni los reportes exportados: contienen los equipos de tu red.

## Uso de la ventana

- Arrastra los bordes del menú, del panel derecho o del panel inferior para cambiar su tamaño. Doble clic los restaura.
- `Ctrl +`, `Ctrl -` y `Ctrl 0`, o los botones A− / A+ de Ajustes, cambian el tamaño de toda la interfaz.
- **Ajustes** reúne las opciones por secciones, con buscador y restauración por sección:
  - **Apariencia:** tema oscuro (inicial), claro o el del sistema, color principal, y tamaño de la interfaz y de los botones.
  - **Escaneo:** perfiles Suave, Normal, Completo o Personalizado, y otras redes.
  - **Dispositivos:** columnas visibles, orden inicial y puertos que revisa «Analizar».
  - **Alertas:** cuáles se muestran y aviso cuando aparece un equipo nuevo.
  - **Datos:** cuánto historial conservar, borrarlo, y exportar o importar los ajustes.
- "Ampliar" abre el histórico de descarga y subida en grande.
- Los tamaños se conservan entre sesiones.

## Límites

- No todos los equipos anuncian su nombre o modelo.
- Con MAC aleatoria, habitual en celulares, no se puede saber el fabricante real.
- Sin permiso de captura (modo limitado) no hay datos de tráfico; la sección Seguridad explica cómo activarlo.
- Analiza solo redes propias o en las que tengas autorización.

## Stack

- **Python 3** — soporte cross-platform maduro para captura de paquetes sin reinventar sockets raw por sistema operativo.
- `scapy` — ARP scan y sniffing de paquetes.
- `psutil` — enumeración de interfaces de red.
- `sqlcipher3` — persistencia local cifrada (SQLite + cifrado en reposo).
- `fastapi` + `pywebview` — servidor local y ventana de escritorio.

## Seguridad

El diseño se guía por controles técnicos de OWASP ASVS, CWE Top 25 e ISO/IEC 27001 Annex A (logging de auditoría, control de acceso, criptografía). Puntos clave:

- En Linux la captura vive en un ayudante aislado (`lanmon-cap`) con un único permiso. Si se ejecuta con `sudo`, la app baja de root al arrancar.
- La base de datos local se guarda cifrada (SQLCipher) — nunca en texto plano.
- Todas las queries SQL son parametrizadas; nunca concatenación de strings.
- Log de auditoría estructurado, separado del log operacional.

Detalle completo en el [spec de diseño](docs/superpowers/specs/2026-08-11-lan-monitor-design.md).

## Estado del proyecto

En desarrollo activo. Ver el [plan de implementación](docs/superpowers/plans/2026-08-11-lan-monitor-v1.md) para el detalle de tareas y su progreso.

## Documentación

- [Spec de diseño](docs/superpowers/specs/2026-08-11-lan-monitor-design.md) — arquitectura, módulos, decisiones y su justificación.
- [Plan de implementación](docs/superpowers/plans/2026-08-11-lan-monitor-v1.md) — tareas paso a paso con TDD.

## Licencia

[MIT](LICENSE): puedes usar, modificar y compartir el código si conservas el aviso de autoría.
