# LanVigía

En pantalla, la aplicación se llama **LAN Monitor**.

Aplicación de escritorio y terminal para el monitoreo de la red local: descubre los dispositivos conectados a la LAN, trackea cuándo se conectan/desconectan, y mide el tráfico por dispositivo. Proyecto de aprendizaje que combina redes, programación de sistemas y desarrollo web.

## Qué hace

- **Descubrimiento**: escanea la red local (ARP scan) y detecta IP, MAC, hostname y fabricante (vendor) de cada dispositivo conectado.
- **Tracking de estado**: detecta cuándo un dispositivo se une o abandona la red, y guarda el historial.
- **Tráfico por dispositivo**: mide bytes y paquetes transmitidos por cada dispositivo mediante captura pasiva, por IPv4 e IPv6.
- **Lo habitual de cada equipo**: aprende cuánto usa la red cada dispositivo y avisa si sube mucho más que nunca o si se activa a una hora en la que no solía hacerlo.
- **Identificación**: pregunta a cada equipo su nombre y modelo por mDNS, NetBIOS y SSDP. Puedes ponerle un nombre propio y marcarlo como conocido.
- **Análisis de servicios**: el botón "Analizar" revisa los puertos más usados del equipo elegido.
- **Interfaces**: ventana de escritorio (`lanmon-desktop`), navegador local y tabla en vivo en la terminal (`lanmon`).

## Instalación

Descarga el paquete de tu sistema desde **Releases**.

- **Ubuntu 24.04, Debian 13 o posteriores:** abre `LanVigia-linux-amd64.deb` con doble clic e instálalo, o usa `sudo apt install ./LanVigia-linux-amd64.deb`. Después busca **LAN Monitor** en tus aplicaciones. Se desinstala con `sudo apt remove lanvigia`.
- **Otras distribuciones:** descomprime `LanVigia-linux-x86_64.tar.gz` y ejecuta `./instalar.sh`; `./instalar.sh --quitar` lo desinstala.
- **Windows 10 u 11:** haz doble clic en `LanVigia-windows-setup.exe`. Se instala solo para tu usuario y queda en el menú Inicio; se desinstala desde Configuración > Aplicaciones. Windows puede avisar de que no reconoce al editor, porque el programa no está firmado.
- **Windows sin instalar:** descomprime `LanVigia-windows-x86_64.zip` y abre `lanmon-desktop.exe`.

El paquete también incluye la versión de terminal: `lanmon` en Linux y `lanmon.exe` en Windows.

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

La aplicación pregunta al abrir y se puede activar después desde el aviso superior.

- **Linux:** aparece la ventana de contraseña del sistema. Para usar solo la terminal: `sudo setcap cap_net_raw=eip <carpeta>/lanmon-cap`.
- **Windows:** la aplicación abre la página de [Npcap](https://npcap.com), que debes instalar sin restringirlo a administradores. La ventana necesita Microsoft Edge WebView2, incluido en Windows 11.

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
- `Ctrl W` deja la aplicación en segundo plano y `Ctrl Q` sale del todo, igual que la X. Para volver, usa el icono junto al reloj o abre la aplicación otra vez. En Windows, `Ctrl W` minimiza la ventana.
- `Ctrl +`, `Ctrl -` y `Ctrl 0`, o los botones A− / A+ de Ajustes, cambian el tamaño de toda la interfaz.
- **Ajustes** reúne las opciones por secciones, con buscador y restauración por sección:
  - **Apariencia:** tema oscuro (inicial), claro o el del sistema, color principal, letra del sistema o IBM Plex Sans, y tamaño de la interfaz y de los botones.
  - **Escaneo:** perfiles Suave, Normal, Completo o Personalizado, y otras redes.
  - **Dispositivos:** columnas visibles, orden inicial y puertos que revisa «Analizar».
  - **Alertas:** cada tipo tiene su icono y color, y la franja lateral indica la gravedad. En «Seguridad» puedes filtrarlas por tipo. Aquí eliges cuáles se muestran y el aviso cuando aparece un equipo nuevo.
  - **Puertos permitidos:** tabla de puertos por sentido (hacia Internet, desde Internet o dentro de la red). Avisa cuando un equipo usa uno que no está en la tabla. Viene apagada y no bloquea nada.
  - **DNS autorizados:** indica en qué servidores DNS confías. Avisa si responde otro equipo, si un dispositivo usa otro DNS de Internet o si el tuyo responde desde otra tarjeta de red. Apagado hasta que agregues uno.
  - **Correo y chat:** envía los avisos por correo o a un webhook (Discord, Slack u otro). Viene apagado. Las claves se guardan en el llavero del sistema, y las IP solo se incluyen si lo activas.
  - **Datos:** cuánto historial conservar, borrarlo, y exportar o importar los ajustes.
- **Programas** muestra qué programas de esta computadora usan la red, con qué sitio conectan y por qué puerto, y marca los que se ejecutan desde una carpeta temporal. «Verificar» dice si el programa viene de un paquete del sistema y sigue intacto (Linux con `apt`) o si tiene una firma válida (Windows), y calcula su huella SHA-256. Solo informa: no cierra ni bloquea nada, ni envía nada. En la terminal: `lanmon --programs` (con `sudo` incluye los del sistema).
- Para revisar una descarga antes de abrirla: `lanmon --verify archivo --sha256 huella`, con la huella que publica el autor.
- "Ampliar" abre el histórico de descarga y subida en grande.
- Los tamaños se conservan entre sesiones.

## Límites

- No todos los equipos anuncian su nombre o modelo.
- Con MAC aleatoria, habitual en celulares, no se puede saber el fabricante real.
- Sin permiso de captura (modo limitado) no hay datos de tráfico; actívalo desde el aviso superior.
- «Programas» solo ve esta computadora, no los demás equipos. Los del sistema aparecen sin nombre si no hay permisos, y una conexión de menos de 3 segundos puede no verse. El nombre del sitio es orientativo: varios comparten la misma dirección.
- «Verificado» significa que el archivo es el original del paquete, no que el programa sea inofensivo. Tampoco protege si alguien ya controla el equipo como administrador.
- El tráfico IPv6 se suma al equipo que lo envía, reconocido por su MAC. Los equipos se buscan solo por IPv4: uno que use únicamente IPv6 no aparece.
- En los paquetes malformados hacen falta tres del mismo equipo para avisar.
- El aviso de actividad fuera de lo habitual necesita 5 días distintos con tráfico medido de ese equipo, y solo cuenta el tráfico que llega a esta computadora: en una red con switch o Wi-Fi es casi siempre el suyo. Es una pista, no una prueba: una copia de seguridad grande también avisa. Si el equipo repite ese uso, pasa a ser lo habitual.
- La IP junto a cada sitio consultado sale de la respuesta del DNS; sin esa respuesta aparece «—».
- El aviso de DNS solo ve las respuestas que llegan a este equipo: en una red con switch o Wi-Fi son casi siempre las suyas. No ve el DNS cifrado.
- La tabla de puertos permitidos no detecta un programa malicioso que use un puerto permitido, como el 443.
- Analiza solo redes propias o en las que tengas autorización.

## Stack

- **Python 3** — la lectura de paquetes y el escaneo ARP son código propio: socket del sistema en Linux y Npcap en Windows.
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

## Comprobar una descarga

Descarga solo desde las **Releases** de este repositorio. Cada una incluye `SHA256SUMS.txt` y una firma de procedencia de GitHub, que demuestra que el archivo se compiló aquí a partir de este código:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
gh attestation verify LanVigia-linux-amd64.deb --repo aaabriceno/lanvigia
```

Las copias modificadas por otras personas no tendrán esa firma.

Los `.exe` todavía no llevan certificado de Windows, así que SmartScreen puede mostrar «Windows protegió su PC». Comprueba primero el archivo como se indica arriba; en Windows, la suma se obtiene con `Get-FileHash LanVigia-windows-setup.exe`.

## Licencia

El código de LanVigía es [MIT](LICENSE). Los paquetes de Linux incluyen PyQt6, que es GPL versión 3, así que esos paquetes se distribuyen en conjunto bajo la GPL versión 3. Cada descarga trae `LICENCIAS.txt` con los componentes que usa.

La lista de fabricantes sale del registro público del IEEE y se actualiza con `python packaging/update_vendors.py`.

## Uso responsable

Úsalo solo en redes tuyas o con permiso de su responsable. El programa se ofrece sin garantía, y quien lo usa o lo modifica responde de lo que haga con él.

## Licencia

[MIT](LICENSE): puedes usar, modificar y compartir el código si conservas el aviso de autoría.

La interfaz usa la letra del sistema e incluye [IBM Plex Sans](https://github.com/IBM/plex), con licencia [SIL OFL 1.1](src/lanmon/web/static/fonts/LICENSE.txt).
