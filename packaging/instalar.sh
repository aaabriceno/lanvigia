#!/bin/bash
# Instala LAN Monitor para el usuario actual y lo añade al menú de aplicaciones.
#   ./instalar.sh            instala o actualiza
#   ./instalar.sh --quitar   desinstala (conserva tus datos)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$HOME/.local/opt/lanvigia"
bin="$HOME/.local/bin"
entry="$data/applications/lanvigia.desktop"
icon="$data/icons/hicolor/scalable/apps/lanvigia.svg"
programs=(lanmon-desktop.bin lanmon lanmon-cap)

if [ "$(id -u)" = 0 ]; then
  echo "Ejecútalo sin sudo: se instala solo para tu usuario." >&2
  exit 1
fi

if [ "${1:-}" = "--quitar" ]; then
  for name in "${programs[@]}"; do rm -f -- "$app/$name"; done
  if [ -L "$bin/lanmon" ]; then rm -f -- "$bin/lanmon"; fi
  rm -f -- "$entry" "$icon"
  rmdir --ignore-fail-on-non-empty -- "$app" 2>/dev/null || true
  echo "LAN Monitor desinstalado. Tus datos siguen en $data/lanmon"
  exit 0
fi

# Los programas están junto al instalador (descarga) o en dist/ (código fuente).
source="$here"
[ -f "$source/lanmon-desktop.bin" ] || source="$here/../dist"
for name in "${programs[@]}"; do
  [ -f "$source/$name" ] || { echo "Falta $name. Descarga el paquete completo o ejecuta packaging/build.py." >&2; exit 1; }
done

mkdir -p "$app" "$bin" "$(dirname "$entry")" "$(dirname "$icon")"
for name in "${programs[@]}"; do
  # Reescribir lanmon-cap le quitaría el permiso ya concedido: solo si cambió.
  cmp -s "$source/$name" "$app/$name" || install -m 755 "$source/$name" "$app/$name"
done
install -m 644 "$here/lanvigia.svg" "$icon"
ln -sfn "$app/lanmon" "$bin/lanmon"
cat > "$entry" <<DESKTOP
[Desktop Entry]
Type=Application
Name=LAN Monitor
Comment=Mira qué equipos hay en tu red y cuánto tráfico usan
Exec="$app/lanmon-desktop.bin"
Icon=lanvigia
Terminal=false
Categories=Network;Monitor;
Keywords=red;lan;wifi;dispositivos;
DESKTOP
update-desktop-database "$(dirname "$entry")" 2>/dev/null || true

echo "Listo: busca «LAN Monitor» en tu menú de aplicaciones."
echo "La primera vez te preguntará si quieres medir el tráfico."
