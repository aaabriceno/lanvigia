#!/bin/bash
# Crea el paquete .deb con los programas de dist/ (ejecuta antes packaging/build.py).
#   packaging/build_deb.sh [carpeta de salida]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/dist}
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$root/src/lanmon/__init__.py")
stage=$(mktemp -d)
trap 'rm -rf -- "${stage:?}"' EXIT
chmod 755 "$stage"

app="$stage/opt/lanvigia"
install -d "$app" "$stage/usr/bin" "$stage/DEBIAN"
install -m 755 "$root/dist/lanmon-desktop.bin" "$root/dist/lanmon" "$root/dist/lanmon-cap" \
  "$root/packaging/deb/permitir-trafico" "$app/"
ln -s /opt/lanvigia/lanmon "$stage/usr/bin/lanmon"
install -Dm 644 "$root/packaging/deb/lanvigia.desktop" "$stage/usr/share/applications/lanvigia.desktop"
install -Dm 644 "$root/packaging/lanvigia.svg" "$stage/usr/share/icons/hicolor/scalable/apps/lanvigia.svg"
install -Dm 644 "$root/packaging/deb/io.github.aaabriceno.lanvigia.policy" \
  "$stage/usr/share/polkit-1/actions/io.github.aaabriceno.lanvigia.policy"
install -Dm 644 "$root/LICENSE" "$stage/usr/share/doc/lanvigia/copyright"
install -m 644 "$root/dist/LICENCIAS.txt" "$stage/usr/share/doc/lanvigia/LICENCIAS.txt"
cat >> "$stage/usr/share/doc/lanvigia/copyright" <<'COPYRIGHT'

---
El texto anterior es la licencia del código de LanVigía. Este paquete incluye también PyQt6,
con licencia GPL versión 3, y por eso en conjunto se distribuye bajo la GPL versión 3
(/usr/share/common-licenses/GPL-3). El detalle de cada componente está en LICENCIAS.txt.
COPYRIGHT
install -m 755 "$root/packaging/deb/preinst" "$root/packaging/deb/postinst" "$stage/DEBIAN/"

cat > "$stage/DEBIAN/control" <<CONTROL
Package: lanvigia
Version: $version
Architecture: amd64
Maintainer: aaabriceno <81436672+aaabriceno@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$stage" | cut -f1)
Depends: libc6 (>= 2.39), libcap2-bin, pkexec | policykit-1, libegl1, libgl1, libnss3, libasound2t64 | libasound2, libxcb-cursor0, libxkbcommon-x11-0, fontconfig
Section: net
Priority: optional
Homepage: https://github.com/aaabriceno/lanvigia
Description: Mira qué equipos hay en tu red local y cuánto tráfico usan
 LAN Monitor descubre los dispositivos de tu red, avisa cuando entran o salen
 y, si le das permiso, mide cuánto descarga y sube cada uno.
CONTROL

# Los ejecutables ya van comprimidos: comprimir más solo tarda.
dpkg-deb --root-owner-group -Zgzip -z1 --build "$stage" "$out/LanVigia-linux-amd64.deb"
