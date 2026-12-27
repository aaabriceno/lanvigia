# Ajustes de la aplicación

Estado: aprobado el 2026-12-26.

## Intención

Que cada persona adapte la herramienta a su pantalla y a su red. Hoy solo hay tres ajustes de escaneo, y se pierden al cerrar.

## Referencias

- [Burp Suite](https://portswigger.net/burp/documentation/desktop/settings): categorías, buscador, restaurar valores, archivo JSON, [tema y escala](https://portswigger.net/burp/documentation/desktop/settings/ui/display).
- [Zenmap](https://nmap.org/book/zenmap-profile-editor.html): perfiles con nombre y ayuda en cada opción.
- [Nmap](https://nmap.org/book/performance-timing-templates.html): plantillas de velocidad.
- [Wireshark](https://www.wireshark.org/docs/wsug_html_chunked/ChCustPreferencesSection.html): tema y columnas visibles.

## Secciones

| Sección | Ajustes | Se aplica |
|---|---|---|
| Apariencia | Tema (oscuro por defecto, claro, sistema), color, tamaño de interfaz y de botones | Al instante |
| Escaneo | Perfil Suave (60 s), Normal (10 s), Completo (10 s + 12 puertos) o Personalizado; subredes adicionales | Al guardar |
| Dispositivos | Columnas visibles, orden inicial, puertos de "Analizar" | Al instante |
| Alertas | Ocultar por tipo, aviso de equipo nuevo | Al instante |
| Datos | Retención del historial, borrado, exportar e importar ajustes | Con confirmación si borra |
| Acerca de | Versión y ubicación de los datos | — |

## Decisiones

- Todo se guarda en `settings.json`, junto a la base de datos. Las opciones de línea de comandos tienen prioridad.
- El archivo exportado nunca contiene la clave de la base. La importación valida todo antes de aplicar nada.
- Por defecto no se borra historial. Borrarlo conserva los dispositivos, sus alias y marcas.
- Una alerta oculta se sigue registrando y reaparece al volver a activarla.
- En la ventana de escritorio, el backend abre el diálogo para guardar archivos. La CSP impide el puente JavaScript de pywebview y no se relaja.

## Enfoques considerados

| Enfoque | Resultado |
|---|---|
| **JSON validado en el backend (elegido)** | Disponible antes de desbloquear la base, para aplicar el tema desde el inicio |
| Dentro de SQLCipher | El tema no estaría disponible en la pantalla de desbloqueo |
| `localStorage` | Se pierde: el puerto cambia en cada arranque |

## Fuera de alcance

Ajustes por proyecto y velocidades de Nmap pensadas para evadir detección.
