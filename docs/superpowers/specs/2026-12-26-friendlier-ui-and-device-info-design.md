# Interfaz más amigable y más información por dispositivo

Estado: aprobado el 2026-12-26.

## Intención

La aplicación de escritorio funciona, pero cuesta leerla y entenderla: letra de 10-12.5 px, paneles de tamaño fijo y vocabulario técnico. Además muestra pocos datos por dispositivo. El objetivo es que se entienda qué ocurre en la red sin conocimientos previos.

## Objetivos

1. **Paneles ajustables**
   - Bordes arrastrables en menú lateral, inspector y panel inferior, también operables con teclado.
   - Doble clic restaura el tamaño original. El tamaño se conserva entre sesiones.
   - Histórico Rx/Tx ampliable a una vista grande.
   - Zoom general de la interfaz.
2. **Claridad**
   - Textos simples ("Descarga/Subida" en vez de "Rx/Tx"), con el término técnico en la ayuda emergente.
   - Estados vacíos que explican qué falta y cómo activarlo.
3. **Información de dispositivos**
   - Nombre por DNS inverso, mDNS, NetBIOS y SSDP; modelo si el equipo lo anuncia.
   - Latencia, primera y última vez visto, puertos con nombre de servicio.
   - Alias propio y marca "conocido".
   - Botón "Analizar" para el escaneo profundo de puertos de un dispositivo.
4. **Terminal**
   - Cierre ordenado de la ventana Qt.
   - Silenciar únicamente el aviso de deprecación FFDH que emite scapy.
   - Desactivar el sandbox de Chromium solo cuando el sistema no permita usarlo.

Orden de entrega: 1 y 4, luego 3, luego 2.

## Fuera de alcance

- Escaneo profundo automático de toda la red.
- Pruebas de credenciales o explotación de servicios.
- Consultas a servicios externos con datos de la red local.

## Restricciones

- El análisis solo acepta dispositivos ya descubiertos en las subredes monitorizadas.
- Las respuestas de red (mDNS, NetBIOS, SSDP) son datos no confiables: limitar tamaño, validar y mostrar siempre como texto. Al leer una URL de descripción SSDP, exigir que apunte a la misma IP que respondió y no seguir redirecciones.
- Un fallo de identificación se registra y no detiene el ciclo.
- La migración de base de datos conserva los datos existentes; el escaneo nunca sobrescribe alias ni la marca "conocido".
- Las rutas nuevas mantienen el token de sesión y la CSP actuales.
- Pruebas sin red real.

## Límites conocidos

No todos los equipos anuncian nombre o modelo. Con MAC aleatoria no se puede obtener el fabricante real.

## Enfoques considerados

| Enfoque | Ventaja | Costo |
|---|---|---|
| **Ampliar el HTML/JS actual (elegido)** | Reutiliza la interfaz y sus pruebas; sin dependencias nuevas | Los divisores se escriben a mano |
| Migrar a React | Componentes y librerías de paneles | Rehacer la interfaz y añadir un paso de compilación |
| Migrar a Qt nativo | Paneles acoplables incluidos | Rehacer la interfaz y perder la versión de navegador |

Para puertos se eligió análisis bajo demanda: hacerlo siempre es más lento y genera más ruido en la red. La opción actual de sondeo de puertos comunes se mantiene.

## Autoría


## A criterio de quien implementa

Tamaños mínimos y máximos de paneles, lista exacta de puertos del análisis profundo, tiempos de espera y redacción final de los textos.
