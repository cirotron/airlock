# Changelog

Todos los cambios relevantes de **Airlock** se documentan en este archivo.

## [0.1.1] - 2026-12-27

### Corregido
- **Linux (`nmcli`):** se usa `-e no` al consultar SSID y contraseñas para evitar conservar escapes (`\:`, `\\`) en los valores reales.
- **QR seguro:** las redes protegidas (WPA/WPA2/WPA3/WEP) cuya contraseña no se pudo obtener ya no generan un código QR `WIFI:T:nopass`.
- **Exportación:**
  - Se reportan claramente en la interfaz y en los archivos exportados las redes cuya clave falló al leerse.
  - En Linux y macOS los archivos exportados se crean con permisos restrictivos `0600` (solo el propietario).
  - Se deshabilita el menú de exportación mientras se están cargando perfiles u otras operaciones en curso, y se muestra una advertencia visible de texto plano.
- **Preservación de espacios en contraseñas:** Linux, macOS y Windows ya no aplican `.trim()` a las contraseñas (solo eliminan saltos de línea `\r`/`\n`).
- **Windows (`netsh` XML):** decodificación XML en una sola pasada (evita doble decodificación de `&amp;lt;` y soporta entidades numéricas `&#...;`), sobrescritura y verificación estricta al borrar el directorio temporal.
- **macOS:** lectura de `AutoJoinDisabled` y `SecurityType` desde `com.apple.wifi.known-networks.plist` cuando está accesible, y desconexión mediante `CoreWLAN` (`disassociate`) sin apagar y encender toda la interfaz Wi-Fi.
- **UI:** al refrescar se invalidan las contraseñas cacheadas en memoria; al terminar una conexión solo se limpia el indicador ocupado de esa red.
- **Documentación y licencia:** reemplazo de `LICENSE-APACHE` por el texto oficial completo de Apache 2.0 y correcciones en `README.md` y comentarios del código.

## [0.1.0] - 2026-12-26

### Agregado
- Interfaz gráfica minimalista en modo oscuro con `eframe`/`egui` y ejecución asíncrona en segundo plano.
- Soporte multiplataforma mediante backends nativos:
  - **Linux:** `nmcli` (NetworkManager).
  - **Windows:** `netsh wlan` mediante exportación XML temporal.
  - **macOS:** `networksetup` + Keychain (`security`).
- Listado de redes Wi-Fi guardadas con búsqueda instantánea y filtro por estado de `Auto-Connect`.
- Toggle individual de **Auto-Connect** y botón global **Apagar todos los auto-connect** en un clic.
- Conexión y desconexión manual por red.
- Lectura diferida (*lazy*) de contraseñas con botones de **Ver/Ocultar** y **Copiar**.
- Generación de **código QR** vectorial estándar (`WIFI:T:...;S:...;P:...;;`) y exportación a PNG.
- Botón **Olvidar red** con confirmación en dos pasos.
- Exportación masiva de perfiles a **CSV**, **JSON** y **TXT**.
- Icono nativo embebido en la ventana (Linux/macOS/Windows) y recurso `.ico` embebido en el ejecutable de Windows.
