# Changelog

Todos los cambios relevantes de **Airlock** se documentan en este archivo.

## [0.1.4] - 2026-12-28

### Corregido
- **Detección real de redes WEP (Linux y Windows):**
  - En Linux (`nmcli`), `key-mgmt=none` ahora se reconoce como `WEP` (las redes abiertas no tienen sección `802-11-wireless-security`, es decir `""`) y se consultan las 4 posiciones `wep-key0..3` respetando `wep-tx-keyidx`.
  - En Windows (`netsh` XML), `<authentication>open</authentication>` combinado con `<encryption>WEP</encryption>` ahora se detecta correctamente como `WEP` en lugar de red abierta.
- **Redes Enterprise (802.1X):** ya no se codifican como `WIFI:T:WPA` personal en los códigos QR; devuelven `None` con aviso claro en la interfaz y exportación.
- **Escritura atómica y anti-symlink en exportaciones:** CSV, JSON, TXT y QR PNG ahora se escriben en un archivo temporal hermano con permisos `0600` (`create_new`), se rechazan enlaces simbólicos y se renombran atómicamente al destino.
- **Timeouts en comandos externos:** todas las llamadas a utilidades del sistema (`nmcli`, `netsh`, `networksetup`, `security`, `osascript`, `PlistBuddy`) cuentan con timeout para evitar bloquear indefinidamente el worker.
- **macOS:**
  - `connect` utiliza `CoreWLAN` vía `osascript` recibiendo credenciales por `stdin` en lugar de exponer la contraseña en `argv`.
  - `set_autoconnect` escapa `:` / `\` / espacios para `PlistBuddy` y hace fallback a `Add ... bool` si `AutoJoinDisabled` todavía no existía.
  - `parse_macos_preferred_networks` solo descarta la primera línea de encabezado para no omitir SSIDs que comiencen con `"Preferred networks on"`.
- **Windows:**
  - La detección de red activa prioriza el campo `Profile:` (sin confundir `profile_name` con `SSID`).
  - `list_profiles` y `remove_temp_dir_strict` reportan errores de enumeración, lectura o parseo de XML en lugar de descartarlos silenciosamente.
  - `disconnect` verifica antes que la red solicitada siga siendo la conexión activa.
- **UI y documentación:** el botón `"Apagar N auto-connect"` se deshabilita durante cargas u operaciones activas; una red protegida que devuelve `Ok(None)` vuelve a consultarse al reintentar; `README.md` y `CHANGELOG.md` reflejan con precisión todas las capacidades y limitaciones.

## [0.1.3] - 2026-12-28

### Corregido
- **macOS (`known-networks.plist`):** las claves `SecurityType` y `AutoJoinDisabled` solo se leen en el nivel raíz del diccionario de cada red, ignorando diccionarios o arrays anidados.
- **Windows (errores simultáneos):** si fallan tanto `netsh` como la limpieza del directorio temporal, ahora se informan ambos errores combinados en lugar de descartar el error de limpieza.

## [0.1.2] - 2026-12-27

### Corregido
- **QR PNG seguro:** `save_qr_png` ahora guarda el PNG con permisos `0600` en Linux y macOS (igual que las exportaciones CSV/JSON/TXT).
- **Exportación de redes protegidas sin clave recuperable:** si una red protegida devuelve `Ok(None)` o clave vacía al exportar, se registra como error en el archivo exportado y se muestra aviso de exportación incompleta.
- **Windows (XML SSID):** el bloque `<SSID>` ya no se decodifica dos veces; las entidades XML del SSID se decodifican una sola vez.
- **Windows (limpieza temporal):** los errores al sobrescribir archivos XML temporales con ceros ahora se reportan en lugar de ignorarse.
- **macOS (`known-networks.plist`):** el parser maneja correctamente elementos `<dict/>` vacíos y `<dict>` anidados sin asignar metadatos de una red a otra.
- **UI:** la barra inferior refleja que en macOS las claves también se consultan al conectar, y el modal QR no muestra `(Red abierta / sin clave)` en redes protegidas sin clave recuperable.
- **Release CI:** ambos targets de macOS (`arm64` y `x86_64`) se compilan en un único runner `macos-latest`.

## [0.1.1] - 2026-12-27

### Corregido
- **Linux (`nmcli`):** se usa `-e no` al consultar SSID y contraseñas para evitar conservar escapes (`\:`, `\\`) en los valores reales.
- **QR seguro:** las redes detectadas como protegidas (WPA/WPA2/WPA3/WEP) cuya contraseña no se pudo obtener ya no generan un código QR `WIFI:T:nopass` (la detección de WEP en Linux/Windows se completó en `v0.1.4`).
- **Exportación:**
  - Se reportan claramente en la interfaz y en los archivos exportados las redes cuya clave falló al leerse.
  - En Linux y macOS los archivos exportados se crean con permisos restrictivos `0600` (solo el propietario).
  - Se deshabilita el menú de exportación mientras se están cargando perfiles u otras operaciones en curso, y se muestra una advertencia visible de texto plano.
- **Preservación de espacios en contraseñas:** Linux, macOS y Windows ya no aplican `.trim()` a las contraseñas (solo eliminan saltos de línea `\r`/`\n`).
- **Windows (`netsh` XML):** decodificación XML en una sola pasada (evita doble decodificación de `&amp;lt;` y soporta entidades numéricas `&#...;`), sobrescritura y verificación al borrar el directorio temporal.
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
- Toggle individual de **Auto-Connect** y botón global **Apagar N auto-connect** en un clic.
- Conexión y desconexión manual por red.
- Lectura diferida (*lazy*) de contraseñas con botones de **Ver/Ocultar** y **Copiar**.
- Generación de **código QR** vectorial estándar (`WIFI:T:...;S:...;P:...;;`) y exportación a PNG.
- Botón **Olvidar red** con confirmación en dos pasos.
- Exportación masiva de perfiles a **CSV**, **JSON** y **TXT**.
- Icono nativo embebido en la ventana (Linux/macOS/Windows) y recurso `.ico` embebido en el ejecutable de Windows.
