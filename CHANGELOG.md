# Changelog

Todos los cambios relevantes de **Airlock** se documentan en este archivo.

## [0.1.0] - 2026-12-26

### Agregado
- Interfaz gráfica minimalista en modo oscuro con `eframe`/`egui` y ejecución asíncrona en segundo plano.
- Soporte multiplataforma mediante backends nativos:
  - **Linux:** `nmcli` (NetworkManager) con manejo de escapes en SSIDs.
  - **Windows:** `netsh wlan` mediante exportación XML temporal (independiente del idioma del sistema).
  - **macOS:** `networksetup` + Keychain (`security`).
- Listado de redes Wi-Fi guardadas con búsqueda instantánea y filtro por estado de `Auto-Connect`.
- Toggle individual de **Auto-Connect** y botón global **Apagar todos los auto-connect** en un clic.
- Conexión y desconexión manual por red.
- Lectura diferida (*lazy*) de contraseñas con botones de **Ver/Ocultar** y **Copiar**.
- Generación de **código QR** vectorial estándar (`WIFI:T:...;S:...;P:...;;`) y exportación a PNG.
- Botón **Olvidar red** con confirmación en dos pasos.
- Exportación masiva de perfiles a **CSV**, **JSON** y **TXT**.
- Icono nativo embebido en la ventana (Linux/macOS/Windows) y recurso `.ico` embebido en el ejecutable de Windows.
