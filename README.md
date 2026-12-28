<p align="center">
  <img src="assets/airlock.png" width="112" alt="Airlock Icon" />
</p>

<h1 align="center">Airlock</h1>

<p align="center">
  <strong>Gestor minimalista multiplataforma de redes Wi-Fi guardadas en Rust.</strong><br/>
  Controlá el <em>Auto-Connect</em>, consultá contraseñas, generá códigos QR, olvidá redes y exportá tus perfiles en Linux, macOS y Windows.
</p>

<p align="center">
  <a href="https://github.com/cirotron/airlock/actions/workflows/ci.yml">
    <img src="https://github.com/cirotron/airlock/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/cirotron/airlock/releases">
    <img src="https://img.shields.io/github/v/release/cirotron/airlock?label=release" alt="Release" />
  </a>
  <img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue" alt="Licencia MIT / Apache-2.0" />
</p>

---

## Por qué existe Airlock

Cuando trabajás con redes locales sin salida a internet (routers de producción, antenas punto a punto, consolas, switches o equipamiento de red), el sistema operativo suele saltar automáticamente a otra red Wi-Fi conocida apenas detecta que no hay internet.

**Airlock** concentra en una única ventana liviana y nativa todo lo necesario para mantener tus redes Wi-Fi bajo control manual:

- **Control de Auto-Connect:** switch individual por red y botón global **"Apagar N auto-connect"** en un clic.
- **Conexión manual:** conectá o desconectá cualquier red guardada directamente desde la lista.
- **Contraseñas bajo demanda:** botones de **Ver/Ocultar** y **Copiar** al portapapeles.
- **Código QR escaneable:** modal con QR vectorial en formato estándar (`WIFI:T:...;S:...;P:...;;`) para redes abiertas, WEP y WPA/WPA2/WPA3 personales (no aplicable a redes empresariales 802.1X), más exportación a **PNG**.
- **Olvidar redes:** borrado con confirmación en dos pasos para evitar clics accidentales.
- **Exportación masiva:** exportá todas tus redes guardadas a **CSV**, **JSON** o **TXT**.
- **Búsqueda y filtro rápido:** filtrá por nombre (SSID) o dejá visibles solo las redes que tengan `Auto-Connect` activo.

---

## Privacidad y seguridad

- **Cero telemetría y cero red propia:** Airlock funciona 100% de forma local consultando las utilidades nativas del sistema operativo.
- **Carga diferida (*lazy*) de contraseñas:** las claves no se leen al abrir la app; recién se solicitan al sistema cuando hacés clic en **Ver**, **Copiar**, **QR**, **Exportar** o (en macOS) al pulsar **Conectar**.
- **Advertencia sobre archivos exportados (CSV, JSON, TXT y QR PNG):** tanto las exportaciones de texto como las imágenes PNG de códigos QR contienen credenciales recuperables en texto plano. En Linux y macOS se escriben de forma atómica sin seguir enlaces simbólicos y con permisos restrictivos `0600` (solo accesibles para tu usuario); aun así, guardalos en un lugar seguro o eliminalos cuando ya no los necesites.

---

## Compatibilidad por sistema operativo

| Sistema | Backend nativo | Notas |
| :--- | :--- | :--- |
| **Linux** | `nmcli` (NetworkManager) | Listado, claves WPA/WPA2/WPA3 y WEP (`wep-key0..3` según `wep-tx-keyidx`), Auto-Connect, conectar/desconectar y olvidar. Las redes empresariales (802.1X) se listan pero no generan QR. |
| **Windows** | `netsh wlan` (XML temporal) | Independiente del idioma de Windows. Al leer claves, los XML temporales se sobrescriben y eliminan de inmediato; cualquier error al enumerar, sobrescribir o borrar se reporta al usuario. |
| **macOS** | `networksetup` + Keychain (`security`) + `CoreWLAN` | Al revelar una clave o conectar puede pedir autorización de Keychain (la conexión vía `CoreWLAN` pasa credenciales por `stdin`, nunca por `argv`). Lee *Auto-Join* y tipo de seguridad desde `com.apple.wifi.known-networks.plist` cuando está accesible. Modificar *Auto-Join* por red (`PlistBuddy` `Set`/`Add` con escape de `:`) requiere permisos de administrador en macOS recientes y puede depender del formato exacto del plist del sistema. |

---

## Descarga e instalación (Releases)

Podés bajar los binarios precompilados para **Linux**, **macOS** y **Windows** desde la pestaña de [Releases](https://github.com/cirotron/airlock/releases).

### Instalación rápida desde el paquete `.tar.gz` de Linux

```bash
tar -xzf airlock-v0.1.4-linux-x86_64.tar.gz
cd airlock-v0.1.4-linux-x86_64
install -Dm755 airlock ~/.local/bin/airlock
install -Dm644 airlock.png ~/.local/share/icons/hicolor/512x512/apps/airlock.png
install -Dm644 airlock.desktop ~/.local/share/applications/airlock.desktop
update-desktop-database ~/.local/share/applications 2>/dev/null || true
```

---

## Compilación desde código fuente

Requiere [Rust](https://rustup.rs/) (edición 2024).

```bash
git clone https://github.com/cirotron/airlock.git
cd airlock
cargo build --release
```

El ejecutable queda en `target/release/airlock` (o `target\release\airlock.exe` en Windows).

### Dependencias de compilación en Linux (Debian/Ubuntu)

```bash
sudo apt install build-essential pkg-config libxkbcommon-dev libwayland-dev libgtk-3-dev
```

### Instalación en Linux desde el repositorio compilado

```bash
install -Dm755 target/release/airlock ~/.local/bin/airlock
install -Dm644 assets/airlock.png ~/.local/share/icons/hicolor/512x512/apps/airlock.png
install -Dm644 packaging/airlock.desktop ~/.local/share/applications/airlock.desktop
update-desktop-database ~/.local/share/applications 2>/dev/null || true
```

---

## Tests

```bash
cargo test
```

Incluye pruebas unitarias para el formato/escapado de QR `WIFI:`, los parsers de Linux (`nmcli`), Windows (`netsh` XML) y macOS (`networksetup` / `known-networks.plist`), y los exportadores CSV/JSON/TXT/PNG.

---

## Licencia

Doble licencia bajo **MIT** o **Apache-2.0**, a tu elección:

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)
