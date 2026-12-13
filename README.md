# Tuya Smart Home — Web Control Center

A self-hosted, **zero-dependency** web dashboard for monitoring and controlling **Tuya / Smart Life** smart-home devices directly from any desktop or mobile browser.

Sign in using your **User Code + QR Code** (the same effortless device-sharing flow used by open-source smart-home hubs — no Tuya Developer Platform project required), or connect via the official Tuya IoT Cloud OpenAPI v2.0, or explore immediately with the built-in **Interactive Demo Mode**.

- **Zero installs on Windows** — double-click `start.bat` to run the built-in PowerShell/.NET HTTP bridge (`server.ps1`).
- **Cross-platform Node.js support** — run `node server.js` on Windows, macOS, Linux, or Raspberry Pi with **zero npm dependencies** (Node.js 18+).

---

## Features

- **QR Code + User Code Login (No Developer Account Required)**
  - Authenticate with your existing **Smart Life** or **Tuya Smart** mobile app by entering your User Code and scanning a locally generated QR code.
  - Automatically discovers your regional API endpoint and refreshes access tokens before expiration.
- **Privacy-First Local QR Rendering**
  - Includes a self-contained ISO/IEC 18004 QR Code SVG encoder (`public/qrcode.js`) that runs 100% locally in your browser — login tokens are never sent to external QR-code image services.
- **Multi-Gang / Multi-Switch Controller Splitting**
  - Controllers with 2 or more independent switch channels (such as 2/3/4-gang wall switches, smart relays, and multi-outlet power strips with `switch_1`, `switch_2`, `switch_usb1`, etc.) automatically render as **separate cards** on the dashboard with independent 1-tap power toggles and Smart Life custom switch names (`dpName`).
  - Clicking any split switch card opens the parent controller's full control drawer with that channel highlighted.
- **Dynamic Data Point (DP) Control Generator**
  - `Boolean` — tactile switches and 1-tap card power buttons
  - `Integer` (read/write) — sliders and `−`/`+` steppers honoring `min`, `max`, `step`, `scale`, and `unit` (e.g., `22.0 °C`, `75.0 %`)
  - `Integer` (read-only) — live telemetry cards (Watts, Voltage, Current, Temperature, Humidity, PM2.5, Battery)
  - `Enum` — mode / fan speed / relay state chips
  - `Json` (`colour_data_v2`) — RGB/HSV color picker with preset lighting swatches
  - `String` / raw — direct value editor, **Custom Raw DP Command Sender**, and collapsible **Live DP Schema Inspector**
- **One-Tap Quick Scenes**
  - Execute built-in or custom multi-device macros saved locally in `scenes.local.json`.
- **Dashboard Productivity**
  - Home switcher, room & category filters, live search, configurable auto-refresh polling (`Manual`, `5s`, `10s`, `30s`), Dark/Light theme, and a live command latency log.
- **Interactive Demo Mode**
  - Try every feature immediately across 2 simulated homes and 8 realistic devices before signing in.

---

## Quick Start

### Windows (Zero Installs)
1. Download or clone this repository.
2. Double-click **`start.bat`** (or run `powershell -NoProfile -ExecutionPolicy Bypass -File server.ps1`).
3. Your browser opens **`http://localhost:8787`** automatically.

### Windows / macOS / Linux (Node.js 18+)
```bash
node server.js
# Optional custom port:
node server.js --port 8787
```
Then open **`http://localhost:8787`** in your browser.

---

## Connecting Your Smart Life / Tuya Smart Account (QR Code + User Code)

1. Open the **Smart Life** or **Tuya Smart** app on your phone.
2. Go to **Me → Settings (gear icon) → Account and Security** and copy your **User Code**.
3. In the web dashboard, click **Connect Tuya** (or **Scan QR to Connect**) and select **QR Code + User Code**.
4. Paste your **User Code** and click **Generate QR Code**.
5. On your phone, tap the **Scan** icon (top-right of the *Me* tab or `+` menu), scan the QR code on screen, and tap **Confirm Login**.
6. Back in the browser, click **I've Confirmed — Complete Login**.
7. Your homes and devices load automatically and your session is saved locally in `config.local.json`.

> **Tip:** If generating the QR code fails with a network error, verify that your firewall, DNS filter (Pi-hole / AdGuard), or ISP is not blocking `apigw.iotbing.com`.

---

## Alternative: Tuya IoT Developer Cloud API (Advanced)

If you prefer connecting with your own **Tuya Developer Platform** Cloud Project:
1. Open **Connect Tuya → Developer Cloud API** in the web UI (or copy `.env.example` to `.env`).
2. Select your **Data Center Region** (`eu`, `we`, `us`, `ea`, `cn`, `in`, `sg`).
3. Enter your **Access ID (Client ID)**, **Access Secret (Client Secret)**, and optional linked app **UID**.
4. Click **Test Cloud Connection**, then **Save & Use Cloud API**.

---

## Configuration & Environment Variables

All settings can be managed from the web UI (saved locally in `config.local.json`) or provided via `.env` / environment variables (see `.env.example`):

| Variable | Description | Default |
|---|---|---|
| `PORT` | Local HTTP server port | `8787` |
| `TUYA_SHARING_CLIENT_ID` | Optional override for QR Device Sharing client ID | SDK default |
| `TUYA_SHARING_SCHEMA` | Optional override for QR Device Sharing schema | `haauthorize` |
| `TUYA_ACCESS_ID` | Tuya Developer Cloud Access ID (Cloud API mode) | *(empty)* |
| `TUYA_ACCESS_SECRET` | Tuya Developer Cloud Access Secret (Cloud API mode) | *(empty)* |
| `TUYA_REGION` | Tuya Cloud Data Center (`eu`, `we`, `us`, `ea`, `cn`, `in`, `sg`) | `eu` |
| `TUYA_UID` | Optional linked Smart Life / Tuya Smart account UID | *(empty)* |

---

## Architecture & Project Structure

```text
tuya-smart-web/
├── start.bat           # One-click Windows launcher (auto-uses Node.js if installed, else PowerShell)
├── server.ps1          # Zero-install Windows HTTP bridge + NIST-verified AES-128-GCM + Tuya clients
├── server.js           # Zero-dependency Node.js 18+ equivalent HTTP bridge
├── package.json        # Node.js package metadata (MIT)
├── LICENSE             # MIT License
├── .env.example        # Environment configuration template (no secrets)
├── .gitignore          # Excludes .env, *.local.json, logs, and local credentials
└── public/
    ├── index.html      # Dashboard shell, QR Login modal, Device Drawer & Scene Builder
    ├── styles.css      # Responsive dark/light smart-home design system
    ├── qrcode.js       # Original zero-dependency ISO/IEC 18004 SVG QR encoder
    └── app.js          # Frontend state, multi-switch splitting, dynamic DP controls & HSV picker
```

---

## Security & Privacy

- **Local-only binding:** Both `server.ps1` and `server.js` bind exclusively to loopback (`127.0.0.1` / `::1`) so the dashboard is only accessible on your machine unless you intentionally place a reverse proxy in front of it.
- **No external telemetry or third-party CDNs:** All UI assets, icons, and QR code SVGs are generated and served locally.
- **Credentials stay local:** User codes, session tokens, and API secrets are stored only in `config.local.json` (or `.env`), both excluded by `.gitignore`. **Never commit `config.local.json` or `.env` to a public repository.**

---

## Legal, IP & Trademark Notice

- **Independent Open-Source Project:** This project is an independent, unofficial open-source web client written from scratch under the [MIT License](LICENSE). It is **not affiliated with, endorsed by, sponsored by, or officially connected to** Tuya Inc., Smart Life, Home Assistant, or Nabu Casa.
- **Trademarks:** *Tuya*, *Tuya Smart*, and *Smart Life* are registered trademarks of Tuya Inc. *Home Assistant* is a trademark of the Open Home Foundation / Nabu Casa. All trademarks and brand names belong to their respective owners and are used strictly for descriptive interoperability purposes.
- **Protocol Interoperability & Terms of Service:** QR-code authentication implements client interoperability with the open-source MIT-licensed `tuya-device-sharing-sdk` protocol, and supports optional `TUYA_SHARING_CLIENT_ID` / `TUYA_SHARING_SCHEMA` overrides as well as standard Tuya Developer Cloud OpenAPI credentials. You are responsible for ensuring your use complies with Tuya's Terms of Service and applicable API policies.
- **No Warranty:** This software is provided **"AS IS"**, without warranty of any kind, express or implied. See [LICENSE](LICENSE) for full terms.
