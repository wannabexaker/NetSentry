# NetSentry

Telegram bot that manages a MikroTik router, watches the home network and runs on a Raspberry Pi

<img src="assets/branding/netsentry-logo.png" alt="NetSentry logo" width="220">

## Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Installation](#installation)
- [Usage](#usage)
- [Telegram commands](#telegram-commands)
- [Testing](#testing)
- [Deployment](#deployment)
- [Project Structure](#project-structure)
- [Notes](#notes)
- [Security](#security)
- [Future Improvements](#future-improvements)
- [License](#license)

## Overview

NetSentry puts a MikroTik router, Pi-hole and the Raspberry Pi it runs on behind one Telegram chat. Router actions go over key-only SSH; Pi-hole is read from its FTL database. Every capability is a plugin enabled in one YAML file, secrets live in a Fernet-encrypted vault, and the whole thing runs as a single unprivileged systemd service. Every command opens a button screen, so nothing has to be typed or remembered. It replaces the cron jobs and one-off scripts a home network tends to accumulate; it is not a router firmware or a replacement for the router's own firewall.

## Features

### Router and network

- Router status, connected clients by network, WAN and public IP, filtered router log
- Device inventory from ARP, DHCP and WiFi tables, with persistent names reused by every alert
- Disconnect or permanently block a device, with a confirmation before a block
- Guest WiFi password rotation on a schedule changed live from Telegram, QR delivery, and devices that keep their password across rotations; writes the security profile and every interface that overrides it, then reads it back
- Weekly WiFi neighbour scan with a suggested channel; never applied automatically
- Weekly router config backup (`/export`, plus the binary backup when the account has the `policy` right) with retention
- Rough position of each WiFi device: distance from the router, or a floor-map PNG with three or more ESP32 sensors

### Detection and alerts

- Alerts for internet outages, unscheduled router reboots, low disk, failed router logins and new devices
- Findings with stable `NS-XXX-NNN` ids: DNS tunnelling and DGA heuristics, malware-domain feeds, newly seen domains, ARP spoofing and MAC changes, new open ports and default credentials (nmap), router config drift
- 802.11 deauthentication floods and evil-twin access points, from a monitor-mode USB adapter
- "Which device asked for this domain": Pi-hole history, correlation with router join events, or a temporary passive router logging rule; block or unblock the domain in Pi-hole
- Daily findings report, morning briefing and daily traffic report (vnstat)
- Three notification modes (relaxed, normal, everything) decide which unprompted messages arrive with sound, silently or not at all

### Operating the Pi

- `/health` and a watchdog that alerts when a plugin stops working and again when it recovers
- Move, pause or reset any scheduled job from Telegram; changes survive restarts
- Restart the router, the service or the Pi, or power-cycle the ISP router through a Shelly smart plug, each behind a confirmation
- Pi maintenance: apt upgrade of the exact list shown, Docker and old-kernel clean-up, bootloader status, health report after a restart
- Backups of NetSentry's own config, vault and plugin state, weekly and on demand
- Uptime and version checks of self-hosted web apps through their `/healthz` endpoints
- Read-only JSON answers (`status`, `findings`, `alerts`, `health`) for another program, over SSH with a key pinned to one script
- Integrations: every connected program and machine with its state in one screen, and new ones added from there; a check that Home Assistant runs
- Connected apps: programs on your other Tailscale machines show the cards you ticked, through a separate sandboxed service; connected with a code and one tap, removed with another
- AnyDesk: who is connected to the gaming PC or to another PC that reports, with an urgent message for an unknown device

### Extras

- LAN dashboard (Flask) with live per-device traffic and findings, behind a token that rotates on every restart, bound to the Tailscale address by default
- Gaming PC control: status, Wake-on-LAN, sleep, shut down, restart, through a key the PC pins to a fixed action list; AI Mission Control services, models, game mode and page sharing on that PC
- Keyboard and mouse for the PC from the dashboard, through a HIDway USB relay; disarmed by default
- YouTube bookmarks with transcripts as `.txt` files (yt-dlp), GitHub repo bookmarks with a Markdown bundle of README, manifests and file tree

## Architecture

`netsentry start` builds a `Runtime` that loads `config.yaml`, expands `${vault:KEY}` and `${env:KEY}` placeholders, and constructs the router, notifier, AI client, vault and scheduler. The loader imports each enabled plugin from `src/netsentry/plugins/` and hands it a `PluginContext`; plugins register commands, button callbacks, scheduled jobs and event subscriptions, and talk only to the abstract interfaces. Control then passes to the `telegram_bot` long-poll loop, which accepts only whitelisted chats and dispatches to plugins.

### Components

| Component | Role |
|---|---|
| `core.runtime` | Builds the backends, loads plugins, runs the bot loop |
| `core.router` | Abstract `Router`; `MikroTikRouter` over SSH with one shared ControlMaster session and a write lock |
| `core.notifier`, `core.notify` | Abstract `Notifier`; `TelegramNotifier`; message kinds and notification modes |
| `core.ai` | Abstract `AIClient`: `OllamaClient`, `OpenAICompatibleClient` (LM Studio, vLLM, llama.cpp), `DisabledAI` |
| `core.vault` | Fernet key/value store in `~/.config/netsentry/` (key mode 400, ciphertext mode 600) |
| `core.config` | YAML loader, placeholder expansion, fail-fast validation |
| `core.scheduler` | APScheduler wrapper, 5-field cron, owner overrides persisted on disk |
| `core.events` | In-process pub/sub between plugins |
| `core.plugin` | Base class: `on_load`, `on_command`, `on_callback`, `on_event`, `scheduled_tasks`, `health`, `card`, `integrations` |
| `plugins.telegram_bot` | Long-poll loop, chat whitelist, `setMyCommands` from every plugin's `COMMANDS` |
| `plugins.threat_detector` | DNS, ARP, exposure and config-drift detectors, threat feeds, findings store and reports |
| `plugins.wifi_monitor` | Monitor-mode capture; findings handed to `threat_detector` |
| `plugins.lan_dashboard` | Flask HTTP dashboard |
| `plugins.anydesk` | Sessions and alerts for the gaming PC and for PCs that send reports |
| `plugins.locator` | Position estimate and floor-map rendering; sensor firmware in `firmware/locator-sensor/` |
| Single-file plugins | `router_info`, `lan_scanner`, `security_actions`, `guest_wifi_rotator`, `channel_scan`, `config_backup`, `health_monitor`, `traffic_report`, `morning_briefing`, `pihole_stats`, `speedtest`, `who_asked`, `privacy`, `self_check`, `menu`, `settings`, `power`, `maintenance`, `self_backup`, `site_watch`, `access`, `read_access`, `integrations`, `connected_apps`, `home_assistant`, `workstation`, `ai_control`, `remote_keyboard`, `youtube_bookmarks`, `github_explorer` |

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md), [docs/PLUGINS.md](docs/PLUGINS.md).

## Tech Stack

| Technology | Role |
|---|---|
| Python 3.11+ | Runtime |
| Hatchling | Build backend |
| Click 8 | CLI |
| PyYAML 6 | Configuration |
| cryptography (Fernet) | Secrets vault |
| APScheduler 3 | In-process cron |
| Flask 3 | `lan_dashboard` HTTP UI |
| qrcode + Pillow | Guest WiFi QR codes, floor-map PNGs, dashboard state images |
| Telegram Bot API | Command surface and notifications, called with `urllib` |
| OpenSSH client | Router and PC access, ControlMaster session reuse, on-demand tunnels |
| MikroTik RouterOS 7 | Target router (`/interface wifi`) |
| Pi-hole FTL (SQLite) | DNS query history, read directly |
| yt-dlp, git | `youtube_bookmarks`, `github_explorer` |
| vnstat, speedtest-cli, qrencode | Traffic report, speed test, QR fallback |
| nmap | Host discovery and open-port checks (optional) |
| Shelly Gen2+ RPC | ISP router power-cycle (optional) |
| PlatformIO, ESP32 | Locator sensor firmware (optional) |
| Ollama or an OpenAI-compatible server | Optional AI backend in `core.ai`; no shipped plugin calls it yet |
| pytest, hypothesis, ruff | Tests and lint |

## Installation

System packages on Debian or Raspberry Pi OS:

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv \
  sqlite3 qrencode speedtest-cli vnstat yt-dlp git openssh-client
```

NetSentry, config and vault:

```bash
git clone https://github.com/wannabexaker/NetSentry.git ~/NetSentry
cd ~/NetSentry
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
netsentry init
netsentry secret set TELEGRAM_TOKEN '<TELEGRAM_TOKEN>'
netsentry secret set TELEGRAM_CHAT_ID '<CHAT_ID>'
netsentry secret set ALLOWED_CHAT_ID '<CHAT_ID>'
netsentry secret set ROUTER_HOST '<ROUTER_IP>'
netsentry secret set ROUTER_USER '<ROUTER_USER>'
netsentry secret set SSH_KEY '<ABSOLUTE_SSH_KEY_PATH>'
```

Then edit `~/.config/netsentry/config.yaml` (template: `config.example.yaml`) and install the service:

```bash
sudo sed "s/__USER__/$(id -un)/g" deploy/netsentry.service \
  | sudo tee /etc/systemd/system/netsentry.service > /dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now netsentry
```

The unit's `ExecStart` is `/usr/local/bin/netsentry`; point it at `.venv/bin/netsentry` for the venv layout. The router needs a dedicated least-privilege SSH user with key authentication. Router key setup, the root helper for `/restart` and `/maintenance`, and the WiFi monitor adapter are in [docs/INSTALL.md](docs/INSTALL.md).

## Usage

```bash
netsentry start                  # foreground run
netsentry config --show          # resolved config, secrets masked
netsentry secret list            # key names, never values
netsentry secret set <KEY> <value>
netsentry secret rotate-key
sudo journalctl -u netsentry -f
```

In Telegram, `/menu` lists every command as buttons and `/help` shows the typed forms.

## Telegram commands

| Command | Plugin | What it does |
|---|---|---|
| `/menu` | `menu` | Every command as buttons |
| `/help` | `telegram_bot` | Every command and its typed form |
| `/status` | `router_info` | Network at a glance |
| `/clients` | `router_info` | Devices connected now, by network |
| `/wan` | `router_info` | Internet connection and public IP |
| `/services` | `router_info` | Services listening on the Pi |
| `/log [N] [topic]` | `router_info` | Latest router log |
| `/lan` | `lan_scanner` | All devices and their names; name, search, ping |
| `/where` | `locator` | Where each device is ([guide](docs/LOCATOR.md)) |
| `/dashboard` | `lan_dashboard` | Link to the live LAN dashboard |
| `/pi` | `pihole_stats` | Pi-hole blocking today |
| `/speedtest` | `speedtest` | Internet speed test |
| `/scan` | `channel_scan` | WiFi channel scan now |
| `/report` | `threat_detector` | Findings since the last report |
| `/threats` | `threat_detector` | Check for findings now |
| `/domains [word]` | `threat_detector` | Domains the devices looked up |
| `/note <domain> <label>` | `threat_detector` | Label a domain |
| `/allow <domain>` | `threat_detector` | Trust a domain; bare: the trusted list |
| `/deny <domain>` | `threat_detector` | Stop trusting a domain |
| `/threatlog [N]` | `threat_detector` | Finding log |
| `/scans` | `threat_detector` | Switch detectors on or off |
| `/audit` | `threat_detector` | Record all new domains for a while |
| `/intel` | `threat_detector` | Malware-domain feeds |
| `/who [domain]` | `who_asked` | Which device asks for a domain; block or unblock it in Pi-hole |
| `/vt [domain or IP]` | `virustotal` | Check an outside address or domain on VirusTotal, only when you tap ([guide](docs/VIRUSTOTAL.md)) |
| `/alarm` | `alarm` | Alarm mode: armed or off, defenses with a confirm tap ([guide](docs/ALARM.md)) |
| `/remote` | `remote_watch` | Who connects over Tailscale; is Back to Home off? ([guide](docs/ALARM.md)) |
| `/privacy` | `privacy` | Which devices call home, to which companies, when, how much was blocked |
| `/kick` | `security_actions` | Disconnect or block a device |
| `/security` | `security_actions` | Router security summary |
| `/wifi` | `wifi_monitor` | WiFi attack detection |
| `/guest` | `guest_wifi_rotator` | Guest WiFi password and QR |
| `/rotate` | `guest_wifi_rotator` | New guest password now |
| `/rotation [schedule]` | `guest_wifi_rotator` | Rotation schedule: daily, weekly, monthly, yearly, cron, never |
| `/keep` | `guest_wifi_rotator` | Guests that keep their password |
| `/health` | `self_check` | NetSentry health checks, problems first |
| `/sites` | `site_watch` | Web apps up or down, version, response time |
| `/access` | `access` | How to reach and manage this host; steps to add a computer |
| `/integrations` | `integrations` | Connected programs and machines: state, open, add ([connecting an app](docs/CONNECTED_APPS.md)) |
| `/apps` | `connected_apps` | The same screen; without the `integrations` plugin, the connected apps only |
| `/settings` | `settings` | Job schedules and notification mode |
| `/internet` | `device_modes` | Internet per device: home only, filtered, quarantine, online for a while ([guide](docs/DEVICE_MODES.md)) |
| `/energy` | `energy` | Smart-plug energy and cost, measure a device, alerts ([guide](docs/ENERGY.md)) |
| `/home` | `energy` | Home: energy and internet per device in one screen |
| `/restart` | `power` | Restart router, Pi, NetSentry or the ISP router (smart plug) |
| `/maintenance` | `maintenance` | Upgrade and clean up the Pi; needs the root helper ([install](docs/INSTALL.md)) |
| `/pc` | `workstation` | Gaming PC status, wake, sleep, shut down, restart ([guide](docs/WORKSTATION.md)) |
| `/aicontrol` | `ai_control` | AI Mission Control on the PC: services, models, game mode, page sharing ([guide](docs/WORKSTATION.md#ai-mission-control-aicontrol)) |
| `/anydesk` | `anydesk` | AnyDesk on your PCs: is someone connected, alerts, off for a while (gaming PC) ([guide](docs/WORKSTATION.md#anydesk-anydesk)) |
| `/hidway` | `hidway_ops` | HIDway: connected PCs, unknown keys, approve HIDway updates ([guide](docs/HIDWAY_OPS.md)) |
| `/backup` | `config_backup` | Router config backup now |
| `/snapshot` | `self_backup` | NetSentry backup now; encrypted copy on the PC ([restore](docs/RESTORE.md)); optional copy without the vault key to Telegram |
| `/yt` | `youtube_bookmarks` | Saved YouTube videos; paste a link to save one |
| `/gh` | `github_explorer` | Saved GitHub repos; paste a link to save one |

`read_access`, `remote_keyboard`, `health_monitor`, `traffic_report` and `morning_briefing` have no command: they run on a schedule or behind the dashboard. Read-only access contract: [docs/READ_ACCESS.md](docs/READ_ACCESS.md), set-up: [tools/read-agent/](tools/read-agent/README.md).

## Testing

```bash
pip install -e ".[dev]"
ruff check src tests tools
pytest -q
```

Tests run offline against mocked router and Telegram backends. CI (`.github/workflows/ci.yml`) also runs Bandit, pip-audit and gitleaks, and builds a CycloneDX SBOM.

## Deployment

Runs on a Raspberry Pi or Debian host as `netsentry.service` with `ProtectHome=read-only` and writes limited to `~/.config/netsentry`, `~/.local/share/netsentry` and `~/backups`. Updating a host: [DEPLOY.md](DEPLOY.md). Day-to-day operation: [docs/OPERATIONS.md](docs/OPERATIONS.md). Failures: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). Tagged releases build signed distributions through `.github/workflows/release.yml`.

## Project Structure

```text
NetSentry/
├── pyproject.toml
├── config.example.yaml              — every plugin and its defaults
├── deploy/
│   ├── netsentry.service            — systemd unit template
│   ├── netsentry-power.path/.service — root helper units for /restart and /maintenance
│   ├── netsentry-maintenance-helper.sh — fixed-word root helper
│   ├── netsentry-read.service       — unit of the read service (connected_apps)
│   ├── install-read-service.sh      — its user, folders, unit and drop-in
│   └── install.sh                   — bootstrap helper
├── docs/                            — install, operations, plugins, security, threat model
├── firmware/locator-sensor/         — ESP32 sensor firmware for /where (PlatformIO)
├── tools/
│   ├── anydesk-reporter/            — program on another PC that reports who uses AnyDesk there
│   ├── backup-key/                  — windows that make the backup key and open an encrypted copy
│   ├── common/                      — the look of the Windows windows
│   ├── pc-agent/                    — script the PC runs for /pc, /aicontrol, /anydesk and backup copies (fixed action list)
│   ├── read-agent/                  — script a read-only key runs (read_access)
│   └── read-service/                — process that answers connected apps and takes reports (connected_apps)
├── assets/                          — logo and diagrams
├── tests/                           — offline pytest suite
└── src/netsentry/
    ├── cli.py                       — netsentry entry point
    ├── core/                        — runtime, router, notifier, ai, vault, config, scheduler, events
    ├── plugins/                     — one module or package per plugin
    └── assets/                      — images shipped in the wheel
```

## Notes

- RouterOS 7.22.1 returns empty or broken output for `as-value` on several commands, so the MikroTik adapter parses pretty-print output.
- Guest WiFi interfaces with an inline `security.passphrase` override their security profile; rotation writes both and verifies by reading back. See [docs/GUEST_WIFI.md](docs/GUEST_WIFI.md).
- The vault key and ciphertext stay on the same host. Copy `secrets.enc` off-host without the key; `/snapshot` sends its Telegram copy without the key. The copy on the PC has both and is encrypted with `age` for a key that only the owner has.
- `youtube_bookmarks` never downloads video, and `github_explorer` makes a shallow clone with symlinks disabled and treats it as untrusted.
- The Pi reboots and runs apt only through a root-owned systemd path unit that acts on one word from a fixed list; the service itself stays unprivileged.
- Sensors for `/where` are 2.4 GHz only; devices on 5 GHz get a distance from the router, never coordinates.

## Security

Telegram commands are accepted only from whitelisted chat ids; an empty whitelist denies everything. The router account is least-privilege and source-locked to the Pi, credentials live in the vault, and device names and MACs are validated before they reach a router command. The dashboard token is not a substitute for a firewall: expose its port only on the Tailscale interface. Connected apps can only read, AnyDesk reporters can only report, and both reach a separate process that listens on the Tailscale address alone. Reporting: [SECURITY.md](SECURITY.md). Operator controls: [docs/SECURITY.md](docs/SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Future Improvements

- A plugin that uses the configured AI backend, which `core.ai` supports but nothing calls
- Formal schema validation for each plugin's config block
- OpenWrt and pfSense router adapters
- Discord, e-mail and Pushover notifiers
- PyPI release

## License

MIT. See [LICENSE](LICENSE).
