# NetSentry documentation

These documents cover installation, internals, plugin configuration, and
day-two operation of the Raspberry Pi service. Start with Installation for a
new host and Operations for an existing deployment.

## Operator guides

- [Installation](INSTALL.md) — host, vault, config, systemd, upgrade, and running as a dedicated user.
- [Operations](OPERATIONS.md) — service control, logs, secrets, plugin toggles,
  and backups.
- [Restore](RESTORE.md) — the machine is gone: from the encrypted copy to a running
  NetSentry.
- [Guest WiFi rotation](GUEST_WIFI.md) — RouterOS profile/inline behavior,
  exact commands, verification, and recovery.
- [Troubleshooting](TROUBLESHOOTING.md) — bot, DNS, router, dashboard, health,
  and AI-server failure paths.
- [Gaming PC](WORKSTATION.md) — `/pc`, `/aicontrol` and `/anydesk`: watch, wake and
  manage a PC from Telegram through a restricted key, and see who uses AnyDesk on it
  and on your other PCs.
- [HIDway from the phone](HIDWAY_OPS.md) — `/hidway`: HIDway's connected PCs,
  unknown keys, and approving HIDway updates.
- [Locator](LOCATOR.md) — `/where`: rough position of every WiFi device, and
  the optional ESP32 sensors for a floor map.
- [DNS privacy](DNS_PRIVACY.md) — `/dns`: hide DNS lookups from the ISP with a
  local DNS-over-TLS resolver behind Pi-hole, a watchdog, the escape hatch,
  and which devices bypass Pi-hole.
- [Privacy map](PRIVACY.md) — `/privacy`: which devices call home, to which
  companies, when, and how much Pi-hole blocked; our own tracker list.
- [Internet per device](DEVICE_MODES.md) — `/internet`: Home only, Filtered,
  Quarantine or timed Online per device; the router rules, and how to undo them.
- [Energy](ENERGY.md) — `/energy`, `/home` and the dashboard's Smart home page:
  what the smart plug's device uses and costs, device measurements, alerts.
- [Security](SECURITY.md) — operator threat model and deployment controls.
- [Threat model](THREAT_MODEL.md) — adversarial view: threats mapped to controls.

## Reference

- [How it works](HOW_IT_WORKS.md) — deep technical reference: what every
  function does and how, including the detection internals.
  ([Ελληνικά](HOW_IT_WORKS.el.md))
- [Architecture](ARCHITECTURE.md) — components, concurrency, data flow, and
  state.
- [Plugins](PLUGINS.md) — commands, config defaults, schedules, and state.
- [Read access](READ_ACCESS.md) — the read-only JSON contract another program
  may query over a pinned SSH key.
- [Connected apps](CONNECTED_APPS.md) — `/integrations` → Add: programs on your other
  machines that show NetSentry's cards, or report AnyDesk; set-up, the HTTP contract
  for app authors, limits.
- [Telegram UI conventions](UI.md) — how every message and button should look.
- [Changelog](../CHANGELOG.md) — release history.
