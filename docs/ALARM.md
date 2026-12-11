# Alarm mode and remote-access watch

Two plugins that belong together:

- **`alarm`** (`/alarm`): when something serious happens, every alert becomes
  loud and the defenses are one confirmed tap away.
- **`remote_watch`** (`/remote`): who reaches the house from outside over
  Tailscale, and is MikroTik's Back to Home VPN still off?

## Remote access watch (`/remote`)

Remote access is meant to go through Tailscale only. Every minute NetSentry
reads `tailscale status --json` on its own machine (a fixed command, no shell,
5 s timeout) and tells you:

- 🚨 **a new device in your tailnet** — any device it has not seen before. The
  very first run only learns the list.
- 🔌 **a device connected** — Tailscale marks it active, or its traffic grows
  after a quiet spell: one message per session, with its name, OS and
  Tailscale address. When it has been quiet for 5 minutes, a short note says
  when the session started and ended, how long it lasted and how much moved.

Tailscale marks a connection active in either direction, so a connection your
NetSentry machine opened itself is reported the same way.

Every 10 minutes it reads the router's `/ip cloud` settings. If
`back-to-home-vpn` is anything other than `disabled` or
`revoked-and-disabled`, you get an urgent alert (and a note when it is off
again).

`/remote` shows who is connected now, every device with when it was last seen,
and the Back to Home state, with `🔄 Refresh` to read both again.

If the `tailscale` command is missing, not permitted for the service account
or Tailscale is not running, nothing is guessed: `/health` says which.

```yaml
  - name: remote_watch
    enabled: true
    config:
      bth_check_minutes: 10
      idle_after_min: 5
      min_bytes: 4096           # traffic growth per minute that counts as activity
      session_end_note: true
```

## Alarm mode (`/alarm`)

Two states: **off** and **armed**.

### While armed

- Every alert — urgent, needs-you and FYI — arrives **with sound**, whatever
  the notification mode in `/settings` says. Reports and recoveries keep
  following the mode.
- Every security event is sent at once as its own `🚨 Alarm` message — also
  findings the threat report would otherwise only collect for the next report —
  with the defense buttons under it. The same event is not repeated within 10
  minutes.

### What arms it

It arms by itself on a serious event:

| Event | From |
|---|---|
| A router login by an account that is not NetSentry's own | alarm (reads the router log every 2 min) |
| Back to Home VPN not off | remote_watch |
| A new device in the tailnet | remote_watch |
| A router configuration change outside the guest-WiFi rotation's grace window (NS-CFG-001) | threat_detector |
| An attack-severity finding (known-malicious domain, DNS tunnel, ARP spoofing, WiFi deauth attack, …) | threat_detector, wifi_monitor |
| Failed router logins | health_monitor |
| An urgent AnyDesk alert (an unknown device on a PC) | anydesk |

…or by `🔔 Arm now` in `/alarm`. NetSentry's own router accounts are the one
it logs in with plus `service_users`.

It disarms by itself after `auto_disarm_hours` (24 h) without a new serious
event. An hour before, a message offers `🔔 Keep armed 24h more` and
`🔕 Disarm now`; when it disarms you are told, and reminded of any defense
still in place.

### Defenses

None of them runs by itself. Each one first says what it will do and waits for
`Yes` or `✖ Cancel`.

| Button | What it does | Undo |
|---|---|---|
| ✂️ Cut a device | Pick one of the WiFi devices connected now; it is blocked at the router's WiFi access list and disconnected. Wired devices can't be cut from here. | `↩️ Undo cut <name>` |
| 🛡 Close access from outside | Tailscale *shields up* on NetSentry's machine: no device in the tailnet can open a connection to it — your own ssh, the dashboard and anything else you reach over Tailscale stop working too. Also revokes and disables Back to Home on the router, if it is not off already. Telegram keeps working. | `🌐 Reopen access from outside` (shields down; Back to Home stays off) |
| 🔐 Lock the router | Switches off the router's `winbox`, `www-ssl`, `api-ssl`, `www`, `api`, `ftp` and `telnet` services. `ssh` stays on: NetSentry needs it. Which of them were on is recorded *before* anything changes. | `🔓 Unlock the router` puts back exactly the recorded state |

Shields-up needs root. NetSentry itself runs unprivileged, so it hands one
word — `ts-shields-up` or `ts-shields-down` — to the root maintenance helper
(`deploy/netsentry-maintenance-helper.sh`), which runs
`tailscale set --shields-up=true|false` and nothing else. Without the helper
the button says so and nothing changes.

Router changes made by the alarm are announced to the threat detector first,
so they do not count as an unexpected configuration change.

### Morning briefing

While armed, or if it armed itself in the last 24 hours, the morning briefing
has one line about it.

### Config

```yaml
  - name: alarm
    enabled: true
    config:
      auto_disarm_hours: 24
      warn_before_min: 60       # 0 = no warning before the auto-disarm
      service_users: []         # NetSentry's other router accounts
      login_check_cron: "*/2 * * * *"
      relay_repeat_min: 10
```

State is kept in `~/.local/share/netsentry/alarm/state.json` (mode 0600,
written atomically): armed or not, since when, the last events, what was done,
and the recorded router services while the router is locked.
