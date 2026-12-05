# HIDway operations: connected PCs and updates from Telegram

For a host that runs NetSentry next to HIDway's
relay `hidwayd` (the daemon that turns packets from Windows PCs into USB
keyboard/mouse input on a target PC). The `hidway_ops` plugin shows which PCs
are connected and lets the owner approve HIDway updates from the phone, with
buttons only.

It uses the HIDway+ file contract and nothing else: it **reads** two status
files and **writes** one-line files into an inbox. NetSentry never uses sudo
for HIDway, never edits `/etc/hidway` or `/opt/hidway` and never restarts
`hidwayd`. HIDway decides and does everything itself.

## Set-up

1. HIDway+ creates the group `hidway-ops`, the status files (mode 0640, group
   `hidway-ops`) and the inbox (mode 2770, `root:hidway-ops`).
2. The admin adds NetSentry's service user to that group:

   ```sh
   sudo usermod -aG hidway-ops <service-user>
   ```

3. `deploy/netsentry.service` runs with `ProtectSystem=strict`, which makes
   everything outside `ReadWritePaths` read-only for the service. Add the inbox
   (the leading `-` keeps the unit starting on a host without HIDway):

   ```ini
   ReadWritePaths=-/var/lib/hidway/inbox
   ```

4. Enable the plugin in `config.yaml`, then `sudo systemctl daemon-reload` and
   restart NetSentry (group membership is read only when the service starts).
5. `/health` shows **HIDway files readable** and **HIDway inbox writable**.
   Either one failing says which of the steps above is missing.

```yaml
  - name: hidway_ops
    enabled: true
    config:
      devices_path: /run/hidway/devices.json
      update_path: /opt/hidway/update.json
      inbox_dir: /var/lib/hidway/inbox
      poll_seconds: 3            # 2–30
      who: telegram:owner        # never a Telegram username or chat id
      alert_unknown_keys: true
      alert_relay_down: true
      down_grace_s: 60
```

## The file contract (summary)

| Path | NetSentry | What it is |
|------|-----------|------------|
| `/run/hidway/devices.json` | reads | Relay version and key fingerprint, target PC (`on` / `asleep` / `unknown`, Pico serial `open` / `closed` / `none`), who is in control, each paired PC (online, ARMED, address, last seen, HIDway version), up to 8 unknown keys that tried to connect. Rewritten atomically at most once a second; **missing = the relay is not running**. |
| `/opt/hidway/update.json` | reads | Running and available release, the last check, the open update request (`asking` → the ARMED PC is asked until a deadline, `deferred` → waits until that PC disarms, `updating`) and the last outcome (`updated`, `failed` = rolled back, `up-to-date`). |
| `/var/lib/hidway/inbox/` | writes | One file per request, one line each. |

Both files carry `"schema": 1`. A file with any other schema (or none) is
refused whole: the screen shows "HIDway device info: unsupported format" /
"HIDway update info: unsupported format", with no buttons and no alerts based
on it. Keys NetSentry does not know inside a schema 1 file are ignored. A
missing `update.json` just means "no update info" (no request button); a file
NetSentry may not read shows "No access: the owner must run sudo usermod -aG
hidway-ops *service user* and restart NetSentry".

Inbox lines (`<id>` is the 8 lowercase hex digits of the open request):

```
request telegram:owner
answer <id> now telegram:owner
answer <id> later telegram:owner
```

Each file is created as `.tmp-<random>` in the inbox (exclusive create, never
through a link, mode 0660), synced, and renamed to `netsentry-<random>`, so the
relay never reads half a line. The first valid answer wins. A request with no
PC ARMED installs at once (the relay restarts for about 10 s); with a PC ARMED,
that PC is asked on its screen for 2 minutes. The outcome shows up in
`update.json`.

## `/hidway`

One screen, `🔄 Refresh` redraws it:

- the relay's version and key fingerprint, or **relay down**;
- the target PC (on / asleep) and whether its Pico is connected;
- who is in control: a PC, the local socket, or nobody;
- every paired PC: 🟢 online / ⚪ offline, 🎮 ARMED, address, last seen
  ("3 min ago"), HIDway version ("older than v0.10.5" when a PC that was seen does not say,
  "version unknown" when the relay has not seen it since it started);
- unknown keys: fingerprint, address, attempts, last seen. Show only: pairing
  is not possible from Telegram;
- updates: running, available, the last check, the open request (with the time
  left while it asks), the last outcome.

Buttons:

| Button | What happens |
|--------|--------------|
| ⬆️ Update to *release* / ⬆️ Install HIDway service files | Only when no request is open and either a newer release is available or `system_files_pending` is true (then the screen says "The Pi has newer HIDway service files waiting; Update installs them (the relay restarts, ~10 s)."); the second label is used when there is no newer release. A second screen explains: if a PC is ARMED it is asked first, for 2 minutes; otherwise the relay restarts now, for about 10 s. `⬆️ Yes, update` writes `request telegram:owner`. |
| ✅ Update now / ⏸ Later | While a request is `asking` or `deferred`. Before writing, NetSentry reads `update.json` again: if that request is no longer open, nothing is written and the message says so. |
| 🔄 Refresh / 🏠 Menu | Redraw, back to the menu. |

## Messages it sends

A watcher reads both files every `poll_seconds` and parses them only when
their modification time or size changed. A file that is briefly unreadable
keeps the last good copy (logged at most once a minute).

- **Update prompt**: when a request starts asking the ARMED PC: "HIDway
  *release* update, *PC* is being asked. Time left: 1m 45s" with ✅ Update
  now / ⏸ Later. One per request, also across NetSentry restarts. When the
  request moves to `updating`, the answered prompt changes to "updating".
- **Outcome**: one message when the last request changes: "✅ HIDway updated
  to *X*", "⚠️ HIDway update failed: rolled back, running *Y*", or "HIDway is
  already up to date". The outcome already there the first time the plugin
  starts is remembered, not announced.
- **Unknown key** (`alert_unknown_keys`): "🔑 Unknown HIDway key tried to
  connect: *fingerprint* from *address* (*n* attempts). Pairing is not
  possible from here." Once per fingerprint (the last 100 are remembered).
- **Relay stopped / back** (`alert_relay_down`): after `devices.json` has been
  gone for `down_grace_s` (an update restart takes about 10 s and stays
  quiet), and once when it returns. Only after the relay was seen running at
  least once, so a host without HIDway is never reported.

State (what was announced, prompted and seen) is kept in
`~/.local/share/netsentry/hidway_ops/state.json`.

## Security notes

- **Only the owner can press the buttons.** The bot checks every button press
  against `allowed_chats` (the chat and the person pressing) before the plugin
  sees it.
- **Everything in the files is treated as untrusted.** Each field is coerced to
  its type (a list where an object belongs is ignored, numbers fall back to
  "unknown"), control and bidi characters are removed, strings are capped at
  64 characters, and every value is HTML-escaped before Telegram shows it.
- **Nothing from the files becomes a path or a command.** The only file value
  that is ever written is the request id, and only after it matched
  `^[0-9a-f]{8}$` (the last request's id is checked the same way); the release name is shown, never written. `who` comes from
  `config.yaml`, must start with `telegram:` and match
  `^[A-Za-z0-9._:@-]{1,48}$`, otherwise answering is switched off.
- The inbox is refused when it is a symbolic link or not a directory.
- PC addresses, key fingerprints and names go only to the owner's chat.
- Telegram button data stays under 64 bytes: `hidway_ops:a:<id>:n` is the
  longest.
