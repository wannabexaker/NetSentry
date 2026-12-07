# Internet per device

`/internet` decides, device by device, how much of the internet a device gets.
It is meant for IoT devices that talk to a vendor cloud you do not trust: they
keep working inside the house, and reach the internet only when you say so.

Everything is buttons. `/internet` is also under 🛡 Security in `/menu`, and
`/lan` has a `🚦 Internet` button.

## The modes

| Mode | What the device can reach | On the router |
|---|---|---|
| 🌐 Online (default) | everything | no NetSentry rule at all |
| 🏠 Home only | the addresses in `home_addresses` (Pi-hole, a home server) and the router | new connections to anything not on `ns-home` are dropped |
| 🎯 Filtered | the same, plus the device's allow-list | new connections to its `ns-allow-<id>` list are accepted, the rest as Home only |
| 🚫 Quarantine | the router only | every new connection is dropped |
| 🌐 Online 1h / 1 day | everything, for that long — then its mode again | its address goes on `ns-free` with a timeout |

"The router" means the router's own services (DNS, DHCP, NTP if it serves
it): those go to the router itself, not through it, so no mode blocks them.
Devices on the same bridge talk to each other directly and are not affected
either.

A device in Home only cannot set its clock from the internet: point it at the
router or the home server for NTP, or allow its time server in Filtered.

Every mode change also cuts the connections the device has open right now. The
rules only look at new connections, so without that an MQTT/TLS session to a
vendor cloud that is already up would simply carry on.

## Using it

- `/internet` lists the devices on `networks` (DHCP leases, then ARP), plus any
  device that has a mode, with its mode icon. Names: your `/lan` name, else the
  device's own host name, else its MAC.
- With 7 devices or more the list is folded into groups (cameras, plugs, hubs
  & alarm, lights, heating & cooling, other). Tap a group to open it, again to
  close it; inside, each name has its address. The group follows from the
  name, so renaming a device in `/lan` can move it. The dashboard's Smart home
  page folds the same way.
- Tap a device: what it can reach now, since when and who changed it, and one
  button per mode (the current one is marked ▸).
- `✏️ Allow-list`: the entries with a ❌ each, and up to 8 suggestions with ➕ —
  what the device used in the last 24 hours: names Pi-hole saw it look up
  (`privacy`), resolvers it asked around Pi-hole (`dns_privacy`), and
  addresses the mode rules refused. `⌨️ Type one` takes a host name
  (`example.com`), an IPv4 address or an IPv4 network (`/8` or narrower) as
  your next message. At most 32 entries.
- `🆕 Quarantine new devices` (off by default) on the list: a device seen for
  the first time on `networks` that has no name goes straight to Quarantine,
  and you get a message with `🏷 Name it & allow (home only)` (Home only, then
  your next message is its name) and `🚫 Keep in quarantine`. A device that
  has a name or a mode is never quarantined. Switching it on does not touch
  the devices that are already there.

Host names on an allow-list are resolved by the router's own DNS and kept up to
date by it. A cloud behind a CDN can answer the router and the device with
different addresses; if a device in Filtered still gets refused, its refused
addresses show up as suggestions — allow those, or the network they are in.

### Messages

Every 5 minutes NetSentry reads the router log for refused connections. You get
one message per device and destination per `alert_cooldown_h` (24 h):
"Kitchen AC tried to reach 203.0.113.7:8883 — blocked (Home only)", with
`✅ Allow 203.0.113.7` (adds it to the allow-list and switches the device to
Filtered) and `🔕 Ignore` (no more messages about that device and destination).
The messages are silent in the default notification mode.

When a timed online ends you get "online time is over, Home only again"; its
open connections are cut at that moment.

## On the router

All rules live in `/ip firewall filter`, chain `forward`, as one block at the
top, above the router's own rules:

```
;;; netsentry-mode free
chain=forward connection-state=new src-address-list=ns-free action=accept
;;; netsentry-mode aabbcc000001 home            (one device, Home only)
chain=forward connection-state=new src-mac-address=AA:BB:CC:00:00:01 dst-address-list=!ns-home action=log limit=6/1m,3:packet log-prefix="NS-MODE-aabbcc000001"
chain=forward connection-state=new src-mac-address=AA:BB:CC:00:00:01 dst-address-list=!ns-home action=drop
;;; netsentry-mode aabbcc000002 filtered        (another, Filtered)
chain=forward connection-state=new src-mac-address=AA:BB:CC:00:00:02 dst-address-list=ns-allow-aabbcc000002 action=accept
chain=forward connection-state=new src-mac-address=AA:BB:CC:00:00:02 dst-address-list=!ns-home action=log limit=6/1m,3:packet log-prefix="NS-MODE-aabbcc000002"
chain=forward connection-state=new src-mac-address=AA:BB:CC:00:00:02 dst-address-list=!ns-home action=drop
;;; netsentry-mode anchor
chain=forward action=passthrough disabled=yes
```

A Quarantine device has the same two rules without `dst-address-list` and with
`log-prefix="NS-QUAR-<id>"`. `<id>` is the MAC in lower case without colons.

- **Why this order.** The first rule that matches decides. `free` comes first so
  a timed online wins over the device's mode. The device rules come next, so
  they decide before any of the router's general "accept from the LAN" rules.
  The anchor is a disabled marker: each device rule is added with
  `place-before=` the anchor, so new rules join the block instead of landing
  anywhere. The anchor and `free` are created together, above the first static
  rule (RouterOS's own dynamic rules cannot be placed against).
- **Only new connections** are matched, so the per-packet cost is negligible and
  replies are never touched.
- **The log rule** is rate-limited (6 lines a minute per device), so a device
  that retries all the time cannot flush the router's log, which other parts
  of NetSentry read too.
- **Address lists** (`/ip firewall address-list`): `ns-home` (comment
  `netsentry-mode home`, from `home_addresses`), `ns-allow-<id>` (comment
  `netsentry-mode <id> allow`), `ns-free` (comment `netsentry-mode <id> free`,
  with `timeout=`, so the router removes it by itself even if NetSentry is
  down).
- **Open connections** are cut with
  `/ip firewall connection remove [find src-address~"^<ip>(:|$)"]`.

With no device in a mode there are no NetSentry rules and no lists at all:
putting the last device back to Online removes everything, anchor included.

NetSentry never changes a rule or list entry whose comment does not start with
`netsentry-mode`. Every write is read back (`:put [:len [find comment=…]]`);
a write that does not verify is reported as failed and the state is not
changed.

### Keeping the router right

The state file (`~/.local/share/netsentry/device_modes/state.json`) is the
source of truth. At start and every 10 minutes (`device_modes.reconcile`)
NetSentry reads its rules and lists from the router in one go and:

- writes back the rules or allow-list of a device that has gone missing or
  changed,
- removes rules and lists of devices that no longer have a mode,
- removes an `ns-free` entry whose time is up,
- rebuilds the whole block (its own rules only) when it is out of order — for
  example when the anchor was deleted or someone put a rule above it,
- removes everything when no device has a mode.

Each change opens the drift-check grace window of `threat_detector`, so the
firewall changes NetSentry makes do not raise a config-drift alarm.

`/health` shows *Internet modes: router reachable* and *Internet modes: rules
on the router match*.

## Undo by hand

On the router (terminal, WinBox or SSH), to remove every rule and list entry
NetSentry wrote for this:

```
/ip firewall filter remove [find comment~"^netsentry-mode"]
/ip firewall address-list remove [find comment~"^netsentry-mode"]
```

Then stop NetSentry from writing them back: disable the plugin
(`enabled: false` under `device_modes` in `config.yaml`) and restart it, or
delete `~/.local/share/netsentry/device_modes/state.json` while it is stopped.

One device only (`<id>` = its MAC, lower case, no colons):

```
/ip firewall filter remove [find comment~"^netsentry-mode <id> "]
```

— and tap `🌐 Online always` for it, or NetSentry puts the rules back within 10
minutes.

## Limits

- IPv4 only. If the router routes IPv6 for these devices, `/ipv6 firewall` has
  no NetSentry rules and the device can still reach IPv6 destinations.
- The rules match the device's MAC, so they work for devices whose traffic the
  router itself forwards (its own WiFi and ports). A device behind another
  router shows up with that router's MAC.
- A device with a randomised (private) MAC that changes it is a new device to
  the router.
- A timed online follows the device's address at the moment you tap: if it gets
  a new address meanwhile, the timed online stops early.

## Config

```yaml
  - name: device_modes
    enabled: true
    config:
      networks: ["10.0.0.0/24"]        # whose devices /internet lists
      home_addresses: ["192.0.2.10"]   # what "Home only" may still reach
      quarantine_new: false            # the switch on /internet wins once tapped
      alert_cooldown_h: 24
```
