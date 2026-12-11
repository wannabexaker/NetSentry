# Privacy map

`/privacy` answers "which devices in the house call home, to whom, when and
how much". It is built from Pi-hole's own query log, so it needs nothing new on
the devices or the router — but Pi-hole has to see each device's own address
(see [Requirement](#requirement-pi-hole-sees-each-device)).

## What it shows

Everything is buttons; nothing has to be typed.

- **Home** — the period (`Today` / `7 days` / `30 days`, 7 by default), then
  the devices sorted by calls home: name, calls, how much Pi-hole blocked, the
  company called most. One button per device (12 per page, then `➡ More`),
  and `🏢 Companies`, `📋 Our list`, `❓ How this works`.
- **A device** — one block per company: category, calls, % blocked, a 24-hour
  sparkline (one character per hour, `·` for none) with the busiest hours in
  words, first and last seen in the period. Below, the most-called names, each
  with a `🚩/✅` button.
- **Companies** — the same period across the house: calls, how many devices,
  % blocked. A company opens its devices and names.
- **Our list** — what you marked, with a `🗑 Remove` button each.

Categories:

| | Category | Examples |
|---|---|---|
| 📡 | telemetry | Windows diagnostics, NVIDIA, smart-TV logs |
| 📢 | ads | ad networks and ad SDKs |
| 📊 | analytics | Google Analytics, app-measurement SDKs, TV viewing data |
| 💥 | crash reports | Sentry, Crashlytics, Windows Error Reporting |
| 🛂 | fingerprinting / fraud check | captchas, bank and shop anti-fraud |
| ☁️ | device cloud | IoT vendor clouds (Tuya, Xiaomi, SmartThings …) |
| 🔔 | push messages | Apple, Google, Windows, Mozilla push services |
| 🚩 | our list | names you marked as trackers |
| 🚫 | blocked by lists | blocked by Pi-hole, not in the catalog — grouped by domain |

🛂 services are shown so you can see them, but logins and online banking need
them. Keep them allowed in Pi-hole.

## Where the data comes from

Every 15 minutes the job `privacy.collect` opens Pi-hole's database
(`/etc/pihole/pihole-FTL.db`) **read-only** and reads the lookups added since
the last run. Each one is sorted:

1. **Our list** first: a name you marked ✅ fine is never counted; one you
   marked 🚩 is counted under the name you marked.
2. **The catalog** shipped with NetSentry (`src/netsentry/data/trackers.json`,
   about 200 domain suffixes → company + category). A suffix covers itself and
   every name below it; the longest match wins.
3. A lookup in neither that Pi-hole **blocked** counts as "blocked by lists"
   under its registrable domain. A lookup in neither that was allowed is not
   counted.

"Blocked" means Pi-hole did not let the lookup through (it answered `0.0.0.0`
or refused it), so the call went nowhere.

A device is recognised by its MAC address when its IP can be found in the
router's DHCP leases or ARP table, otherwise by its IP. Its name is your own
name for it, else the DHCP comment, else the name the device gave itself, else
the IP. Lookups from the Pi itself (`127.0.0.1`, `::1`) and from
`ignore_clients` are not counted.

## What is kept

Only **daily totals**: per day, device and company — calls, blocked, calls per
hour of the day, first and last seen, and the 15 most-called names. Single
lookups are never stored. Totals older than `keep_days` (30 by default) are
deleted on every run. The file (`privacy.json` in the plugin's state folder)
is readable by NetSentry's user only. Nothing is sent anywhere.

The first run reads the last 24 hours. A run reads at most `max_rows_per_run`
lookups; the rest follows on the next run, nothing is skipped.

## Our list

Tap a name's `🚩/✅` button (on a device or a company). You can mark the name
itself or its whole domain:

- `🚩 Tracker` — counted from now on, under that name.
- `✅ Fine` — not counted from now on, and taken out of what was already
  counted.
- `↩️ Off our list` — back to the catalog's verdict.

Our list wins over the built-in catalog. It is kept in `our_list.json`.

## Requirement: Pi-hole sees each device

Pi-hole can only tell devices apart by the address a lookup comes from. If the
devices sit behind a router that forwards their DNS to Pi-hole, or NATs it,
every lookup arrives from the router and Pi-hole sees one client. `/privacy`
then shows a single "Router (on behalf of devices)" line — still counted, but
not per device.

For a per-device picture the devices must ask Pi-hole directly with their own
addresses:

- hand out Pi-hole's address as the DNS server in the router's DHCP settings
  (instead of the router's own address), and
- make sure the router does not source-NAT (masquerade) traffic from the
  devices to Pi-hole — when Pi-hole sits in another subnet, it needs a route
  back to the devices' subnet and the router must forward without NAT.

List the router's own addresses in `router_addresses` so whatever still comes
from it is labelled.

## Configuration

```yaml
  - name: privacy
    enabled: true
    config:
      keep_days: 30                     # 1–365
      # ftl_db_path: /etc/pihole/pihole-FTL.db
      # ignore_clients: []              # 127.0.0.1 and ::1 are always ignored
      # router_addresses: []            # labelled "Router (on behalf of devices)"
      # max_rows_per_run: 200000
```

NetSentry's user must be able to read the FTL database — the same access
`/who` needs.

`/health` lists **Privacy map: Pi-hole DB readable** and **Privacy map:
collector ran in the last hour**. With `morning_briefing` loaded, the briefing
has one line about yesterday's calls home.

## AnyDesk ids

This is about the [`anydesk`](WORKSTATION.md#anydesk-anydesk) plugin, not the
privacy map. The id of a device that connects can belong to someone else, so:

- Ids, the names visitors give themselves and session times are kept in
  `anydesk/state.json` (readable by NetSentry's user only) for 90 days. A device you
  named stays until you tap **Forget**.
- They are shown in your chat and nowhere else: not in the log, the dashboard,
  `/health`, read access, connected apps or what the AI gets. Telegram keeps your
  chat, as with every message.
- A PC that [reports](WORKSTATION.md#anydesk-on-another-pc) sends its last 20 sessions
  with ids and names over Tailscale. The read service keeps only the last report of each
  PC, in `/var/lib/netsentry-read/inbox`, readable by itself and NetSentry, and removes
  it with the PC. The PC's sessions stay in `anydesk/state.json` until they are 90 days
  old, also after you removed it.
- Network addresses of visitors are not collected.
- NetSentry's own backup (`/snapshot`) contains its state files, this one too. A
  backup can therefore hold ids for longer than 90 days.
- The [encrypted copy](PLUGINS.md#the-encrypted-copy-on-the-pc) on the PC contains them as
  well, and the other programs' backups (Home Assistant). The PC keeps copies for up to
  about a year. Only your private key opens them, and they go over your own network, not
  through Telegram or a cloud.
- AnyDesk's password hashes, keys and login tokens never leave the PC. The PC
  sends one fingerprint, made with a key that stays there, to notice a change.

## VirusTotal lookups

This is about the [`virustotal`](VIRUSTOTAL.md) plugin, not the privacy map.

- **What leaves the Pi:** only when you tap `🧪`, one HTTPS request to
  `www.virustotal.com` with your API key and one outside IP address or domain
  (the main domain unless you tap `🔍 Check full name`). VirusTotal also sees your
  home's public address.
- **What VirusTotal keeps:** per its API documentation, a queried indicator is
  added to its dataset, which its community can access. Treat every checked
  name as shared with VirusTotal.
- **What is never sent:** private, Tailscale, local, reverse-lookup and `.onion`
  names and addresses, the router, your watched web sites, the dashboard's
  public address and anything in `never_check`. Nothing is uploaded or
  submitted for scanning.
- **What is kept at home:** the answers (`vt_cache.json`, 24 h) and button
  references (`vt_refs.json`, 7 days), readable by NetSentry's user only and left
  out of NetSentry's own backups. The log names the kind of lookup, never the
  name or address.
