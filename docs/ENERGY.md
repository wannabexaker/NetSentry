# Energy (`/energy`, `/home`, dashboard "Smart home")

NetSentry reads a Shelly Gen2/Gen3/Plus smart plug with a meter (tested shape:
Plug S G3) and tells you what the device on it uses, what it costs, and when
something looks wrong. Everything stays on the NetSentry host: no cloud, no new
firewall opening, no external assets on the dashboard page.

## Set-up

1. The plug is the one configured for `power` (`power.isp_plug`: `host`, and
   `via_router_port` when NetSentry cannot reach it directly). Energy reaches it
   exactly the same way — directly, or through the one router forward that
   `power` sets up (from the NetSentry host only, that port only, to the plug
   only). If the plug has a password, it is the vault key `SHELLY_PASSWORD`
   (set it from `/restart → 🌐 → 🔑`).
2. Enable the plugin in `config.yaml`:

   ```yaml
   - name: energy
     enabled: true
     config:
       price_per_kwh: 0.18
       currency: "€"
   ```

3. Restart NetSentry. `/health` shows `Energy: plug readings` and
   `Energy: database writable`.

## What it reads, and how often

Every `interval_s` (default 10 s) one request: `Switch.GetStatus` →
`apower` (W), `voltage` (V), `current` (A), `aenergy.total` (Wh, the plug's own
counter), `temperature.tC`, `output`. The only other calls are `Switch.Set
on=false` (Turn off, after you confirm) and `Switch.Set on=true` (switch it on
again). The client is kept; the router is asked for the path again only after
three failed readings in a row, and at most every 10 minutes.

Energy comes from the counter, never from watts × time. The energy of an
interval is the difference of two counter readings, spread over the minutes it
covers. When the counter goes back (the plug restarted) the new value is the
energy since the restart. While NetSentry is down the plug keeps counting; the
first reading afterwards spreads the difference over the gap (up to 7 days).

## Storage

`~/.local/share/netsentry/energy/energy.db` (SQLite, WAL). One connection;
every write goes through one lock, and the sampler thread is the only regular
writer. Pruned once a day.

| Table | Contents | Kept |
|---|---|---|
| `samples` | `ts, watts, volts, amps, temp_c, output, total_wh, wh` (Wh since the previous reading) | 7 days (`raw_days`) |
| `minutes` | `ts` (minute start, epoch), `wh` | 60 days (`minute_days`) |
| `hours` | `ts` (hour start, epoch), `wh` | for good (~9,000 rows a year) |
| `sessions` | `id, name, started, ended, last_ts, threshold_w, min_cycle_s, end_after_s, wh, peak_w, run_s, run_wh, standby_s, standby_wh, open_cycle` (JSON of a cycle in progress) | for good |
| `cycles` | `id, session_id, started, ended, wh, peak_w` | for good |
| `alerts` | `ts, kind, level (crit/warn/ok), title, detail` — what the dashboard lists | 90 days |
| `meta` | `schema` = 1 | — |

Price per kWh and the alert switches changed from Telegram or the dashboard are
kept in `energy/state.json` (mode 0600) and win over the config. Costs are
always computed with the current price, also for past days.

## Measuring a device

`/energy → 📏 Measure a device`: pick a name (recent names and a few common
ones are buttons) or type one; `⏹ Stop` shows the result. Below `standby_w`
(5 W) is standby. A **cycle** is the device working: at or above the threshold,
short dips under it shorter than `cycle_end_after_s` (5 min) do not end it, and
the time above it must add up to at least `min_cycle_s` (2 min). The result:
elapsed time, kWh, cost, average and peak watts, running vs standby time and
kWh (with the standby average), every cycle (start, end, length, kWh, cost),
and a projection per month from the measured time. One measurement at a time;
a measurement survives a restart.

## Alerts

Each can be switched off (`/energy → 🔔 Alerts`, or the dashboard). Each is
sent once per episode; most also say when it is over.

| Alert | When | Over |
|---|---|---|
| Unusually high use | today above `high_use_factor` (2) × the median of the last 30 days, at or after `high_use_hour` (18:00), with at least 7 days of history — once a day; or above `high_power_w` (2,500 W) for `high_power_min` (10) minutes | "Power back to normal" |
| Cycle running too long | while measuring: a cycle longer than `long_cycle_h` (3 h), or 2× that device's usual cycle (median of its past cycles, by name, needs 2) | "cycle ended" |
| Left on at night | above `left_on_w` (20 W) for `left_on_h` (4 h) inside `night` (00:00-07:00), once a night, with `⏻ Turn off…` (asks first; the plug stays off until switched on) | "No longer left on" |
| Plug unreachable | no reading for `unreachable_min` (10) minutes; also `/health` | "answering again" (from the self-check watchdog when it runs) |
| Daily summary (off by default) | one line in the morning briefing: yesterday's kWh and cost | — |

**Turning the plug off cuts the power to whatever is plugged in.** If the plug
feeds the internet router, the internet goes down until the plug is switched on
again (here, in the Shelly app, or with its button).

## Telegram

- `/energy` — now (W, V, A, °C), today / this month (with an end-of-month
  estimate) / last 12 months in kWh and money; buttons for measuring, past
  measurements, alerts and the price (±0.01, ±0.05, type it, back to the
  configured price). One message, edited in place.
- `/home` — Energy, Internet per device (`/internet`, when `device_modes` is
  loaded) and a link to the dashboard page. Alarm/sensors come later with Home
  Assistant; there is no button for them until then.

## Dashboard: "Smart home" (`/smarthome`)

Behind the same session cookie as every other page. Tiles (power, voltage,
current, today, month, 12 months), power chart for 1 h / 24 h / 7 d with a
crosshair, energy per day for 30 days with cost in the tooltip and a median
line, the measurement card, past measurements, alerts of the last 7 days, the
alert switches and the price, a table view, a CSV download of energy per day,
and a light/dark switch. The Internet card lists the `/internet` devices with
the same mode buttons; they call `device_modes`' own `set_mode` /
`online_for` (same checks, same router writes; recorded "by dashboard").

| Method | Path | Body |
|---|---|---|
| GET | `/api/home/energy` | — |
| GET | `/api/home/power?range=1h\|24h\|7d` | — |
| GET | `/api/home/energy.csv` | — |
| GET | `/api/home/internet` | — |
| POST | `/api/home/measure` | `{"action": "start", "name": "…"}` / `{"action": "stop"}` |
| POST | `/api/home/rule` | `{"key": "high_use", "on": true}` |
| POST | `/api/home/price` | `{"price": 0.21}` (0–5) |
| POST | `/api/home/internet` | `{"mac": "…", "mode": "home\|filtered\|quarantine\|online\|1h\|1d"}` |

Every route needs the session cookie (403 without). Writes must be JSON
(`Content-Type: application/json`, else 415): the cookie is `SameSite=Lax`, so
another site cannot send it with a POST, and a JSON body would need a CORS
preflight the dashboard never answers. Energy routes answer 404 when the
plugin is not loaded; the Internet routes when `device_modes` is not.

## Config keys

| Key | Default | Notes |
|---|---|---|
| `interval_s` | `10` | at least 5 |
| `price_per_kwh` / `currency` | `0.18` / `€` | the Telegram/dashboard price wins once set |
| `standby_w` | `5` | below = standby |
| `min_cycle_s` / `cycle_end_after_s` | `120` / `300` | cycle detection |
| `high_use_factor` / `high_use_hour` | `2` / `18` | |
| `high_power_w` / `high_power_min` | `2500` / `10` | |
| `long_cycle_h` | `3` | |
| `night` / `left_on_w` / `left_on_h` | `00:00-07:00` / `20` / `4` | a window may cross midnight |
| `unreachable_min` | `10` | |
| `raw_days` / `minute_days` | `7` / `60` | |
| `alerts` | see above | e.g. `{daily_summary: true}` |
| `db_path` | state folder | |
