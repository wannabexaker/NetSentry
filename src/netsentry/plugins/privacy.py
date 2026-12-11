"""
privacy — who calls home, to whom, when, how much.

Every 15 minutes (`privacy.collect`) the new rows of Pi-hole's query database
are read (read-only) and sorted with a tracker catalog shipped with NetSentry
(``data/trackers.json``: domain suffix → company + category) plus "our list"
(domains the owner marked 🚩 tracker or ✅ fine with buttons). A blocked lookup
nobody knows counts as "blocked by lists" under its registrable domain. Only
daily totals are kept — per day, device, company: calls, blocked, calls per
hour, first/last seen and the 15 most-called domains — never single lookups.

`/privacy` shows, for today / 7 / 30 days: the devices by calls home, each
device's companies (category, calls, % blocked, a 24-hour sparkline), the
companies across the house, our list, and how it works. Nothing leaves the Pi.

Pi-hole has to see each device's own address. Behind a router that forwards
or NATs DNS, Pi-hole sees only the router: that is shown as "Router (on behalf
of devices)" and still counted.

Config keys:
    ftl_db_path        Pi-hole FTL database (default /etc/pihole/pihole-FTL.db)
    keep_days          days of totals kept (default 30, 1–365)
    ignore_clients     client addresses not counted (127.0.0.1 and ::1 always)
    router_addresses   the router's own addresses: its lookups are shown as
                       "Router (on behalf of devices)" ([])
    max_rows_per_run   Pi-hole rows read per run at most (default 200000); the
                       rest is read on the next run
"""

from __future__ import annotations

import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from ..core import telemetry as tm
from ..core import ui
from ..core.dns_bypass import active_hours, as_set
from ..core.jsonstore import read_json, write_json
from ..core.plugin import HealthCheck, Plugin, ScheduledTask

PERIODS = (1, 7, 30)
DEFAULT_PERIOD = 7
FIRST_RUN_LOOKBACK_S = 86400
DEVICES_PER_PAGE = 12
COMPANIES_SHOWN = 12
DOMAINS_SHOWN = 8
NAMES_MAX_AGE_S = 600
SCREEN_LIMIT = 3800                      # under Telegram's 4096, HTML tags included
ROUTER_LABEL = "Router (on behalf of devices)"
CHECK_DB = "Privacy map: Pi-hole DB readable"
CHECK_RUN = "Privacy map: collector ran in the last hour"
ALWAYS_IGNORED = frozenset({"127.0.0.1", "::1"})

HOW_IT_WORKS = (
    "Where it comes from: Pi-hole's own query log on this Pi. Every 15 minutes "
    "NetSentry reads the new lookups and sorts them with a list of known "
    "tracker, ad, analytics, crash-report and device-cloud addresses, plus our "
    "list (what you marked 🚩 or ✅).\n\n"
    "What is kept: only daily totals per device and company — calls, how many "
    "were blocked, calls per hour and the most-called names — for {keep} days. "
    "Single lookups are never stored. Nothing leaves the Pi.\n\n"
    "Blocked = Pi-hole answered 0.0.0.0 (or refused), so the call went "
    "nowhere. A blocked name that is not on any list here shows up as "
    "🚫 blocked by lists, under its domain.\n\n"
    "🛂 Fingerprinting / fraud check services (captchas, bank and shop "
    "anti-fraud) are listed so you can see them, but logins and banking need "
    "them — keep them allowed in Pi-hole.\n\n"
    "Devices behind a router that forwards DNS show up as the router. Pi-hole "
    "has to see each device's own address for a per-device picture.")


class PrivacyPlugin(Plugin):
    COMMANDS = [
        {"command": "privacy", "description": "📞 Which devices call home"},
    ]

    def on_load(self) -> None:
        state = Path(self.ctx.state_dir)
        self._ftl_db = str(self.cfg.get("ftl_db_path") or "/etc/pihole/pihole-FTL.db")
        self._keep_days = min(365, max(1, int(self.cfg.get("keep_days", 30))))
        self._ignored = ALWAYS_IGNORED | as_set(self.cfg.get("ignore_clients"))
        self._router_ips = as_set(self.cfg.get("router_addresses"))
        self._max_rows = max(1000, int(self.cfg.get("max_rows_per_run", 200_000)))
        self._file = state / "privacy.json"
        self._list_file = state / "our_list.json"
        self._lock = threading.RLock()
        self._catalog = tm.load_catalog()
        self._now: Callable[[], float] = time.time
        self._loaded_at = self._now()
        self._db_error = ""                 # why the last read failed ('' = it worked)
        self._last_attempt = 0.0
        self._names: dict[str, tuple[str, str]] = {}      # ip → (MAC, name)
        self._names_at = -NAMES_MAX_AGE_S
        # Telegram caps callback data at 64 bytes: a longer argument travels as a
        # short reference (kept in memory — a stale button just reopens /privacy).
        self._refs: dict[str, str] = {}
        self._back: dict[Any, str] = {}     # chat → callback data of the last list view

    def scheduled_tasks(self) -> list[ScheduledTask]:
        return [ScheduledTask(cron="*/15 * * * *", func=self.collect, name="collect")]

    # ─── collecting ──────────────────────────────────────────────

    def collect(self) -> None:
        """Read Pi-hole's new rows and add them to the daily totals."""
        now = self._now()
        self._last_attempt = now
        with self._lock:
            st = self._load()
            cursor = st.get("cursor") if isinstance(st.get("cursor"), dict) else {}
            after = cursor.get("id")
            since = float(cursor.get("ts") or now - FIRST_RUN_LOOKBACK_S)
            try:
                batch = tm.read_queries(self._ftl_db,
                                        int(after) if after is not None else None,
                                        since, self._max_rows)
            except sqlite3.Error as e:
                self._db_error = str(e) or type(e).__name__
                self.log.warning("privacy: Pi-hole database not readable: %s", self._db_error)
                return
            self._db_error = ""
            days = st.setdefault("days", {})
            devices = st.setdefault("devices", {})
            classifier = tm.Classifier(self._catalog, self._our_list())
            counted = self._count(batch.rows, classifier, days, devices, now)
            tm.cap_domains(days)
            tm.prune(days, self._keep_days, datetime.fromtimestamp(now).date())
            oldest = now - self._keep_days * 86400
            for key in [k for k, d in devices.items() if float(d.get("seen") or 0) < oldest]:
                devices.pop(key)
            if batch.rows:
                last_id, last_ts = batch.rows[-1][0], batch.rows[-1][1]
                st["cursor"] = {"id": last_id, "ts": last_ts}
            elif "cursor" not in st:
                st["cursor"] = {"id": None, "ts": now}
            st["last_run"] = now
            self._save(st)
        if batch.capped:
            self.log.info("privacy: read %d rows (the cap); the rest follows next run",
                          len(batch.rows))
        self.log.debug("privacy: %d rows read, %d counted", len(batch.rows), counted)

    def _count(self, rows: list, classifier: tm.Classifier, days: dict, devices: dict,
               now: float) -> int:
        names = self._name_map(now) if rows else {}
        counted = 0
        for _id, ts, status, domain, client in rows:
            if not client or client in self._ignored:
                continue
            blocked = status in tm.BLOCKED_STATUS
            match = classifier.classify(domain, blocked)
            if match is None:
                continue
            key, name = self._device_of(client, names)
            tm.add(days, key, match, tm.normalize(domain), blocked, ts)
            dev = devices.setdefault(key, {})
            dev.update({"ip": client, "name": name, "seen": max(ts, float(dev.get("seen") or 0))})
            if key != client:
                dev["mac"] = key
            counted += 1
        return counted

    def _device_of(self, ip: str, names: dict[str, tuple[str, str]]) -> tuple[str, str]:
        if ip in self._router_ips:
            return ip, ROUTER_LABEL
        mac, name = names.get(ip, ("", ""))
        return (mac or ip), (name or ip)

    def _name_map(self, now: float) -> dict[str, tuple[str, str]]:
        """``{ip: (MAC, best name)}`` — DHCP leases, then ARP, then other names;
        re-read at most every 10 minutes."""
        if now - self._names_at < NAMES_MAX_AGE_S:
            return self._names
        out: dict[str, tuple[str, str]] = {}
        try:
            for lease in self.router.dhcp_leases() or []:
                if lease.ip:
                    out[lease.ip] = (lease.mac.upper(),
                                     getattr(lease, "comment", "") or lease.hostname or "")
        except Exception:
            self.log.exception("privacy: reading the DHCP leases failed")
        try:
            for entry in self.router.arp_table() or []:
                if entry.ip and entry.mac and entry.ip not in out:
                    out[entry.ip] = (entry.mac.upper(), "")
        except Exception:
            self.log.debug("privacy: ARP table not readable", exc_info=True)
        for ip, name in self._other_names().items():
            mac, have = out.get(ip, ("", ""))
            if not have:
                out[ip] = (mac, name)
        named: dict[str, tuple[str, str]] = {}
        for ip, (mac, name) in out.items():
            named[ip] = (mac, self._tag(mac) or name)
        self._names, self._names_at = named, now
        return named

    def _other_names(self) -> dict[str, str]:
        """IP → name from threat_detector (DHCP + Tailscale names), if loaded."""
        det = ui.plugin_named(self.ctx, "threat_detector")
        try:
            return dict(det._device_names()) if det is not None else {}
        except Exception:
            return {}

    def _tag(self, mac: str) -> str:
        if not mac:
            return ""
        namer = next((p for p in ui._plugins(self.ctx) if hasattr(p, "tag_for")), None)
        try:
            return (namer.tag_for(mac) or "") if namer is not None else ""
        except Exception:
            return ""

    # ─── our list ────────────────────────────────────────────────

    def _our_list(self) -> dict[str, dict]:
        data = read_json(self._list_file, {})
        return data if isinstance(data, dict) else {}

    def set_mark(self, suffix: str, kind: str | None) -> None:
        """Put ``suffix`` on our list as ``tracker`` / ``fine``, or take it off (None)."""
        suffix = tm.normalize(suffix)
        with self._lock:
            data = self._our_list()
            if kind is None:
                data.pop(suffix, None)
            else:
                data[suffix] = {"kind": kind, "company": suffix, "added": self._now()}
            try:
                write_json(self._list_file, data, mode=0o600)
            except OSError:
                self.log.exception("privacy: could not save our list")

    # ─── commands and buttons ────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/privacy":
            self._render(chat_id, None, "h", DEFAULT_PERIOD, "")

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # privacy:<verb>:<days>:<arg>
        #   h home (arg = page) | d device | c companies | C company | l our list
        #   w how it works | m mark screen (arg = domain)
        #   t / f / r  mark tracker / fine / remove (arg = suffix), back to last view
        #   x remove from our list, back to the list
        parts = data.split(":", 3) + ["", "", ""]
        verb, days_s, arg = parts[1], parts[2], parts[3]
        arg = self._refs.get(arg, arg)
        days = int(days_s) if days_s.isdigit() and int(days_s) in PERIODS else DEFAULT_PERIOD
        answer = getattr(self.notifier, "answer_callback", None)
        toast = ""
        if verb in ("t", "f", "r", "x") and arg:
            kind = {"t": tm.TRACKER, "f": tm.FINE}.get(verb)
            self.set_mark(arg, kind)
            toast = {"t": "🚩 On our list", "f": "✅ Marked fine"}.get(verb, "Removed")
            if verb == "x":
                verb = "l"
            else:
                back = self._back.get(chat_id, "")
                verb, days, arg = self._parse_back(back) if back else ("h", days, "")
        if answer:
            answer(callback_id, toast)
        self._render(chat_id, message_id, verb, days, arg)

    def _parse_back(self, data: str) -> tuple[str, int, str]:
        parts = data.split(":", 3) + ["", "", ""]
        arg = self._refs.get(parts[3], parts[3])
        days = int(parts[2]) if parts[2].isdigit() else DEFAULT_PERIOD
        return parts[1], days, arg

    def _render(self, chat_id: Any, message_id: int | None, verb: str, days: int,
                arg: str) -> None:
        screens = {"d": self.device_screen, "c": self.companies_screen,
                   "C": self.company_screen, "l": self.list_screen,
                   "w": self.how_screen}
        try:
            if verb in ("d", "C", "c"):
                self._back[chat_id] = self._key(verb, days, arg)
            if verb == "m":
                text, rows = self.mark_screen(days, arg, self._back.get(chat_id, ""))
            elif verb in screens:
                text, rows = screens[verb](days, arg)
            else:
                self._back[chat_id] = self._key("h", days, arg)
                text, rows = self.home_screen(days, arg)
        except Exception:
            self.log.exception("privacy: building the screen failed")
            text, rows = (ui.esc(f"{ui.FAILED} The privacy map could not be shown — "
                                 "details are in the log."),
                          [[ui.refresh_button(self._key("h", days))]])
        self._show(chat_id, message_id, text, rows)

    def _key(self, verb: str, days: int, arg: str = "") -> str:
        data = f"{self.ctx.name}:{verb}:{days}:{arg}"
        if len(data.encode()) <= 64:
            return data
        ref = next((r for r, a in self._refs.items() if a == arg), None)
        if ref is None:
            ref = "#" + secrets.token_hex(4)
            self._refs[ref] = arg
            for old in list(self._refs)[:-500]:
                self._refs.pop(old)
        return f"{self.ctx.name}:{verb}:{days}:{ref}"

    def _show(self, chat_id: Any, message_id: int | None, text: str, rows: list) -> None:
        rows = [r for r in rows if r]
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=rows, html=True)
        else:
            self.notifier.send_to(chat_id, text, buttons=rows or None, html=True)

    # ─── data for the screens ────────────────────────────────────

    def _summary(self, days: int) -> tuple[list[tm.DeviceSum], dict, tm.Classifier]:
        with self._lock:
            st = self._load()
        classifier = tm.Classifier(self._catalog, self._our_list())
        today = datetime.fromtimestamp(self._now()).date()
        store = st.get("days") if isinstance(st.get("days"), dict) else {}
        devs = tm.summarize(store, days, today, classifier.is_fine)
        devices = st.get("devices") if isinstance(st.get("devices"), dict) else {}
        return devs, devices, classifier

    def _name(self, key: str, devices: dict) -> str:
        info = devices.get(key) or {}
        if info.get("name") == ROUTER_LABEL or key in self._router_ips:
            return ROUTER_LABEL
        return self._tag(str(info.get("mac") or "")) or str(info.get("name") or key)

    def _period_row(self, verb: str, days: int, arg: str = "") -> list:
        label = {1: "Today", 7: "7 days", 30: "30 days"}
        return [ui.button(("▸ " if d == days else "") + label[d], self._key(verb, d, arg))
                for d in PERIODS]

    def _nav(self, back: str | None) -> list:
        return ui.nav_row(back, home=ui.plugin_named(self.ctx, "menu") is not None)

    @staticmethod
    def _period(days: int) -> str:
        return "today" if days == 1 else f"last {days} days"

    # ─── screens ─────────────────────────────────────────────────

    def home_screen(self, days: int, page_s: str = "") -> tuple[str, list]:
        devs, devices, _ = self._summary(days)
        page = int(page_s) if page_s.isdigit() else 0
        total = sum(d.calls for d in devs)
        blocked = sum(d.blocked for d in devs)
        head = ui.b(ui.header("📞", "Who calls home", self._period(days)))
        out = [head, ui.esc(ui.RULE)]
        if not devs:
            out.append(ui.esc("Nothing counted yet. Pi-hole's new lookups are read every "
                              "15 minutes." + self._problem_note()))
        else:
            out.append(ui.esc(f"{ui.plural(len(devs), 'device')} · {total:,} calls home · "
                              f"{tm.pct(blocked, total)} blocked{self._problem_note()}"))
        start = page * DEVICES_PER_PAGE
        shown = devs[start:start + DEVICES_PER_PAGE]
        rows: list = [self._period_row("h", days)]
        for dev in shown:
            name = self._name(dev.key, devices)
            top = dev.top_company()
            line = ui.concat("• ", ui.b(name), ui.esc(" — " + " · ".join(
                [_calls(dev.calls), f"{tm.pct(dev.blocked, dev.calls)} blocked"]
                + ([f"top: {top.company}"] if top else []))))
            if not self._fits(out, line):
                break
            out.append(line)
            rows.append([ui.button(f"{name[:40]} — {tm.count(dev.calls)}",
                                   self._key("d", days, dev.key))])
        if start + DEVICES_PER_PAGE < len(devs):
            rows.append([ui.button(f"➡ More ({len(devs) - start - DEVICES_PER_PAGE})",
                                   self._key("h", days, str(page + 1)))])
        elif page:
            rows.append([ui.button("⬅ First page", self._key("h", days))])
        rows.append([ui.button("🏢 Companies", self._key("c", days)),
                     ui.button("📋 Our list", self._key("l", days))])
        rows.append([ui.button("❓ How this works", self._key("w", days)),
                     ui.refresh_button(self._key("h", days, str(page) if page else ""))])
        rows.append(self._nav(None))
        return "\n".join(out), rows

    def device_screen(self, days: int, key: str) -> tuple[str, list]:
        devs, devices, classifier = self._summary(days)
        dev = next((d for d in devs if d.key == key), None)
        name = self._name(key, devices)
        info = devices.get(key) or {}
        out = [ui.b(ui.header("📞", name, self._period(days))), ui.esc(ui.RULE)]
        rows: list = [self._period_row("d", days, key)]
        if dev is None:
            out.append(ui.esc(f"No calls home counted for {name} in this period."))
            rows.append(self._nav(self._key("h", days)))
            return "\n".join(out), rows
        ids = [x for x in (str(info.get("ip") or ""), str(info.get("mac") or "")) if x]
        out.append(ui.esc(ui.item(" · ".join(ids) if ids else key, _calls(dev.calls),
                                  f"{tm.pct(dev.blocked, dev.calls)} blocked")))
        out.append(ui.concat(ui.esc("Hours "), ui.code(tm.HOURS_AXIS)))
        now = datetime.fromtimestamp(self._now())
        companies = sorted(dev.companies.values(), key=lambda c: (-c.calls, c.company))
        shown = 0
        for c in companies[:COMPANIES_SHOWN]:
            block = self._company_lines(c, now)
            if not self._fits(out, block):
                break
            out.append(block)
            shown += 1
        rest = ui.more(shown, len(companies))
        if rest:
            out.append(ui.esc(rest))
        domains = sorted(((d, n, c) for c in companies for d, n in c.domains.items()),
                         key=lambda x: (-x[1], x[0]))[:DOMAINS_SHOWN]
        if domains:
            out += [ui.esc(""), ui.b("Most-called names")]
            for d, n, c in domains:
                line = ui.esc(ui.item(d, f"{n:,}×", c.company))
                if not self._fits(out, line):
                    break
                out.append(line)
                rows.append([ui.button(f"🚩/✅ {d}"[:60], self._key("m", days, d))])
            out.append(ui.esc("Tap a name to mark it as a tracker or as fine."))
        rows.append(self._nav(self._key("h", days)))
        return "\n".join(out), rows

    def _company_lines(self, c: tm.CompanySum, now: datetime) -> ui.Safe:
        icon = tm.ICONS.get(c.cat, "❔")
        head = ui.concat(f"\n{icon} ", ui.b(c.company), ui.esc(" — " + ui.item(
            tm.NAMES.get(c.cat, c.cat), _calls(c.calls),
            f"{tm.pct(c.blocked, c.calls)} blocked")))
        when = " · ".join(x for x in (active_hours(c.hours),
                                      f"first {ui.when_text(c.first, now)}",
                                      f"last {ui.when_text(c.last, now)}") if x)
        return ui.lines(head, ui.concat(ui.code(tm.sparkline(c.hours)), " ", when))

    def companies_screen(self, days: int, _arg: str = "") -> tuple[str, list]:
        devs, _devices, _ = self._summary(days)
        companies = tm.by_company(devs)
        out = [ui.b(ui.header("🏢", "Companies called", self._period(days))), ui.esc(ui.RULE)]
        rows: list = [self._period_row("c", days)]
        if not companies:
            out.append(ui.esc("Nothing counted in this period."))
        shown = 0
        for c in companies[:COMPANIES_SHOWN * 2]:
            line = ui.concat(f"{tm.ICONS.get(c.cat, '❔')} ", ui.b(c.company), ui.esc(
                " — " + ui.item(tm.NAMES.get(c.cat, c.cat), _calls(c.calls),
                                ui.plural(len(c.devices), "device"),
                                f"{tm.pct(c.blocked, c.calls)} blocked")))
            if not self._fits(out, line):
                break
            out.append(line)
            if shown < COMPANIES_SHOWN:
                rows.append([ui.button(f"{tm.ICONS.get(c.cat, '❔')} {c.company}"[:60],
                                       self._key("C", days, c.company))])
            shown += 1
        rest = ui.more(shown, len(companies))
        if rest:
            out.append(ui.esc(rest))
        rows.append(self._nav(self._key("h", days)))
        return "\n".join(out), rows

    def company_screen(self, days: int, company: str) -> tuple[str, list]:
        devs, devices, _ = self._summary(days)
        c = next((x for x in tm.by_company(devs) if x.company == company), None)
        out = [ui.b(ui.header("🏢", company, self._period(days))), ui.esc(ui.RULE)]
        rows: list = [self._period_row("C", days, company)]
        if c is None:
            out.append(ui.esc("Nothing counted for it in this period."))
            rows.append(self._nav(self._key("c", days)))
            return "\n".join(out), rows
        now = datetime.fromtimestamp(self._now())
        out.append(ui.esc(ui.item(f"{tm.ICONS.get(c.cat, '❔')} {tm.NAMES.get(c.cat, c.cat)}",
                                  _calls(c.calls), f"{tm.pct(c.blocked, c.calls)} blocked")))
        out.append(ui.concat(ui.esc("Hours "), ui.code(tm.HOURS_AXIS)))
        out.append(ui.concat(ui.code(tm.sparkline(c.hours)), " ",
                             active_hours(c.hours) or ""))
        if c.cat == tm.FRAUD:
            out.append(ui.esc(f"{ui.INFO} Logins and banking need this — keep it "
                              "allowed in Pi-hole."))
        out += [ui.esc(""), ui.b("Devices")]
        users = sorted(((self._name(d.key, devices), d.key, d.companies[company])
                        for d in devs if company in d.companies),
                       key=lambda x: (-x[2].calls, x[0]))
        for name, key, cs in users:
            line = ui.esc("• " + ui.item(name, _calls(cs.calls),
                                         f"{tm.pct(cs.blocked, cs.calls)} blocked",
                                         f"last {ui.when_text(cs.last, now)}"))
            if not self._fits(out, line):
                break
            out.append(line)
            if len(rows) <= 8:
                rows.append([ui.button(f"📞 {name}"[:60], self._key("d", days, key))])
        domains = sorted(c.domains.items(), key=lambda kv: (-kv[1], kv[0]))[:DOMAINS_SHOWN]
        if domains:
            out += [ui.esc(""), ui.b("Names")]
            for d, n in domains:
                line = ui.esc(ui.item(d, f"{n:,}×"))
                if not self._fits(out, line):
                    break
                out.append(line)
                rows.append([ui.button(f"🚩/✅ {d}"[:60], self._key("m", days, d))])
        rows.append(self._nav(self._key("c", days)))
        return "\n".join(out), rows

    def mark_screen(self, days: int, domain: str, back: str = "") -> tuple[str, list]:
        domain = tm.normalize(domain)
        classifier = tm.Classifier(self._catalog, self._our_list())
        now_as = classifier.classify(domain, blocked=False)
        own = tm.longest(classifier.overrides, domain)
        if own is not None and own[1].get("kind") == tm.FINE:
            state = f"✅ fine (our list: {own[0]}) — not counted"
        elif now_as is not None:
            state = f"{tm.ICONS.get(now_as.cat, '❔')} {now_as.company} — {tm.NAMES[now_as.cat]}"
        else:
            state = "not on any list — counted only when Pi-hole blocks it"
        reg = tm.registrable(domain)
        out = [ui.b(ui.header("🚩", "Mark a name")), ui.esc(ui.RULE),
               ui.concat("Name: ", ui.code(domain)), ui.esc(f"Counted as: {state}"),
               ui.esc("Applies to lookups from now on; ✅ fine also hides what was "
                      "already counted.")]
        rows: list = []
        targets = [domain] + ([reg] if reg != domain else [])
        for t in targets:
            whole = " (all of it)" if t != domain else ""
            rows.append([ui.button(f"🚩 Tracker: {t}{whole}"[:60], self._key("t", days, t))])
            rows.append([ui.button(f"✅ Fine: {t}{whole}"[:60], self._key("f", days, t))])
        listed = self._our_list()
        for t in targets:
            if t in listed:
                rows.append([ui.button(f"↩️ Off our list: {t}"[:60], self._key("r", days, t))])
        vt = ui.plugin_named(self.ctx, "virustotal")
        try:
            check = vt.button(reg, label=f"🧪 VirusTotal: {reg}"[:60]) if vt else None
        except Exception:
            check = None
        if check:
            rows.append([check])
        rows.append(self._nav(back or self._key("h", days)))
        return "\n".join(out), rows

    def list_screen(self, days: int, _arg: str = "") -> tuple[str, list]:
        listed = self._our_list()
        out = [ui.b(ui.header("📋", "Our list", ui.plural(len(listed), "entry", "entries"))),
               ui.esc(ui.RULE)]
        rows: list = []
        if not listed:
            out.append(ui.esc("Empty. Open a device or a company and tap a name to mark "
                              "it 🚩 tracker or ✅ fine."))
        for suffix in sorted(listed):
            entry = listed[suffix] if isinstance(listed[suffix], dict) else {}
            if entry.get("kind") == tm.FINE:
                line = f"✅ {suffix} — fine, not counted"
            else:
                line = f"🚩 {suffix} — tracker ({entry.get('company') or suffix})"
            if not self._fits(out, ui.esc(line)):
                break
            out.append(ui.esc(line))
            if len(rows) < 30:
                rows.append([ui.button(f"🗑 Remove {suffix}"[:60], self._key("x", days, suffix))])
        out.append(ui.esc("\nOur list wins over the built-in catalog, for every name "
                          "under the marked one."))
        rows.append(self._nav(self._key("h", days)))
        return "\n".join(out), rows

    def how_screen(self, days: int, _arg: str = "") -> tuple[str, list]:
        text = ui.lines(ui.b(ui.header("❓", "How the privacy map works")), ui.RULE,
                        HOW_IT_WORKS.format(keep=self._keep_days),
                        f"\nThe catalog knows {len(self._catalog)} names.")
        return text, [self._nav(self._key("h", days))]

    def _fits(self, out: list, line: str) -> bool:
        return ui.tg_len("\n".join(out)) + ui.tg_len(line) + 1 <= SCREEN_LIMIT

    def _problem_note(self) -> str:
        if self._db_error:
            return f"\n{ui.ATTENTION} Pi-hole's database can't be read right now."
        return ""

    # ─── for other plugins ───────────────────────────────────────

    def recent_domains(self, mac: str, ip: str = "", hours: int = 24) -> list[str]:
        """Names a device (by MAC, else IP) was counted looking up in the last
        ``hours``, most-called first. Only what this map counts (tracker /
        catalogued / blocked names), not every lookup."""
        keys = {k for k in (mac.upper() if mac else "", ip) if k}
        if not keys:
            return []
        with self._lock:
            store = self._load().get("days")
        if not isinstance(store, dict):
            return []
        now = self._now()
        cutoff = now - hours * 3600
        days = max(1, int(hours // 24) + 1)
        counts: dict[str, int] = {}
        for dev in tm.summarize(store, days, datetime.fromtimestamp(now).date()):
            if dev.key not in keys:
                continue
            for c in dev.companies.values():
                if c.last < cutoff:
                    continue
                for domain, n in c.domains.items():
                    counts[domain] = counts.get(domain, 0) + n
        return [d for d, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    # ─── morning briefing, /health ───────────────────────────────

    def summary_line(self) -> str:
        """One line for the morning briefing about yesterday ('' when nothing)."""
        with self._lock:
            store = self._load().get("days")
        if not isinstance(store, dict):
            return ""
        yesterday = datetime.fromtimestamp(self._now()).date() - timedelta(days=1)
        classifier = tm.Classifier(self._catalog, self._our_list())
        devs = tm.summarize({k: v for k, v in store.items() if k == yesterday.isoformat()},
                            1, yesterday, classifier.is_fine)
        total = sum(d.calls for d in devs)
        if not total:
            return ""
        top = tm.by_company(devs)[0]
        return (f"📞 Calls home yesterday: {total:,} from {ui.plural(len(devs), 'device')} "
                f"({tm.pct(sum(d.blocked for d in devs), total)} blocked) · most: {top.company}")

    def health(self) -> list[HealthCheck]:
        try:
            with self._lock:
                last = float(self._load().get("last_run") or 0)
            now = self._now()
            if self._db_error:
                db = HealthCheck(CHECK_DB, False, self._db_error[:120])
            elif self._last_attempt:
                db = HealthCheck(CHECK_DB, True, self._ftl_db)
            else:
                db = HealthCheck(CHECK_DB, True, "not read yet since start")
            if now - last <= 3600:
                run = HealthCheck(CHECK_RUN, True, f"last {ui.when_text(last)}")
            elif now - self._loaded_at <= 3600:
                run = HealthCheck(CHECK_RUN, True, "started less than an hour ago")
            else:
                run = HealthCheck(CHECK_RUN, False, "last success "
                                  + ui.when_text(last, default="never"))
            return [db, run]
        except Exception:
            self.log.exception("privacy: health check failed")
            return [HealthCheck(CHECK_RUN, False, "the check itself failed — see the log")]

    # ─── state ───────────────────────────────────────────────────

    def _load(self) -> dict:
        data = read_json(self._file, {})
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        try:
            write_json(self._file, data, mode=0o600, indent=None)
        except OSError:
            self.log.exception("privacy: could not save the totals")


def _calls(n: int) -> str:
    return f"{n:,} call" + ("" if n == 1 else "s")
