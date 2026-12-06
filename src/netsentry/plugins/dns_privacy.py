"""
dns_privacy — is the house's DNS really hidden from the ISP?

The set-up this watches (docs/DNS_PRIVACY.md): Pi-hole forwards every lookup to
a local resolver (unbound on 127.0.0.1:5335) that sends it on over DNS-over-TLS
and validates DNSSEC, and the router no longer falls back to the ISP's DNS.
The weak spot: if that resolver stops, Pi-hole answers SERVFAIL for everything
and the whole house loses DNS.

`/dns` is one screen (🔄 Refresh redraws it):

  * Pi-hole's upstream — encrypted, or UNENCRYPTED with the list (read from
    ``/etc/pihole/pihole.toml``);
  * the encrypted resolver — answers, and how fast;
  * DNSSEC — validating when a signed name comes back with the AD flag and
    ``dnssec-failed.org`` is refused (SERVFAIL);
  * how many encrypted DNS connections (TCP port 853) are open;
  * the router's fallback — a warning when the ISP's DNS is back (dynamic
    servers, or ``use-peer-dns`` on the WAN DHCP client). Read-only;
  * what the ISP can still see, so nobody over-trusts it.

A watchdog (`dns_privacy.watch`, every 2 minutes) probes the resolver and
Pi-hole. After ``fail_threshold`` bad readings in a row it alerts once, and
once more when it is back. The resolver alert offers `🔓 Temporary unencrypted
DNS` (after a confirmation): the root helper points Pi-hole at Quad9 directly —
the internet works again, the ISP sees the lookups. Once the resolver answers
again, the recovery message and the screen offer `🔒 Back to encrypted`.
NetSentry never switches either way by itself.

Who bypasses Pi-hole (`dns_privacy.bypass`, every 2 minutes): one read-only
look at the router's connection table for DNS-looking flows — port 53, port
853 (DNS-over-TLS) and port 443 to well-known public DNS-over-HTTPS addresses.
Flows to a sanctioned resolver (``allowed_resolvers`` + the router's own DNS
servers), flows a dst-nat rule redirected to one, and flows from
``router_addresses`` / ``ignore_sources`` are not bypasses. The rest is kept
per day, device (IP + MAC from the DHCP leases), kind and destination: samples,
first/last seen, an hourly histogram. It is sampling, not query counting. The
first time a device is seen with plain DNS, DoT or DoH the owner hears once
(per device and kind); "Tailscale off" (asking 100.100.100.100 with Tailscale
switched off) is listed but never alerted. `/dns` → `🕵 Who bypasses Pi-hole`
shows the last 1 / 7 / 30 days. NetSentry changes nothing on the router.

Config keys:
    pihole_toml          Pi-hole v6 config (default /etc/pihole/pihole.toml)
    encrypted_upstream   what "encrypted" means for Pi-hole's upstreams
                         (default "127.0.0.1#5335"; a list is accepted)
    resolver_host/port   the encrypted resolver (default 127.0.0.1 / 5335)
    pihole_host/port     Pi-hole's DNS (default 127.0.0.1 / 53)
    test_domain          a DNSSEC-signed name to look up (default cloudflare.com)
    dnssec_fail_domain   a deliberately broken name (default dnssec-failed.org)
    timeout_s            per query (default 2)
    watch_cron           the watchdog (default "*/2 * * * *"; "" = off)
    fail_threshold       bad readings in a row before alerting (default 2)
    wan_interface        the router's WAN DHCP client interface (default ether1)
    helper_dir           where the root helper answers
                         (default /var/lib/netsentry-maintenance)
    request_file         the helper's request file (default <state>/power/request)
    helper_wait_s        how long the helper may take to pick a request up (20)
    result_wait_s        how long to wait for its answer (60)
    bypass_cron          the bypass sampler (default "*/2 * * * *"; "" = off)
    allowed_resolvers    resolvers that are not a bypass: Pi-hole, the router's
                         LAN address (default []; the router's own DNS servers
                         are added when it can be read)
    router_addresses     the router's own addresses: its flows are ignored ([])
    ignore_sources       other sources whose DNS is expected, e.g. the Pi-hole
                         host itself when its resolver's DoT crosses the router ([])
    doh_ips              public DNS-over-HTTPS addresses watched on port 443
                         (IPv4; default Google, Cloudflare, Quad9, AdGuard,
                         OpenDNS)
    bypass_keep_days     days kept in bypass.json (default 30)
    bypass_fail_threshold  router reads failing in a row before /health
                         lists the sampler (default 5)
"""

from __future__ import annotations

import threading
import time
import tomllib
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from ..core import dns_bypass as bp
from ..core import dnsprobe, maint, notify, ui
from ..core.jsonstore import read_json, write_json
from ..core.plugin import HealthCheck, Plugin, ScheduledTask
from ..core.router import DnsSettings, Router

CHECK_RESOLVER = "Encrypted DNS resolver"
CHECK_UPSTREAM = "Pi-hole upstream encrypted"
CHECK_BYPASS = "Pi-hole bypass sampler"
PERIODS = (1, 7, 30)
LEASES_MAX_AGE_S = 600           # DHCP leases are re-read at most every 10 min
ROUTER_DNS_MAX_AGE_S = 6 * 3600  # the router's own DNS servers, every 6 h
PLAIN_UPSTREAMS = ("9.9.9.9", "149.112.112.112")      # what the helper's dns-plain sets
DOT_PORT = 853

ISP_STILL_SEES = (f"{ui.INFO} What the ISP can still see: which IP addresses your "
                  "devices connect to, and usually the site name sent at the start of "
                  "each encrypted connection (TLS). Encrypted DNS hides the lookups, "
                  "not the visits.")

Ack = Callable[..., None]


# ─── pure helpers (tested offline) ───────────────────────────────

def read_upstreams(path: Path | str) -> list[str] | None:
    """``dns.upstreams`` from Pi-hole v6's TOML; None when unreadable."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    dns = data.get("dns")
    upstreams = dns.get("upstreams") if isinstance(dns, dict) else None
    if not isinstance(upstreams, list):
        return None
    return [str(u).strip() for u in upstreams if str(u).strip()]


def classify_upstreams(upstreams: list[str] | None, encrypted: list[str]) -> str:
    """``encrypted`` when every upstream is one of ``encrypted``, ``plain``
    when any is not, ``unknown`` when they could not be read."""
    if upstreams is None:
        return "unknown"
    if upstreams and all(u in encrypted for u in upstreams):
        return "encrypted"
    return "plain"


def fallback_warning(settings: DnsSettings | None) -> str:
    """Why the ISP's DNS is back as a router fallback ('' when it is not)."""
    if settings is None:
        return ""
    reasons = []
    if settings.dynamic_servers:
        reasons.append("dynamic servers " + ", ".join(settings.dynamic_servers))
    if settings.use_peer_dns:
        reasons.append("use-peer-dns is on")
    return "; ".join(reasons)


def dnssec_verdict(signed: dnsprobe.Probe, broken: dnsprobe.Probe) -> str:
    """``validating`` / ``not validating`` / ``unknown`` (resolver silent)."""
    if signed.reply is None or broken.reply is None:
        return "unknown"
    if signed.ok and signed.reply.ad and broken.reply.rcode == dnsprobe.SERVFAIL:
        return "validating"
    return "not validating"


class DnsPrivacyPlugin(Plugin):
    COMMANDS = [
        {"command": "dns", "description": "🕶 Encrypted DNS status"},
    ]

    def on_load(self) -> None:
        state = Path(self.ctx.state_dir)
        self._toml = self.cfg.get("pihole_toml") or "/etc/pihole/pihole.toml"
        enc = self.cfg.get("encrypted_upstream", "127.0.0.1#5335")
        self._encrypted = [str(e) for e in enc] if isinstance(enc, list) else [str(enc)]
        self._resolver = (str(self.cfg.get("resolver_host", "127.0.0.1")),
                          int(self.cfg.get("resolver_port", 5335)))
        self._pihole = (str(self.cfg.get("pihole_host", "127.0.0.1")),
                        int(self.cfg.get("pihole_port", 53)))
        self._domain = str(self.cfg.get("test_domain", "cloudflare.com"))
        self._broken = str(self.cfg.get("dnssec_fail_domain", "dnssec-failed.org"))
        self._timeout = float(self.cfg.get("timeout_s", 2.0))
        self._threshold = max(1, int(self.cfg.get("fail_threshold", 2)))
        self._wan = str(self.cfg.get("wan_interface", "ether1"))
        self._out = Path(self.cfg.get("helper_dir") or maint.DEFAULT_OUT_DIR)
        self._request = Path(self.cfg.get("request_file")
                             or state.parent / "power" / "request")
        self._helper_wait_s = float(self.cfg.get("helper_wait_s", 20))
        self._result_wait_s = float(self.cfg.get("result_wait_s", 60))
        self._poll_s = float(self.cfg.get("poll_s", 1.0))
        self._state_file = state / "watch.json"
        self._lock = threading.RLock()
        self._in_flight = False
        # who bypasses Pi-hole
        self._bypass_file = state / "bypass.json"
        self._bypass_cron = str(self.cfg.get("bypass_cron", "*/2 * * * *") or "").strip()
        self._allowed = bp.as_set(self.cfg.get("allowed_resolvers"))
        self._ignored = (bp.as_set(self.cfg.get("router_addresses"))
                         | bp.as_set(self.cfg.get("ignore_sources")))
        doh = self.cfg.get("doh_ips")
        self._doh_ips = tuple(sorted(bp.as_set(doh))) if doh is not None \
            else bp.DEFAULT_DOH_IPS
        self._keep_days = max(1, int(self.cfg.get("bypass_keep_days", 30)))
        self._bypass_threshold = max(1, int(self.cfg.get("bypass_fail_threshold", 5)))
        self._bypass_fails = 0
        self._bypass_fail_since = 0.0
        self._leases: dict[str, tuple[str, str]] = {}
        self._leases_at = 0.0
        self._router_dns: set[str] = set()
        self._router_dns_at = 0.0
        self._now: Callable[[], float] = time.time

    def scheduled_tasks(self) -> list[ScheduledTask]:
        tasks = []
        cron = str(self.cfg.get("watch_cron", "*/2 * * * *") or "").strip()
        if _cron_on(cron):
            tasks.append(ScheduledTask(cron=cron, func=self.watch, name="watch"))
        if _cron_on(self._bypass_cron):
            tasks.append(ScheduledTask(cron=self._bypass_cron, func=self.bypass,
                                       name="bypass"))
        return tasks

    # ─── probes ──────────────────────────────────────────────────

    def _probe(self, target: tuple[str, int], name: str | None = None) -> dnsprobe.Probe:
        return dnsprobe.query(target[0], target[1], name or self._domain, self._timeout)

    def _upstream_state(self) -> tuple[str, list[str] | None]:
        ups = read_upstreams(self._toml)
        return classify_upstreams(ups, self._encrypted), ups

    # ─── commands and buttons ────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/dns":
            self._show_status(chat_id, None)

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # dns_privacy:s (redraw) | :o (open as a new message) | :p[:go] | :e | :x
        # | :b:<days> (bypass report, redraw) | :bn:<days> (as a new message)
        parts = data.split(":")[1:] + ["", ""]
        verb, sub = parts[0], parts[1]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if verb in ("b", "bn"):
            ack()
            days = int(sub) if sub.isdigit() and int(sub) in PERIODS else 7
            self._show_bypass(chat_id, message_id if verb == "b" else None, days)
        elif verb == "p" and sub == "go":
            self._run_helper("dns-plain", chat_id, message_id, ack)
        elif verb == "p":
            ack()
            self._show(chat_id, message_id, self._plain_question(), ui.confirm_rows(
                "🔓", "switch", f"{self.ctx.name}:p:go", f"{self.ctx.name}:x"))
        elif verb == "e":
            self._run_helper("dns-encrypted", chat_id, message_id, ack)
        elif verb == "x":
            ack("Cancelled")
            self._show(chat_id, message_id, ui.NOTHING_CHANGED, [self._status_row()])
        elif verb == "o":
            ack()
            self._show_status(chat_id, None)
        else:
            ack()
            self._show_status(chat_id, message_id)

    def _plain_question(self) -> str:
        return ("🔓 Switch Pi-hole to unencrypted DNS for now?\n"
                f"The internet works again right away ({', '.join(PLAIN_UPSTREAMS)}, "
                "Quad9), but your ISP can see every lookup until you switch back. "
                "NetSentry never switches back by itself: tap 🔒 Back to encrypted "
                "once the encrypted resolver answers again.")

    # ─── the status screen ───────────────────────────────────────

    def status_text(self) -> tuple[str, list]:
        kind, ups = self._upstream_state()
        resolver = self._probe(self._resolver)
        if resolver.answered:
            dnssec = dnssec_verdict(resolver, self._probe(self._resolver, self._broken))
        else:
            dnssec = "unknown"
        conns = dnsprobe.established_to_port(DOT_PORT)
        router = self._router_settings()
        warning = fallback_warning(router)

        if kind == "encrypted":
            up_line = f"{ui.OK} Pi-hole upstream: encrypted ({', '.join(ups or [])})"
        elif kind == "plain":
            up_line = (f"{ui.ATTENTION} Pi-hole upstream: UNENCRYPTED "
                       f"({', '.join(ups or []) or 'none set'})")
        else:
            up_line = f"❔ Pi-hole upstream: unknown — can't read {self._toml}"
        host, port = self._resolver
        if resolver.ok:
            res_line = f"{ui.OK} Encrypted resolver ({host}:{port}): {resolver.describe()}"
        else:
            res_line = f"{ui.FAILED} Encrypted resolver ({host}:{port}): {resolver.describe()}"
        sec_line = {"validating": f"{ui.OK} DNSSEC: validating",
                    "not validating": f"{ui.ATTENTION} DNSSEC: not validating",
                    }.get(dnssec, "❔ DNSSEC: unknown (the resolver does not answer)")
        conn_line = ("❔ Encrypted connections (port 853): unknown" if conns is None
                     else f"🔐 Encrypted connections (port 853): {conns} open")
        if router is None:
            rt_line = "❔ Router fallback: unknown (router not reachable)"
        elif warning:
            rt_line = (f"{ui.ATTENTION} Router fallback: the ISP's DNS is back as a "
                       f"fallback ({warning})")
        else:
            servers = ", ".join(router.servers) or "none"
            rt_line = f"{ui.OK} Router fallback: none — servers {servers}"

        if kind == "encrypted" and not resolver.ok:
            icon, verdict = ui.ATTACK, "not answering"
        elif kind == "plain":
            icon, verdict = ui.ATTENTION, "off — the ISP sees lookups"
        elif kind == "unknown" or warning or dnssec == "not validating" or not resolver.ok:
            icon, verdict = ui.ATTENTION, "check below"
        else:
            icon, verdict = ui.OK, "private"
        text = "\n".join([ui.title(icon, "Encrypted DNS", verdict), up_line, res_line, sec_line, conn_line,
                          rt_line, "", ISP_STILL_SEES])

        rows: list = [[ui.button("🕵 Who bypasses Pi-hole", f"{self.ctx.name}:b:7")],
                      [ui.refresh_button(f"{self.ctx.name}:s")]]
        if kind == "plain" and resolver.ok:
            rows.insert(0, [ui.button("🔒 Back to encrypted", f"{self.ctx.name}:e")])
        elif kind == "encrypted" and not resolver.ok:
            rows.insert(0, [ui.button("🔓 Temporary unencrypted DNS", f"{self.ctx.name}:p")])
        nav = ui.nav_row(None, home=self._menu_loaded())
        if nav:
            rows.append(nav)
        return text, rows

    def _show_status(self, chat_id: Any, message_id: int | None) -> None:
        try:
            text, rows = self.status_text()
        except Exception:
            self.log.exception("dns_privacy: building the status screen failed")
            text, rows = (f"{ui.FAILED} The DNS status could not be read — details are "
                          "in the log.", [[ui.refresh_button(f"{self.ctx.name}:s")]])
        self._show(chat_id, message_id, text, rows)

    def _router_settings(self) -> DnsSettings | None:
        reader = getattr(self.router, "dns_settings", None)
        if reader is None:
            return None
        try:
            settings = reader(self._wan)
        except Exception:
            self.log.exception("dns_privacy: reading the router's DNS settings failed")
            return None
        return settings if isinstance(settings, DnsSettings) else None

    # ─── the watchdog ────────────────────────────────────────────

    def watch(self) -> None:
        """Probe the resolver and Pi-hole; alert once after ``fail_threshold``
        bad readings in a row, and once on recovery."""
        resolver = self._probe(self._resolver)
        pihole = self._probe(self._pihole)
        # Pi-hole counts as up when it replies at all: with the resolver down it
        # still answers (SERVFAIL), and that is the resolver's alert, not its own.
        readings = {"resolver": (resolver.ok, resolver.describe()),
                    "pihole": (pihole.reply is not None
                               and pihole.reply.rcode != dnsprobe.REFUSED,
                               pihole.describe())}
        now = time.time()
        went_bad: list[str] = []
        came_back: list[tuple[str, dict]] = []
        with self._lock:
            st = self._load()
            streak: dict = st.setdefault("streak", {})
            alerted: dict = st.setdefault("alerted", {})
            last: dict = st.setdefault("last", {})
            for key, (ok, detail) in readings.items():
                last[key] = {"ok": ok, "detail": detail, "ts": now}
                if ok:
                    streak.pop(key, None)
                    if key in alerted:
                        came_back.append((key, alerted.pop(key)))
                    continue
                streak[key] = int(streak.get(key, 0)) + 1
                if key not in alerted and streak[key] >= self._threshold:
                    alerted[key] = {"since": now, "watchdog": False}
                    went_bad.append(key)
            self._save(st)
        for key in went_bad:
            self._alert(key, readings[key][1])
        for key, info in came_back:
            self._recovered(key, info, now)

    def _alert(self, key: str, detail: str) -> None:
        n = self._threshold
        if key == "resolver":
            host, port = self._resolver
            text = (f"{ui.header(ui.ATTACK, 'Encrypted DNS', 'not answering')}\n"
                    f"The local encrypted resolver ({host}:{port}) failed "
                    f"{ui.plural(n, 'check')} in a row: {detail}.\n"
                    "Pi-hole sends every lookup there, so websites won't open until it "
                    "is back. It restarts by itself; if it doesn't, switch to "
                    "unencrypted DNS for now.")
            rows = []
            if self._upstream_state()[0] == "encrypted":
                rows.append([ui.button("🔓 Temporary unencrypted DNS", f"{self.ctx.name}:p")])
            rows.append([ui.button("🕶 DNS status", f"{self.ctx.name}:o")])
            self._notify(notify.URGENT, text, rows)
            told = notify.report_problem(self.ctx, CHECK_RESOLVER)
            with self._lock:
                st = self._load()
                if "resolver" in st.get("alerted", {}):
                    st["alerted"]["resolver"]["watchdog"] = told
                    self._save(st)
        else:
            host, port = self._pihole
            text = (f"{ui.header(ui.ATTACK, 'Pi-hole', 'not answering DNS')}\n"
                    f"Pi-hole ({host}:{port}) failed {ui.plural(n, 'check')} in a row: "
                    f"{detail}.\nNo device in the house can look up names right now.")
            self._notify(notify.URGENT, text, [[ui.button("🕶 DNS status",
                                                          f"{self.ctx.name}:o")]])

    def _recovered(self, key: str, info: dict, now: float) -> None:
        lasted = ui.duration(max(0.0, now - float(info.get("since") or now)))
        if key == "pihole":
            self._notify(notify.RECOVERY, f"{ui.header(ui.OK, 'Pi-hole', 'answers again')}\n"
                                          f"It was down {lasted}.")
            return
        if self._upstream_state()[0] == "plain":
            text = (f"{ui.header(ui.OK, 'Encrypted DNS', 'answers again')}\n"
                    f"The encrypted resolver was down {lasted}. Pi-hole still uses "
                    "unencrypted DNS, so the ISP can see the lookups until you switch back.")
            self._notify(notify.RECOVERY, text, [
                [ui.button("🔒 Back to encrypted", f"{self.ctx.name}:e")],
                [ui.button("🕶 DNS status", f"{self.ctx.name}:o")]])
        elif not info.get("watchdog"):
            # No self_check watchdog took the alert over: say it here.
            self._notify(notify.RECOVERY, f"{ui.header(ui.OK, 'Encrypted DNS', 'answers again')}"
                                          f"\nIt was down {lasted}.")

    # ─── who bypasses Pi-hole ────────────────────────────────────

    def _bypass_reader(self) -> Callable[..., Any] | None:
        """The router's ``dns_connections``, or None when this backend has none."""
        if getattr(type(self.router), "dns_connections", None) is Router.dns_connections:
            return None
        return getattr(self.router, "dns_connections", None)

    def bypass(self) -> None:
        """One sample: read the router's DNS-looking flows, record the bypasses,
        alert once per new device and kind."""
        reader = self._bypass_reader()
        if reader is None:
            return
        try:
            flows = reader(self._doh_ips)
        except Exception:
            self.log.exception("dns_privacy: reading the router's connection table failed")
            flows = None
        now = self._now()
        if flows is None:
            if not self._bypass_fails:
                self._bypass_fail_since = now
            self._bypass_fails += 1
            return
        self._bypass_fails = 0
        doh = set(self._doh_ips)
        sanctioned = self._allowed | self._router_resolvers(now) if flows else set()
        found = [(f, cat) for f in flows
                 if (cat := bp.classify_flow(f, sanctioned, self._ignored, doh))]
        if not found:
            return
        leases = self._lease_map(now)
        hits = [bp.Hit(f.src, *leases.get(f.src, ("", "")), cat=cat, dst=f.dst)
                for f, cat in found]
        new: list[bp.Hit] = []
        with self._lock:
            st = self._load_bypass()
            days = st.setdefault("days", {})
            bp.record(days, hits, now)
            bp.prune(days, self._keep_days, datetime.fromtimestamp(now).date())
            alerted = st.setdefault("alerted", {})
            for h in hits:
                key = f"{h.mac or h.ip}|{h.cat}"
                if h.cat in bp.ALERTING and key not in alerted:
                    alerted[key] = now
                    new.append(h)
            self._save_bypass(st)
        if new:
            self._bypass_alert(new, now)

    def _bypass_alert(self, new: list[bp.Hit], now: float) -> None:
        named = [(self._device_name(h.ip, h.mac, h.host), h) for h in new]
        text = bp.alert_text(named, datetime.fromtimestamp(now))
        self._notify(notify.ATTENTION, text, [[ui.button("🕵 Who bypasses Pi-hole",
                                                         f"{self.ctx.name}:bn:7")]])

    def _router_resolvers(self, now: float) -> set[str]:
        """The router's own DNS servers count as sanctioned (cached for hours)."""
        if now - self._router_dns_at >= ROUTER_DNS_MAX_AGE_S:
            settings = self._router_settings()
            if settings is not None:
                self._router_dns = set(settings.servers)
                self._router_dns_at = now
            else:                       # try again in 10 minutes, not every sample
                self._router_dns_at = now - ROUTER_DNS_MAX_AGE_S + LEASES_MAX_AGE_S
        return self._router_dns

    def _lease_map(self, now: float) -> dict[str, tuple[str, str]]:
        """``{ip: (MAC, DHCP host name)}``, re-read at most every 10 minutes."""
        if now - self._leases_at >= LEASES_MAX_AGE_S:
            try:
                self._leases = {lease.ip: (lease.mac.upper(), lease.hostname)
                                for lease in self.router.dhcp_leases() or []}
            except Exception:
                self.log.exception("dns_privacy: reading the DHCP leases failed")
            self._leases_at = now
        return self._leases

    def _device_name(self, ip: str, mac: str, host: str) -> str:
        tag = None
        namer = next((p for p in ui._plugins(self.ctx) if hasattr(p, "tag_for")), None)
        if namer is not None and mac:
            try:
                tag = namer.tag_for(mac)
            except Exception:
                tag = None
        return bp.device_name(ip, mac, tag=tag, host=host)

    def bypass_text(self, days: int) -> tuple[str, list]:
        now = self._now()
        with self._lock:
            store = self._load_bypass().get("days", {})
        rows = bp.summarize(store if isinstance(store, dict) else {}, days,
                            datetime.fromtimestamp(now).date())
        names = {bp.device_key(r.ip, r.mac): self._device_name(r.ip, r.mac, r.host)
                 for r in rows}
        text = bp.report_text(rows, names, days, datetime.fromtimestamp(now),
                              sampling_on=_cron_on(self._bypass_cron))
        period = [ui.button(("▸ " if d == days else "") + ui.plural(d, "day"),
                            f"{self.ctx.name}:b:{d}") for d in PERIODS]
        rows_ = [period, [ui.refresh_button(f"{self.ctx.name}:b:{days}")],
                 ui.nav_row(f"{self.ctx.name}:s", home=self._menu_loaded())]
        return text, rows_

    def _show_bypass(self, chat_id: Any, message_id: int | None, days: int) -> None:
        try:
            text, rows = self.bypass_text(days)
        except Exception:
            self.log.exception("dns_privacy: building the bypass report failed")
            text, rows = (f"{ui.FAILED} The bypass report could not be built — details "
                          "are in the log.", [self._status_row()])
        self._show(chat_id, message_id, text, rows)

    def recent_destinations(self, mac: str, ip: str = "",
                            hours: int = 24) -> list[tuple[str, int]]:
        """``(resolver, port)`` a device (by MAC, else IP) was caught asking
        around Pi-hole in the last ``hours`` — for other plugins."""
        mac = (mac or "").upper()
        cutoff = self._now() - hours * 3600
        port = {bp.PLAIN: 53, bp.DOT: 853, bp.DOH: 443}
        with self._lock:
            store = self._load_bypass().get("days")
        found: dict[str, tuple[float, int]] = {}
        for devices in (store.values() if isinstance(store, dict) else []):
            for dev in (devices.values() if isinstance(devices, dict) else []):
                if not isinstance(dev, dict) or not (
                        (mac and str(dev.get("mac") or "").upper() == mac)
                        or (ip and dev.get("ip") == ip)):
                    continue
                for cat, dsts in (dev.get("c") or {}).items():
                    if cat not in port or not isinstance(dsts, dict):
                        continue
                    for dst, slot in dsts.items():
                        last = _num((slot or {}).get("last"))
                        if last >= cutoff and last > found.get(dst, (0.0, 0))[0]:
                            found[dst] = (last, port[cat])
        return [(dst, p) for dst, (_, p) in sorted(found.items(), key=lambda kv: -kv[1][0])]

    def _load_bypass(self) -> dict:
        data = read_json(self._bypass_file, {})
        return data if isinstance(data, dict) else {}

    def _save_bypass(self, data: dict) -> None:
        try:
            write_json(self._bypass_file, data)
        except OSError:
            self.log.exception("dns_privacy: could not save the bypass samples")

    # ─── /health ─────────────────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            checks = [self._resolver_check(), self._upstream_check()]
            if self._bypass_fails >= self._bypass_threshold:
                since = ui.when_text(self._bypass_fail_since, default="?")
                checks.append(HealthCheck(
                    CHECK_BYPASS, False, "the router's connection table could not be "
                    f"read {ui.plural(self._bypass_fails, 'time')} in a row — since {since}"))
            return checks
        except Exception:
            self.log.exception("dns_privacy: health check failed")
            return [HealthCheck(CHECK_RESOLVER, False, "the check itself failed — "
                                                       "details are in the log")]

    def _resolver_check(self) -> HealthCheck:
        with self._lock:
            st = self._load()
        alerted = st.get("alerted", {}).get("resolver")
        if alerted:
            detail = st.get("last", {}).get("resolver", {}).get("detail", "no answer")
            return HealthCheck(CHECK_RESOLVER, False, f"{detail} — since "
                               f"{ui.when_text(alerted.get('since'), default='?')}",
                               notified=True)
        probe = self._probe(self._resolver)
        return HealthCheck(CHECK_RESOLVER, probe.ok, probe.describe())

    def _upstream_check(self) -> HealthCheck:
        kind, ups = self._upstream_state()
        if kind == "encrypted":
            return HealthCheck(CHECK_UPSTREAM, True, ", ".join(ups or []))
        if kind == "unknown":
            return HealthCheck(CHECK_UPSTREAM, False, f"can't read {self._toml}")
        with self._lock:
            chosen = self._load().get("plain_chosen")
        detail = f"UNENCRYPTED ({', '.join(ups or []) or 'none set'})"
        if chosen:
            # The owner switched on purpose: shown, but no "went bad" alert.
            when = ui.when_text(chosen, default="")
            return HealthCheck(CHECK_UPSTREAM, False,
                               f"{detail} — switched by you {when}".rstrip(), notified=True)
        return HealthCheck(CHECK_UPSTREAM, False, detail)

    # ─── the root helper ─────────────────────────────────────────

    def _run_helper(self, word: str, chat_id: int, message_id: int | None, ack: Ack) -> None:
        with self._lock:
            refusal = self._refusal()
            if refusal:
                ack("Busy")
                self._show(chat_id, message_id, refusal, [self._status_row()])
                return
            if not self._out.is_dir():
                ack("Not installed")
                self._show(chat_id, message_id, self._not_installed_text(),
                           [self._status_row()])
                return
            try:
                self._request.parent.mkdir(parents=True, exist_ok=True)
                self._request.write_bytes(f"{word}\n".encode("ascii"))
            except OSError:
                self.log.exception("dns_privacy: could not write the helper request")
                ack("Failed")
                self._show(chat_id, message_id, f"{ui.FAILED} NetSentry couldn't hand the "
                           "request over. Nothing changed.", [self._status_row()])
                return
            self._in_flight = True
        self.log.warning("DNS %s requested from chat %s", word, chat_id)
        ack("Switching…")
        target = "unencrypted DNS" if word == "dns-plain" else "encrypted DNS"
        self._show(chat_id, message_id, f"{ui.WORKING} Switching Pi-hole to {target}…", [])
        self._spawn(self._await_result, word, time.time(), chat_id, message_id)

    def _spawn(self, func: Callable[..., None], *args: Any) -> None:
        threading.Thread(target=func, args=args, name="dns-privacy-helper",
                         daemon=True).start()

    def _refusal(self) -> str:
        if self._in_flight:
            return f"{ui.WORKING} A DNS switch is already on its way. Try again in a moment."
        running = maint.busy(self._out)
        if running:
            return (f"{ui.WORKING} {maint.label(running['action'])} is running right now. "
                    "Try again when it is done.")
        if self._request.exists():
            return (f"{ui.WORKING} Another request is being handed over right now. "
                    "Try again in a moment.")
        return ""

    def _not_installed_text(self) -> str:
        return (f"{ui.FAILED} The root helper isn't installed, so nothing changed.\n"
                "NetSentry runs without root; switching Pi-hole's upstream needs the "
                "maintenance helper from deploy/ (see INSTALL).")

    def _await_result(self, word: str, requested: float, chat_id: Any,
                      message_id: int | None) -> None:
        try:
            text, rows = self._wait_for(word, requested)
        except Exception:
            self.log.exception("dns_privacy: waiting for the helper failed")
            text, rows = (f"{ui.FAILED} NetSentry lost track of the switch — details are "
                          "in the log. Check /dns for what is set now.", [self._status_row()])
        finally:
            with self._lock:
                self._in_flight = False
        self._show(chat_id, message_id, text, rows)

    def _wait_for(self, word: str, requested: float) -> tuple[str, list]:
        while True:
            data = maint.read(self._out, "result.json")
            if data and data.get("action") == word and data.get("finished") \
                    and _num(data.get("started")) >= requested - 2:
                return self._result_text(word, data)
            ignored = maint.read(self._out, "ignored.json")
            if ignored and ignored.get("action") == word \
                    and _num(ignored.get("started")) >= requested - 2:
                return (f"{ui.CANCELLED} Not done: a maintenance action was running. "
                        "Nothing changed.", [self._status_row()])
            waited = time.time() - requested
            if self._request.exists() and waited > self._helper_wait_s \
                    and not maint.busy(self._out):
                self._request.unlink(missing_ok=True)
                return self._not_installed_text(), [self._status_row()]
            if waited > self._result_wait_s:
                self.log.error("dns_privacy: no answer from the helper for %s", word)
                return (f"{ui.FAILED} No answer from the helper within "
                        f"{ui.duration(waited)}. Its log is in /var/log/netsentry-maintenance; "
                        "check /dns for what is set now.", [self._status_row()])
            time.sleep(self._poll_s)

    def _result_text(self, word: str, r: dict) -> tuple[str, list]:
        if r.get("refused"):
            self.log.warning("DNS %s refused by the helper: %s", word, r.get("error"))
            return (f"{ui.CANCELLED} Not switched back: the encrypted resolver does not "
                    "answer yet. Pi-hole stays on unencrypted DNS, so the internet keeps "
                    "working.", [[ui.button("🔁 Try again", f"{self.ctx.name}:e")],
                                 self._status_row()])
        if r.get("exit") != 0:
            self.log.error("DNS %s failed: exit %s %s", word, r.get("exit"), r.get("error"))
            return (f"{ui.FAILED} Pi-hole's upstream was NOT changed — pihole-FTL refused "
                    "it. Details are in the helper log.", [self._status_row()])
        with self._lock:
            st = self._load()
            if word == "dns-plain":
                st["plain_chosen"] = time.time()
            else:
                st.pop("plain_chosen", None)
            self._save(st)
        self.log.warning("DNS %s done", word)
        if word == "dns-plain":
            return (f"{ui.OK} Pi-hole now uses unencrypted DNS "
                    f"({', '.join(PLAIN_UPSTREAMS)}). The internet works; the ISP can see "
                    "the lookups until you switch back.", [self._status_row()])
        return (f"{ui.OK} Back to encrypted DNS. The ISP can no longer see the lookups.",
                [self._status_row()])

    # ─── small helpers ───────────────────────────────────────────

    def _load(self) -> dict:
        data = read_json(self._state_file, {})
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        try:
            write_json(self._state_file, data)
        except OSError:
            self.log.exception("dns_privacy: could not save the watchdog state")

    def _notify(self, kind: str, text: str, buttons: list | None = None) -> None:
        try:
            self.notifier.notify(kind, text, buttons=buttons)
        except Exception:
            self.log.exception("dns_privacy: could not notify")

    def _show(self, chat_id: Any, message_id: int | None, text: str, buttons: list) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        buttons = [row for row in (buttons or []) if row]
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=buttons)
        else:
            self.notifier.send_to(chat_id, text, buttons=buttons or None)

    def _status_row(self) -> list[dict[str, str]]:
        return [ui.button("🕶 DNS status", f"{self.ctx.name}:s")]

    def _menu_loaded(self) -> bool:
        return ui.plugin_named(self.ctx, "menu") is not None


def _cron_on(cron: str) -> bool:
    return bool(cron) and cron.lower() not in ("off", "never", "false")


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0
