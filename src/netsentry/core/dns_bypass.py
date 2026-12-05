"""Who bypasses Pi-hole — the pure part (classification, the day store, the report).

The ``dns_privacy`` plugin samples the router's connection table for DNS-looking
flows (``Router.dns_connections``) and hands them here. Everything in this
module is pure and tested offline.

It is sampling, not counting: a device "seen" in a sample had at least one such
connection open at that moment. A sample count says how often a device was
caught bypassing, not how many lookups it made.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any, Iterable

from . import ui
from .router import DnsFlow

PLAIN, DOT, DOH, TAILSCALE_OFF = "plain", "dot", "doh", "tailscale-off"
CATEGORIES = (PLAIN, DOT, DOH, TAILSCALE_OFF)
ALERTING = (PLAIN, DOT, DOH)
TAILSCALE_DNS = "100.100.100.100"

DEFAULT_DOH_IPS = ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
                   "149.112.112.112", "94.140.14.14", "94.140.15.15",
                   "208.67.222.222", "208.67.220.220")

ICONS = {PLAIN: "🔓", DOT: "🔐", DOH: "🌐", TAILSCALE_OFF: "💤"}
NAMES = {PLAIN: "plain DNS", DOT: "DNS-over-TLS", DOH: "DNS-over-HTTPS",
         TAILSCALE_OFF: "Tailscale off"}
WHAT_IT_MEANS = {
    PLAIN: "unencrypted, so the ISP can see these lookups and Pi-hole can't filter them",
    DOT: "encrypted to someone else's resolver, so Pi-hole can't filter them",
    DOH: "encrypted to someone else's resolver, so Pi-hole can't filter them",
}

LEGEND = (
    f"{ICONS[PLAIN]} plain = asks another resolver unencrypted: the ISP sees it, "
    "Pi-hole can't filter it.\n"
    f"{ICONS[DOT]} DoT / {ICONS[DOH]} DoH = encrypted to someone else's resolver: "
    "Pi-hole can't filter it.\n"
    f"{ICONS[TAILSCALE_OFF]} Tailscale off = still asks Tailscale's DNS with "
    "Tailscale switched off: harmless, nothing leaves.\n"
    "Counts are samples (one look at the router every few minutes), not lookups.")

REPORT_LIMIT = 3900          # under Telegram's 4096, with room for the legend


# ─── classification ──────────────────────────────────────────────

def classify_flow(flow: DnsFlow, sanctioned: set[str], ignored_sources: set[str],
                  doh_ips: set[str]) -> str | None:
    """The bypass category of one flow, or None when it is not a bypass.

    Not a bypass: flows from ``ignored_sources`` (the router itself, …) or
    from a public address (the internet knocking on the router's port 53 is not
    a house device), flows to a sanctioned resolver or to one of
    ``ignored_sources``, and flows a dst-nat rule redirected to a sanctioned
    resolver (``reply_src`` is the one that really answered).
    """
    if flow.src in ignored_sources or not _local(flow.src):
        return None
    if flow.dst in sanctioned or flow.dst in ignored_sources \
            or (flow.reply_src and flow.reply_src in sanctioned):
        return None
    if flow.dst_port == 53:
        return TAILSCALE_OFF if flow.dst == TAILSCALE_DNS else PLAIN
    if flow.dst_port == 853:
        return DOT
    if flow.dst_port == 443 and flow.dst in doh_ips:
        return DOH
    return None


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _local(ip: str) -> bool:
    """A house address: private, link-local or carrier-grade NAT (Tailscale)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_link_local or (addr.version == 4 and addr in _CGNAT)


# ─── the day store ───────────────────────────────────────────────
# {"YYYY-MM-DD": {"<ip>|<mac>": {"ip", "mac", "host",
#                                "c": {cat: {dst: {"n", "first", "last", "h": [24]}}}}}}

@dataclass(frozen=True)
class Hit:
    ip: str
    mac: str
    host: str
    cat: str
    dst: str


def device_key(ip: str, mac: str) -> str:
    return f"{ip}|{mac.upper()}" if mac else ip


def record(days: dict, hits: Iterable[Hit], when: float) -> int:
    """Add one sample's hits to ``days``; each (device, category, destination)
    counts once per sample however many connections it had. Returns how many
    were counted."""
    stamp = datetime.fromtimestamp(when)
    day = days.setdefault(stamp.date().isoformat(), {})
    seen: set[tuple[str, str, str]] = set()
    for h in hits:
        key = device_key(h.ip, h.mac)
        if (key, h.cat, h.dst) in seen:
            continue
        seen.add((key, h.cat, h.dst))
        dev = day.setdefault(key, {"ip": h.ip, "mac": h.mac.upper(), "host": "", "c": {}})
        if h.host:
            dev["host"] = h.host
        slot = dev["c"].setdefault(h.cat, {}).setdefault(
            h.dst, {"n": 0, "first": when, "last": when, "h": [0] * 24})
        slot["n"] = int(slot.get("n", 0)) + 1
        slot["last"] = when
        hours = slot.get("h")
        if not isinstance(hours, list) or len(hours) != 24:
            hours = slot["h"] = [0] * 24
        hours[stamp.hour] += 1
    return len(seen)


def prune(days: dict, keep_days: int, today: date) -> None:
    """Drop days older than ``keep_days`` (today counts as one) and unreadable keys."""
    oldest = today - timedelta(days=max(1, keep_days) - 1)
    for key in list(days):
        try:
            if date.fromisoformat(key) < oldest:
                del days[key]
        except (TypeError, ValueError):
            del days[key]


@dataclass
class Row:
    """One device and one category over the report's period."""
    ip: str
    mac: str
    host: str
    cat: str
    samples: int = 0
    last: float = 0.0
    hours: list[int] = field(default_factory=lambda: [0] * 24)
    dsts: dict[str, int] = field(default_factory=dict)


def summarize(days: dict, period_days: int, today: date) -> list[Row]:
    """Rows for the last ``period_days`` (today included): bypassing categories
    first, then by samples."""
    oldest = today - timedelta(days=max(1, period_days) - 1)
    rows: dict[tuple[str, str], Row] = {}
    for day_key, devices in days.items():
        try:
            if date.fromisoformat(day_key) < oldest or not isinstance(devices, dict):
                continue
        except (TypeError, ValueError):
            continue
        for key, dev in devices.items():
            if not isinstance(dev, dict):
                continue
            for cat, dsts in (dev.get("c") or {}).items():
                if cat not in CATEGORIES or not isinstance(dsts, dict):
                    continue
                row = rows.setdefault((key, cat), Row(str(dev.get("ip", "")),
                                                      str(dev.get("mac", "")), "", cat))
                for dst, slot in dsts.items():
                    n = int(slot.get("n", 0))
                    row.samples += n
                    row.dsts[dst] = row.dsts.get(dst, 0) + n
                    last = float(slot.get("last") or 0)
                    if last >= row.last:
                        row.last = last
                        row.host = str(dev.get("host") or row.host)
                    for i, c in enumerate((slot.get("h") or [])[:24]):
                        row.hours[i] += int(c)
    order = {c: i for i, c in enumerate(CATEGORIES)}
    return sorted(rows.values(), key=lambda r: (r.cat == TAILSCALE_OFF, -r.samples,
                                                order[r.cat], r.ip))


# ─── words ───────────────────────────────────────────────────────

def active_hours(hours: list[int]) -> str:
    """``mostly 02:00–04:00`` from a 24-bucket histogram: the shortest run of
    1–3 hours (wrapping at midnight) holding at least 60 % of the samples;
    ``spread over the day`` when none does."""
    total = sum(hours)
    if total <= 0:
        return ""
    for width in (1, 2, 3):
        best_start, best = 0, -1
        for start in range(24):
            got = sum(hours[(start + i) % 24] for i in range(width))
            if got > best:
                best_start, best = start, got
        if best * 10 >= total * 6:
            if width == 1:
                return f"mostly around {best_start:02d}:00"
            return f"mostly {best_start:02d}:00–{(best_start + width) % 24:02d}:00"
    return "spread over the day"


def device_name(ip: str, mac: str, *, tag: str | None = None, host: str | None = None) -> str:
    """The owner's name → the DHCP host name → ``unnamed device <ip> (MAC aa:bb:cc…)``."""
    for candidate in (tag, host):
        if candidate and str(candidate).strip():
            return str(candidate).strip()
    if mac:
        return f"unnamed device {ip} (MAC {mac.upper()[:8]}…)"
    return f"unnamed device {ip}"


def row_line(row: Row, name: str, now: datetime) -> str:
    dsts = [d for d, _ in sorted(row.dsts.items(), key=lambda kv: -kv[1])]
    return ui.item(f"{ICONS[row.cat]} {name}", NAMES[row.cat],
                   "→ " + ui.first_few(dsts, 2), ui.plural(row.samples, "sample"),
                   active_hours(row.hours), ui.when_text(row.last, now))


def report_text(rows: list[Row], names: dict[str, str], period_days: int,
                now: datetime, *, sampling_on: bool = True) -> str:
    """The report screen. ``names`` maps ``device_key`` → label."""
    period = "today" if period_days == 1 else f"last {period_days} days"
    bypassing = {device_key(r.ip, r.mac) for r in rows if r.cat in ALERTING}
    if bypassing:
        head = ui.title(ui.ATTENTION, "Who bypasses Pi-hole",
                        f"{ui.plural(len(bypassing), 'device')}, {period}")
    else:
        head = ui.title(ui.OK, "Who bypasses Pi-hole", f"nobody, {period}")
    parts = [head]
    if not sampling_on:
        parts.append(f"{ui.INFO} Sampling is off (bypass_cron), so nothing new is recorded.")
    if not rows:
        parts.append("No device asked any resolver other than Pi-hole.")
    tail = "\n\n" + LEGEND
    budget = REPORT_LIMIT - ui.tg_len("\n".join(parts)) - ui.tg_len(tail)
    shown = 0
    for row in rows:
        line = row_line(row, names.get(device_key(row.ip, row.mac), row.ip), now)
        need = ui.tg_len(line) + 1
        if need > budget - 20:
            break
        parts.append(line)
        budget -= need
        shown += 1
    rest = ui.more(shown, len(rows))
    if rest:
        parts.append(rest)
    return "\n".join(parts) + tail


def alert_text(new: list[tuple[str, Hit]], now: datetime) -> str:
    """One message for the devices seen bypassing for the first time this run."""
    when = ui.fmt_when(now, now)
    tail = ("NetSentry changed nothing on the router. You hear about each device "
            "and kind only once.")
    if len(new) == 1:
        name, h = new[0]
        return (f"{ui.header(ui.ATTENTION, name, 'skips Pi-hole')}\n"
                f"{ICONS[h.cat]} It asked {h.dst} directly ({NAMES[h.cat]}): "
                f"{WHAT_IT_MEANS[h.cat]}.\nSeen {when}. {tail}")
    lines = [ui.header(ui.ATTENTION, "Pi-hole bypass", f"{len(new)} new"),
             f"Seen {when} asking another resolver directly:"]
    for name, h in new[:15]:
        lines.append(ui.item(f"{ICONS[h.cat]} {name}", NAMES[h.cat], f"→ {h.dst}"))
    rest = ui.more(min(15, len(new)), len(new))
    if rest:
        lines.append(rest)
    lines.append(tail)
    return "\n".join(lines)


def as_set(value: Any) -> set[str]:
    """A config list (or one string) as a set of stripped strings."""
    if value is None:
        return set()
    if isinstance(value, (list, tuple, set)):
        return {str(v).strip() for v in value if str(v).strip()}
    return {s.strip() for s in str(value).split(",") if s.strip()}
