"""Who calls home — the pure part of `/privacy` (catalog, classification, the
day store, summaries, small text helpers).

The ``privacy`` plugin reads Pi-hole's query database and hands the rows here.
Only daily aggregates are kept, never single lookups:

    {"YYYY-MM-DD": {"<device key>": {"<company>": {
        "cat": category, "n": calls, "b": blocked, "h": [24 hourly calls],
        "first": epoch, "last": epoch, "d": {domain: calls (top 15)}}}}}

A device key is its MAC when the IP could be mapped to one, else the IP.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from importlib import resources
from typing import Any, Callable, Iterable

TELEMETRY, ADS, ANALYTICS, CRASH, FRAUD, DEVICE_CLOUD, PUSH = (
    "telemetry", "ads", "analytics", "crash-reports", "fraud-check", "device-cloud", "push")
OWN, BLOCKED = "own", "blocked"            # our own list / blocked by Pi-hole's lists
CATEGORIES = (TELEMETRY, ADS, ANALYTICS, CRASH, FRAUD, DEVICE_CLOUD, PUSH, OWN, BLOCKED)

ICONS = {TELEMETRY: "📡", ADS: "📢", ANALYTICS: "📊", CRASH: "💥", FRAUD: "🛂",
         DEVICE_CLOUD: "☁️", PUSH: "🔔", OWN: "🚩", BLOCKED: "🚫"}
NAMES = {TELEMETRY: "telemetry", ADS: "ads", ANALYTICS: "analytics",
         CRASH: "crash reports", FRAUD: "fingerprinting / fraud check",
         DEVICE_CLOUD: "device cloud", PUSH: "push messages", OWN: "our list",
         BLOCKED: "blocked by lists"}

# Pi-hole FTL query status codes that mean "blocked" (FTL v5 + v6): gravity,
# regex, deny list, upstream-blocked (IP / NULL / NXRA), their CNAME variants,
# blocked while the database was busy, special domains and upstream EDE 15.
BLOCKED_STATUS = frozenset({1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 18})

TRACKER, FINE = "tracker", "fine"
DOMAINS_KEPT = 15
SPARK = "▁▂▃▄▅▆▇█"

# Two-label public suffixes where the registrable name has three labels.
_SECOND_LEVEL = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.gr", "gov.gr", "org.gr",
    "net.gr", "edu.gr", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
    "or.jp", "co.kr", "com.br", "com.cn", "net.cn", "org.cn", "com.tr", "com.mx",
    "co.in", "co.za", "com.sg", "com.hk", "com.tw", "co.il", "com.ar", "com.ua",
    "co.id", "com.my", "com.ph", "com.vn", "com.sa", "com.eg", "com.cy"})


@dataclass(frozen=True)
class Match:
    company: str
    cat: str


# ─── the catalog ─────────────────────────────────────────────────

def load_catalog(text: str | None = None) -> dict[str, Match]:
    """``{suffix: Match}`` from the shipped ``data/trackers.json`` (or ``text``)."""
    if text is None:
        text = resources.files("netsentry").joinpath("data", "trackers.json") \
            .read_text(encoding="utf-8")
    data = json.loads(text)
    out: dict[str, Match] = {}
    for company, cats in (data.get("companies") or {}).items():
        for cat, suffixes in cats.items():
            if cat not in CATEGORIES:
                raise ValueError(f"unknown category {cat!r} for {company}")
            for s in suffixes:
                out[normalize(s)] = Match(str(company), cat)
    return out


def normalize(domain: str) -> str:
    return str(domain).strip().lower().strip(".")


def suffixes(domain: str) -> Iterable[str]:
    """``a.b.c`` → ``a.b.c``, ``b.c``, ``c`` — longest first, label by label."""
    labels = normalize(domain).split(".")
    for i in range(len(labels)):
        yield ".".join(labels[i:])


def longest(table: dict[str, Any], domain: str) -> tuple[str, Any] | None:
    """The longest suffix of ``domain`` that is a key of ``table``."""
    for s in suffixes(domain):
        if s in table:
            return s, table[s]
    return None


def registrable(domain: str) -> str:
    """``x.y.example.co.uk`` → ``example.co.uk``; ``a.b.example.com`` → ``example.com``."""
    labels = normalize(domain).split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in _SECOND_LEVEL else 2
    return ".".join(labels[-n:])


class Classifier:
    """Catalog + our own list → who a lookup goes to (None: not counted).

    Our list wins over the catalog whenever one of its suffixes matches (the
    longest of ours decides): ✅ fine is never counted, 🚩 tracker is counted
    under the company we gave it. Otherwise the catalog's longest suffix wins;
    a blocked lookup nobody knows is counted per registrable domain.
    """

    def __init__(self, catalog: dict[str, Match], overrides: dict[str, dict] | None = None):
        self.catalog = catalog
        self.overrides = {normalize(k): v for k, v in (overrides or {}).items()
                          if isinstance(v, dict)}
        self._cache: dict[tuple[str, bool], Match | None] = {}

    def classify(self, domain: str, blocked: bool) -> Match | None:
        key = (domain, blocked)
        if key not in self._cache:
            self._cache[key] = self._classify(domain, blocked)
        return self._cache[key]

    def _classify(self, domain: str, blocked: bool) -> Match | None:
        domain = normalize(domain)
        if not domain or "." not in domain:
            return None
        own = longest(self.overrides, domain)
        if own is not None:
            suffix, entry = own
            if entry.get("kind") == FINE:
                return None
            return Match(str(entry.get("company") or suffix), OWN)
        hit = longest(self.catalog, domain)
        if hit is not None:
            return hit[1]
        if blocked:
            return Match(registrable(domain), BLOCKED)
        return None

    def is_fine(self, domain: str) -> bool:
        own = longest(self.overrides, domain)
        return own is not None and own[1].get("kind") == FINE


# ─── reading Pi-hole ─────────────────────────────────────────────

@dataclass
class Batch:
    rows: list[tuple[int, float, int, str, str]]   # (id, timestamp, status, domain, client)
    capped: bool = False                            # more rows were waiting


def read_queries(db_path: str, after_id: int | None, since_ts: float, limit: int,
                 *, timeout: float = 5.0) -> Batch:
    """New rows of FTL's ``queries`` (table in v5, view in v6), oldest first.

    ``after_id`` is the last id already counted; None (first run) or an id the
    database no longer has (it was recreated) starts from ``since_ts``.
    Raises ``sqlite3.Error`` when the database can't be opened or read.
    """
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=timeout)
    try:
        sql = ("SELECT id, timestamp, status, domain, client FROM queries "
               "WHERE {where} ORDER BY id LIMIT ?")
        if after_id is not None:
            top = con.execute("SELECT MAX(id) FROM queries").fetchone()[0]
            if top is not None and int(top) < after_id:
                after_id = None                  # recreated: ids started again
        if after_id is None:
            rows = con.execute(sql.format(where="timestamp > ?"),
                               (since_ts, limit + 1)).fetchall()
        else:
            rows = con.execute(sql.format(where="id > ?"),
                               (after_id, limit + 1)).fetchall()
    finally:
        con.close()
    out = [(int(i), float(t or 0), int(s or 0), str(d or ""), str(c or ""))
           for i, t, s, d, c in rows]
    return Batch(out[:limit], capped=len(out) > limit)


# ─── the day store ───────────────────────────────────────────────

def add(days: dict, device: str, match: Match, domain: str, blocked: bool,
        when: float) -> None:
    """Count one lookup."""
    stamp = datetime.fromtimestamp(when)
    entry = days.setdefault(stamp.date().isoformat(), {}).setdefault(device, {}) \
        .setdefault(match.company, {"cat": match.cat, "n": 0, "b": 0, "h": [0] * 24,
                                    "first": when, "last": when, "d": {}})
    entry["cat"] = match.cat
    entry["n"] = int(entry.get("n", 0)) + 1
    if blocked:
        entry["b"] = int(entry.get("b", 0)) + 1
    hours = entry.get("h")
    if not isinstance(hours, list) or len(hours) != 24:
        hours = entry["h"] = [0] * 24
    hours[stamp.hour] += 1
    entry["first"] = min(float(entry.get("first") or when), when)
    entry["last"] = max(float(entry.get("last") or when), when)
    doms = entry.setdefault("d", {})
    doms[domain] = int(doms.get(domain, 0)) + 1


def cap_domains(days: dict, keep: int = DOMAINS_KEPT) -> None:
    """Keep each entry's ``keep`` most-called domains (the calls stay counted)."""
    for devices in days.values():
        for companies in devices.values():
            for entry in companies.values():
                doms = entry.get("d")
                if isinstance(doms, dict) and len(doms) > keep:
                    top = sorted(doms.items(), key=lambda kv: (-kv[1], kv[0]))[:keep]
                    entry["d"] = dict(top)


def prune(days: dict, keep_days: int, today: date) -> None:
    """Drop days older than ``keep_days`` (today counts as one) and unreadable keys."""
    oldest = today - timedelta(days=max(1, keep_days) - 1)
    for key in list(days):
        try:
            if date.fromisoformat(key) < oldest:
                del days[key]
        except (TypeError, ValueError):
            del days[key]


# ─── summaries ───────────────────────────────────────────────────

@dataclass
class CompanySum:
    company: str
    cat: str
    calls: int = 0
    blocked: int = 0
    hours: list[int] = field(default_factory=lambda: [0] * 24)
    first: float = 0.0
    last: float = 0.0
    domains: dict[str, int] = field(default_factory=dict)
    devices: set[str] = field(default_factory=set)


@dataclass
class DeviceSum:
    key: str
    calls: int = 0
    blocked: int = 0
    companies: dict[str, CompanySum] = field(default_factory=dict)

    def top_company(self) -> CompanySum | None:
        return max(self.companies.values(), key=lambda c: (c.calls, c.company), default=None)


def _in_period(day_key: str, oldest: date) -> bool:
    try:
        return date.fromisoformat(day_key) >= oldest
    except (TypeError, ValueError):
        return False


def summarize(days: dict, period_days: int, today: date,
              is_fine: Callable[[str], bool] = lambda d: False) -> list[DeviceSum]:
    """Devices over the last ``period_days`` (today included), most calls first.

    Domains we marked ✅ fine after they were counted are taken out again (their
    calls, and the blocked count no higher than what is left).
    """
    oldest = today - timedelta(days=max(1, period_days) - 1)
    out: dict[str, DeviceSum] = {}
    for day_key, devices in days.items():
        if not _in_period(day_key, oldest) or not isinstance(devices, dict):
            continue
        for dev_key, companies in devices.items():
            if not isinstance(companies, dict):
                continue
            for company, e in companies.items():
                if not isinstance(e, dict):
                    continue
                doms = {d: int(n) for d, n in (e.get("d") or {}).items()}
                fine = sum(n for d, n in doms.items() if is_fine(d))
                calls = int(e.get("n", 0)) - fine
                if calls <= 0:
                    continue
                dev = out.setdefault(dev_key, DeviceSum(dev_key))
                cs = dev.companies.setdefault(company, CompanySum(company, str(e.get("cat"))))
                blocked = min(int(e.get("b", 0)), calls)
                cs.calls += calls
                cs.blocked += blocked
                dev.calls += calls
                dev.blocked += blocked
                for i, n in enumerate((e.get("h") or [])[:24]):
                    cs.hours[i] += int(n)
                first, last = float(e.get("first") or 0), float(e.get("last") or 0)
                cs.first = min(cs.first, first) if cs.first else first
                cs.last = max(cs.last, last)
                for d, n in doms.items():
                    if not is_fine(d):
                        cs.domains[d] = cs.domains.get(d, 0) + n
    return sorted(out.values(), key=lambda d: (-d.calls, d.key))


def by_company(devices: list[DeviceSum]) -> list[CompanySum]:
    """The same period across the house, one row per company, most calls first."""
    out: dict[str, CompanySum] = {}
    for dev in devices:
        for c in dev.companies.values():
            cs = out.setdefault(c.company, CompanySum(c.company, c.cat))
            cs.calls += c.calls
            cs.blocked += c.blocked
            cs.devices.add(dev.key)
            for i, n in enumerate(c.hours):
                cs.hours[i] += n
            cs.first = min(cs.first, c.first) if cs.first else c.first
            cs.last = max(cs.last, c.last)
            for d, n in c.domains.items():
                cs.domains[d] = cs.domains.get(d, 0) + n
    return sorted(out.values(), key=lambda c: (-c.calls, c.company))


# ─── words ───────────────────────────────────────────────────────

def pct(part: int, whole: int) -> str:
    return f"{round(100 * part / whole)}%" if whole else "0%"


def count(n: int) -> str:
    """``950``, ``12.3k``, ``4.1M`` — short, for buttons."""
    if n < 1000:
        return str(n)
    if n < 1_000_000:
        return f"{n / 1000:.1f}k".replace(".0k", "k")
    return f"{n / 1_000_000:.1f}M".replace(".0M", "M")


def sparkline(hours: list[int]) -> str:
    """24 characters, one per hour from 00 to 23: ``·`` for none, ▁…█ for more."""
    top = max(hours[:24] or [0])
    if top <= 0:
        return "·" * 24
    out = []
    for n in (hours + [0] * 24)[:24]:
        out.append("·" if n <= 0 else SPARK[min(len(SPARK) - 1, (n * len(SPARK) - 1) // top)])
    return "".join(out)


HOURS_AXIS = "0     6     12    18    "
