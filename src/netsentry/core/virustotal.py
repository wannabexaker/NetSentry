"""
VirusTotal lookups: what may be looked up, one GET, a strict parse, a cache
and the free API's limits.

Only an outside IP address or a public domain is ever sent, and only its
report is read (``GET /ip_addresses/<ip>`` / ``GET /domains/<name>``). Nothing
is uploaded or submitted for scanning. A lookup is never automatic: the plugin
calls :meth:`VirusTotalClient.lookup` when the owner taps.

VirusTotal adds every name or address it is asked about to its dataset, so
:func:`check_target` refuses anything inside the house, private or reserved
ranges, Tailscale (``100.64.0.0/10``, ``*.ts.net``), reverse-lookup and Tor
names, local suffixes and whatever the owner lists in ``never_check``.

The API key travels only in the ``x-apikey`` header (never in a URL, never
logged), on a connection that follows no redirect: plain urllib would copy an
ordinary header to the redirect target.

No Telegram and no plugin imports here; the plugin is ``plugins/virustotal.py``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .jsonstore import read_json, write_json
from .telemetry import registrable

log = logging.getLogger(__name__)

BASE = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
KEY_NAME = "VIRUSTOTAL_API_KEY"   # nosec B105 - vault key name, not a value
MAX_BODY = 1024 * 1024
NOT_FOUND_TTL_S = 6 * 3600
CACHE_MAX = 500
_KEY_RE = re.compile(r"^[0-9a-f]{64}$")

# ─── what may be looked up ──────────────────────────────────────────

_REFUSED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "100.64.0.0/10",          # carrier-grade NAT, Tailscale
    "fd7a:115c:a1e0::/48",    # Tailscale IPv6
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",   # documentation
    "198.18.0.0/15",          # benchmarking
    "2001:db8::/32",          # documentation
    "192.168.216.0/24",       # MikroTik Back to Home VPN
))
_REFUSED_SUFFIXES = (
    "local", "lan", "home", "internal", "intranet", "corp", "localdomain",
    "localhost", "test", "example", "invalid", "home.arpa", "arpa", "onion",
    "ts.net", "tailscale.net",
)
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
                        r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


@dataclass(frozen=True)
class Target:
    kind: str                 # "ip" | "domain"
    value: str

    @property
    def gui_url(self) -> str:
        path = "ip-address" if self.kind == "ip" else "domain"
        return f"{GUI}/{path}/{self.value}"

    @property
    def api_path(self) -> str:
        return ("ip_addresses/" if self.kind == "ip" else "domains/") + self.value


@dataclass(frozen=True)
class Refusal:
    reason: str               # one sentence, safe to show


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _never_lists(never: Iterable[str]) -> tuple[list, list[str]]:
    nets, names = [], []
    for item in never or ():
        text = str(item).strip().lower().rstrip(".")
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            names.append(text)
    return nets, names


def check_target(text: str, never: Iterable[str] = ()) -> Target | Refusal:
    """A normalised :class:`Target`, or a :class:`Refusal` saying why not.

    ``never``: addresses, networks (CIDR) and names (with their subdomains)
    that must never be sent.
    """
    raw = str(text or "").strip().lower().rstrip(".")
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw or len(raw) > 253:
        return Refusal("That is not an address or a domain name.")
    nets, names = _never_lists(never)
    ip = _ip(raw)
    if ip is not None:
        shown = str(ip)
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified
                or ip.is_reserved or ip.is_multicast
                or any(ip.version == n.version and ip in n for n in _REFUSED_NETS)):
            return Refusal(f"{shown} is not an outside address (private, reserved or "
                           "Tailscale). VirusTotal checks only outside addresses.")
        if any(ip.version == n.version and ip in n for n in nets):
            return Refusal(f"{shown} is on your never-check list.")
        return Target("ip", shown)
    if not raw.isascii() or not _DOMAIN_RE.match(raw):
        return Refusal("That is not a public domain name.")
    labels = raw.split(".")
    for suffix in _REFUSED_SUFFIXES:
        if raw == suffix or raw.endswith("." + suffix) or labels[-1] == suffix:
            return Refusal(f"{raw} is a local, private or Tailscale name. "
                           "VirusTotal checks only public names.")
    if any(raw == n or raw.endswith("." + n) for n in names):
        return Refusal(f"{raw} is on your never-check list.")
    return Target("domain", raw)


def main_domain(target: Target) -> Target:
    """The registrable domain of a domain target (``a.b.example.com`` →
    ``example.com``); an IP stays as it is."""
    if target.kind != "domain":
        return target
    reg = registrable(target.value)
    return Target("domain", reg) if reg and "." in reg else target


# ─── the answer ─────────────────────────────────────────────────────

OK, NONE, ERROR = "ok", "none", "error"

# Error kinds, each with the sentence the owner reads.
ERRORS: dict[str, str] = {
    "no_key": "The VirusTotal key is not set.",
    "bad_key": "The key in the vault does not look like a VirusTotal key.",
    "refused": "VirusTotal refused the key.",
    "minute": "VirusTotal allows only a few checks a minute.",
    "daily": "Today's VirusTotal checks are used up.",
    "bad_request": "VirusTotal did not accept this name.",
    "busy": "VirusTotal is busy right now.",
    "no_answer": "VirusTotal did not answer.",
    "bad_answer": "VirusTotal's answer could not be read.",
}


@dataclass
class Report:
    """What NetSentry shows about one lookup; plain, already-cleaned values."""
    kind: str
    target: str
    status: str                                   # ok | none | error
    error: str = ""                               # a key of ERRORS
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    votes_harmless: int = 0
    votes_malicious: int = 0
    flagged_by: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    last_analysis: float = 0.0
    created: float = 0.0
    registrar: str = ""
    as_owner: str = ""
    asn: int = 0
    country: str = ""
    checked_at: float = 0.0
    cached: bool = False
    retry_in_s: int = 0

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected


_BAD_CHARS = re.compile("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_ENGINE_RE = re.compile(r"^[\w .+-]{1,40}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")


def _int(value: Any, high: int = 100000, low: int = -100000) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return int(max(low, min(high, value)))


def _text(value: Any, limit: int = 60) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(_BAD_CHARS.sub(" ", value).split())[:limit]


def _ts(value: Any, now: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value) if 0 < value <= now + 86400 else 0.0


def parse_report(target: Target, body: Any, now: float) -> Report:
    """A :class:`Report` from VirusTotal's JSON; unknown fields are ignored and
    every value is clamped, cleaned and cut."""
    attrs = {}
    if isinstance(body, dict) and isinstance(body.get("data"), dict):
        attrs = body["data"].get("attributes") or {}
    if not isinstance(attrs, dict):
        attrs = {}
    stats = attrs.get("last_analysis_stats") if isinstance(
        attrs.get("last_analysis_stats"), dict) else {}
    votes = attrs.get("total_votes") if isinstance(attrs.get("total_votes"), dict) else {}
    results = attrs.get("last_analysis_results") if isinstance(
        attrs.get("last_analysis_results"), dict) else {}
    flagged = []
    for name, res in results.items():
        if isinstance(res, dict) and res.get("category") in ("malicious", "suspicious"):
            engine = _text(res.get("engine_name") or name, 40)
            if _ENGINE_RE.match(engine) and engine not in flagged:
                flagged.append(engine)
    cats: list[str] = []
    raw_cats = attrs.get("categories") if isinstance(attrs.get("categories"), dict) else {}
    for value in raw_cats.values():
        text = _text(value, 40).lower()
        if text and text not in cats:
            cats.append(text)
    country = _text(attrs.get("country"), 10)
    report = Report(
        kind=target.kind, target=target.value, status=OK,
        malicious=_int(stats.get("malicious"), low=0),
        suspicious=_int(stats.get("suspicious"), low=0),
        harmless=_int(stats.get("harmless"), low=0),
        undetected=_int(stats.get("undetected"), low=0),
        reputation=_int(attrs.get("reputation")),
        votes_harmless=_int(votes.get("harmless"), low=0),
        votes_malicious=_int(votes.get("malicious"), low=0),
        flagged_by=flagged[:20], categories=cats[:5],
        last_analysis=_ts(attrs.get("last_analysis_date"), now),
        created=_ts(attrs.get("creation_date"), now),
        registrar=_text(attrs.get("registrar"), 40),
        as_owner=_text(attrs.get("as_owner"), 60),
        asn=_int(attrs.get("asn"), high=4294967295, low=0),
        country=country if _COUNTRY_RE.match(country) else "",
        checked_at=now)
    if not report.last_analysis:
        report.status = NONE
    return report


# ─── HTTP ───────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Any 3xx becomes an error: the key must never follow a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def default_opener() -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(_NoRedirect(),
                                       urllib.request.HTTPSHandler(context=context))


class _Failure(Exception):
    def __init__(self, kind: str, retry_in_s: int = 0, code: str = "") -> None:
        super().__init__(kind)
        self.kind = kind
        self.retry_in_s = retry_in_s
        self.code = code


def _error_code(body: bytes) -> str:
    try:
        data = json.loads(body[:4096].decode("utf-8", "replace"))
        code = data.get("error", {}).get("code", "")
    except Exception:
        return ""
    return code if isinstance(code, str) and re.fullmatch(r"[A-Za-z]{1,40}", code) else ""


def _seconds_to_utc_midnight(now: float) -> int:
    t = datetime.fromtimestamp(now, timezone.utc)
    nxt = (t + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return max(1, int((nxt - t).total_seconds()))


def key_fingerprint(key: str) -> str:
    """A short, one-way tag of the key, so a new key clears a "refused" mark."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


class VirusTotalClient:
    """One lookup at a time; at most one request per lookup; no retries.

    ``key`` is a callable returning the current key (or None) so a key set in
    the vault while NetSentry runs is used without a restart.
    """

    def __init__(self, key: Callable[[], str | None], state_dir: Path | str, *,
                 daily_budget: int = 100, per_minute: int = 4, cache_hours: float = 24,
                 timeout_s: float = 10, opener: Any = None,
                 clock: Callable[[], float] = time.time, base: str = BASE) -> None:
        self._key = key
        state = Path(state_dir)
        self._cache_file = state / "vt_cache.json"
        self._budget_file = state / "vt_budget.json"
        self.daily_budget = max(1, min(500, int(daily_budget)))
        self.per_minute = max(1, min(4, int(per_minute)))
        self.cache_s = max(1.0, min(168.0, float(cache_hours))) * 3600
        self.timeout_s = max(3.0, min(20.0, float(timeout_s)))
        self._opener = opener
        self._clock = clock
        self._base = base.rstrip("/")
        self._lock = threading.Lock()
        self._minute: list[float] = []

    # ─── public ──────────────────────────────────────────────────

    def current_key(self) -> str | None:
        try:
            key = self._key()
        except Exception:
            log.exception("virustotal: could not read the key")
            return None
        key = str(key or "").strip()
        return key or None

    def lookup(self, target: Target, *, fresh: bool = False) -> Report:
        """The report for ``target``: from the cache when it is recent enough
        (free), else one GET. Never raises."""
        with self._lock:
            now = self._clock()
            if not fresh:
                hit = self._cached(target, now)
                if hit is not None:
                    return hit
            key = self.current_key()
            refusal = self._refusal(key, now)
            if refusal is not None:
                return refusal_report(target, refusal, now)
            assert key is not None
            self._spend(now)
            try:
                body = self._get(target, key)
            except _Failure as f:
                return self._failed(target, f, key, now)
            report = parse_report(target, body, now)
            self._remember(target, report, now)
            log.info("virustotal: lookup ok (%s, %d left today)", target.kind,
                     self.left_today())
            return report

    def left_today(self) -> int:
        b = self._budget(self._clock())
        if b.get("blocked_until", 0) > self._clock():
            return 0
        return max(0, self.daily_budget - int(b.get("used", 0)))

    def used_today(self) -> int:
        return int(self._budget(self._clock()).get("used", 0))

    def used_this_month(self) -> int:
        return int(self._budget(self._clock()).get("month_used", 0))

    def key_refused_at(self) -> float:
        """When VirusTotal last refused the current key (0 = it hasn't)."""
        key = self.current_key()
        b = self._budget(self._clock())
        if not key or b.get("refused_key") != key_fingerprint(key):
            return 0.0
        return float(b.get("refused_at", 0) or 0)

    def recent(self, n: int = 8) -> list[Report]:
        """The newest cached answers (free to show again)."""
        now = self._clock()
        cache = read_json(self._cache_file, {})
        out = []
        for entry in sorted(cache.values(), key=lambda e: -float(e.get("checked_at", 0))
                            if isinstance(e, dict) else 0):
            report = _report_from(entry)
            if report is not None and now - report.checked_at < self.cache_s:
                report.cached = True
                out.append(report)
            if len(out) >= n:
                break
        return out

    # ─── limits ──────────────────────────────────────────────────

    def _refusal(self, key: str | None, now: float) -> _Failure | None:
        if not key:
            return _Failure("no_key")
        if not _KEY_RE.match(key):
            return _Failure("bad_key")
        b = self._budget(now)
        if b.get("refused_key") == key_fingerprint(key):
            return _Failure("refused")
        if float(b.get("blocked_until", 0)) > now:
            kind = b.get("blocked_kind") or "daily"
            return _Failure(kind, int(float(b["blocked_until"]) - now) + 1)
        if int(b.get("used", 0)) >= self.daily_budget:
            return _Failure("daily", _seconds_to_utc_midnight(now))
        self._minute = [t for t in self._minute if now - t < 60]
        if len(self._minute) >= self.per_minute:
            return _Failure("minute", int(60 - (now - self._minute[0])) + 1)
        return None

    def _spend(self, now: float) -> None:
        self._minute.append(now)
        b = self._budget(now)
        b["used"] = int(b.get("used", 0)) + 1
        b["month_used"] = int(b.get("month_used", 0)) + 1
        self._save_budget(b)

    def _budget(self, now: float) -> dict:
        t = datetime.fromtimestamp(now, timezone.utc)
        day, month = t.strftime("%Y-%m-%d"), t.strftime("%Y-%m")
        b = read_json(self._budget_file, {})
        if b.get("month") != month:
            b["month"], b["month_used"] = month, 0
        if b.get("day") != day:
            b["day"], b["used"] = day, 0
        return b

    def _save_budget(self, b: dict) -> None:
        try:
            write_json(self._budget_file, b, mode=0o600)
        except OSError:
            log.exception("virustotal: could not save the day's count")

    # ─── HTTP ────────────────────────────────────────────────────

    def _get(self, target: Target, key: str) -> Any:
        req = urllib.request.Request(f"{self._base}/{target.api_path}", method="GET")
        req.add_unredirected_header("x-apikey", key)
        req.add_header("Accept", "application/json")
        opener = self._opener or default_opener()
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise _Failure("no_answer", code=f"HTTP{status}")
                data = resp.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            try:
                body = e.read(4096) if e.fp is not None else b""
            except Exception:
                body = b""
            raise self._http_failure(e.code, _error_code(body)) from None
        except _Failure:
            raise
        except Exception as e:
            log.warning("virustotal: no answer (%s)", type(e).__name__)
            raise _Failure("no_answer") from None
        if len(data) > MAX_BODY:
            raise _Failure("bad_answer", code="TooLarge")
        try:
            return json.loads(data.decode("utf-8"))
        except ValueError:
            raise _Failure("bad_answer", code="NotJSON") from None

    def _http_failure(self, status: int, code: str) -> _Failure:
        if status in (401, 403):
            return _Failure("refused", code=code or f"HTTP{status}")
        if status == 404:
            return _Failure("not_found", code=code or "NotFoundError")
        if status == 429:
            if code == "TooManyRequestsError":
                return _Failure("minute", 60, code)
            return _Failure("daily", _seconds_to_utc_midnight(self._clock()), code)
        if status == 400:
            return _Failure("bad_request", code=code or "HTTP400")
        if status in (503, 504):
            return _Failure("busy", code=code or f"HTTP{status}")
        return _Failure("no_answer", code=code or f"HTTP{status}")

    def _failed(self, target: Target, f: _Failure, key: str, now: float) -> Report:
        log.warning("virustotal: lookup failed (%s, %s)", f.kind, f.code or "-")
        if f.kind == "not_found":
            report = Report(kind=target.kind, target=target.value, status=NONE,
                            checked_at=now)
            self._remember(target, report, now)
            return report
        b = self._budget(now)
        if f.kind == "refused":
            b["refused_key"], b["refused_at"] = key_fingerprint(key), now
            self._save_budget(b)
        elif f.kind in ("daily", "minute") and f.retry_in_s:
            b["blocked_until"], b["blocked_kind"] = now + f.retry_in_s, f.kind
            self._save_budget(b)
        return refusal_report(target, f, now)

    # ─── cache ───────────────────────────────────────────────────

    def _cached(self, target: Target, now: float) -> Report | None:
        entry = read_json(self._cache_file, {}).get(f"{target.kind}:{target.value}")
        report = _report_from(entry)
        if report is None:
            return None
        ttl = NOT_FOUND_TTL_S if report.status == NONE and not report.last_analysis \
            else self.cache_s
        if now - report.checked_at >= ttl:
            return None
        report.cached = True
        return report

    def _remember(self, target: Target, report: Report, now: float) -> None:
        cache = read_json(self._cache_file, {})
        cache[f"{target.kind}:{target.value}"] = asdict(report)
        fresh = {k: v for k, v in cache.items() if isinstance(v, dict)
                 and now - float(v.get("checked_at", 0)) < self.cache_s}
        if len(fresh) > CACHE_MAX:
            keep = sorted(fresh, key=lambda k: -float(fresh[k].get("checked_at", 0)))
            fresh = {k: fresh[k] for k in keep[:CACHE_MAX]}
        try:
            write_json(self._cache_file, fresh, mode=0o600)
        except OSError:
            log.exception("virustotal: could not save the cache")


def refusal_report(target: Target, f: Any, now: float) -> Report:
    return Report(kind=target.kind, target=target.value, status=ERROR,
                  error=getattr(f, "kind", "no_answer"),
                  retry_in_s=int(getattr(f, "retry_in_s", 0) or 0), checked_at=now)


def _report_from(entry: Any) -> Report | None:
    if not isinstance(entry, dict):
        return None
    try:
        known = {k: entry[k] for k in Report.__dataclass_fields__ if k in entry}
        report = Report(**known)
    except (TypeError, ValueError):
        return None
    return report if report.status in (OK, NONE) else None
