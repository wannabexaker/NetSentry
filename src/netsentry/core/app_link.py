"""
The files NetSentry and its read service share, and the rules for them.

The read service (tools/read-service) runs apart from NetSentry under its own
user. NetSentry writes ``export/`` (cards, the list of apps, the list of
reporters, the open pairing) and reads ``inbox/`` (use and refusals, the one
pairing request, the last report of each reporter). Whatever comes
from ``inbox/`` is untrusted: plain files only, limited in size, every field
checked, anything unexpected refuses the whole file.

No Telegram and no state in here; that is the ``connected_apps`` plugin. The
formats are described in docs/CONNECTED_APPS.md.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from .plugin import CARD_STATES, Card

CARDS_SCHEMA = "netsentry.cards/1"
APPS_SCHEMA = "netsentry.apps/1"
PAIRING_SCHEMA = "netsentry.pairing/1"
USAGE_SCHEMA = "netsentry.usage/1"
REQUEST_SCHEMA = "netsentry.pair-request/1"
REPORTERS_SCHEMA = "netsentry.reporters/1"
REPORT_SCHEMA = "netsentry.anydesk-report/1"

# A viewer may read the cards the owner ticked; a reporter may tell NetSentry about
# AnyDesk on its machine and sees nothing. Two lists, never one token on both.
VIEWER, REPORTER = "viewer", "reporter"

MAX_CARDS = 24
MAX_LINES = 20
TITLE_MAX = 60
TEXT_MAX = 200
MAX_FILE_BYTES = 64 * 1024
# The service adds AgeSec to what it passes on; the whole must stay under 64 KB.
MAX_CARDS_BYTES = MAX_FILE_BYTES - 256
APP_NAME_MAX = 40
MAX_WRONG_CODES = 5

# No 0/O, 1/I, 2/Z, 5/S, 8/B.
CODE_ALPHABET = "ACDEFGHJKLMNPQRTUVWXY34679"
CODE_LENGTH = 8

CARD_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
APP_ID = re.compile(r"[0-9a-f]{8}")
STABLE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")
_REASON = re.compile(r"[a-z-]{1,32}")
_COUNT_MAX = 10 ** 12


# ─── the code and the number ─────────────────────────────────────────
# code_hash and pairing_number exist a second time in the read service, which
# cannot import this; tests/test_read_service.py keeps the two in step.

def new_code() -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


def shown_code(code: str) -> str:
    return f"{code[:4]}-{code[4:]}"


def normal_code(code: str) -> str:
    return code.replace("-", "").replace(" ", "").upper()


def code_hash(code: str, salt: bytes) -> str:
    """Slow on purpose: the code is short."""
    return hashlib.scrypt(normal_code(code).encode("utf-8"), salt=salt,
                          n=2 ** 14, r=8, p=1, dklen=32).hex()


def pairing_number(pairing_id: str, token_hash: str, stable_id: str) -> str:
    """Six digits both screens show. Each part goes in with its length, so no two
    different requests are the same bytes."""
    data = b"netsentry-pair/1"
    for part in (pairing_id, token_hash, stable_id):
        raw = part.encode("utf-8")
        data += len(raw).to_bytes(4, "big") + raw
    digits = f"{int.from_bytes(hashlib.sha256(data).digest()[:8], 'big') % 1_000_000:06d}"
    return f"{digits[:3]} {digits[3:]}"


# ─── cards ───────────────────────────────────────────────────────────

def iso(ts: float | None) -> str | None:
    """Local time with its offset."""
    if not isinstance(ts, (int, float)) or isinstance(ts, bool):
        return None
    try:
        return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def cards_document(cards: Iterable[Card], clean: Callable[[Any, int], str], *, version: str,
                   interval_s: int, now: float) -> dict[str, Any]:
    """``netsentry.cards/1``: every string cleaned, everything within its limit.
    ``clean(text, limit)`` is read_access's ``Redactor.clean``."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for card in cards:
        if len(out) == MAX_CARDS:
            break
        if not CARD_ID.fullmatch(card.id) or card.id in seen:
            continue
        seen.add(card.id)
        out.append({
            "Id": card.id, "Title": clean(card.title, TITLE_MAX),
            "State": card.state if card.state in CARD_STATES else "unknown",
            "Summary": clean(card.summary, TEXT_MAX),
            "Lines": [{"Label": clean(label, TITLE_MAX), "Value": clean(value, TEXT_MAX)}
                      for label, value in card.lines[:MAX_LINES]],
            "Updated": iso(card.updated)})
    doc = {"Schema": CARDS_SCHEMA, "Generated": iso(now), "Version": version,
           "IntervalSec": interval_s, "Cards": out}
    while len(dump(doc)) > MAX_CARDS_BYTES:
        # The least important line of the longest card goes first.
        longest = max(out, key=lambda c: (len(c["Lines"]), len(dump(c))))
        if longest["Lines"]:
            longest["Lines"].pop()
        else:
            out.pop()
    return doc


def dump(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


# ─── writing export/ ─────────────────────────────────────────────────

def write_export(path: Path, data: dict[str, Any]) -> None:
    """Atomic and on disk when it returns: mode 0640, the folder's own group (the
    read service). The folder is made by deploy/install-read-service.sh, never
    here: with the wrong rights nobody, or everybody, could read it."""
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(dump(data))
        f.flush()
        if os.name == "posix":
            group = os.stat(path.parent).st_gid
            if os.fstat(f.fileno()).st_gid != group:
                os.fchown(f.fileno(), -1, group)
            os.fchmod(f.fileno(), 0o640)
        os.fsync(f.fileno())
    os.replace(tmp, path)
    if os.name == "posix":
        folder = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)


# ─── reading, trusting nothing ───────────────────────────────────────

def _no_constant(_name: str) -> None:
    raise ValueError("not JSON")


def read_untrusted(path: Path) -> dict[str, Any] | None:
    """One JSON object from a plain file of at most 64 KB. None: there is no such
    file. ValueError / OSError: there is one, but not like that."""
    if path.is_symlink():                       # O_NOFOLLOW does not exist everywhere
        raise ValueError("a link")
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_BINARY"):
        flags |= getattr(os, name, 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("not a plain file")
        raw = f.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("too large")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _need(ok: bool) -> None:
    if not ok:
        raise ValueError("unexpected content")


def _time(value: Any, now: float) -> float | None:
    """A moment that has passed; None for null, or for one that is still to come."""
    if value is None:
        return None
    _need(isinstance(value, (int, float)) and not isinstance(value, bool)
          and math.isfinite(value) and value >= 0)
    return float(value) if value <= now + 60 else None


def _count(value: Any) -> int:
    _need(type(value) is int and 0 <= value <= _COUNT_MAX)
    return value


@dataclass(frozen=True)
class PairRequest:
    app: str
    token_hash: str = field(repr=False)
    stable_id: str
    role: str = VIEWER                          # what the program asked for


def parse_request(data: dict[str, Any], pairing_id: str) -> PairRequest | None:
    """The request for this pairing; None when the file is about another one.
    ValueError: it is for this one, but not valid."""
    if data.get("Pairing") != pairing_id:
        return None
    app = data.get("App")
    _need(data.get("Schema") == REQUEST_SCHEMA and isinstance(app, str)
          and 0 < len(app) <= APP_NAME_MAX and app.isprintable()
          and matches(HEX64, data.get("TokenHash")) and matches(STABLE_ID, data.get("StableID"))
          and data.get("Role", VIEWER) in (VIEWER, REPORTER))   # a service before 0.49.0: none
    return PairRequest(app, data["TokenHash"], data["StableID"], data.get("Role", VIEWER))


@dataclass(frozen=True)
class Reporter:
    """A PC whose reporter the owner connected, for the plugin that shows its reports."""
    id: str
    stable_id: str                              # the machine: stays when it is connected again
    machine: str                                # its name in Tailscale
    created: float
    paused: bool


def parse_report(data: dict[str, Any], now: float) -> tuple[float, dict[str, Any]]:
    """When the service took the report, by this host's clock, and the report itself,
    still untrusted. ValueError: not a report, or from the future."""
    received, report = _time(data.get("Received"), now), data.get("Report")
    if data.get("Schema") != REPORT_SCHEMA or received is None or not isinstance(report, dict):
        raise ValueError("unexpected content")
    return received, report


@dataclass(frozen=True)
class AppUsage:
    last_used: float | None = None
    day: int = 0                                # requests in the last 24 hours
    refused: int = 0
    wrong_at: float | None = None               # last time another machine sent its token
    wrong_stable_id: str = ""


@dataclass(frozen=True)
class Usage:
    heartbeat: float
    apps: dict[str, AppUsage]
    pairing_id: str
    wrong_codes: int


def parse_usage(data: dict[str, Any], now: float) -> Usage:
    """ValueError unless every field is what it should be."""
    try:
        _need(data["Schema"] == USAGE_SCHEMA and isinstance(data["Apps"], dict)
              and isinstance(data["Pairing"], dict))
        heartbeat = _time(data["Heartbeat"], now)
        _need(heartbeat is not None)
        apps = {}
        for app_id, a in data["Apps"].items():
            _need(matches(APP_ID, app_id) and isinstance(a, dict))
            apps[app_id] = _app_usage(a, now)
        pairing_id = data["Pairing"]["Id"]
        _need(pairing_id == "" or matches(HEX32, pairing_id))
        return Usage(float(heartbeat or 0), apps, pairing_id, _count(data["Pairing"]["Wrong"]))
    except (KeyError, TypeError, AttributeError):
        raise ValueError("unexpected content") from None


def _app_usage(a: dict[str, Any], now: float) -> AppUsage:
    day = 0
    for hour, n in a["Hours"].items():
        _need(re.fullmatch(r"[0-9]{1,12}", hour) is not None)
        if now - int(hour) < 86400:
            day += _count(n)
    _need(all(matches(_REASON, reason) for reason in a["Refused"]))
    wrong, wrong_at, wrong_id = a["WrongMachine"], None, ""
    if wrong is not None:
        wrong_at, wrong_id = _time(wrong["At"], now), wrong["StableID"]
        _need(matches(STABLE_ID, wrong_id))
    return AppUsage(_time(a["LastUsed"], now), day,
                    sum(_count(n) for n in a["Refused"].values()), wrong_at, wrong_id)


# ─── Tailscale's own word on who is who ──────────────────────────────

@dataclass(frozen=True)
class Tailnet:
    """This machine's name, and the other machines of the same Tailscale user."""
    name: str
    peers: dict[str, str]                       # StableID → name
    online: frozenset[str] = frozenset()        # StableIDs Tailscale shows as online


def parse_tailnet(status: Any) -> Tailnet | None:
    """From ``tailscale status --json``; None while Tailscale is not up. Machines
    of other users, shared-in and tagged ones are left out, as the read service
    refuses them."""
    me = status.get("Self") if isinstance(status, dict) else None
    if not isinstance(me, dict) or status.get("BackendState") != "Running" or me.get("Tags"):
        return None
    name, tailnet = _split_dns(me.get("DNSName"))
    user = me.get("UserID")
    if not name or not tailnet or type(user) is not int or user == 0:
        return None
    peers, online = {}, set()
    for peer in (status.get("Peer") or {}).values():
        if not isinstance(peer, dict) or not matches(STABLE_ID, peer.get("ID")):
            continue
        label, its_tailnet = _split_dns(peer.get("DNSName"))
        if label and its_tailnet == tailnet and type(peer.get("UserID")) is int \
                and peer["UserID"] == user and not peer.get("Tags") and not peer.get("ShareeNode"):
            peers[peer["ID"]] = label
            if peer.get("Online") is True:
                online.add(peer["ID"])
    return Tailnet(name, peers, frozenset(online))


def _split_dns(dns_name: Any) -> tuple[str, str]:
    """``pc.example.ts.net.`` → ``("pc", "example.ts.net")``."""
    label, _, rest = (dns_name if isinstance(dns_name, str) else "").rstrip(".").partition(".")
    return label[:63], rest.lower()
