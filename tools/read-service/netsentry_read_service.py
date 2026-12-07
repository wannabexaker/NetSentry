#!/usr/bin/env python3
"""NetSentry read service — answers apps the owner connected, and takes one kind of
report from reporters he connected. It changes nothing and passes on no command.

It runs apart from NetSentry, as its own system user (``netsentry-read``,
deploy/netsentry-read.service), and never imports it. Two folders are all it
shares with NetSentry:

    <dir>/export/  written by NetSentry, only read here
        cards.json     the cards, already cleaned
        apps.json      who may ask: token hash, machine, allowed cards, paused
        reporters.json who may report: token hash, machine, paused
        pairing.json   the open pairing (salted hash of the code, for which role)
                       and how the last ones ended
    <dir>/inbox/   written here, read by NetSentry as untrusted input
        usage.json     heartbeat, use and refusals per app, wrong codes
        request.json   the one program that gave the right code
        anydesk-<id>.json   the last report of each reporter

So it can be asked to show cards, can take a report about AnyDesk, and can pass on
"this program would like to connect"; only NetSentry, after the owner's tap, can put
a program on a list. The two roles have two lists: a request looks only in the list
of its own route, so an app cannot report and a reporter sees nothing.

It listens on this machine's Tailscale IPv4 address and nowhere else. Every
request must come from a machine tailscaled can name, of the same Tailscale
user and tailnet as this one, and carry a token that belongs to that very
machine. The files are read again for every request: a removed app is refused
on its next one, and a file that is missing or damaged means 503, never an
older list kept in memory. Only a missing reporters.json is normal (a NetSentry
older than 0.49.0): there are no reporters then.

Standard library only; run it as ``python3 -I``. Tokens, codes, hashes and anything
from a report are never logged. The contract is in docs/CONNECTED_APPS.md.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import logging
import math
import os
import re
import signal
import socket
import stat
import sys
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer, ThreadingMixIn
from typing import Any, Callable
from urllib.parse import quote

log = logging.getLogger("netsentry-read")

API_VERSION = 1
DEFAULT_DIR = "/var/lib/netsentry-read"
DEFAULT_PORT = 8790
TAILSCALED_SOCKET = "/run/tailscale/tailscaled.sock"
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")

CARDS_SCHEMA = "netsentry.cards/1"
APPS_SCHEMA = "netsentry.apps/1"
PAIRING_SCHEMA = "netsentry.pairing/1"
USAGE_SCHEMA = "netsentry.usage/1"
REQUEST_SCHEMA = "netsentry.pair-request/1"
REPORTERS_SCHEMA = "netsentry.reporters/1"
REPORT_SCHEMA = "netsentry.anydesk-report/1"    # the file in inbox/
ANYDESK_SCHEMA = "netsentry.anydesk/1"          # what a reporter sends
VIEWER, REPORTER = "viewer", "reporter"

MAX_FILE_BYTES = 64 * 1024
MAX_LINE_BYTES = 2 * 1024
MAX_BODY_BYTES = 2 * 1024
MAX_REQUEST_BYTES = 10 * 1024    # first line, headers and body together
MAX_REPORT_BYTES = 16 * 1024    # the body of a report, once its token was accepted
MAX_CONNECTIONS = 16
MAX_CONNECTIONS_PER_ADDRESS = 4
CONNECTION_S = 10.0             # a whole request, however slowly it is sent
REQUESTS_PER_MINUTE = 60
PAIR_POSTS_PER_HOUR = 10
REPORTS_PER_MINUTE = 12
WHOIS_CACHE_S = 30.0
WATCH_EVERY_S = 15.0            # usage file + "is this still our address?"
HEARTBEAT_EVERY_S = 60.0
HOURS_KEPT = 48
MAX_WRONG_CODES = 5
PAIRING_GRACE_S = 15.0          # NetSentry may need a moment to take a request up
APP_NAME_MAX = 40

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_APP_ID = re.compile(r"[0-9a-f]{8}")
_STABLE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CARD_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_STATES = ("ok", "attention", "bad", "unknown")
_REPORT_FILE = re.compile(r"\.?anydesk-([0-9a-f]{8})\.json(?:\.tmp)?")
_PEER = re.compile(r"[0-9]{6,12}")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_VERSION = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,5}){1,3}")
_PROFILE = re.compile(r"[A-Za-z0-9_-]{1,40}")

MESSAGES = {
    "bad-request": "The request could not be read.",
    "too-large": "The request is too large.",
    "not-json": "Send Content-Type: application/json.",
    "not-found": "There is nothing here.",
    "wrong-method": "That method is not used here.",
    "rate-limited": "Too many requests. Try again later.",
    "no-identity": "Tailscale did not say which machine is calling. Try again later.",
    "unknown-machine": "This machine is not accepted.",
    "no-token": "Send Authorization: Bearer <token>.",
    "unknown-token": "This token is not connected.",
    "wrong-machine": "This token belongs to another machine.",
    "paused": "This app is paused in NetSentry.",
    "not-ready": "NetSentry's data is not available. Try again later.",
    "no-pairing": "No connection is open. Start one in NetSentry.",
    "wrong-code": "The code is not right.",
    "token-in-use": "Make a new token for each connection.",
    "wrong-role": "This code is for another kind of program. Start again in NetSentry.",
    "error": "Something went wrong.",
}


class Refuse(Exception):
    """Ends a request with an error answer."""

    def __init__(self, status: int, code: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(code)
        self.status, self.code, self.headers = status, code, headers or {}


class NotReady(Exception):
    """An export file is missing or not what it should be (says which, never what)."""


class TooLarge(http.client.HTTPException):
    """More bytes than a request may have."""


# ─── files ───────────────────────────────────────────────────────────

def _no_constant(_name: str) -> None:
    raise ValueError("not JSON")


def read_json_file(path: Path) -> dict[str, Any]:
    """One JSON object from a plain file of limited size; OSError/ValueError otherwise."""
    if path.is_symlink():                       # O_NOFOLLOW does not exist everywhere
        raise ValueError("a link")
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_BINARY"):
        flags |= getattr(os, name, 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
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


def write_json_file(path: Path, data: dict[str, Any]) -> None:
    """Atomic; readable by this user and its group (NetSentry) only."""
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(dump(data))
    os.replace(tmp, path)


def dump(data: dict[str, Any]) -> bytes:
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def _text(value: Any, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _need(ok: bool) -> None:
    if not ok:
        raise ValueError("unexpected content")


# ─── what NetSentry exports ──────────────────────────────────────────

@dataclass(frozen=True)
class App:
    id: str
    stable_id: str
    token_hash: str = field(repr=False)
    cards: frozenset[str]
    paused: bool


@dataclass(frozen=True)
class Pairing:
    id: str
    salt: bytes = field(repr=False)
    code_hash: str = field(repr=False)
    expires: float
    role: str                                   # what the owner chose to connect


@dataclass(frozen=True)
class PairingFile:
    open: Pairing | None
    done: tuple[tuple[str, str, str], ...] = field(repr=False)    # token hash, StableID, result


class Export:
    """Reads NetSentry's files anew every time; keeps nothing."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def _load(self, name: str, parse: Callable[[dict[str, Any]], Any]) -> Any:
        try:
            return parse(read_json_file(self._folder / name))
        except (OSError, ValueError, TypeError, KeyError, OverflowError) as exc:
            raise NotReady(f"{name}: {type(exc).__name__}") from None

    def apps(self) -> list[App]:
        return self._load("apps.json", _parse_apps)

    def reporters(self) -> list[App]:
        """Who may report. No file: NetSentry knows of no reporters (yet)."""
        try:
            (self._folder / "reporters.json").lstat()
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise NotReady(f"reporters.json: {type(exc).__name__}") from None
        return self._load("reporters.json", _parse_reporters)

    def listed(self, role: str) -> list[App]:
        return self.reporters() if role == REPORTER else self.apps()

    def cards(self) -> dict[str, Any]:
        return self._load("cards.json", _parse_cards)

    def pairing(self) -> PairingFile:
        return self._load("pairing.json", _parse_pairing)


def _parse_apps(data: dict[str, Any]) -> list[App]:
    _need(data["Schema"] == APPS_SCHEMA and _matches(_HEX32, data["Revision"])
          and isinstance(data["Apps"], list))
    apps = []
    for a in data["Apps"]:
        _need(isinstance(a, dict) and _matches(_APP_ID, a["Id"])
              and _matches(_STABLE_ID, a["StableID"]) and _matches(_HEX64, a["TokenHash"])
              and isinstance(a["Cards"], list) and all(_matches(_CARD_ID, c) for c in a["Cards"])
              and isinstance(a["Paused"], bool))
        apps.append(App(a["Id"], a["StableID"], a["TokenHash"], frozenset(a["Cards"]), a["Paused"]))
    _need(len({a.id for a in apps}) == len({a.token_hash for a in apps}) == len(apps))
    return apps


def _parse_reporters(data: dict[str, Any]) -> list[App]:
    """Like the apps, without cards: there is nothing a reporter may see."""
    _need(data["Schema"] == REPORTERS_SCHEMA and _matches(_HEX32, data["Revision"])
          and isinstance(data["Reporters"], list))
    found = []
    for r in data["Reporters"]:
        _need(isinstance(r, dict) and _matches(_APP_ID, r["Id"])
              and _matches(_STABLE_ID, r["StableID"]) and _matches(_HEX64, r["TokenHash"])
              and isinstance(r["Paused"], bool))
        found.append(App(r["Id"], r["StableID"], r["TokenHash"], frozenset(), r["Paused"]))
    _need(len({r.id for r in found}) == len({r.token_hash for r in found}) == len(found))
    return found


def _parse_cards(data: dict[str, Any]) -> dict[str, Any]:
    _need(data["Schema"] == CARDS_SCHEMA and _text(data["Version"], 40)
          and _number(data["IntervalSec"]) and isinstance(data["Cards"], list))
    _need(datetime.fromisoformat(data["Generated"]).tzinfo is not None)
    for c in data["Cards"]:
        _need(isinstance(c, dict) and _matches(_CARD_ID, c["Id"]) and _text(c["Title"], 60)
              and c["State"] in _STATES and _text(c["Summary"], 200)
              and (c["Updated"] is None or _text(c["Updated"], 40))
              and isinstance(c["Lines"], list))
        for line in c["Lines"]:
            _need(isinstance(line, dict) and _text(line["Label"], 60) and _text(line["Value"], 200))
    return data


def _parse_pairing(data: dict[str, Any]) -> PairingFile:
    _need(data["Schema"] == PAIRING_SCHEMA and isinstance(data["Done"], list))
    opened, current = data["Open"], None
    if opened is not None:
        _need(isinstance(opened, dict) and _matches(_HEX32, opened["Id"])
              and _matches(_HEX32, opened["Salt"]) and _matches(_HEX64, opened["CodeHash"])
              and _number(opened["Expires"])
              and opened.get("Role", VIEWER) in (VIEWER, REPORTER))     # none before 0.49.0
        current = Pairing(opened["Id"], bytes.fromhex(opened["Salt"]), opened["CodeHash"],
                          float(opened["Expires"]), opened.get("Role", VIEWER))
    done = []
    for d in data["Done"]:
        _need(isinstance(d, dict) and _matches(_HEX64, d["TokenHash"])
              and _matches(_STABLE_ID, d["StableID"]) and d["Result"] in ("refused", "expired"))
        done.append((d["TokenHash"], d["StableID"], d["Result"]))
    return PairingFile(current, tuple(done))


# ─── pairing: the same two calculations as in NetSentry's connected_apps ──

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


def clean_name(value: str) -> str:
    """One line of visible characters (no controls, zero-width or direction marks)."""
    return " ".join("".join(
        " " if unicodedata.category(ch)[0] in "CZ" else ch for ch in value).split())


# ─── a report about AnyDesk ──────────────────────────────────────────
# The JSON of pc-agent's ``anydesk status`` and nothing else. NetSentry parses what
# is stored here once more and trusts none of it.

def _maybe(ok: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda value: value is None or ok(value)


def _one_of(*allowed: str) -> Callable[[Any], bool]:
    return lambda value: isinstance(value, str) and value in allowed


def _count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 1_000_000


def _flag(value: Any) -> bool:
    return isinstance(value, bool)


def _utc(value: Any) -> bool:
    if not _matches(_UTC, value):
        return False
    datetime.fromisoformat(value[:-1])          # ValueError: no such day or hour
    return True


def _list_of(ok: Callable[[Any], bool], most: int) -> Callable[[Any], bool]:
    return lambda value: isinstance(value, list) and len(value) <= most and all(map(ok, value))


def _object(**fields: Callable[[Any], bool]) -> Callable[[Any], bool]:
    """Exactly these fields, each as it should be."""
    return lambda value: (isinstance(value, dict) and value.keys() == fields.keys()
                          and all(ok(value[name]) for name, ok in fields.items()))


_SESSION: dict[str, Callable[[Any], bool]] = {
    "dir": _one_of("in", "out"), "peer": _maybe(lambda v: _matches(_PEER, v)),
    "alias": lambda v: _text(v, 40), "auth": _maybe(_one_of("user", "password", "token"))}
_REPORT = _object(
    schema=_one_of(ANYDESK_SCHEMA), time=_utc, install=_one_of("service", "portable", "none"),
    version=_maybe(lambda v: _matches(_VERSION, v)), signer_ok=_maybe(_flag),
    running=_maybe(_flag), online=_maybe(_flag), off_until=_maybe(_utc), processes=_maybe(_count),
    trace=_one_of("ok", "missing", "unreadable", "unfamiliar"),
    unexplained=_maybe(_one_of("backend", "other")),
    active=_maybe(_list_of(_object(since=_utc, **_SESSION), 10)),
    recent=_list_of(_object(start=_utc, end=_maybe(_utc), **_SESSION), 20),
    settings=_maybe(_object(
        acl=_maybe(_flag), acl_count=_count,
        interactive=_maybe(_one_of("always", "window", "never", "default")),
        direct=_maybe(_one_of("on", "off", "default")),
        password_profiles=_list_of(lambda v: _matches(_PROFILE, v), 10),
        fingerprint=_maybe(lambda v: _matches(_HEX64, v)))))


def _clean_alias(value: str) -> str:
    """A visitor chose it. Cleaned, not refused: a name must not stop the reports."""
    return " ".join("".join(ch if unicodedata.category(ch)[0] in "LN" or ch in "._@-" else " "
                            for ch in value).split())


def _no_twins(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a field twice")
    return out


def parse_report(raw: bytes) -> dict[str, Any]:
    """The report; ValueError when anything in it is not as it should be."""
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constant,
                          object_pairs_hook=_no_twins)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    _need(_REPORT(data))
    for session in (*(data["active"] or ()), *data["recent"]):
        session["alias"] = _clean_alias(session["alias"])
    return data


# ─── who is calling ──────────────────────────────────────────────────

@dataclass(frozen=True)
class Self:
    """This machine, as tailscaled describes it."""
    address: str
    stable_id: str
    user: int
    tailnet: str


@dataclass(frozen=True)
class Machine:
    stable_id: str
    name: str


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("local-tailscaled.sock", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)   # type: ignore[attr-defined]
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def local_api(path: str, socket_path: str = TAILSCALED_SOCKET) -> tuple[int, Any]:
    """(HTTP status, parsed JSON) from tailscaled; OSError/ValueError when it fails."""
    connection = _UnixConnection(socket_path, timeout=3.0)
    try:
        connection.request("GET", path)
        answer = connection.getresponse()
        raw = answer.read((1 << 20) + 1)
        if answer.status != 200:
            return answer.status, None
        if len(raw) > 1 << 20:
            raise ValueError("too large")
        return 200, json.loads(raw)
    except (http.client.HTTPException, RecursionError) as exc:
        raise ValueError(type(exc).__name__) from None
    finally:
        connection.close()


def _tailnet_of(dns_name: Any) -> str:
    """``pc.example.ts.net.`` → ``example.ts.net``."""
    return dns_name.rstrip(".").partition(".")[2].lower() if isinstance(dns_name, str) else ""


class Tailscale:
    """Asks tailscaled who this machine is and who is calling. No answer is no."""

    def __init__(self, lookup: Callable[[str], tuple[int, Any]] = local_api,
                 mono: Callable[[], float] = time.monotonic) -> None:
        self._lookup, self._mono = lookup, mono
        self._cache: dict[str, tuple[float, Machine | None]] = {}
        self._lock = threading.Lock()

    def me(self) -> Self | None:
        """This machine now; None while Tailscale is not up (or tagged: a tagged
        machine has no user to compare callers with). OSError/ValueError: no answer."""
        status, data = self._lookup("/localapi/v0/status?peers=false")
        if status != 200 or not isinstance(data, dict):
            raise ValueError("no status")
        node = data.get("Self")
        if data.get("BackendState") != "Running" or not isinstance(node, dict) or node.get("Tags"):
            return None
        address = next((a for a in node.get("TailscaleIPs") or []
                        if isinstance(a, str) and is_tailscale_ipv4(a)), "")
        user, tailnet = node.get("UserID"), _tailnet_of(node.get("DNSName"))
        if not address or not tailnet or type(user) is not int or user == 0 \
                or not _matches(_STABLE_ID, node.get("ID")):
            return None
        return Self(address, node["ID"], user, tailnet)

    def who(self, address: str, port: int, me: Self) -> Machine:
        """The machine behind a connection, or Refuse."""
        now = self._mono()
        with self._lock:
            kept = self._cache.get(address)
        if kept is not None and now - kept[0] < WHOIS_CACHE_S:
            machine = kept[1]
        else:
            try:
                status, data = self._lookup(
                    f"/localapi/v0/whois?addr={quote(f'{address}:{port}', safe='')}")
            except (OSError, ValueError):
                raise Refuse(503, "no-identity") from None
            if status not in (200, 404):
                raise Refuse(503, "no-identity")
            machine = _accepted(data, address, me) if status == 200 else None
            with self._lock:
                if len(self._cache) >= 1024:
                    self._cache.clear()
                self._cache[address] = (now, machine)
        if machine is None:
            raise Refuse(403, "unknown-machine")
        return machine


def _accepted(data: Any, address: str, me: Self) -> Machine | None:
    """The caller, if it is another machine of this machine's own user and tailnet."""
    node = data.get("Node") if isinstance(data, dict) else None
    if not isinstance(node, dict) or not _matches(_STABLE_ID, node.get("StableID")):
        return None
    info = node.get("Hostinfo")
    shared = node.get("Sharer") or (isinstance(info, dict) and info.get("ShareeNode"))
    if type(node.get("User")) is not int or node["User"] != me.user or node.get("Tags") or shared \
            or _tailnet_of(node.get("Name")) != me.tailnet:
        return None
    # Our own address would mean something here passes on other machines' requests.
    if node["StableID"] == me.stable_id or f"{address}/32" not in (node.get("Addresses") or []):
        return None
    name = node.get("ComputedName")
    name = clean_name(name)[:63] if isinstance(name, str) else ""
    return Machine(node["StableID"], name) if name else None


def is_tailscale_ipv4(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and ip in TAILSCALE_NET


# ─── limits and counters ─────────────────────────────────────────────

class Limiter:
    """At most ``limit`` events per ``window`` seconds for each key."""

    def __init__(self, limit: int, window: float, mono: Callable[[], float]) -> None:
        self._limit, self._window, self._mono = limit, window, mono
        self._seen: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._mono()
        with self._lock:
            if len(self._seen) >= 1024:
                self._seen = {k: q for k, q in self._seen.items() if now - q[-1] < self._window}
                if key not in self._seen and len(self._seen) >= 1024:
                    return False
            times = self._seen.setdefault(key, deque())
            while times and now - times[0] >= self._window:
                times.popleft()
            if len(times) >= self._limit:
                return False
            times.append(now)
            return True


class Usage:
    """``usage.json``: what NetSentry shows and warns about. Survives a restart,
    so restarting does not give anyone five fresh tries at the code."""

    def __init__(self, path: Path, now: Callable[[], float]) -> None:
        self._path, self._now = path, now
        self._lock = threading.RLock()
        self._dirty = True
        self._written = 0.0
        self._apps: dict[str, dict[str, Any]] = {}
        self._refused: dict[str, int] = {}
        self._pairing: dict[str, Any] = {"Id": "", "Wrong": 0}
        try:
            self._restore(read_json_file(path))
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            pass                                # first start, or damaged: count from zero

    def _restore(self, data: dict[str, Any]) -> None:
        pairing = data["Pairing"]
        if _matches(_HEX32, pairing["Id"]) and type(pairing["Wrong"]) is int:
            self._pairing = {"Id": pairing["Id"], "Wrong": pairing["Wrong"]}
        for app_id, a in data["Apps"].items():
            if _matches(_APP_ID, app_id):
                self._apps[app_id] = {
                    "LastUsed": a["LastUsed"] if _number(a["LastUsed"]) else None,
                    "Hours": {str(int(h)): int(n) for h, n in a["Hours"].items()},
                    "Refused": {k: int(n) for k, n in a["Refused"].items() if k in MESSAGES},
                    "WrongMachine": a["WrongMachine"]}
        self._refused = {str(k): int(v) for k, v in data["Refused"].items() if k in MESSAGES}

    def _app(self, app_id: str) -> dict[str, Any]:
        return self._apps.setdefault(app_id, {"LastUsed": None, "Hours": {}, "Refused": {},
                                              "WrongMachine": None})

    def used(self, app_id: str) -> None:
        now = self._now()
        with self._lock:
            app, hour = self._app(app_id), str(int(now // 3600) * 3600)
            app["LastUsed"] = round(now)
            app["Hours"][hour] = app["Hours"].get(hour, 0) + 1
            for old in sorted(app["Hours"], key=int)[:-HOURS_KEPT]:
                del app["Hours"][old]
            self._dirty = True

    def refused(self, code: str, app_id: str = "", machine: Machine | None = None) -> None:
        with self._lock:
            counts = self._app(app_id)["Refused"] if app_id else self._refused
            counts[code] = counts.get(code, 0) + 1
            if app_id and code == "wrong-machine" and machine is not None:
                self._app(app_id)["WrongMachine"] = {
                    "At": round(self._now()), "StableID": machine.stable_id, "Machine": machine.name}
            self._dirty = True

    def wrong_codes(self, pairing_id: str) -> int:
        with self._lock:
            return self._pairing["Wrong"] if self._pairing["Id"] == pairing_id else 0

    def wrong_code(self, pairing_id: str) -> None:
        """Counted and on disk before the caller hears about it."""
        with self._lock:
            self._pairing = {"Id": pairing_id, "Wrong": self.wrong_codes(pairing_id) + 1}
            self._dirty = True
            self.flush()

    def flush(self, known: set[str] | None = None) -> None:
        """Write if something changed or the heartbeat is due; ``known``: the app
        ids that still exist."""
        with self._lock:
            now = self._now()
            if known is not None and set(self._apps) - known:
                self._apps = {k: v for k, v in self._apps.items() if k in known}
                self._dirty = True
            if not self._dirty and 0 <= now - self._written < HEARTBEAT_EVERY_S:
                return
            write_json_file(self._path, {
                "Schema": USAGE_SCHEMA, "Heartbeat": round(now), "Apps": self._apps,
                "Refused": self._refused, "Pairing": self._pairing})
            self._dirty, self._written = False, now


# ─── the answers ─────────────────────────────────────────────────────

class Api:
    """Everything between "a request came in" and "this is the answer"."""

    ROUTES = {"/v1/capabilities": ("GET",), "/v1/cards": ("GET",), "/v1/pair": ("GET", "POST"),
              "/v1/report/pair": ("GET", "POST"), "/v1/report/anydesk": ("POST",)}
    # The route says what a program wants to become; the owner's choice must agree.
    PAIR_ROLES = {"/v1/pair": VIEWER, "/v1/report/pair": REPORTER}

    def __init__(self, folder: Path, tailscale: Tailscale, me: Self, *,
                 now: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic) -> None:
        self.tailscale, self.me = tailscale, me
        self.export = Export(folder / "export")
        self._inbox = folder / "inbox"
        self._request_file = folder / "inbox" / "request.json"
        self.usage = Usage(folder / "inbox" / "usage.json", now)
        self._now = now
        self._requests = Limiter(REQUESTS_PER_MINUTE, 60.0, mono)
        self._pair_posts = Limiter(PAIR_POSTS_PER_HOUR, 3600.0, mono)
        self._reports = Limiter(REPORTS_PER_MINUTE, 60.0, mono)
        self._pair_lock = threading.Lock()      # one code is checked at a time
        self._report_lock = threading.Lock()    # one report is stored, or old ones removed

    def answer(self, method: str, path: str, headers: Any, address: str, port: int,
               body: Callable[[int], bytes]) -> tuple[int, dict[str, Any]]:
        """(status, JSON) or Refuse. ``body`` (given the most bytes it may have) is
        only called when one is wanted."""
        try:
            # A tailnet machine has one IPv4 address, so this is per machine, and
            # it also keeps strangers from making us ask tailscaled without end.
            if not self._requests.allow(address):
                raise Refuse(429, "rate-limited", {"Retry-After": "60"})
            machine = self.tailscale.who(address, port, self.me)
            allowed = self.ROUTES.get(path)
            if allowed is None:
                raise Refuse(404, "not-found")
            if method not in allowed:
                raise Refuse(405, "wrong-method", {"Allow": ", ".join(allowed)})
            role = self.PAIR_ROLES.get(path)
            if role is not None:
                return self._pair(role, headers, machine, body) if method == "POST" \
                    else self._pair_state(role, headers, machine)
            if path == "/v1/report/anydesk":
                return self._report(headers, machine, body)
            return self._read(path, headers, machine)
        except NotReady as exc:
            log.warning("not ready: %s", exc)
            refusal = Refuse(503, "not-ready", {"Retry-After": "60"})
        except Refuse as exc:
            refusal = exc
        if refusal.code not in ("wrong-machine", "paused"):     # those count for the app
            self.usage.refused(refusal.code)
        raise refusal

    # ─── reading cards ───────────────────────────────────────────

    def _read(self, path: str, headers: Any, machine: Machine) -> tuple[int, dict[str, Any]]:
        app = self._caller(VIEWER, headers, machine)
        data = self.export.cards()
        cards = [c for c in data["Cards"] if c["Id"] in app.cards]
        age = int(self._now() - datetime.fromisoformat(data["Generated"]).timestamp())
        common = {"Generated": data["Generated"], "AgeSec": max(0, age),
                  "Version": data["Version"], "IntervalSec": data["IntervalSec"]}
        self.usage.used(app.id)
        if path == "/v1/cards":
            return 200, {"Schema": CARDS_SCHEMA, **common, "Cards": cards}
        return 200, {"Schema": "netsentry.capabilities/1", "ApiVersion": API_VERSION, **common,
                     "Cards": [{"Id": c["Id"], "Title": c["Title"]} for c in cards]}

    def _caller(self, role: str, headers: Any, machine: Machine) -> App:
        """Whose token this is, looked up in the list of this role only, or Refuse."""
        token_hash = _bearer_hash(headers)
        app = _app_with(self.export.listed(role), token_hash)
        if app is None:
            raise Refuse(401, "unknown-token", {"WWW-Authenticate": "Bearer"})
        self._right_machine(app, machine)
        if app.paused:
            self.usage.refused("paused", app.id)
            raise Refuse(403, "paused")
        return app

    def _right_machine(self, app: App, machine: Machine) -> None:
        if not hmac.compare_digest(app.stable_id.encode(), machine.stable_id.encode()):
            self.usage.refused("wrong-machine", app.id, machine)
            raise Refuse(403, "wrong-machine")

    # ─── taking a report ─────────────────────────────────────────

    def _report(self, headers: Any, machine: Machine,
                body: Callable[[int], bytes]) -> tuple[int, dict[str, Any]]:
        """Store it for NetSentry. The answer is always the same and holds nothing."""
        reporter = self._caller(REPORTER, headers, machine)
        if not self._reports.allow(reporter.id):
            raise Refuse(429, "rate-limited", {"Retry-After": "60"})
        _need_json(headers)
        try:
            report = parse_report(body(MAX_REPORT_BYTES))
        except ValueError:
            raise Refuse(400, "bad-request") from None
        with self._report_lock:
            # Again: the owner may have removed or paused it while the body came in.
            reporter = self._caller(REPORTER, headers, machine)
            self._save(lambda: write_json_file(self._inbox / f"anydesk-{reporter.id}.json", {
                "Schema": REPORT_SCHEMA, "Received": round(self._now(), 3), "Report": report}))
        self.usage.used(reporter.id)
        return 200, {"Schema": "netsentry.taken/1"}

    def _drop_old_reports(self) -> set[str]:
        """Remove the files of reporters that are gone; the ids of those that are not."""
        with self._report_lock:
            known = {r.id for r in self.export.reporters()}
            for path in self._inbox.iterdir():
                name = _REPORT_FILE.fullmatch(path.name)
                if name is not None and name[1] not in known:
                    path.unlink(missing_ok=True)
        return known

    # ─── pairing ─────────────────────────────────────────────────

    def _pair(self, role: str, headers: Any, machine: Machine,
              body: Callable[[int], bytes]) -> tuple[int, dict[str, Any]]:
        if not self._pair_posts.allow(machine.stable_id):
            raise Refuse(429, "rate-limited", {"Retry-After": "3600"})
        code, name, token_hash = _pair_body(headers, body)
        with self._pair_lock:
            pairing = self.export.pairing().open
            if pairing is None or self._now() >= pairing.expires \
                    or self.usage.wrong_codes(pairing.id) >= MAX_WRONG_CODES \
                    or (self._last_request() or {}).get("Pairing") == pairing.id:
                raise Refuse(409, "no-pairing")
            if not hmac.compare_digest(code_hash(code, pairing.salt), pairing.code_hash):
                self._save(lambda: self.usage.wrong_code(pairing.id))
                raise Refuse(403, "wrong-code")
            if pairing.role != role:            # the code stays good for the right program
                raise Refuse(409, "wrong-role")
            if _app_with(self.export.listed(role), token_hash) is not None:
                raise Refuse(409, "token-in-use")
            self._save(lambda: write_json_file(self._request_file, {
                "Schema": REQUEST_SCHEMA, "Pairing": pairing.id, "Role": role, "App": name,
                "TokenHash": token_hash, "StableID": machine.stable_id,
                "Machine": machine.name, "At": round(self._now())}))
        log.info("a program gave the right code and waits for the owner")
        return 202, _pending(pairing.id, token_hash, machine)

    def _pair_state(self, role: str, headers: Any,
                    machine: Machine) -> tuple[int, dict[str, Any]]:
        token_hash = _bearer_hash(headers)
        app = _app_with(self.export.listed(role), token_hash)
        if app is not None:
            self._right_machine(app, machine)
            return 200, _state("allowed")
        pairing = self.export.pairing()
        for done_hash, stable_id, result in reversed(pairing.done):
            if hmac.compare_digest(done_hash, token_hash) and stable_id == machine.stable_id:
                return 200, _state(result)
        request = self._last_request()
        if request is None or not hmac.compare_digest(request["TokenHash"], token_hash) \
                or request["StableID"] != machine.stable_id \
                or request.get("Role", VIEWER) != role:
            raise Refuse(401, "unknown-token", {"WWW-Authenticate": "Bearer"})
        current = pairing.open
        if current is not None and current.id == request["Pairing"] \
                and self._now() < current.expires + PAIRING_GRACE_S:
            return 200, _pending(current.id, token_hash, machine)
        return 200, _state("expired")

    def _last_request(self) -> dict[str, Any] | None:
        """Our own request.json: which pairing was used, and by whom. A damaged
        one counts as none: NetSentry takes only the first request of a pairing."""
        try:
            data = read_json_file(self._request_file)
        except (OSError, ValueError):
            return None
        if _matches(_HEX32, data.get("Pairing")) and _matches(_HEX64, data.get("TokenHash")) \
                and _matches(_STABLE_ID, data.get("StableID")):
            return data
        return None

    @staticmethod
    def _save(write: Callable[[], None]) -> None:
        try:
            write()
        except OSError as exc:
            raise NotReady(f"inbox: {type(exc).__name__}") from None

    # ─── housekeeping ────────────────────────────────────────────

    def flush(self) -> None:
        known: set[str] | None
        try:
            reporters = self._drop_old_reports()
            known = reporters | {a.id for a in self.export.apps()}
        except NotReady:
            known = None
        except OSError as exc:
            log.warning("old reports could not be removed: %s", type(exc).__name__)
            known = None
        try:
            self.usage.flush(known)
        except OSError as exc:
            log.warning("usage.json could not be written: %s", type(exc).__name__)


def _bearer_hash(headers: Any) -> str:
    values = headers.get_all("Authorization") or []
    scheme, _, token = (values[0] if len(values) == 1 else "").partition(" ")
    if scheme.lower() != "bearer" or not _TOKEN.fullmatch(token):
        raise Refuse(401, "no-token", {"WWW-Authenticate": "Bearer"})
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _app_with(apps: list[App], token_hash: str) -> App | None:
    found = None
    for app in apps:                            # all of them, whichever matches
        if hmac.compare_digest(app.token_hash, token_hash):
            found = app
    return found


def _need_json(headers: Any) -> None:
    kind, _, _ = (headers.get("Content-Type") or "").partition(";")
    if kind.strip().lower() != "application/json":
        raise Refuse(415, "not-json")


def _pair_body(headers: Any, body: Callable[[int], bytes]) -> tuple[str, str, str]:
    _need_json(headers)
    try:
        data = json.loads(body(MAX_BODY_BYTES).decode("utf-8"), parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Refuse(400, "bad-request") from None
    if not isinstance(data, dict):
        raise Refuse(400, "bad-request")
    code, name, token_hash = data.get("Code"), data.get("App"), data.get("TokenHash")
    if not _text(code, 20) or not _text(name, APP_NAME_MAX) or not isinstance(token_hash, str) \
            or not _HEX64.fullmatch(token_hash.lower()):
        raise Refuse(400, "bad-request")
    name = clean_name(name)
    try:
        code.encode("utf-8")
    except UnicodeEncodeError:                  # half a surrogate pair
        raise Refuse(400, "bad-request") from None
    if not name:
        raise Refuse(400, "bad-request")
    return code, name, token_hash.lower()


def _state(state: str) -> dict[str, Any]:
    return {"Schema": "netsentry.pair/1", "State": state}


def _pending(pairing_id: str, token_hash: str, machine: Machine) -> dict[str, Any]:
    return {**_state("pending"), "Number": pairing_number(pairing_id, token_hash, machine.stable_id),
            "PairingId": pairing_id, "StableID": machine.stable_id}


# ─── HTTP ────────────────────────────────────────────────────────────

class _Limited(io.RawIOBase):
    """Reads a socket until a number of bytes or a moment in time is reached."""

    def __init__(self, sock: socket.socket, limit: int, deadline: float) -> None:
        self._sock, self._left, self._deadline = sock, limit, deadline

    def readable(self) -> bool:
        return True

    def allow(self, more: int) -> None:
        self._left += more

    def readinto(self, buffer: Any) -> int:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        if self._left <= 0:
            raise TooLarge
        self._sock.settimeout(remaining)
        n = self._sock.recv_into(memoryview(buffer)[:self._left])
        self._left -= n
        return n


class Handler(BaseHTTPRequestHandler):
    """One request per connection, JSON only."""

    server: "Server"
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self._limited = _Limited(self.connection, MAX_REQUEST_BYTES,
                                 time.monotonic() + self.server.connection_s)
        self.rfile = io.BufferedReader(self._limited, 1024)     # type: ignore[assignment]

    def version_string(self) -> str:
        return "netsentry-read"

    def log_message(self, format: str, *args: Any) -> None:
        pass                                    # request lines can hold anything

    def handle(self) -> None:
        self.close_connection = True
        self.command, self.request_version = "", "HTTP/1.1"
        self.requestline = ""
        try:
            self._handle_one()
        except TooLarge:
            self._refuse(Refuse(431, "too-large"))
        except OSError:
            pass                                # too slow, or gone

    def _handle_one(self) -> None:
        self.raw_requestline = self.rfile.readline(MAX_LINE_BYTES + 1)
        if not self.raw_requestline:
            return
        if len(self.raw_requestline) > MAX_LINE_BYTES:
            raise TooLarge
        if not self.parse_request():            # has answered through send_error
            return
        self.close_connection = True
        try:
            if not self.request_version.startswith("HTTP/1."):
                raise Refuse(400, "bad-request")
            status, data = self.server.api.answer(
                self.command, self.path, self.headers, *self.client_address[:2], self._body)
            self._send(status, data)
        except Refuse as exc:
            self._refuse(exc)
        except (OSError, TooLarge):
            raise
        except Exception as exc:                # never a traceback with request data
            log.error("a request failed: %s", type(exc).__name__)
            self._refuse(Refuse(500, "error"))

    def _body(self, most: int) -> bytes:
        lengths = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1 \
                or not re.fullmatch(r"[0-9]{1,9}", lengths[0].strip()):
            raise Refuse(400, "bad-request")
        size = int(lengths[0])
        if size > most:
            raise Refuse(413, "too-large")
        self._limited.allow(most - MAX_BODY_BYTES)      # only a report may be larger
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise Refuse(400, "bad-request")
        return raw

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # Called by parse_request; its message repeats what was sent, so it is dropped.
        self._refuse(Refuse(431, "too-large") if int(code) == 431 else Refuse(400, "bad-request"))

    def _refuse(self, refusal: Refuse) -> None:
        self._send(refusal.status, {"Schema": "netsentry.error/1", "Error": refusal.code,
                                    "Message": MESSAGES[refusal.code]}, refusal.headers)

    def _send(self, status: int, data: dict[str, Any],
              headers: dict[str, str] | None = None) -> None:
        raw = dump(data)
        try:
            self.connection.settimeout(self.server.connection_s)
            self.send_response(status)
            for name, value in {"Content-Type": "application/json",
                                "Content-Length": str(len(raw)), "Cache-Control": "no-store",
                                "X-Content-Type-Options": "nosniff", "Connection": "close",
                                **(headers or {})}.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
            self._drain()
        except OSError:
            pass

    def _drain(self) -> None:
        """Take what is still being sent (a little, briefly): closing on unread
        bytes would throw away the answer on the other side."""
        self.connection.shutdown(socket.SHUT_WR)
        self.connection.settimeout(0.5)
        until = time.monotonic() + 1.0
        for _ in range(16):
            if time.monotonic() > until or not self.connection.recv(4096):
                return


class Server(ThreadingMixIn, TCPServer):
    """Listens on a Tailscale address only.

    ``test_loopback`` exists for the offline tests; nothing on the command line
    can set it.
    """

    allow_reuse_address = os.name == "posix"
    daemon_threads = True
    block_on_close = False
    request_queue_size = 16

    def __init__(self, address: str, port: int, api: Api, *, test_loopback: bool = False) -> None:
        loopback = test_loopback and address == "127.0.0.1"
        if not loopback and not is_tailscale_ipv4(address):
            raise ValueError("not a Tailscale address")
        self.api = api
        self.connection_s = CONNECTION_S
        self._test_loopback = loopback
        self._open: dict[str, int] = {}
        self._open_lock = threading.Lock()
        super().__init__((address, port), Handler)

    def verify_request(self, request: Any, client_address: Any) -> bool:
        return self._test_loopback or is_tailscale_ipv4(client_address[0])

    def process_request(self, request: Any, client_address: Any) -> None:
        address = client_address[0]
        with self._open_lock:
            mine = self._open.get(address, 0)
            full = mine >= MAX_CONNECTIONS_PER_ADDRESS \
                or sum(self._open.values()) >= MAX_CONNECTIONS
            if not full:
                self._open[address] = mine + 1
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:                       # no thread to be had
            self._release(address)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(client_address[0])

    def _release(self, address: str) -> None:
        with self._open_lock:
            left = self._open.get(address, 1) - 1
            if left > 0:
                self._open[address] = left
            else:
                self._open.pop(address, None)

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.error("a connection failed: %s", type(sys.exc_info()[1]).__name__)


# ─── running ─────────────────────────────────────────────────────────

def wait_for_me(tailscale: Tailscale, pause: Callable[[float], Any] = time.sleep) -> Self:
    """This machine's Tailscale identity, however long Tailscale takes."""
    said = ""
    while True:
        try:
            me, why = tailscale.me(), "Tailscale is not up, or this machine is tagged"
        except (OSError, ValueError) as exc:
            me, why = None, f"tailscaled does not answer ({type(exc).__name__})"
        if me is not None:
            return me
        if why != said:
            log.warning("waiting: %s", why)
            said = why
        pause(5.0)


def still_me(tailscale: Tailscale, me: Self) -> bool:
    """False once Tailscale reports another address, user or tailnet. While it
    does not answer nothing is known, and every request is refused anyway."""
    try:
        return tailscale.me() == me
    except (OSError, ValueError):
        return True


def watch(server: Server, tailscale: Tailscale, me: Self, stop: threading.Event) -> None:
    while True:
        server.api.flush()
        if stop.wait(WATCH_EVERY_S):
            break
        try:
            same = still_me(tailscale, me)
        except Exception as exc:
            log.error("the address check failed: %s", type(exc).__name__)
            same = False
        if not same:
            log.warning("this machine's Tailscale identity changed; starting again")
            break
    server.shutdown()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netsentry_read_service.py")
    parser.add_argument("--dir", default=DEFAULT_DIR, help="folder shared with NetSentry")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be 1 to 65535")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    tailscale = Tailscale()
    me = wait_for_me(tailscale)
    try:
        server = Server(me.address, args.port, Api(Path(args.dir), tailscale, me))
    except OSError as exc:                      # e.g. the address is not up yet
        log.error("cannot listen: %s", exc.strerror or type(exc).__name__)
        return 1                                # systemd tries again
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    watcher = threading.Thread(target=watch, args=(server, tailscale, me, stop), daemon=True)
    watcher.start()
    log.info("listening on this machine's Tailscale address, port %d", args.port)
    with server:
        server.serve_forever()
    server.api.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
