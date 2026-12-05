"""HIDway+ operations contract: parse its status files, write its inbox.

HIDway's relay (``hidwayd``) publishes two read-only JSON files and accepts
one-line requests in an inbox directory. Everything is owned by group
``hidway-ops``; NetSentry's service user is added to that group by the admin.
NetSentry never uses sudo for HIDway, never edits ``/etc/hidway`` or
``/opt/hidway`` and never restarts the relay: it reads the two files and writes
single-line files into the inbox, nothing else.

  * ``/run/hidway/devices.json`` — paired PCs, who is in control, the target
    PC, unknown keys that tried to connect. Missing = the relay is not running.
  * ``/opt/hidway/update.json`` — running / available release, the open update
    request (``asking`` | ``deferred`` | ``updating``) and the last outcome.
  * ``/var/lib/hidway/inbox`` — one file, one line:
    ``request <who>`` | ``answer <8-hex id> now|later <who>``.

Every value in the files is untrusted: this module coerces each field to the
expected type, strips control characters, caps lengths and never builds a path
or an inbox line from file content (except the request id, after it matched
``^[0-9a-f]{8}$``). Pure, apart from the reading and writing functions.
"""

from __future__ import annotations

import errno
import getpass
import json
import os
import re
import secrets
import stat
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import ui

DEFAULT_DEVICES_PATH = "/run/hidway/devices.json"
DEFAULT_UPDATE_PATH = "/opt/hidway/update.json"
DEFAULT_INBOX_DIR = "/var/lib/hidway/inbox"
DEFAULT_WHO = "telegram:owner"
GROUP = "hidway-ops"

MAX_FILE_BYTES = 256 * 1024        # both files are a few KB; anything bigger is refused
MAX_DEVICES = 32
MAX_UNKNOWN = 16
TEXT_MAX = 64
DETAIL_MAX = 160

ID_RE = re.compile(r"^[0-9a-f]{8}$")
WHO_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,48}$")
_LINE_RE = re.compile(r"^(?:request|answer [0-9a-f]{8} (?:now|later)) [A-Za-z0-9._:@-]{1,48}$")

TARGET_STATES = ("on", "asleep", "unknown")
SERIAL_STATES = ("open", "closed", "none")
REQUEST_STATES = ("asking", "deferred", "updating")
RESULTS = ("updated", "failed", "up-to-date")

# Read outcomes.
OK, MISSING, DENIED, BAD, UNSUPPORTED = "ok", "missing", "denied", "bad", "unsupported"
SCHEMA = 1



def service_user() -> str:
    """The user NetSentry runs as (for the owner's usermod line)."""
    try:
        name = getpass.getuser()
    except Exception:   # no login name / no passwd entry: still say something useful
        return "the service user"
    return name if WHO_RE.match(name or "") else "the service user"


def no_access_text() -> str:
    return (f"No access: the owner must run sudo usermod -aG {GROUP} {service_user()} "
            "and restart NetSentry")


class UnsupportedSchema(ValueError):
    """The file is in a format (``schema``) this NetSentry does not know: refused whole."""


def _schema(data: dict[str, Any], what: str) -> int | None:
    schema = number(data.get("schema"))
    if schema != SCHEMA:
        raise UnsupportedSchema(f"{what} schema {schema!r} is not supported")
    return schema


SYSTEM_FILES_TEXT = ("The Pi has newer HIDway service files waiting; Update installs them "
                     "(the relay restarts, ~10 s).")
READONLY_HINT = ("The service's sandbox makes it read-only: add "
                 "ReadWritePaths=-/var/lib/hidway/inbox to netsentry.service, then "
                 "daemon-reload and restart NetSentry.")


# ─── defensive coercion ──────────────────────────────────────────────

def text(value: Any, limit: int = TEXT_MAX) -> str:
    """A string field: control/format characters gone, whitespace collapsed,
    capped at ``limit``. Anything that is not a string is ``""``."""
    if not isinstance(value, str):
        return ""
    cleaned = "".join(" " if _unprintable(ch) else ch for ch in value[:4 * limit])
    cleaned = " ".join(cleaned.split())
    return cleaned if len(cleaned) <= limit else cleaned[:limit - 1] + "…"


def _unprintable(ch: str) -> bool:
    # Control, format (zero-width, bidi overrides), private use, unassigned,
    # every separator except the plain space.
    return ch != " " and unicodedata.category(ch)[0] in "CZ"


def number(value: Any) -> int | None:
    """An integer field (epoch seconds, counts); ``None`` when it is not one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value == value and abs(value) < 1e15:
        return int(value)
    return None


def flag(value: Any) -> bool:
    return value is True


def choice(value: Any, allowed: tuple[str, ...], default: str) -> str:
    return value if isinstance(value, str) and value in allowed else default


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


# ─── devices.json ────────────────────────────────────────────────────

@dataclass(frozen=True)
class Device:
    name: str
    fingerprint: str
    online: bool
    in_control: bool
    address: str
    last_seen: int | None
    version: str           # "" = null in the file: older than v0.10.5, or not seen yet


@dataclass(frozen=True)
class UnknownKey:
    fingerprint: str
    address: str
    first_seen: int | None
    last_seen: int | None
    attempts: int


@dataclass(frozen=True)
class DevicesView:
    schema: int | None
    relay_version: str
    relay_fingerprint: str
    target_state: str
    target_serial: str
    control_by: str        # "" = nobody, "local" = the local socket, else a PC name
    devices: tuple[Device, ...] = ()
    unknown: tuple[UnknownKey, ...] = ()


def parse_devices(data: Any) -> DevicesView:
    """``devices.json`` content (already JSON-decoded). Raises ValueError when
    the top level is not an object; every field below that is coerced."""
    if not isinstance(data, dict):
        raise ValueError("devices.json is not a JSON object")
    schema = _schema(data, "devices.json")
    relay, target, control = _dict(data.get("relay")), _dict(data.get("target")), \
        _dict(data.get("control"))
    devices = []
    for d in _list(data.get("devices")):
        if len(devices) >= MAX_DEVICES:
            break
        if not isinstance(d, dict):
            continue
        devices.append(Device(
            name=text(d.get("name")) or "(no name)",
            fingerprint=text(d.get("fingerprint")),
            online=flag(d.get("online")),
            in_control=flag(d.get("in_control")),
            address=text(d.get("address")),
            last_seen=number(d.get("last_seen")),
            version=text(d.get("version"))))
    unknown = []
    for u in _list(data.get("unknown")):
        if len(unknown) >= MAX_UNKNOWN:
            break
        if not isinstance(u, dict) or not text(u.get("fingerprint")):
            continue
        unknown.append(UnknownKey(
            fingerprint=text(u.get("fingerprint")),
            address=text(u.get("address")),
            first_seen=number(u.get("first_seen")),
            last_seen=number(u.get("last_seen")),
            attempts=max(0, number(u.get("attempts")) or 0)))
    return DevicesView(
        schema=schema,
        relay_version=text(relay.get("version")),
        relay_fingerprint=text(relay.get("fingerprint")),
        target_state=choice(target.get("state"), TARGET_STATES, "unknown"),
        target_serial=choice(target.get("serial"), SERIAL_STATES, "none"),
        control_by=text(control.get("by")),
        devices=tuple(devices), unknown=tuple(unknown))


# ─── update.json ─────────────────────────────────────────────────────

@dataclass(frozen=True)
class Request:
    id: str                # "" when the file's id is not 8 lowercase hex digits
    by: str
    state: str             # asking | deferred | updating | "" (unrecognised)
    asked_at: int | None
    deadline: int | None
    controller: str
    answered_by: str
    release: str           # shown only, never written anywhere

    @property
    def answerable(self) -> bool:
        return bool(self.id) and self.state in ("asking", "deferred")


@dataclass(frozen=True)
class LastRequest:
    id: str
    by: str
    result: str            # updated | failed | up-to-date | "" (unrecognised)
    detail: str
    answered_by: str
    at: int | None

    @property
    def key(self) -> dict[str, Any]:
        """What identifies this outcome (a new id or a new ``at`` is a new one)."""
        return {"id": self.id, "at": self.at or 0}


@dataclass(frozen=True)
class UpdateView:
    schema: int | None
    running: str
    checked: int | None
    result: str
    detail: str
    available: str
    system_files_pending: bool
    request: Request | None = None
    last_request: LastRequest | None = None

    @property
    def can_request(self) -> bool:
        """An update can be asked for: a newer release or waiting service files,
        and nothing open."""
        if self.request is not None:
            return False
        return self.newer or self.system_files_pending

    @property
    def newer(self) -> bool:
        return bool(self.available) and self.available != self.running

    @property
    def button_label(self) -> str:
        if self.newer:
            return f"⬆️ Update to {self.available[:24]}"
        return "⬆️ Install HIDway service files"


def _request_id(value: Any) -> str:
    return value if isinstance(value, str) and ID_RE.match(value) else ""


def parse_update(data: Any) -> UpdateView:
    """``update.json`` content (already JSON-decoded); ValueError when the top
    level is not an object."""
    if not isinstance(data, dict):
        raise ValueError("update.json is not a JSON object")
    schema = _schema(data, "update.json")
    request = None
    r = data.get("request")
    if isinstance(r, dict):
        request = Request(
            id=_request_id(r.get("id")),
            by=text(r.get("by")),
            state=choice(r.get("state"), REQUEST_STATES, ""),
            asked_at=number(r.get("asked_at")),
            deadline=number(r.get("deadline")),
            controller=text(r.get("controller")),
            answered_by=text(r.get("answered_by")),
            release=text(r.get("release")))
    last = None
    lr = data.get("last_request")
    if isinstance(lr, dict):
        last = LastRequest(
            id=_request_id(lr.get("id")),
            by=text(lr.get("by")),
            result=choice(lr.get("result"), RESULTS, ""),
            detail=text(lr.get("detail"), DETAIL_MAX),
            answered_by=text(lr.get("answered_by")),
            at=number(lr.get("at")))
    return UpdateView(
        schema=schema,
        running=text(data.get("running")),
        checked=number(data.get("checked")),
        result=text(data.get("result")),
        detail=text(data.get("detail"), DETAIL_MAX),
        available=text(data.get("available")),
        system_files_pending=flag(data.get("system_files_pending")),
        request=request, last_request=last)


# ─── reading ─────────────────────────────────────────────────────────

def signature(path: str | Path) -> tuple[int, int, int] | str:
    """``(mtime_ns, size, inode)`` of ``path``, or ``MISSING`` / ``DENIED``."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return MISSING
    except PermissionError:
        return DENIED
    except OSError:
        return MISSING
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def read_json_file(path: str | Path) -> tuple[str, Any]:
    """``(OK, data)``, ``(MISSING, None)``, ``(DENIED, None)`` or ``(BAD, reason)``."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        return MISSING, None
    except PermissionError:
        return DENIED, None
    except OSError as exc:
        return BAD, exc.strerror or type(exc).__name__
    if len(raw) > MAX_FILE_BYTES:
        return BAD, "file too large"
    try:
        return OK, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return BAD, type(exc).__name__


# ─── the inbox ───────────────────────────────────────────────────────

class InboxError(Exception):
    """A request could not be written. ``str()`` is safe to show the owner."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind          # permission | readonly | missing | unsafe | invalid | io


def valid_who(who: Any) -> bool:
    return isinstance(who, str) and bool(WHO_RE.match(who)) and who.startswith("telegram:")


def request_line(who: str) -> str:
    return _checked(f"request {who}")


def answer_line(request_id: str, now: bool, who: str) -> str:
    if not ID_RE.match(request_id or ""):
        raise InboxError("invalid", "That is not a HIDway request id.")
    return _checked(f"answer {request_id} {'now' if now else 'later'} {who}")


def _checked(line: str) -> str:
    if not _LINE_RE.match(line):
        raise InboxError("invalid", "The request is not in HIDway's format.")
    return line


def write_inbox(inbox_dir: str | Path, line: str) -> str:
    """Drop ``line`` into HIDway's inbox as one new file; return its name.

    The file is created as ``.tmp-<random>`` (O_EXCL, never following a link,
    mode 0660), synced, then renamed to a name without a leading dot, so the
    relay never sees half a line. The inbox itself must be a real directory.
    """
    _checked(line)
    inbox = str(inbox_dir)
    try:
        st = os.lstat(inbox)
    except FileNotFoundError:
        raise InboxError("missing", f"HIDway's inbox {inbox} does not exist — "
                                    "is HIDway+ installed on this host?") from None
    except PermissionError:
        raise InboxError("permission", f"NetSentry may not open HIDway's inbox. "
                                       f"{no_access_text()}.") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise InboxError("unsafe", f"HIDway's inbox {inbox} is not a plain directory; "
                                   "nothing was written.")
    token = secrets.token_hex(8)
    tmp = os.path.join(inbox, f".tmp-{token}")
    final = os.path.join(inbox, f"netsentry-{token}")
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(tmp, flags, 0o660)
    except PermissionError:
        raise InboxError("permission", f"NetSentry may not write into HIDway's inbox. "
                                       f"{no_access_text()}.") from None
    except OSError as exc:
        if exc.errno == errno.EROFS:
            raise InboxError("readonly", f"HIDway's inbox is read-only for NetSentry. "
                                         f"{READONLY_HINT}") from None
        raise InboxError("io", f"Could not write into HIDway's inbox "
                               f"({exc.strerror or type(exc).__name__}).") from None
    try:
        try:
            os.write(fd, (line + "\n").encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, final)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise InboxError("io", f"Could not write into HIDway's inbox "
                               f"({exc.strerror or type(exc).__name__}).") from None
    return os.path.basename(final)


# ─── what the owner reads ────────────────────────────────────────────

_TARGET = {"on": "on", "asleep": "asleep", "unknown": "unknown"}
_SERIAL = {"open": "Pico connected", "closed": "Pico not connected", "none": "no Pico"}


def time_left(deadline: int | None, now: float) -> str:
    """``1m 45s`` until ``deadline`` (``0m 0s`` once it has passed)."""
    left = max(0, int((deadline or 0) - now))
    return f"{left // 60}m {left % 60}s"


def seen(epoch: int | None, now: float) -> str:
    if not epoch or epoch <= 0:
        return "never"
    if epoch > now:
        return "just now"
    return ui.when_text(epoch, datetime.fromtimestamp(now), default="unknown")


def control_text(by: str) -> str:
    if not by:
        return "nobody"
    if by == "local":
        return "the local socket"
    return by


def request_text(req: Request | None, now: float) -> str:
    if req is None:
        return "no request open"
    release = req.release or "a new release"
    if req.state == "asking":
        who = req.controller or "the ARMED PC"
        return f"{release}: asking {who}, {time_left(req.deadline, now)} left"
    if req.state == "deferred":
        who = req.controller or "the ARMED PC"
        return f"{release}: deferred, waits until {who} disarms"
    if req.state == "updating":
        return f"{release}: updating now"
    return f"{release}: open"


def outcome_text(last: LastRequest, running: str) -> str:
    """The one message after an update request finished (plain text)."""
    detail = f" ({last.detail})" if last.detail else ""
    if last.result == "updated":
        return f"{ui.OK} HIDway updated to {running or 'the new release'}{detail}"
    if last.result == "failed":
        return (f"{ui.ATTENTION} HIDway update failed — rolled back, running "
                f"{running or 'the previous release'}{detail}")
    if last.result == "up-to-date":
        return f"{ui.INFO} HIDway is already up to date ({running or 'current release'})"
    return f"{ui.INFO} HIDway update request finished{detail}"


def _device_line(d: Device, now: float) -> ui.Safe:
    dot = "🟢" if d.online else "⚪"
    armed = " 🎮 ARMED" if d.in_control else ""
    # null = older than v0.10.5, but only once the relay has seen the PC
    version = d.version or ("older than v0.10.5" if d.last_seen else "version unknown")
    details = [d.address, f"seen {seen(d.last_seen, now)}", version]
    return ui.concat(dot, " ", ui.b(d.name), armed, " — ",
                     " · ".join(x for x in details if x))


def _unknown_line(u: UnknownKey, now: float) -> ui.Safe:
    details = [u.address, ui.plural(u.attempts, "attempt"), f"last {seen(u.last_seen, now)}"]
    return ui.concat(ui.code(u.fingerprint), " — ", " · ".join(x for x in details if x))


def screen(dev_status: str, dev: DevicesView | None, upd_status: str,
           upd: UpdateView | None, now: float) -> ui.Safe:
    """The ``/hidway`` screen (Telegram HTML; every file value escaped)."""
    if dev_status == MISSING:
        verdict = "relay down"
    elif dev_status == DENIED:
        verdict = "no access"
    elif dev_status == UNSUPPORTED:
        verdict = "unsupported format"
    elif dev is None:
        verdict = "status unreadable"
    else:
        verdict = "relay running"
    out: list[Any] = [ui.b(ui.header("🖱", "HIDway", verdict)), ui.RULE]
    out += _relay_part(dev_status, dev, now)
    out.append("")
    out += _update_part(upd_status, upd, now)
    return ui.lines(*out)


def _relay_part(status: str, dev: DevicesView | None, now: float) -> list[Any]:
    if status == MISSING:
        return ["The relay is not running (no devices.json)."]
    if status == DENIED:
        return [no_access_text()]
    if status == UNSUPPORTED:
        return ["HIDway device info: unsupported format"]
    if dev is None:
        return ["devices.json could not be read; showing nothing until it can."]
    out: list[Any] = []
    relay = ui.concat("Relay ", dev.relay_version or "version unknown")
    if dev.relay_fingerprint:
        relay = ui.concat(relay, " · key ", ui.code(dev.relay_fingerprint))
    else:
        relay = ui.concat(relay, " · no device keys")
    out.append(relay)
    out.append(f"Target PC: {_TARGET[dev.target_state]} · {_SERIAL[dev.target_serial]}")
    out.append(ui.concat("In control: ", ui.b(control_text(dev.control_by))))
    out.append("")
    out.append(ui.b(f"PCs ({len(dev.devices)})"))
    out += [_device_line(d, now) for d in dev.devices] or ["No paired PCs."]
    if dev.unknown:
        out.append("")
        out.append(ui.b("🔑 Unknown keys (pairing is not possible from here)"))
        out += [_unknown_line(u, now) for u in dev.unknown]
    return out


def _update_part(status: str, upd: UpdateView | None, now: float) -> list[Any]:
    out: list[Any] = [ui.b("⬆️ Updates")]
    if status == MISSING:
        return out + ["No update info."]
    if status == DENIED:
        return out + [no_access_text()]
    if status == UNSUPPORTED:
        return out + ["HIDway update info: unsupported format"]
    if upd is None:
        return out + ["update.json could not be read."]
    out.append(ui.concat("Running ", upd.running or "unknown", " · available ",
                         upd.available or "nothing newer"))
    check = f"Last check: {seen(upd.checked, now)}"
    if upd.result:
        check += f" ({upd.result}{': ' + upd.detail if upd.detail else ''})"
    out.append(check)
    if upd.system_files_pending:
        out.append(SYSTEM_FILES_TEXT)
    out.append(f"Request: {request_text(upd.request, now)}")
    last = upd.last_request
    if last is not None:
        result = {"updated": "updated", "failed": "failed, rolled back",
                  "up-to-date": "already up to date"}.get(last.result, "finished")
        by = f", answered by {last.answered_by}" if last.answered_by else ""
        out.append(f"Last request: {result} — {seen(last.at, now)}{by}")
    return out
