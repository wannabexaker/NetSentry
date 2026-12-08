"""Client for the PC agent: a fixed list of actions run on a PC over SSH.

On the PC, NetSentry's key is pinned (``authorized_keys`` ``command=``) to one
script, ``tools/pc-agent/pc-agent.ps1``, which compares what it is asked for,
whole, against its own list and refuses anything else. This client keeps a
second, identical list and refuses before ssh is ever started — so a bug or a
crafted callback in NetSentry cannot even *ask* for something else. The action
text is always one of the constants built here, never text a user typed.

Three outcomes, kept apart on purpose because they mean different things:

* ``ok``    — the PC answered and the agent did what was asked.
* ``off``   — the PC did not answer at all (switched off, asleep, no network).
  That is a normal state of a PC, not a fault.
* ``fault`` — the PC answered the network but refused or failed: the key was
  removed, the script changed, its answer cannot be read. That needs the owner.

``sleep``/``hibernate`` are special: the agent prints ``{"ok":true}`` and then
the PC goes to sleep under the open connection, which usually drops or hangs.
A dropped connection right after one of those is the expected success.
"""

from __future__ import annotations

import base64
import json
import logging
import math
import re
import subprocess  # nosec B404 - fixed argv (no shell), see _argv
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Any, Callable, Iterable

log = logging.getLogger(__name__)

OK, OFF, FAULT = "ok", "off", "fault"

POWER_ACTIONS = ("sleep", "hibernate", "shutdown", "restart", "cancel")
_DROPS_CONNECTION = ("sleep", "hibernate")
# ``summary`` is read-only: AI Mission Control's own picture (0.5.0 and newer).
# AnyDesk on the PC (the anydesk plugin): look, off for a fixed time, on.
ANYDESK_STATUS, ANYDESK_ON = "anydesk status", "anydesk on"
ANYDESK_OFF = {30: "anydesk off 30", 120: "anydesk off 120"}
# The encrypted backup copy (self_backup): what is there. ``backup put`` has numbers in it.
BACKUP_LIST = "backup list"
_BACKUP_PUT_RE = re.compile(r"backup put [1-9][0-9]{0,11} [0-9a-f]{64}")
_FIXED_ACTIONS = ("status", "summary", "free-vram", BACKUP_LIST, ANYDESK_STATUS, ANYDESK_ON,
                  *ANYDESK_OFF.values()) + POWER_ACTIONS

MC_MODELS = "mc models"

DEFAULT_SERVICES = ("lmstudio", "hermes", "openclaw")

# How long each action may take on the PC (seconds, after connecting). The
# ``mc`` verbs may load a model before they answer: the agent itself waits up to
# 180 s and then answers "still running", so NetSentry waits a little longer.
# ``mc models`` only reads.
_TIMEOUTS = {"status": 30, "summary": 20, "share": 45, "free-vram": 60, "sleep": 20, "hibernate": 20,
             "shutdown": 30, "restart": 30, "cancel": 30, "start": 150, "stop": 60,
             "mc": 210, "mc models": 20, "anydesk": 45, "backup": 60}
_PUT_MAX_S = 1800                               # the agent's own limit for one copy
_PUT_LINE = 24 * 1024                           # bytes in a line of Base64; a multiple of 3
_NOT_ON_LIST = "netsentry-pc-agent: that action is not on the list"
_MAY_STILL_WORK = ("mc", "start", "anydesk")    # go on on the PC when nobody waits any more
_ONLY_READS = (MC_MODELS, ANYDESK_STATUS)

_SERVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
# ``share <page> on|off``: a page of AI Mission Control shared over Tailscale
# Serve (tailnet only) or not. <page> is the page id as :func:`page_slug` makes it;
# the agent on the PC only accepts slugs of pages on its own list.
_SHARE_RE = re.compile(r"^share ([a-z0-9-]{1,40}) (on|off)$")

# AI Mission Control's own controls (``mc …``) — the same patterns as the agent
# on the PC, which also compares every name against AI Mission Control's lists.
MC_SERVICE_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_MODEL_KEY = r"(?!\S*\.\.)[A-Za-z0-9._@][A-Za-z0-9._/@-]{0,119}"      # qwen/qwen3-8b@q4_k_m
_MAX_KEY = 120
MC_MODEL_RE = re.compile(rf"^{_MODEL_KEY}$")
_MC_RES = (
    re.compile(r"^mc svc [a-z0-9_-]{1,32} (start|stop|restart)$"),
    re.compile(r"^mc all (start|stop)$"),
    re.compile(rf"^mc load {_MODEL_KEY}$"),
    re.compile(r"^mc unload$"),
    re.compile(rf"^mc use [a-z0-9_-]{{1,32}} {_MODEL_KEY}$"),
    re.compile(r"^mc game (on|off)$"),
    re.compile(r"^mc (open|close) [a-z0-9_-]{1,32}$"),
    re.compile(r"^mc models$"),
)
_NOT_A_NAME = "that is not a name AI Mission Control uses"
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9.-]{0,252}|[0-9A-Fa-f:]{2,39})$")
_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")

# ssh's own messages (exit code 255) that mean "nobody answered".
_UNREACHABLE = ("timed out", "no route to host", "network is unreachable",
                "connection refused", "could not resolve", "name or service not known",
                "temporary failure in name resolution", "host is down",
                "connection closed by", "connection reset", "broken pipe")
# After sleep/hibernate: the connection went down with the PC.
_DROPPED = ("closed by remote host", "connection closed by", "connection reset", "broken pipe", "timeout",
            "timed out")
# ...and the ones that mean "the PC answered and turned us away".
_TURNED_AWAY = ("permission denied", "host key verification failed",
                "remote host identification has changed", "too many authentication",
                "no matching", "unable to negotiate", "identity file", "bad permissions")


# Faults that are about the connection, not about what the agent answered.
_KEY_REFUSED = "the PC refused NetSentry's key"
_NO_SSH = "ssh could not be started on this host"
# A ``summary`` the agent could not give or that cannot be used (an AI Mission
# Control older than 0.5.0, a failed or unreadable answer).
SUMMARY_UNUSABLE = "AI Mission Control on the PC gave no usable summary"


class AgentConfigError(ValueError):
    """The host, user, key or service list in the config is not usable."""


# ─── what the agent says ────────────────────────────────────────

@dataclass(frozen=True)
class AgentReply:
    outcome: str                     # OK | OFF | FAULT
    data: dict[str, Any] = field(default_factory=dict)
    detail: str = ""                 # for the log and /health, never raw stderr in chat
    dropped: bool = False            # sleep/hibernate: the connection went with the PC
    late: bool = False               # no answer in time, but the PC may still be doing it
    refused: bool = False            # the agent does not know the action: an older agent

    @property
    def ok(self) -> bool:
        return self.outcome == OK


@dataclass(frozen=True)
class GpuInfo:
    name: str
    temp_c: int | None
    load_pct: int | None
    vram_used_mb: int | None
    vram_total_mb: int | None
    power_w: int | None


@dataclass(frozen=True)
class ServiceInfo:
    id: str
    name: str
    running: bool | None             # None = the PC could not tell
    ram_mb: int | None
    model: str | None


@dataclass(frozen=True)
class PcStatus:
    host: str
    uptime_s: int | None
    logged_on: bool
    ram_used_mb: int | None
    ram_total_mb: int | None
    disk_free_gb: int | None
    disk_total_gb: int | None
    gpu: GpuInfo | None
    game_running: bool | None
    models: tuple[str, ...]
    services: tuple[ServiceInfo, ...]
    error: str = ""

    def service(self, service_id: str) -> ServiceInfo | None:
        return next((s for s in self.services if s.id == service_id), None)


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    return None


def _yes_no(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _str_list(value: Any) -> tuple[str, ...]:
    # Windows PowerShell 5.1 writes a one-element array as the bare element.
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ()
    return tuple(str(v).strip() for v in value if isinstance(v, str) and v.strip())


def parse_status(data: dict[str, Any]) -> PcStatus:
    """A :class:`PcStatus` from the agent's ``status`` JSON; missing or null
    fields become None/empty rather than errors."""
    gpu_raw = data.get("gpu")
    gpu = None
    if isinstance(gpu_raw, dict):
        gpu = GpuInfo(name=str(gpu_raw.get("name") or "GPU"),
                      temp_c=_int(gpu_raw.get("temp_c")),
                      load_pct=_int(gpu_raw.get("load_pct")),
                      vram_used_mb=_int(gpu_raw.get("vram_used_mb")),
                      vram_total_mb=_int(gpu_raw.get("vram_total_mb")),
                      power_w=_int(gpu_raw.get("power_w")))
    raw_services = data.get("services")
    if isinstance(raw_services, dict):          # one service: PowerShell drops the array
        raw_services = [raw_services]
    services = []
    for s in raw_services if isinstance(raw_services, list) else []:
        if not isinstance(s, dict) or not isinstance(s.get("id"), str):
            continue
        model = s.get("model")
        services.append(ServiceInfo(
            id=s["id"], name=str(s.get("name") or s["id"]), running=_yes_no(s.get("running")),
            ram_mb=_int(s.get("ram_mb")),
            model=str(model).strip() if isinstance(model, str) and model.strip() else None))
    game = data.get("game_running")
    return PcStatus(
        host=str(data.get("host") or ""),
        uptime_s=_int(data.get("uptime_s")),
        logged_on=data.get("logged_on") is True,
        ram_used_mb=_int(data.get("ram_used_mb")),
        ram_total_mb=_int(data.get("ram_total_mb")),
        disk_free_gb=_int(data.get("disk_c_free_gb")),
        disk_total_gb=_int(data.get("disk_c_total_gb")),
        gpu=gpu,
        game_running=game if isinstance(game, bool) else None,
        models=_str_list(data.get("models_loaded")),
        services=tuple(services),
        error=str(data.get("error") or ""),
    )


# ─── AI Mission Control's summary ───────────────────────────────

_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_MAX_ITEMS = 24


@dataclass(frozen=True)
class McModel:
    name: str
    context: int | None
    processor: str
    key: str = ""
    placement: str = ""              # "100% GPU", "50% GPU", "CPU" (AI Mission Control 0.5.1+)


@dataclass(frozen=True)
class McService:
    id: str
    name: str
    running: bool | None             # None = the PC could not tell
    remote: bool                     # not on the PC (NetSentry itself)
    port: int | None
    model: str


@dataclass(frozen=True)
class McPage:
    id: str
    name: str
    label: str
    port: int | None
    available: bool | None           # something answers behind it on the PC; None = not known
    local_url: str
    tailscale_shared: bool | None    # None = not known
    tailscale_url: str
    reach: str
    sign: str

    @property
    def opens(self) -> bool:
        """The Tailscale link opens from the owner's phone right now."""
        return bool(self.available and self.tailscale_shared and self.tailscale_url)


@dataclass(frozen=True)
class McLastAction:
    summary: str
    state: str                       # running | ok | failed | "" (unknown)
    reason: str
    ended: str


@dataclass(frozen=True)
class McSummary:
    version: str
    time: str
    game: str
    vram_used_mib: int | None
    vram_total_mib: int | None
    ram_free_percent: float | None
    ram_free_mb: int | None
    ram_total_mb: int | None
    models: tuple[McModel, ...]
    services: tuple[McService, ...]
    pages: tuple[McPage, ...]
    last_action: McLastAction | None
    game_auto_free: bool | None = None   # game mode (AI Mission Control 0.5.1+; None = not said)
    unknown: frozenset[str] = frozenset()    # of "models", "services", "pages": could not be read

    @property
    def usable(self) -> bool:
        return bool(self.version or self.services or self.pages)


def _text(value: Any, limit: int = 80) -> str:
    """One line of text from the PC: control and direction characters out,
    whitespace collapsed, cut to ``limit``; "" for anything that isn't text."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    if isinstance(value, float) and not math.isfinite(value):
        return ""
    return " ".join(_CONTROL_RE.sub(" ", str(value)).split())[:limit]


def _url(value: Any) -> str:
    text = _text(value, 200)
    return text if text.startswith(("https://", "http://")) and " " not in text else ""


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None


def _whole(value: Any) -> int | None:
    number = _number(value)
    return int(number) if number is not None else None


def _records(value: Any) -> list[dict[str, Any]]:
    # Windows PowerShell 5.1 writes a one-element array as the bare element.
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, dict)][:_MAX_ITEMS]


def parse_summary(data: Any) -> McSummary:
    """A :class:`McSummary` from AI Mission Control's ``summary`` JSON.

    The PC side only ever adds fields, so unknown ones are ignored; missing,
    null or oddly typed ones become None/empty. A list that is null could not
    be read on the PC, which is not "none": ``unknown`` names it. Never raises."""
    data = data if isinstance(data, dict) else {}
    models = tuple(McModel(name=_text(m.get("Name"), _MAX_KEY), context=_whole(m.get("Context")),
                           processor=_text(m.get("Processor"), 40),
                           key=_text(m.get("Key"), _MAX_KEY), placement=_text(m.get("Placement"), 20))
                   for m in _records(data.get("Models")) if _text(m.get("Name")))
    services = []
    for s in _records(data.get("Services")):
        sid = _text(s.get("Id"), 40)
        if sid:
            services.append(McService(
                id=sid, name=_text(s.get("Name"), 40) or sid, running=_yes_no(s.get("Running")),
                remote=s.get("Remote") is True, port=_whole(s.get("Port")),
                model=_text(s.get("Model"), _MAX_KEY)))
    pages = []
    for g in _records(data.get("Pages")):
        name = _text(g.get("Name"), 40)
        if name:
            pages.append(McPage(
                id=_text(g.get("Id")), name=name, label=_text(g.get("Label"), 40),
                port=_whole(g.get("Port")), available=_yes_no(g.get("Available")),
                local_url=_url(g.get("LocalUrl")),
                tailscale_shared=_yes_no(g.get("TailscaleShared")),
                tailscale_url=_url(g.get("TailscaleUrl")), reach=_text(g.get("Reach"), 20),
                sign=_text(g.get("Sign"))))
    raw_last = data.get("LastAction")
    last = None
    if isinstance(raw_last, dict) and _text(raw_last.get("Summary")):
        state = _text(raw_last.get("State"), 12).lower()
        last = McLastAction(summary=_text(raw_last.get("Summary"), 120),
                            state=state if state in ("running", "ok", "failed") else "",
                            reason=_text(raw_last.get("Reason"), 160),
                            ended=_text(raw_last.get("Ended"), 40))
    return McSummary(
        version=_text(data.get("Version"), 20), time=_text(data.get("Time"), 40),
        game=_text(data.get("Game")),
        vram_used_mib=_whole(data.get("VramUsedMiB")),
        vram_total_mib=_whole(data.get("VramTotalMiB")),
        ram_free_percent=_number(data.get("RamFreePercent")),
        ram_free_mb=_whole(data.get("RamFreeMB")), ram_total_mb=_whole(data.get("RamTotalMB")),
        models=models, services=tuple(services), pages=tuple(pages), last_action=last,
        game_auto_free=_yes_no(data.get("GameAutoFree")),
        unknown=frozenset(k.lower() for k in ("Models", "Services", "Pages")
                          if k in data and data[k] is None))


@dataclass(frozen=True)
class McCatalogModel:
    key: str
    size_mb: int | None


@dataclass(frozen=True)
class McModels:
    """``mc models``: what is installed and which models each agent may use."""
    models: tuple[McCatalogModel, ...]
    agents: tuple[tuple[str, tuple[str, ...]], ...]     # (service id, allowed model keys)
    game_auto_free: bool | None

    def agent_models(self, service_id: str) -> tuple[str, ...]:
        return next((keys for sid, keys in self.agents if sid == service_id), ())


_MAX_MODELS = 40


def _keys(value: Any) -> tuple[str, ...]:
    # Windows PowerShell 5.1 writes a one-element array as the bare element.
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ()
    keys = (_text(v, _MAX_KEY + 1) for v in value[:_MAX_MODELS] if isinstance(v, str))
    return tuple(dict.fromkeys(k for k in keys if MC_MODEL_RE.fullmatch(k)))


def parse_models(data: Any) -> McModels:
    """A :class:`McModels` from the agent's ``mc models`` JSON. Names that could
    never be sent back (they do not fit the agent's patterns) are left out;
    anything missing or odd becomes empty. Never raises."""
    data = data if isinstance(data, dict) else {}
    raw = data.get("Models")
    if isinstance(raw, dict):
        raw = [raw]
    models: dict[str, McCatalogModel] = {}
    for m in raw[:_MAX_MODELS] if isinstance(raw, list) else []:
        if not isinstance(m, dict):
            continue
        key = _text(m.get("Key"), _MAX_KEY + 1)      # too long: left out, never cut short
        if MC_MODEL_RE.fullmatch(key) and key not in models:
            models[key] = McCatalogModel(key=key, size_mb=_whole(m.get("SizeMB")))
    raw_agents = data.get("Agents")
    agents = []
    if isinstance(raw_agents, dict):
        for sid, keys in list(raw_agents.items())[:_MAX_ITEMS]:
            sid = _text(sid, 40)
            if MC_SERVICE_RE.fullmatch(sid) and sid != "lmstudio":
                agents.append((sid, _keys(keys)))
    game = data.get("GameAutoFree")
    return McModels(models=tuple(models.values()), agents=tuple(agents),
                    game_auto_free=game if isinstance(game, bool) else None)


# ─── AnyDesk ────────────────────────────────────────────────────

ANYDESK_SCHEMA = "netsentry.anydesk/1"
TRACE_STATES = ("ok", "missing", "unreadable", "unfamiliar")
_PEER_RE = re.compile(r"[0-9]{6,12}")
_UTC_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", re.ASCII)
_AD_VERSION_RE = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,5}){1,3}")
_PROFILE_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")
_MAX_ACTIVE, _MAX_RECENT = 10, 20


@dataclass(frozen=True)
class AdSession:
    dir: str                         # "in": someone on the PC; "out": the PC somewhere else
    peer: str                        # AnyDesk id; "" = not known
    alias: str                       # what the visitor calls itself: never trusted
    start: float                     # epoch seconds
    end: float | None                # None = active, or ended at a time that is not known
    auth: str                        # user | password | token | "" (not known)


@dataclass(frozen=True)
class AdSettings:
    acl: bool | None                 # allow-list; None = not set in AnyDesk (its default)
    acl_count: int | None
    interactive: str                 # always | window | never | default | "" (not known)
    direct: str                      # on | off | default | ""
    password_profiles: tuple[str, ...]
    fingerprint: str                 # of the sensitive settings; "" = not known


@dataclass(frozen=True)
class AnyDeskStatus:
    install: str                     # service | portable | none | "" (not known)
    version: str
    signer_ok: bool | None
    running: bool | None
    online: bool | None
    off_until: float | None
    processes: int | None            # AnyDesk processes alive; None = not known
    trace: str                       # one of TRACE_STATES
    active: tuple[AdSession, ...] | None     # None = not known, which is not "nobody"
    recent: tuple[AdSession, ...]
    settings: AdSettings | None
    # A live process no log line explains: "backend" (a visitor, or a request),
    # "other" (cannot tell), "" (none).
    unexplained: str = ""


def parse_utc(value: Any) -> float | None:
    """Epoch seconds from the agent's ``2026-12-07T12:00:00Z``; None for anything else."""
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError):
        return None


def _one_of(value: Any, allowed: tuple[str, ...], default: str = "") -> str:
    return value if isinstance(value, str) and value in allowed else default


def _ad_session(raw: Any, start_key: str) -> AdSession | None:
    if not isinstance(raw, dict):
        return None
    start = parse_utc(raw.get(start_key))
    direction = _one_of(raw.get("dir"), ("in", "out"))
    if start is None or not direction:
        return None
    peer = raw.get("peer")
    end = parse_utc(raw.get("end"))
    return AdSession(
        dir=direction,
        peer=peer if isinstance(peer, str) and _PEER_RE.fullmatch(peer) else "",
        alias=_text(raw.get("alias"), 40), start=start,
        end=max(start, end) if end is not None else None,
        auth=_one_of(raw.get("auth"), ("user", "password", "token")))


def _ad_settings(raw: Any) -> AdSettings | None:
    if not isinstance(raw, dict):
        return None
    fingerprint = raw.get("fingerprint")
    return AdSettings(
        acl=_yes_no(raw.get("acl")), acl_count=_whole(raw.get("acl_count")),
        interactive=_one_of(raw.get("interactive"), ("always", "window", "never", "default")),
        direct=_one_of(raw.get("direct"), ("on", "off", "default")),
        password_profiles=tuple(sorted({p for p in _str_list(raw.get("password_profiles"))
                                        if _PROFILE_RE.fullmatch(p)}))[:10],
        fingerprint=fingerprint if isinstance(fingerprint, str)
        and _FINGERPRINT_RE.fullmatch(fingerprint) else "")


def parse_anydesk(data: Any) -> AnyDeskStatus:
    """An :class:`AnyDeskStatus` from the agent's ``anydesk status`` JSON. Never
    raises. A session that cannot be read never turns into "nobody": ``active``
    becomes None, or ``unexplained`` says there may be more."""
    data = data if isinstance(data, dict) else {}

    def listed(value: Any) -> list[Any] | None:
        # Windows PowerShell 5.1 writes a one-element array as the bare element.
        return [value] if isinstance(value, dict) else value if isinstance(value, list) else None

    unexplained = _one_of(data.get("unexplained"), ("backend", "other"),
                          "other" if data.get("unexplained") else "")
    active: tuple[AdSession, ...] | None = None
    raw_active = listed(data.get("active"))
    if raw_active is not None:
        good = [s for s in (_ad_session(r, "since") for r in raw_active[:_MAX_ACTIVE]) if s]
        if len(good) < len(raw_active):
            unexplained = unexplained or "other"
        active = tuple(replace(s, end=None) for s in good) if good or not raw_active else None
    if not active and unexplained:
        active = None
    recent = [_ad_session(r, "start") for r in (listed(data.get("recent")) or [])[:_MAX_RECENT]]
    version = data.get("version")
    processes = _whole(data.get("processes"))
    return AnyDeskStatus(
        install=_one_of(data.get("install"), ("service", "portable", "none")),
        version=version if isinstance(version, str) and _AD_VERSION_RE.fullmatch(version) else "",
        signer_ok=_yes_no(data.get("signer_ok")), running=_yes_no(data.get("running")),
        online=_yes_no(data.get("online")), off_until=parse_utc(data.get("off_until")),
        processes=processes if processes is not None and processes >= 0 else None,
        trace=_one_of(data.get("trace"), TRACE_STATES, "unfamiliar"),
        active=active, recent=tuple(s for s in recent if s is not None),
        settings=_ad_settings(data.get("settings")), unexplained=unexplained)


# ─── the encrypted backup copies ────────────────────────────────

@dataclass(frozen=True)
class BackupCopies:
    """``backup list``: how many, and the newest one (hash read from the PC's disk)."""
    count: int
    time: float | None               # by the PC's clock
    size: int
    sha256: str                      # "" = there is none


def parse_backups(data: Any) -> BackupCopies | None:
    """None when the answer is not exactly what the agent gives."""
    data = data if isinstance(data, dict) else {}
    count, newest = data.get("count"), data.get("newest")
    if data.get("ok") is not True or type(count) is not int or count < 0:
        return None
    if count == 0 and newest is None:
        return BackupCopies(0, None, 0, "")
    if count == 0 or not isinstance(newest, dict):
        return None
    when, size, sha256 = parse_utc(newest.get("time")), newest.get("size"), newest.get("sha256")
    if when is None or type(size) is not int or size < 0 \
            or not isinstance(sha256, str) or not _FINGERPRINT_RE.fullmatch(sha256):
        return None
    return BackupCopies(count, when, size, sha256)


# ─── the client ─────────────────────────────────────────────────

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class PcAgent:
    """Runs one allowed action on the PC and says what came of it."""

    def __init__(self, host: str, user: str, ssh_key: str, *, port: int = 22,
                 services: Iterable[str] = DEFAULT_SERVICES,
                 connect_timeout: int = 8, ssh_bin: str = "ssh",
                 runner: Runner = subprocess.run) -> None:
        host, user, ssh_key = str(host or "").strip(), str(user or "").strip(), \
            str(ssh_key or "").strip()
        if not _HOST_RE.fullmatch(host) or host.startswith("-"):
            raise AgentConfigError(f"not a host name or address: {host!r}")
        if not _USER_RE.fullmatch(user):
            raise AgentConfigError(f"not a user name: {user!r}")
        if not ssh_key or ssh_key.startswith("-") or "\n" in ssh_key:
            raise AgentConfigError("ssh_key must be the path of a private key file")
        if not 1 <= int(port) <= 65535:
            raise AgentConfigError(f"port out of range: {port}")
        ids = tuple(dict.fromkeys(str(s).strip() for s in services))
        bad = [s for s in ids if not _SERVICE_ID_RE.fullmatch(s)]
        if bad:
            raise AgentConfigError(f"not a service id: {bad[0]!r}")
        self.host, self.user, self.key, self.port = host, user, ssh_key, int(port)
        self.services = ids
        self._connect_timeout = max(2, int(connect_timeout))
        self._ssh = ssh_bin
        self._run = runner
        self.allowed = frozenset(_FIXED_ACTIONS) | frozenset(
            f"{verb} {s}" for s in ids for verb in ("start", "stop"))

    # ─── the actions ─────────────────────────────────────────────

    def status(self) -> tuple[AgentReply, PcStatus | None]:
        reply = self.run("status")
        if not reply.ok:
            return reply, None
        try:
            return reply, parse_status(reply.data)
        except Exception:                       # never let a strange answer crash a screen
            log.exception("PC agent status could not be parsed")
            return AgentReply(FAULT, detail="the status answer could not be read"), None

    def summary(self) -> tuple[AgentReply, McSummary | None]:
        """AI Mission Control's picture of the PC. OFF stays OFF and a
        connection fault stays that fault; anything else that goes wrong — the
        agent failed, its answer is unreadable or has nothing in it — is
        :data:`SUMMARY_UNUSABLE`, which is how an AI Mission Control too old
        for this shows."""
        return self._summary_from(self.run("summary"))

    def _summary_from(self, reply: AgentReply, *,
                      keep_faults: bool = False) -> tuple[AgentReply, McSummary | None]:
        unusable = AgentReply(FAULT, detail=SUMMARY_UNUSABLE)
        if reply.outcome == OFF or reply.detail in (_KEY_REFUSED, _NO_SSH):
            return reply, None
        if not reply.ok:
            return (reply if keep_faults else unusable), None
        try:
            summary = parse_summary(reply.data)
        except Exception:                       # never let a strange answer crash a screen
            log.exception("PC agent summary could not be parsed")
            return unusable, None
        if not summary.usable:
            log.error("PC agent summary has nothing in it (keys %s)", sorted(reply.data)[:10])
            return unusable, None
        return reply, summary

    def share(self, slug: str, on: bool) -> tuple[AgentReply, McSummary | None]:
        """Share one page over Tailscale (or stop sharing it); the answer is the
        summary after the change, so the screen and its "Last action" line show
        whether it worked and why not."""
        action = f"share {slug} {'on' if on else 'off'}"
        if not _SHARE_RE.fullmatch(action):
            return AgentReply(FAULT, detail="that is not a page id"), None
        return self._summary_from(self.run(action))

    # AI Mission Control's controls. Each one is checked against the agent's
    # own patterns before anything is sent (otherwise FAULT, nothing sent) and
    # answers with the summary after it, whose LastAction says ok/failed + why.
    # A refusal by the PC (an unknown name, an older agent) stays that fault.

    def mc_service(self, service_id: str, verb: str) -> tuple[AgentReply, McSummary | None]:
        """Start, stop or restart one service AI Mission Control shows."""
        if verb not in ("start", "stop", "restart") or not MC_SERVICE_RE.fullmatch(str(service_id)):
            return AgentReply(FAULT, detail=_NOT_A_NAME), None
        return self._mc(f"mc svc {service_id} {verb}")

    def mc_open(self, service_id: str, open_: bool) -> tuple[AgentReply, McSummary | None]:
        """Open one agent completely — start it (its page comes up with it) and
        share its pages over Tailscale — or close it: stop sharing, then stop."""
        if service_id == "lmstudio" or not MC_SERVICE_RE.fullmatch(str(service_id)):
            return AgentReply(FAULT, detail=_NOT_A_NAME), None
        return self._mc(f"mc {'open' if open_ else 'close'} {service_id}")

    def mc_all(self, start: bool) -> tuple[AgentReply, McSummary | None]:
        """Start all / Stop all (stop all also unloads the model)."""
        return self._mc(f"mc all {'start' if start else 'stop'}")

    def mc_load(self, model_key: str) -> tuple[AgentReply, McSummary | None]:
        """Load one LM Studio model (the PC unloads others first; up to ~90 s)."""
        if not MC_MODEL_RE.fullmatch(str(model_key)):
            return AgentReply(FAULT, detail=_NOT_A_NAME), None
        return self._mc(f"mc load {model_key}")

    def mc_unload(self) -> tuple[AgentReply, McSummary | None]:
        return self._mc("mc unload")

    def mc_use(self, service_id: str, model_key: str) -> tuple[AgentReply, McSummary | None]:
        """Switch an agent (not LM Studio itself) to another model."""
        if service_id == "lmstudio" or not MC_SERVICE_RE.fullmatch(str(service_id)) \
                or not MC_MODEL_RE.fullmatch(str(model_key)):
            return AgentReply(FAULT, detail=_NOT_A_NAME), None
        return self._mc(f"mc use {service_id} {model_key}")

    def mc_game(self, on: bool) -> tuple[AgentReply, McSummary | None]:
        """Game mode: free the GPU when a game starts."""
        return self._mc(f"mc game {'on' if on else 'off'}")

    def mc_models(self) -> tuple[AgentReply, McModels | None]:
        """Read-only: installed models, what each agent may use, game mode."""
        reply = self.run(MC_MODELS)
        if not reply.ok:
            return reply, None
        try:
            return reply, parse_models(reply.data)
        except Exception:                       # never let a strange answer crash a screen
            log.exception("PC agent model list could not be parsed")
            return AgentReply(FAULT, detail="the model list could not be read"), None

    def _mc(self, action: str) -> tuple[AgentReply, McSummary | None]:
        if not any(r.fullmatch(action) for r in _MC_RES):
            return AgentReply(FAULT, detail=_NOT_A_NAME), None
        return self._summary_from(self.run(action), keep_faults=True)

    # AnyDesk on the PC. Four fixed words; ``off`` sets up its own way back on
    # the PC before it stops anything, and answers ok:false when it could not.

    def anydesk(self) -> tuple[AgentReply, AnyDeskStatus | None]:
        """Read-only: on or off, who is connected, the last sessions, settings."""
        reply = self.run(ANYDESK_STATUS)
        if not reply.ok:
            return reply, None
        if reply.data.get("schema") != ANYDESK_SCHEMA:
            return AgentReply(FAULT, detail="the AnyDesk answer could not be read"), None
        try:
            return reply, parse_anydesk(reply.data)
        except Exception as e:                  # its text could quote a peer id
            log.error("PC agent AnyDesk answer could not be parsed (%s)", type(e).__name__)
            return AgentReply(FAULT, detail="the AnyDesk answer could not be read"), None

    def anydesk_off(self, minutes: int) -> AgentReply:
        action = ANYDESK_OFF.get(minutes)
        if action is None:
            return AgentReply(FAULT, detail="that is not a time AnyDesk can be switched off for")
        return self.run(action)

    def anydesk_on(self) -> AgentReply:
        return self.run(ANYDESK_ON)

    # The encrypted backup copies. The PC keeps them; nothing here can read, name
    # or delete one.

    def backups(self) -> tuple[AgentReply, BackupCopies | None]:
        reply = self.run(BACKUP_LIST)
        if not reply.ok:
            return reply, None
        copies = parse_backups(reply.data)
        if copies is None:
            return AgentReply(FAULT, detail="the PC's list of copies could not be read"), None
        return reply, copies

    def backup_put(self, source: IO[bytes], size: int, sha256: str) -> AgentReply:
        """Send ``size`` bytes of an open file. ``ok`` only says that the agent
        answered: its ``data`` says if it kept the copy, and if not, why."""
        action = f"backup put {size} {sha256}"
        if not _BACKUP_PUT_RE.fullmatch(action):
            return AgentReply(FAULT, detail="that is not a size and a hash")
        # Text, because Windows PowerShell reads its standard input as text. Written next to
        # the source: /tmp may be in memory.
        name = getattr(source, "name", None)
        try:
            with tempfile.TemporaryFile(dir=Path(name).parent if isinstance(name, str) else None) as lines:
                while block := source.read(_PUT_LINE):
                    lines.write(base64.b64encode(block) + b"\n")
                lines.seek(0)
                # At least 256 KB/s, or it is tried again later.
                return self._send(action, min(_PUT_MAX_S, 120 + size // (256 * 1024)), lines)
        except OSError as e:
            log.error("PC agent: the copy could not be prepared: %s", e)
            return AgentReply(FAULT, detail="the copy could not be prepared on this machine")

    def start(self, service_id: str) -> AgentReply:
        return self.run(f"start {service_id}")

    def stop(self, service_id: str) -> AgentReply:
        return self.run(f"stop {service_id}")

    def run(self, action: str) -> AgentReply:
        """Run ``action`` if — and only if — it is on the list."""
        if action not in self.allowed and not _SHARE_RE.fullmatch(action) \
                and not any(r.fullmatch(action) for r in _MC_RES):
            log.error("PC agent: refused to send %r, it is not on the list", action[:40])
            return AgentReply(FAULT, detail="that action is not on NetSentry's list")
        verb = action.split(" ", 1)[0]
        return self._send(action, _TIMEOUTS.get(action if action == MC_MODELS else verb, 30))

    def _send(self, action: str, seconds: int, source: IO[bytes] | None = None) -> AgentReply:
        """``action`` was checked by the caller. ``source``: what goes to its standard input."""
        verb = action.split(" ", 1)[0]
        timeout = self._connect_timeout + seconds
        try:
            proc = self._run(self._argv(action), capture_output=True, text=True,  # nosec B603 - fixed argv, action is on self.allowed or fully matches a pattern
                             timeout=timeout, stdin=subprocess.DEVNULL if source is None else source)
        except subprocess.TimeoutExpired:
            if verb in _DROPS_CONNECTION:
                return AgentReply(OK, {"ok": True}, "the PC went to sleep under the connection",
                                  dropped=True)
            return AgentReply(OFF, detail=f"no answer within {timeout} s",
                              late=verb in _MAY_STILL_WORK and action not in _ONLY_READS)
        except OSError as e:
            log.error("PC agent: could not start ssh: %s", e)
            return AgentReply(FAULT, detail=_NO_SSH)
        return self._judge(verb, proc.returncode, proc.stdout or "", proc.stderr or "")

    # ─── how ─────────────────────────────────────────────────────

    def _argv(self, action: str) -> list[str]:
        return [self._ssh, "-i", self.key, "-p", str(self.port),
                "-o", "BatchMode=yes",
                "-o", f"ConnectTimeout={self._connect_timeout}",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
                "-o", "IdentitiesOnly=yes", "-T",
                f"{self.user}@{self.host}", action]

    def _judge(self, verb: str, rc: int, out: str, err: str) -> AgentReply:
        data = _json_object(out)
        if verb in _DROPS_CONNECTION and data.get("ok") is True:
            return AgentReply(OK, data, dropped=rc != 0)
        if rc == 255:                           # ssh itself failed
            lowered = err.lower()
            if any(s in lowered for s in _TURNED_AWAY):
                log.error("PC agent: the PC turned the key away: %s", _first_line(err))
                return AgentReply(FAULT, detail=_KEY_REFUSED)
            if verb in _DROPS_CONNECTION and any(s in lowered for s in _DROPPED):
                return AgentReply(OK, {"ok": True}, "the connection dropped as the PC "
                                  "went to sleep", dropped=True)
            log.info("PC agent: no answer (%s)", _first_line(err) or "ssh exit 255")
            return AgentReply(OFF, detail="the PC did not answer")
        # 64 becomes 1 when PowerShell is the PC's shell for SSH.
        if rc == 64 or (rc == 1 and _NOT_ON_LIST in err):
            # An older agent is no error of ours, and self_backup tells the owner itself.
            log.log(logging.WARNING if verb == "backup" else logging.ERROR,
                    "PC agent refused %r: %s", verb, _first_line(err))
            return AgentReply(FAULT, detail="the agent on the PC refused the action — "
                                            "its list differs from NetSentry's", refused=True)
        # What the agent says about AnyDesk can hold peer ids: never in the log.
        private = verb == "anydesk"
        if rc != 0:
            log.error("PC agent %r failed (exit %d): %s", verb, rc,
                      "(text left out)" if private else _first_line(err))
            return AgentReply(FAULT, detail=f"the agent on the PC failed (exit {rc})")
        if not data:
            log.error("PC agent %r: unreadable answer %r", verb,
                      f"({len(out)} characters)" if private else out[:200])
            return AgentReply(FAULT, detail="the agent's answer could not be read")
        return AgentReply(OK, data)


def page_slug(page_id: str) -> str:
    """The id a page goes by in ``share <page> on|off`` — the same rule as the
    agent's: lower case, every run of other characters one ``-``."""
    return re.sub(r"[^a-z0-9]+", "-", str(page_id or "").lower()).strip("-")[:40]


def _json_object(text: str) -> dict[str, Any]:
    """The JSON object in the agent's output ({} when there is none).

    The last line that parses wins: a login banner or a PowerShell warning
    above it must not make a good answer unreadable.
    """
    for line in reversed([ln.strip() for ln in text.splitlines() if ln.strip()]):
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            return value if isinstance(value, dict) else {}
    return {}


def _first_line(text: str) -> str:
    return next((ln.strip() for ln in text.splitlines() if ln.strip()), "")[:160]
