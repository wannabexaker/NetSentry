"""
home_assistant — does Home Assistant run?

Every ``interval_minutes`` it asks Home Assistant's address for
``/manifest.json``, the one small file that names the program and needs no
login. Only an answer that says it is Home Assistant counts; a router page or
another program on the same address does not. No token, no cookie, no redirect
is followed, and size and time are limited.

NetSentry has no login there and controls nothing. The screen is reached from
`/integrations`: the state, a button that opens Home Assistant, and Check now.
`/health` complains after two bad looks in a row.

The two addresses are in config.yaml and behind the button, never in the log.

Config keys (the plugin does nothing until url is set):
    url                where this host reaches it, e.g. http://192.0.2.10:8123
    link               what the button opens on your phone (default: url)
    interval_minutes   default 5 (1–59)
    timeout_s          for one look (default 10, at most 30)
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Callable
from urllib.parse import urlsplit

from .. import __version__
from ..core import ui
from ..core.plugin import HealthCheck, Integration, Plugin, ScheduledTask
from .site_watch import _failure_reason

ICON = "🏡"
TITLE = "Home Assistant"
MANIFEST = "/manifest.json"
MAX_BYTES = 64 * 1024
BAD_LOOKS = 2
_STALE_S = 900.0
_OTHER = "something else answers at its address"


@dataclass(frozen=True)
class Look:
    at: float
    problem: str                # "" = it is Home Assistant and it answers
    bad: int = 0                # bad looks in a row, this one included
    bad_since: float = 0.0


class HomeAssistantPlugin(Plugin):

    def on_load(self) -> None:
        url = str(self.cfg.get("url") or "").strip().rstrip("/")
        link = str(self.cfg.get("link") or "").strip() or url
        self._interval = min(59, max(1, int(self.cfg.get("interval_minutes", 5))))
        self._timeout = min(30.0, max(1.0, float(self.cfg.get("timeout_s", 10))))
        self._url = url if _usable(url) and not set("?#") & set(url) else ""
        self._setup_error = bool(url) and not self._url
        if self._setup_error:
            self.log.error("home_assistant: url is not usable; it looks like "
                           "http://host:8123, without a user name or password")
        self._link = link if _usable(link) and _opens_on_a_phone(link) else ""
        self._last: Look | None = None
        self._lock = threading.Lock()
        # Injectable for tests.
        self._ask: Callable[[str, float], tuple[int, bytes]] = ask
        self._now: Callable[[], float] = time.time

    def scheduled_tasks(self) -> list[ScheduledTask]:
        if not self._url:
            return []
        return [ScheduledTask(cron=f"*/{self._interval} * * * *", func=self.look, name="look")]

    # ─── looking ─────────────────────────────────────────────────

    def look(self) -> None:
        if not self._url:
            return
        with self._lock:
            try:
                problem = judge(*self._ask(self._url + MANIFEST, self._timeout))
            except Exception as e:              # no usable answer, whatever the reason
                problem = ("its answer can't be read" if isinstance(e, http.client.HTTPException)
                           else _failure_reason(e, self._timeout))
            now, last = self._now(), self._last
            if not problem:
                self._last = Look(now, "")
            elif last is None or not last.bad:
                self._last = Look(now, problem, 1, now)
            else:
                self._last = Look(now, problem, last.bad + 1, last.bad_since)
            if problem and (last is None or last.problem != problem):
                self.log.warning("home_assistant: %s", problem)

    def _state(self) -> tuple[str, str]:
        """(state, words) from the last look; nothing is asked here."""
        if self._setup_error:
            return "attention", "its url in config.yaml is not usable"
        last = self._last
        if last is None:
            return "unknown", "not checked yet"
        age = self._now() - last.at
        if age > max(_STALE_S, 180.0 * self._interval):
            return "unknown", f"not known, last look {ui.ago(age)}"
        if not last.bad:
            return "ok", "works"
        if last.bad < BAD_LOOKS:
            return "attention", f"{last.problem}, checking again soon"
        since = datetime.fromtimestamp(last.bad_since)
        return "bad", f"{last.problem}, since {ui.fmt_when(since, self._clock())}"

    def _clock(self) -> datetime:
        return datetime.fromtimestamp(self._now())

    def health(self) -> list[HealthCheck]:
        if not self._url and not self._setup_error:
            return []
        state, words = self._state()
        return [HealthCheck(TITLE, not self._setup_error and state != "bad", words)]

    def integrations(self) -> list[Integration]:
        if not self._url and not self._setup_error:
            return []
        return [Integration("home_assistant", TITLE, ICON, *self._state(), f"{self.ctx.name}:v")]

    # ─── Telegram ────────────────────────────────────────────────

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # home_assistant:v (the screen) | home_assistant:c (check now)
        check = data.partition(":")[2] == "c" and bool(self._url)
        answer = getattr(self.notifier, "answer_callback", None)
        if answer:
            answer(callback_id, "Checking…" if check else "")
        if check:
            self._show(chat_id, message_id, f"{ui.WORKING} Checking {TITLE}…", [])
            self.look()
        self._show(chat_id, message_id, *self.screen())

    def _show(self, chat_id: int, message_id: int, text: str, rows: list) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        if edit:
            edit(chat_id, message_id, text, buttons=rows)
        else:
            self.notifier.send_to(chat_id, text, buttons=rows or None)

    def screen(self) -> tuple[str, list]:
        if not self._url and not self._setup_error:
            return (ui.title(ICON, TITLE, "not set up") + "\nSet url under home_assistant in "
                    "config.yaml, then restart NetSentry.", [ui.integrations_row(self.ctx)])
        state, words = self._state()
        icon = {"ok": ui.OK, "unknown": "❔", "bad": ui.ATTACK}.get(state, ui.ATTENTION)
        lines = [ui.title(ICON, TITLE, f"{icon} {words}")]
        if self._last is not None:
            lines.append(f"Checked {ui.when_text(self._last.at, self._clock())}, "
                         f"every {self._interval} min.")
        lines.append("NetSentry only checks that it runs. It has no login there and controls "
                     "no devices.")
        if not self._link:
            lines.append("For a button that opens it, set link in config.yaml to an address "
                         "your phone can reach.")
        return "\n".join(lines), ui.rows(
            ui.url_row((f"{ICON} Open {TITLE}", self._link)),
            [ui.button("🔄 Check now", f"{self.ctx.name}:c")] if self._url else [],
            ui.integrations_row(self.ctx)) or []


# ─── one look ────────────────────────────────────────────────────────

def ask(url: str, timeout: float) -> tuple[int, bytes]:
    """One GET: (status, at most ``MAX_BYTES`` + 1 bytes). Follows no redirect and
    sends nothing that identifies the owner. A server that answers drop by drop
    is cut off ``timeout`` seconds after the connection was made."""
    parts = urlsplit(url)
    kind = http.client.HTTPSConnection if parts.scheme.lower() == "https" \
        else http.client.HTTPConnection
    conn = kind(parts.hostname or "", parts.port, timeout=timeout)
    late = threading.Event()
    timer: threading.Timer | None = None
    try:
        conn.connect()
        sock = conn.sock

        def cut_off() -> None:
            late.set()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass                            # closed already

        timer = threading.Timer(timeout, cut_off)
        timer.daemon = True
        timer.start()
        conn.request("GET", parts.path, headers={
            "User-Agent": f"NetSentry/{__version__}", "Accept": "application/json",
            "Connection": "close"})
        with conn.getresponse() as answer:
            found = answer.status, answer.read(MAX_BYTES + 1)
    except Exception:
        if late.is_set():
            raise TimeoutError from None
        raise
    finally:
        if timer is not None:
            timer.cancel()
        conn.close()
    if late.is_set():
        raise TimeoutError
    return found


def judge(status: int, body: bytes) -> str:
    """Why this answer is not a running Home Assistant's ("" = it is)."""
    if 300 <= status < 400:
        return "its address leads to another one; set url to that one"
    if status != 200:
        return f"its address answers with an error (HTTP {status})"
    if len(body) > MAX_BYTES:
        return _OTHER
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        return _OTHER
    return "" if isinstance(data, dict) and data.get("name") == TITLE else _OTHER


# ─── the two addresses ───────────────────────────────────────────────

def _usable(url: str) -> bool:
    """An http(s) address with a host and without a login in it."""
    if not url.isprintable() or " " in url:
        return False
    try:
        parts = urlsplit(url)
        _ = parts.port                          # ValueError when it is not a port
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname) \
        and "@" not in parts.netloc


def _opens_on_a_phone(url: str) -> bool:
    """Not this host's own loopback, nor a name without a dot: Telegram refuses a
    message with such a button."""
    host = urlsplit(url).hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." in host.strip(".") and not host.endswith(".localhost")
    return not (address.is_loopback or address.is_unspecified)


PLUGIN = HomeAssistantPlugin
