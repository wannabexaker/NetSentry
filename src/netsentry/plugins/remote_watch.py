"""
remote_watch — who reaches the house from outside, and is Back to Home off?

Remote access is Tailscale only. Every minute this plugin reads
``tailscale status --json`` on NetSentry's machine and tells the owner:

  * 🚨 a NEW device joined the tailnet (any device NetSentry has not seen
    before; the first run only learns the list, silently);
  * 🔌 a device started talking to this machine — Tailscale marks it active,
    or its traffic grows after a quiet spell. One message per session, with
    the device's name, OS and Tailscale address; and, when it has been quiet
    for ``idle_after_min``, one short "ended" note with how long it lasted.

Every ``bth_check_minutes`` it reads the router's ``/ip cloud`` and raises an
urgent alert when MikroTik's Back to Home VPN is anything but disabled (and a
recovery once it is off again). Both alerts — new device, Back to Home on —
also arm the alarm (``alarm`` plugin), when it is loaded.

`/remote` shows who is connected now, every device with when it was last
seen, and the Back to Home state.

Tailscale shows "active" for a connection in either direction, so a session
the Pi started itself (e.g. to the gaming PC) is reported the same way.

If ``tailscale`` is not installed, not permitted for the service account or
not running, nothing is guessed: ``health()`` (and /health) says which.

Config keys (all optional):
    poll_cron           how often to read Tailscale (default "* * * * *")
    bth_check_minutes   how often to read the router's cloud settings (default 10)
    idle_after_min      quiet this long = the session ended (default 5)
    min_bytes           traffic growth per read that counts as activity (default 4096)
    session_end_note    send the "ended" note (default true)
    timeout_s           how long tailscale may take (default 5)
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from ..core import notify, ui
from ..core import tailscale as ts
from ..core.events import security_event
from ..core.jsonstore import read_json, write_json
from ..core.plugin import HealthCheck, Plugin, ScheduledTask
from ..core.router import BTH_OFF

ICON = "🔭"
_HISTORY_KEEP = 30
CHECK_TAILSCALE = "Tailscale watch"
CHECK_BTH = "Back to Home VPN off"


class RemoteWatchPlugin(Plugin):
    COMMANDS = [
        {"command": "remote", "description": "🔭 Remote access and Back to Home"},
    ]

    def on_load(self) -> None:
        self._file = Path(self.ctx.state_dir) / "state.json"
        self._lock = threading.RLock()
        self._idle_s = max(60.0, float(self.cfg.get("idle_after_min", 5)) * 60)
        self._min_bytes = max(0, int(self.cfg.get("min_bytes", 4096)))
        self._end_note = bool(self.cfg.get("session_end_note", True))
        self._timeout = max(1.0, float(self.cfg.get("timeout_s", 5)))
        # In memory: traffic counters and sessions (a restart starts afresh,
        # without announcing sessions that were already running).
        self._live: dict[str, dict[str, Any]] = {}
        self._peers: list[ts.Peer] = []
        self._problem = ""
        self._problem_since = 0.0
        self._last_ok = 0.0
        self._read: Callable[[], tuple[dict | None, str]] = \
            lambda: ts.read_status(self._timeout)
        self._now: Callable[[], float] = time.time

    def scheduled_tasks(self) -> list[ScheduledTask]:
        poll = str(self.cfg.get("poll_cron") or "* * * * *")
        minutes = max(1, min(59, int(self.cfg.get("bth_check_minutes", 10))))
        return [ScheduledTask(cron=poll, func=self.poll, name="poll"),
                ScheduledTask(cron=f"*/{minutes} * * * *", func=self.check_bth,
                              name="back_to_home")]

    # ─── Tailscale ───────────────────────────────────────────────

    def poll(self) -> None:
        """Read Tailscale once: new devices, sessions starting and ending."""
        data, problem = self._read()
        now = self._now()
        with self._lock:
            if problem:
                if problem != self._problem:
                    self.log.warning("remote_watch: %s", ts.PROBLEMS.get(problem, problem))
                    self._problem, self._problem_since = problem, now
                return
            self._problem = ""
            self._last_ok = now
            peers = ts.parse_peers(data)
            self._peers = peers
            st = self._load()
            self._new_devices(st, peers, now)
            for p in peers:
                self._session(st, p, now)
            self._save(st)

    def _new_devices(self, st: dict, peers: list[ts.Peer], now: float) -> None:
        known: dict = st.setdefault("known", {})
        first = not st.get("baselined")
        for p in peers:
            if p.id in known:
                known[p.id].update({"name": p.name, "os": p.os, "ip": p.ip})
                continue
            known[p.id] = {"name": p.name, "os": p.os, "ip": p.ip, "first_seen": now}
            if first:
                continue
            self.log.warning("remote_watch: new tailnet device %s (%s)", p.name, p.os)
            text = "\n".join([
                ui.header(ui.ATTACK, "New device in your tailnet", p.name),
                ui.item(p.name, p.os, p.ip),
                "It can now reach this machine over Tailscale. If you did not add it, "
                "remove it in the Tailscale admin console and arm the alarm.",
            ])
            self._notify(notify.URGENT, text, self._alert_rows())
            security_event(self.ctx, f"New tailnet device {p.name}", detail=f"{p.os} {p.ip}",
                           key=f"tailnet_new:{p.id}")
        st["baselined"] = True

    def _session(self, st: dict, p: ts.Peer, now: float) -> None:
        live = self._live.get(p.id)
        if live is None:                         # first sight since start: learn only
            self._live[p.id] = {"rx": p.rx, "tx": p.tx, "last": now if p.active else 0.0,
                                "on": p.active, "start": now if p.active else 0.0,
                                "rx0": p.rx, "tx0": p.tx}
            return
        grew = (p.rx - live["rx"] >= self._min_bytes and live["rx"] <= p.rx) or \
               (p.tx - live["tx"] >= self._min_bytes and live["tx"] <= p.tx)
        live["rx"], live["tx"] = p.rx, p.tx
        active = p.active or grew
        if active:
            live["last"] = now
        if active and not live["on"]:
            live.update(on=True, start=now, rx0=p.rx, tx0=p.tx)
            self._seen(st, p.id, now)
            self._history(st, p, "start", now)
            self._notify(notify.ATTENTION, "\n".join([
                ui.header("🔌", f"{p.name} connected", "over Tailscale"),
                ui.item(p.name, p.os, p.ip),
                f"Started {ui.fmt_when(_dt(now))}. You hear when it goes quiet.",
            ]), ui.rows(ui.command_row(self.ctx, ("🔭 Remote access", "/remote"))))
        elif live["on"] and not active and now - live["last"] >= self._idle_s:
            live["on"] = False
            self._seen(st, p.id, live["last"])
            self._history(st, p, "end", live["last"])
            if self._end_note:
                moved = max(0, p.rx - live["rx0"]) + max(0, p.tx - live["tx0"])
                self._notify(notify.INFO, "\n".join([
                    ui.header(ui.INFO, f"{p.name} went quiet", "over Tailscale"),
                    f"Connected {ui.fmt_when(_dt(live['start']))} → "
                    f"{ui.fmt_when(_dt(live['last']))} "
                    f"({ui.duration(live['last'] - live['start'])}, {ui.size(moved)}).",
                ]))
        elif live["on"]:
            self._seen(st, p.id, now if active else live["last"])

    def _seen(self, st: dict, node_id: str, when: float) -> None:
        st.setdefault("last_active", {})[node_id] = when

    def _history(self, st: dict, p: ts.Peer, what: str, when: float) -> None:
        hist = st.setdefault("history", [])
        hist.append({"id": p.id, "name": p.name, "what": what, "ts": when})
        del hist[:-_HISTORY_KEEP]

    # ─── Back to Home ────────────────────────────────────────────

    def bth_state(self) -> str | None:
        """The router's ``back-to-home-vpn`` value; "" when the router has no
        such setting; None when the router could not be read."""
        try:
            cloud = self.router.cloud_settings()
        except Exception:
            self.log.exception("remote_watch: reading /ip cloud failed")
            return None
        if cloud is None:
            return None
        return str(cloud.get("back-to-home-vpn", ""))

    def check_bth(self) -> None:
        value = self.bth_state()
        if value is None:
            return
        now = self._now()
        with self._lock:
            st = self._load()
            bth = st.setdefault("bth", {})
            bth.update(value=value, checked=now)
            on = bool(value) and value not in BTH_OFF
            if on and bth.get("alerted") != value:
                bth["alerted"] = value
                self.log.warning("remote_watch: Back to Home VPN is %s", value)
                self._notify(notify.URGENT, "\n".join([
                    ui.header(ui.ATTACK, "Back to Home VPN is on", value),
                    "MikroTik's Back to Home lets a phone with the app into your home "
                    "network. It should be off; remote access is Tailscale only.",
                    "The alarm's 🛡 Close access from outside turns it off again.",
                ]), self._alert_rows())
                security_event(self.ctx, f"Back to Home VPN is {value}",
                               key=f"bth:{value}")
            elif not on and bth.get("alerted"):
                bth.pop("alerted", None)
                self._notify(notify.RECOVERY, ui.header(ui.OK, "Back to Home VPN", "off again"))
            self._save(st)

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/remote":
            self._show(chat_id, None, *self.screen())

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # remote_watch:r (refresh: read Tailscale and the router now)
        answer = getattr(self.notifier, "answer_callback", None)
        if answer:
            answer(callback_id, "Refreshed")
        if data.partition(":")[2] == "r":
            self.poll()
            self.check_bth()
        self._show(chat_id, message_id, *self.screen())

    def screen(self) -> tuple[str, list]:
        now = self._now()
        with self._lock:
            st = self._load()
            peers = list(self._peers)
            live = {k: dict(v) for k, v in self._live.items()}
            problem = self._problem
        connected = [p for p in peers if live.get(p.id, {}).get("on")]
        verdict = (f"{ui.plural(len(connected), 'device')} connected now" if connected
                   else "nobody connected now")
        out = [ui.title(ICON, "Remote access", verdict)]
        if problem:
            out.append(f"{ui.ATTENTION} Tailscale can't be read: "
                       f"{ts.PROBLEMS.get(problem, problem)}.")
        elif not self._last_ok:
            out.append(f"{ui.WORKING} Not read yet — tap 🔄 Refresh.")
        if connected:
            out.append("\nConnected now:")
            for p in connected:
                since = live[p.id].get("start") or now
                out.append("🔌 " + ui.item(p.name, p.os, p.ip, f"since {ui.when_text(since)}"))
        known = st.get("known", {})
        last_active = st.get("last_active", {})
        if peers:
            out.append("\nDevices in your tailnet:")
            for p in peers:
                if live.get(p.id, {}).get("on"):
                    continue
                seen = last_active.get(p.id) or p.last_seen
                when = "online" if p.online else (
                    f"last seen {ui.when_text(seen)}" if seen else "never seen")
                new = " 🆕" if now - float(known.get(p.id, {}).get("first_seen", 0)) < 86400 \
                    and st.get("baselined") else ""
                out.append(ui.item(f"{p.name}{new}", p.os, p.ip, when))
        bth = st.get("bth", {})
        value = bth.get("value")
        if value is None:
            line = "❔ Back to Home VPN: not checked yet"
        elif not value:
            line = f"{ui.OK} Back to Home VPN: not on this router"
        elif value in BTH_OFF:
            line = f"{ui.OK} Back to Home VPN: off ({value})"
        else:
            line = f"{ui.ATTACK} Back to Home VPN: ON ({value})"
        if bth.get("checked"):
            line += f" · checked {ui.when_text(bth['checked'])}"
        out += ["", line]
        rows = ui.rows([ui.refresh_button(f"{self.ctx.name}:r")],
                       ui.command_row(self.ctx, ("🚓 Alarm", "/alarm")),
                       ui.nav_row())
        return "\n".join(out), rows or []

    # ─── health ──────────────────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            checks = []
            if self._problem:
                checks.append(HealthCheck(CHECK_TAILSCALE, False,
                                          f"{ts.PROBLEMS.get(self._problem, self._problem)}"
                                          f" — since {ui.when_text(self._problem_since)}"))
            elif self._last_ok:
                checks.append(HealthCheck(CHECK_TAILSCALE, True,
                                          f"{ui.plural(len(self._peers), 'device')} · read "
                                          f"{ui.when_text(self._last_ok)}"))
            with self._lock:
                bth = self._load().get("bth", {})
            value = bth.get("value")
            if value:
                off = value in BTH_OFF
                checks.append(HealthCheck(CHECK_BTH, off, value, notified=not off))
            return checks
        except Exception:
            return []

    def summary(self) -> dict[str, Any]:
        """For the alarm: who is connected now and the Back to Home value."""
        with self._lock:
            connected = [p.name for p in self._peers if self._live.get(p.id, {}).get("on")]
            return {"connected": connected,
                    "bth": self._load().get("bth", {}).get("value")}

    # ─── helpers ─────────────────────────────────────────────────

    def _alert_rows(self) -> list | None:
        return ui.rows(ui.command_row(self.ctx, ("🚓 Alarm", "/alarm"),
                                      ("🔭 Remote access", "/remote")))

    def _load(self) -> dict:
        data = read_json(self._file, {})
        return data if isinstance(data, dict) else {}

    def _save(self, st: dict) -> None:
        try:
            write_json(self._file, st, mode=0o600)
        except OSError:
            self.log.exception("remote_watch: could not save its state")

    def _notify(self, kind: str, text: str, buttons: list | None = None) -> None:
        try:
            self.notifier.notify(kind, text, buttons=buttons)
        except Exception:
            self.log.exception("remote_watch: could not notify")

    def _show(self, chat_id: Any, message_id: int | None, text: str, buttons: list) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=buttons)
        else:
            self.notifier.send_to(chat_id, text, buttons=buttons or None)


def _dt(when: float) -> datetime:
    return datetime.fromtimestamp(when)


PLUGIN = RemoteWatchPlugin
