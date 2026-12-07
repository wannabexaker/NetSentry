"""
anydesk — is AnyDesk on the gaming PC only available, or is someone using it?

`/anydesk` opens one screen, edited in place. Its first line is one of

  * ⚪ off
  * 🟢 available, nobody connected
  * 🟠 in use — who, since when, how long
  * ❔ not known — and why. "Nobody" is only said when the PC could read
    AnyDesk's log *and* no process on it could be a visitor.

It looks every ``poll_minutes`` while the workstation plugin already knows the
PC to be on, and says by itself: an unknown device connected (urgent), one of
the owner's devices connected (quiet, can be switched off), a session ended,
someone may be connected but the log does not say who, and AnyDesk's
protection settings changed. The PC keeps the last sessions with their times,
so a session that fits between two looks is still reported.

Buttons switch AnyDesk off for 30 minutes or 2 hours (two taps; the PC brings
it back by itself, without NetSentry) and on again. Nothing here changes a
password, the allow-list or a profile: ⚙ Protection only says what to do by
hand.

The PC is the ``workstation`` plugin's (``pc_agent()``): one host, one key. The
``anydesk …`` actions need the pc-agent.ps1 of NetSentry 0.47.0 or newer.

Peer ids can belong to other people. They are in this plugin's state file
(0600; sessions 90 days, named devices until forgotten by a tap) and in the
owner's chat, nowhere else: not in the log, not in the first line of an alert (which the alert journal keeps and read access and
connected apps show), not in ``callback_data`` — buttons carry a random
reference. There is no ``card()``.

Config keys:
    poll_minutes   default 2; 0 = only look when asked
"""

from __future__ import annotations

import copy
import secrets
import threading
import time
import traceback
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from ..core import notify, ui
from ..core.jsonstore import read_json, write_json
from ..core.pc_agent import (
    ANYDESK_OFF,
    FAULT,
    OFF,
    AgentReply,
    AdSession,
    AnyDeskStatus,
    PcAgent,
    parse_utc,
)
from ..core.plugin import HealthCheck, Integration, Plugin, ScheduledTask

ICON = "🪟"
OFF_ICON, FREE_ICON, USED_ICON, UNKNOWN_ICON = "⚪", "🟢", "🟠", "❔"
KEEP_DAYS = 90
NAMES = ("Phone", "Tablet", "Laptop", "Work PC", "Other PC")

_DAY_S = 86400.0
_MAX_SESSIONS = 1000
_STALE_S = 600.0                 # /pc: an older look no longer says "now"
_OLD_AGENT_PAUSE_S = 3600.0      # an agent without these actions: ask once an hour
_ASK_VALID_S = 300.0             # a "Yes" button older than this asks again
_OVERDUE_S = 600.0
_BAD_LOOKS = 3
_SAFE_VERSION = (9, 0, 5)        # older ones have CVE-2025-27918

_ASKING = f"{ui.WORKING} Asking the PC…"
_OLD_AGENT = "The agent on the PC needs an update"
_AUTH = {"user": "a click on Accept at the PC", "password": "password", "token": "saved login"}
_TRACE_WHY = {
    "missing": "AnyDesk's log was not found on the PC",
    "unreadable": "AnyDesk's log could not be read",
    "unfamiliar": "AnyDesk's log looks different from what NetSentry knows",
}
_NOT_OFF = {
    "no_service": "AnyDesk is not installed as a Windows service there",
    "disabled": "its Windows service is disabled, so it could not be started again",
    "no_task": "the PC could not set up the automatic restart, so nothing was stopped",
    "not_stopped": "its service did not stop in time and was started again",
}
_PROFILES = {"_unattended_access": "unattended access", "_full_access": "full access",
             "_default": "default", "_screen_sharing": "screen sharing"}
_INTERACTIVE = {"always": "always", "window": "only while its window is open",
                "never": "never", "default": "AnyDesk's default", "": "not known"}

Screen = tuple[str, list]
State = dict[str, Any]


class AnyDeskPlugin(Plugin):
    COMMANDS = [
        {"command": "anydesk", "description": "🪟 AnyDesk on the gaming PC"},
    ]

    def on_load(self) -> None:
        self._poll_minutes = min(59, max(0, int(self.cfg.get("poll_minutes", 2))))
        self._state_file = Path(self.ctx.state_dir) / "state.json"
        self._state_lock = threading.RLock()
        self._apply_lock = threading.Lock()     # one look is taken in and told at a time
        self._lock = threading.Lock()
        self._ticket = self._applied = 0
        self._busy = False
        self._look: tuple[float, AgentReply, AnyDeskStatus | None] | None = None
        self._quiet_until = 0.0                 # an older agent: no scheduled looks until then
        self._faults = 0
        self._asked: dict[str, tuple[int, float, frozenset]] = {}
        self._now = time.time                   # tests set their own
        self._spawn = self._thread

    def scheduled_tasks(self) -> list[ScheduledTask]:
        if not self._poll_minutes:
            return []
        return [ScheduledTask(cron=f"*/{self._poll_minutes} * * * *", func=self.watch,
                              name="watch")]

    # ─── the PC (the workstation plugin's) ───────────────────────

    def _workstation(self) -> Any:
        return ui.plugin_named(self.ctx, "workstation")

    def _agent(self) -> PcAgent | None:
        getter = getattr(self._workstation(), "pc_agent", None)
        return getter() if callable(getter) else None

    def _pc(self) -> str:
        label = getattr(self._workstation(), "label", None)
        return label if isinstance(label, str) and label else "the PC"

    # ─── state ───────────────────────────────────────────────────

    def _read(self) -> State:
        with self._state_lock:
            raw = read_json(self._state_file, {})
        state: State = dict(raw)
        devices = state.get("devices")
        state["devices"] = {str(k): v for k, v in devices.items() if isinstance(v, dict)} \
            if isinstance(devices, dict) else {}
        sessions = state.get("sessions")
        state["sessions"] = [s for s in sessions if isinstance(s, dict)
                             and isinstance(s.get("start"), (int, float))
                             and isinstance(s.get("ref"), str) and s.get("dir") in ("in", "out")] \
            if isinstance(sessions, list) else []
        return state

    @contextmanager
    def _changing(self) -> Iterator[State]:
        """The state, stored afterwards when something in it changed."""
        with self._state_lock:
            state = self._read()
            before = copy.deepcopy(state)
            yield state
            self._forget_old(state)
            if state != before:
                try:
                    write_json(self._state_file, state, mode=0o600)
                except OSError:
                    self.log.error("could not store what is known about AnyDesk")

    def _forget_old(self, state: State) -> None:
        oldest = self._now() - KEEP_DAYS * _DAY_S
        kept = [s for s in state["sessions"] if s.get("open") or s["start"] >= oldest]
        state["sessions"] = sorted(kept, key=lambda s: s["start"])[-_MAX_SESSIONS:]

    def _failed(self, what: str, error: BaseException) -> None:
        """Log where it broke, but not the error's text: that could hold a peer id."""
        where = traceback.extract_tb(error.__traceback__)
        at = f"{Path(where[-1].filename).name}:{where[-1].lineno}" if where else "?"
        self.log.error("%s failed: %s at %s", what, type(error).__name__, at)

    # ─── looking ─────────────────────────────────────────────────

    def watch(self) -> None:
        """The scheduled look. Only when the newest thing known about the PC, from
        the workstation plugin or from here, is that it is on."""
        try:
            self._watch()
        except Exception as e:
            self._failed("the AnyDesk look", e)

    def _watch(self) -> None:
        station = self._workstation()
        if self._agent() is None:
            return
        with self._changing():                  # forgets what is older than 90 days
            pass
        reading, look = station.last_reading(), self._look
        if look is not None and look[1].outcome != FAULT and (reading is None
                                                              or look[0] > reading[0]):
            if look[1].outcome == OFF:
                return                          # until the workstation plugin sees it again
        elif reading is None:
            return
        elif reading[1] == "off":
            with self._apply_lock:
                self._take_in(AgentReply(OFF), None, quiet_ends=True, at=reading[0])
            return
        elif reading[1] != "on":
            return
        if self._now() >= self._quiet_until:
            self._take_look()

    def _take_look(self, *, quiet_ends: bool = False) -> tuple[AgentReply, AnyDeskStatus | None]:
        """Ask the PC, take the answer in, tell the owner what is new."""
        agent = self._agent()
        if agent is None:
            return AgentReply(FAULT, detail="no PC is set up"), None
        with self._lock:
            self._ticket += 1
            ticket = self._ticket
        reply, status = agent.anydesk()
        with self._apply_lock:
            if ticket > self._applied:          # a later look may have overtaken this one
                self._applied = ticket
                self._take_in(reply, status, quiet_ends)
        return reply, status

    def _take_in(self, reply: AgentReply, status: AnyDeskStatus | None, quiet_ends: bool,
                 at: float | None = None) -> None:
        now = self._now()
        self._look = (now if at is None else at, reply, status)
        self._faults = self._faults + 1 if reply.outcome == FAULT and not reply.refused else 0
        self._quiet_until = now + _OLD_AGENT_PAUSE_S if reply.refused else 0.0
        if reply.outcome == OFF:
            with self._changing() as state:
                for s in state["sessions"]:     # ended with the PC: no news, no known time
                    if s.get("open"):
                        s.update(open=False, told_end=True)
                state.update(maybe=0, maybe_told=False)
        elif reply.ok and status is not None:
            with self._changing() as state:
                self._note_sessions(state, status, quiet_ends)
                self._note_settings(state, status)
                self._note_rest(state, status)
                state["baseline"] = True
        self._tell()

    def _note_sessions(self, state: State, status: AnyDeskStatus, quiet_ends: bool) -> None:
        first = not state.get("baseline")
        oldest = self._now() - KEEP_DAYS * _DAY_S
        active_now: list[dict] = []
        for s in status.active or ():
            rec = _find(state, s)
            if rec is None:
                rec = _record(s, told=s.dir == "out")
                state["sessions"].append(rec)
            elif not rec.get("open"):           # the PC was only out of reach for a moment
                rec.update(open=True, end=None, told_end=rec["dir"] == "out")
            _fill_in(rec, s)
            active_now.append(rec)
        for s in status.recent:
            if s.start < oldest:
                continue
            rec = _find(state, s)
            if rec is None:
                rec = _record(s, told=first or s.dir == "out")
                state["sessions"].append(rec)
            if any(rec is a for a in active_now):
                continue
            _fill_in(rec, s)
            if s.end is not None:
                rec["end"] = s.end
            if rec.get("open"):
                rec["open"] = False
                rec["told_end"] = bool(rec.get("told_end")) or quiet_ends
        if status.active is not None and not status.unexplained:
            for rec in state["sessions"]:       # gone from the log: ended, time not known
                if rec.get("open") and not any(rec is a for a in active_now):
                    rec["open"] = False
                    rec["told_end"] = bool(rec.get("told_end")) or quiet_ends
        for rec in state["sessions"]:
            device = state["devices"].get(rec.get("peer") or "")
            if device is not None:
                device["seen"] = max(float(device.get("seen") or 0), float(rec["start"]))

    @staticmethod
    def _note_settings(state: State, status: AnyDeskStatus) -> None:
        if status.settings is None:
            return
        s = status.settings
        facts = {"acl": s.acl, "acl_count": s.acl_count, "interactive": s.interactive,
                 "direct": s.direct, "passwords": list(s.password_profiles),
                 "fingerprint": s.fingerprint, "signer_ok": status.signer_ok}
        accepted, pending = state.get("settings"), state.get("settings_new")
        if not isinstance(accepted, dict):
            state["settings"] = facts
            return
        last = pending["facts"] if pending else accepted
        for key in ("interactive", "direct", "fingerprint", "signer_ok"):
            if facts[key] in ("", None):        # could not be read this time: not a change
                facts[key] = last.get(key)
            elif accepted.get(key) in ("", None):
                accepted[key] = facts[key]
        if facts == accepted:
            state["settings_new"] = None
        elif not pending or pending["facts"] != facts:
            state["settings_new"] = {"facts": facts, "ref": _ref(), "told": False}

    def _note_rest(self, state: State, status: AnyDeskStatus) -> None:
        alive = status.processes != 0
        state["bad_looks"] = min(_BAD_LOOKS, int(state.get("bad_looks") or 0) + 1) \
            if alive and status.trace != "ok" and status.install != "none" else 0
        # A visitor's process that no log line explains. One look can catch a
        # request nobody answered yet; a session already known may be it.
        open_in = any(s.get("open") and s["dir"] == "in" for s in state["sessions"])
        if status.unexplained == "backend" and not open_in:
            state["maybe"] = min(2, int(state.get("maybe") or 0) + 1)
        else:
            state.update(maybe=0, maybe_told=False)
        if status.running:
            state["off_until"] = None
        elif status.running is False and status.off_until and status.off_until > self._now():
            state["off_until"] = status.off_until

    # ─── telling the owner ───────────────────────────────────────
    #
    # What was not told yet is marked in the state and the mark changes only
    # after the message went out: a message that fails is tried at the next look.
    # First lines never hold a peer id or the name a visitor gives itself.

    def _send(self, kind: str, text: str, buttons: list | None) -> bool:
        try:
            return self.notifier.notify(kind, text, buttons=buttons) is not False
        except Exception as e:
            self._failed("an AnyDesk message", e)
            return False

    def _tell(self) -> None:
        state = self._read()
        late = [s for s in state["sessions"] if not s.get("told") and not s.get("open")
                and not self._name(state, s["peer"])]
        if len(late) > 3 and self._send(notify.URGENT, *self._many_message(state, late)):
            for s in late:
                self._mark(s["ref"], told=True, told_end=True)
                s.update(told=True, told_end=True)
        for s in state["sessions"]:
            name = self._name(state, s["peer"])
            muted = bool(name) and state.get("muted") is True
            if not s.get("told"):
                if len(late) > 3 and s in late:
                    continue                    # the one message failed: again next time
                if muted or self._send(*self._start_message(s, name)):
                    self._mark(s["ref"], told=True, **({} if s.get("open") else {"told_end": True}))
            elif not s.get("open") and not s.get("told_end"):
                if muted or self._send(*self._end_message(s, name)):
                    self._mark(s["ref"], told_end=True)
        if int(state.get("maybe") or 0) >= 2 and not state.get("maybe_told"):
            if self._send(*self._maybe_message()):
                with self._changing() as fresh:
                    fresh["maybe_told"] = True
        pending = state.get("settings_new")
        if pending and not pending.get("told"):
            if self._send(*self._settings_message(state["settings"], pending)):
                with self._changing() as fresh:
                    now = fresh.get("settings_new")
                    if now and now.get("ref") == pending["ref"]:
                        now["told"] = True

    def _mark(self, ref: str, **fields: Any) -> None:
        with self._changing() as state:
            rec = _by_ref(state, ref)
            if rec is not None:
                rec.update(fields)

    def _start_message(self, s: dict, name: str) -> tuple[str, str, list | None]:
        is_open = bool(s.get("open"))
        when = f"On {self._pc()} " + (f"since {self._at(s['start'])}." if is_open
                                      else f"{self._span(s)}.")
        let_in = f"Let in by: {_AUTH.get(s.get('auth') or '', 'not known')}."
        if name:
            return (notify.INFO, "\n".join([
                ui.header(ui.INFO, "AnyDesk", f"{name} {'connected' if is_open else 'was connected'}"),
                when, let_in]),
                [[ui.button(f"{ICON} Open AnyDesk", self._cb("new")),
                  ui.button("🔕 Stop these messages", self._cb("qa"))]])
        lines = [ui.header(ui.ATTACK, "AnyDesk",
                           f"unknown device {'connected' if is_open else 'was connected'}"),
                 when, f"AnyDesk id: {s.get('peer') or 'not known'}"]
        if s.get("alias"):
            lines.append(f"It calls itself “{s['alias']}” (anyone can choose any name).")
        lines.append(let_in)
        return (notify.URGENT, "\n".join(lines), ui.rows(
            [ui.button("⛔ End and keep off 30 min" if is_open else "⏸ Keep off 30 min",
                       self._cb("e"))],
            [ui.button("📱 This is mine", self._cb(f"m:{s['ref']}"))] if s.get("peer") else [],
            [ui.button(f"{ICON} Open AnyDesk", self._cb("new"))]))

    def _many_message(self, state: State, late: list[dict]) -> tuple[str, list | None]:
        lines = [ui.header(ui.ATTACK, "AnyDesk", f"{len(late)} sessions by unknown devices"),
                 f"On {self._pc()}, all ended:"]
        lines += [ui.item(self._who(state, s), self._span(s)) for s in late[-10:]]
        return "\n".join(lines), [[ui.button("⏸ Keep off 30 min", self._cb("e"))],
                                  [ui.button(f"{ICON} Open AnyDesk", self._cb("new"))]]

    def _end_message(self, s: dict, name: str) -> tuple[str, str, list | None]:
        how_long = (f"after {ui.duration(s['end'] - s['start'])}" if s.get("end")
                    else "(when is not known)")
        if name:
            return notify.INFO, ui.header(ui.INFO, "AnyDesk", f"{name} left {how_long}"), None
        return (notify.RECOVERY,
                ui.header(ui.OK, "AnyDesk", f"the unknown device left {how_long}"), None)

    def _maybe_message(self) -> tuple[str, str, list | None]:
        return (notify.ATTENTION,
                f"{ui.header(ui.ATTENTION, 'AnyDesk', 'someone may be connected')}\n"
                f"On {self._pc()} AnyDesk runs the program it uses for a visitor, but its log "
                "does not say who it is. It can also be a request nobody answered.",
                [[ui.button("⛔ End and keep off 30 min", self._cb("e"))],
                 [ui.button(f"{ICON} Open AnyDesk", self._cb("new"))]])

    def _settings_message(self, old: dict, pending: dict) -> tuple[str, str, list | None]:
        return (notify.ATTENTION, "\n".join([
            ui.header(ui.ATTENTION, "AnyDesk", "protection settings changed"),
            f"On {self._pc()}:", *_changes(old, pending["facts"]),
            "If it was not you, switch AnyDesk off and check them at the PC."]),
            [[ui.button("✅ It was me", self._cb(f"w:{pending['ref']}"))],
             [ui.button("⏸ Keep off 30 min", self._cb("e")),
              ui.button(f"{ICON} Open AnyDesk", self._cb("new"))]])

    # ─── words ───────────────────────────────────────────────────

    @staticmethod
    def _name(state: State, peer: str) -> str:
        device = state["devices"].get(peer) if peer else None
        return str(device.get("name") or "") if device else ""

    def _who(self, state: State, s: dict) -> str:
        peer = s.get("peer") or ""
        return self._name(state, peer) or (f"unknown device {peer}" if peer else "unknown device")

    def _clock(self) -> datetime:
        return datetime.fromtimestamp(self._now())

    def _at(self, ts: float) -> str:
        """``14:05`` today, else ``Mon 23 Nov 14:05``; local time."""
        when, now = datetime.fromtimestamp(ts), self._clock()
        return f"{when:%H:%M}" if when.date() == now.date() else ui.fmt_when(when, now)

    def _span(self, s: dict) -> str:
        if not s.get("end"):
            return f"from {self._at(s['start'])}, end not known"
        return (f"from {self._at(s['start'])} to {datetime.fromtimestamp(s['end']):%H:%M} "
                f"({ui.duration(s['end'] - s['start'])})")

    def _verdict(self, state: State) -> tuple[str, str, str]:
        """(icon, state in plain words, why — only when not known). From the
        last look; never "nobody" or "off" without evidence for it."""
        look = self._look
        if look is None:
            return UNKNOWN_ICON, "not known", "NetSentry has not looked yet"
        _, reply, st = look
        if reply.outcome == OFF:
            return UNKNOWN_ICON, "not known", "the PC does not answer, it may be off or asleep"
        if reply.refused:
            return UNKNOWN_ICON, "not known", _OLD_AGENT
        if not reply.ok or st is None:
            return UNKNOWN_ICON, "not known", reply.detail or "the PC gave no usable answer"
        if st.active:
            return USED_ICON, "in use", ""
        if st.unexplained == "backend":
            return (UNKNOWN_ICON, "not known", "someone may be connected: AnyDesk runs the "
                    "program it uses for a visitor, but its log does not say who it is")
        if st.processes == 0 and st.running is False:
            return OFF_ICON, "off", ""
        if st.processes is None:
            return UNKNOWN_ICON, "not known", "the PC could not list its programs"
        if st.running is None:
            return UNKNOWN_ICON, "not known", "AnyDesk is just starting or stopping"
        if st.running is False:
            return (UNKNOWN_ICON, "not known", "AnyDesk's service is stopped, but "
                    f"{ui.plural(st.processes, 'AnyDesk program')} still "
                    f"{'runs' if st.processes == 1 else 'run'}")
        if st.trace != "ok":
            return UNKNOWN_ICON, "not known", _TRACE_WHY[st.trace]
        if st.active is None:
            return (UNKNOWN_ICON, "not known", "an AnyDesk program runs that NetSentry "
                    "does not know")
        return FREE_ICON, "available, nobody connected", ""

    def _stale(self, age: float) -> bool:
        return age > max(_STALE_S, 180.0 * self._poll_minutes)

    def integrations(self) -> list[Integration]:
        """From the last look, without anybody's id or name."""
        if self._agent() is None:
            return []
        known = self._read()
        icon, words, why = self._verdict(known)
        look = self._look
        age = self._now() - look[0] if look is not None else 0.0
        state = {OFF_ICON: "off", FREE_ICON: "ok", USED_ICON: "ok"}.get(icon, "unknown")
        if self._stale(age):
            state, summary = "unknown", f"not known, last look {ui.ago(age)}"
        elif state == "unknown":
            summary = f"{words}, {why}"
        elif look is not None and look[2] is not None and any(
                s.dir == "in" and not self._name(known, s.peer) for s in look[2].active or ()):
            state, summary = "attention", f"in use by an unknown device, {ui.ago(age)}"
        else:
            summary = f"{words}, {ui.ago(age)}"
        return [Integration("anydesk", f"AnyDesk on {self._pc()}", ICON, state, summary,
                            self._cb("h"))]

    def pc_line(self) -> str:
        """One line for `/pc`, from the last look (never asks the PC)."""
        try:
            return self._pc_line()
        except Exception as e:
            self._failed("the AnyDesk line", e)
            return f"{ICON} AnyDesk: {UNKNOWN_ICON} not known"

    def _pc_line(self) -> str:
        if self._agent() is None:
            return ""
        state = self._read()
        icon, words, why = self._verdict(state)
        look = self._look
        if look is None:
            return f"{ICON} AnyDesk: {icon} {words} yet"
        age = self._now() - look[0]
        if self._stale(age):
            return f"{ICON} AnyDesk: {UNKNOWN_ICON} not known · last look {ui.ago(age)}"
        if icon == USED_ICON and look[2] is not None and look[2].active:
            first = look[2].active[0]
            more = ui.more(1, len(look[2].active))
            words = (f"in use {'by' if first.dir == 'in' else 'to reach'} "
                     f"{self._who(state, {'peer': first.peer})} since {self._at(first.start)}"
                     + (f" {more}" if more else ""))
        elif look[1].refused:
            words = f"not known, {why[0].lower()}{why[1:]}"
        return f"{ICON} AnyDesk: {icon} {words} · {ui.ago(age)}"

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command != "/anydesk":
            return
        if self._agent() is None:
            self._show(chat_id, None, *self._not_set_up())
            return
        self.notifier.send_to(chat_id, _ASKING)
        self._show(chat_id, None, *self._safe(self._fresh_main))

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # anydesk:<verb>[:<arg>] — h (main, refresh) | new (main, new message) |
        # s (last sessions) | d (devices) | p (protection) | q:1|0 (messages about
        # my devices) | qa (stop them, under an alert) | a:<min> (ask: off) |
        # e (ask: off 30, under an alert) | y:<min>:<token> (off) | on | n (cancel) |
        # m:<ref> / k:<ref> (this is mine: under an alert / in a screen) |
        # g:<ref>:<i> (its name) | f:<ref> (forget a device) |
        # w:<ref> / wp:<ref> (it was me: under an alert / in a screen)
        _, verb, arg = (data.split(":", 2) + ["", ""])[:3]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if self._agent() is None:
            ack("Not set up")
            self._show(chat_id, message_id, *self._not_set_up())
            return
        try:
            self._callback(verb, arg, data, chat_id, message_id, ack)
        except Exception as e:                  # the bot would log the error's text
            self._failed("an AnyDesk button", e)
            self._show(chat_id, None, *self._broken())

    def _callback(self, verb: str, arg: str, data: str, chat_id: int, message_id: int,
                  ack: Callable[..., None]) -> None:
        where = (chat_id, message_id)
        if verb == "new":
            ack("Asking the PC…")
            self._show(chat_id, None, *self._fresh_main())
        elif verb == "s":
            ack()
            self._show(*where, *self._sessions_screen())
        elif verb == "d":
            ack()
            self._show(*where, *self._devices_screen())
        elif verb == "p":
            ack()
            self._show(*where, _ASKING, [])
            self._take_look()
            self._show(*where, *self._protection_screen())
        elif verb in ("q", "qa"):
            on = verb == "q" and arg == "1"
            with self._changing() as state:
                state["muted"] = not on
            ack("Messages about your devices are " + ("on" if on else "off"))
            if verb == "qa":
                ui.mark_tapped(self.ctx, self.notifier, *where, data, "✔ Switched off",
                               self._cb("noop"))
            else:
                self._show(*where, *self._main_screen())
        elif verb == "noop":
            ack("Already done")
        elif verb == "a" and arg.isdecimal() and int(arg) in ANYDESK_OFF:
            ack()
            self._show(*where, _ASKING, [])
            self._show(*where, *self._ask_off(int(arg)))
        elif verb == "e":                       # the alert stays as it is
            ack("Asking the PC…")
            self._show(chat_id, None, *self._ask_off(30))
        elif verb == "y":
            self._confirmed(*where, arg, ack)
        elif verb == "on":
            self._act(*where, ack, "Switching on…", f"{ui.WORKING} Switching AnyDesk on…",
                      self._switch_on)
        elif verb == "n":
            ack("Cancelled")
            self._show(*where, *_noted(ui.NOTHING_CHANGED, self._main_screen()))
        elif verb in ("m", "k"):
            ack()
            self._show(chat_id, message_id if verb == "k" else None, *self._pick_screen(arg))
        elif verb == "g":
            self._give_name(*where, arg, ack)
        elif verb == "f":
            self._forget(*where, arg, ack)
        elif verb in ("w", "wp"):
            self._it_was_me(*where, verb, arg, data, ack)
        else:                                   # "h" (main, refresh) and anything old
            ack()
            self._show(*where, _ASKING, [])
            self._show(*where, *self._safe(self._fresh_main))

    def _cb(self, verb: str) -> str:
        return f"{self.ctx.name}:{verb}"

    def _show(self, chat_id: int, message_id: int | None, text: str,
              rows: list | None) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=rows or [])
        else:
            self.notifier.send_to(chat_id, text, buttons=rows or None)

    def _broken(self) -> Screen:
        return (f"{ui.FAILED} That did not finish — something went wrong inside NetSentry. "
                "Details are in its log.", self._back_rows())

    def _safe(self, build: Callable[[], Screen]) -> Screen:
        try:
            return build()
        except Exception as e:                  # never leave "Asking the PC…" standing
            self._failed("the AnyDesk screen", e)
            return self._broken()

    def _thread(self, func: Callable[..., None], *args: Any) -> None:
        threading.Thread(target=func, args=args, daemon=True,
                         name=f"{self.ctx.name}-worker").start()

    # ─── off and on ──────────────────────────────────────────────

    def _ask_off(self, minutes: int) -> Screen:
        """The question before ``off``, from a fresh look: whose session ends,
        and when AnyDesk comes back."""
        reply, st = self._take_look()
        if not reply.ok or st is None:
            return self._main_screen()
        state = self._read()
        length = _length(minutes)
        lines = [f"{ui.ATTENTION} Switch AnyDesk on {self._pc()} off for {length}?"]
        for s in st.active or ():
            who = self._who(state, {"peer": s.peer})
            lines.append(f"A session {'from' if s.dir == 'in' else 'to'} {who} is active since "
                         f"{self._at(s.start)}. This ends it.")
        if st.active:
            if st.unexplained:
                lines.append("Someone else may be connected too; that ends as well.")
            lines.append("If that is you, you are cut off.")
        elif st.active is None:
            lines.append("It is not known if someone is connected. Any session ends; if you "
                         "are connected through AnyDesk yourself, you are cut off.")
        elif st.running is False:
            lines.append("It is off already; the time starts again from now.")
        else:
            lines.append("Nobody is connected now.")
        back = self._at(self._now() + minutes * 60)
        lines.append(f"AnyDesk comes back by itself at about {back}, or earlier when the PC "
                     "restarts.")
        token = _ref()
        for old in list(self._asked)[:-4]:
            self._asked.pop(old, None)
        self._asked[token] = (minutes, self._now(), _keys(st))
        verb = "end and switch off" if st.active else "switch off"
        return "\n".join(lines), ui.confirm_rows(
            "⛔", verb, self._cb(f"y:{minutes}:{token}"), self._cb("n"))

    def _confirmed(self, chat_id: int, message_id: int, arg: str,
                   ack: Callable[..., None]) -> None:
        raw, _, token = arg.partition(":")
        minutes = int(raw) if raw.isdecimal() else 0
        if minutes not in ANYDESK_OFF:
            ack("Not available")
            return
        asked = self._asked.pop(token, None)
        note = ""
        if asked is None or asked[0] != minutes or self._now() - asked[1] > _ASK_VALID_S:
            note = f"{ui.INFO} That question was too old — nothing was done. Here it is again."
        elif self._look is not None and _keys(self._look[2]) - asked[2]:
            note = f"{ui.INFO} Someone connected meanwhile — nothing was done yet."
        if note:
            ack("Please check again")
            self._show(chat_id, message_id, _ASKING, [])
            self._show(chat_id, message_id, *_noted(note, self._ask_off(minutes)))
            return
        self.log.warning("AnyDesk off for %d min requested from chat %s", minutes, chat_id)
        self._act(chat_id, message_id, ack, "Switching off…",
                  f"{ui.WORKING} Switching AnyDesk off for {_length(minutes)}…",
                  lambda: self._switch_off(minutes))

    def _act(self, chat_id: int, message_id: int, ack: Callable[..., None], toast: str,
             waiting: str, work: Callable[[], str]) -> None:
        """One change at a time, on a worker thread; then the main screen with
        ``work``'s note on top."""
        with self._lock:
            if self._busy:
                ack("Still busy with the last action")
                return
            self._busy = True
        ack(toast)
        try:
            self._show(chat_id, message_id, waiting, [])
            self._spawn(self._finish, chat_id, message_id, work)
        except Exception:
            with self._lock:
                self._busy = False
            raise

    def _finish(self, chat_id: int, message_id: int, work: Callable[[], str]) -> None:
        try:
            note = work()
            self._take_look(quiet_ends=True)    # what this ended is said right here
            screen = _noted(note, self._main_screen())
        except Exception as e:
            self._failed("switching AnyDesk", e)
            screen = self._broken()
        finally:
            with self._lock:
                self._busy = False
        self._show(chat_id, message_id, *screen)

    def _no_answer(self, reply: AgentReply, what: str) -> str:
        if reply.refused:
            return f"{ui.FAILED} {what}. {_OLD_AGENT}."
        if reply.outcome == OFF:
            return (f"{ui.ATTENTION} The PC did not answer in time, so it is not known if that "
                    "worked. Tap Refresh in a minute.")
        return f"{ui.FAILED} {what} — {reply.detail or 'unknown'}. Details are in the log."

    def _switch_off(self, minutes: int) -> str:
        agent = self._agent()
        assert agent is not None
        reply = agent.anydesk_off(minutes)
        if not reply.ok:
            return self._no_answer(reply, "AnyDesk was NOT switched off")
        data = reply.data
        if data.get("ok") is not True:
            reason = data.get("reason")
            why = _NOT_OFF.get(reason if isinstance(reason, str) else "", "the PC could not do it")
            if reason == "not_stopped" and data.get("running") is not True:
                why = "its service did not stop cleanly; the PC starts it again by itself"
            elif reason == "no_task" and data.get("running") is not True:
                why = ("the PC could not set up the new time. It was off already; see below "
                       "when it comes back")
            return f"{ui.FAILED} AnyDesk was NOT switched off — {why}."
        until = parse_utc(data.get("off_until")) or self._now() + minutes * 60
        with self._changing() as state:
            state["off_until"] = until
        left = data.get("left")
        if data.get("session_left") is True:
            return (f"{ui.ATTENTION} AnyDesk's service is stopped until {self._at(until)}, but a "
                    "program that may hold a session still runs. The session may NOT have ended.")
        if isinstance(left, int) and not isinstance(left, bool) and left > 0:
            return (f"{ui.ATTENTION} AnyDesk's service is stopped until {self._at(until)}, but "
                    f"{ui.plural(left, 'AnyDesk program')} on the PC did not close.")
        if left is None:
            return (f"{ui.ATTENTION} AnyDesk's service is stopped until {self._at(until)}. The PC "
                    "could not check if all its programs closed.")
        return f"{ui.OK} AnyDesk is off until {self._at(until)}."

    def _switch_on(self) -> str:
        agent = self._agent()
        assert agent is not None
        reply = agent.anydesk_on()
        if not reply.ok:
            return self._no_answer(reply, "AnyDesk was NOT switched on")
        if reply.data.get("ok") is not True:
            why = (_NOT_OFF["no_service"] if reply.data.get("reason") == "no_service"
                   else "its service did not start")
            return f"{ui.FAILED} AnyDesk was NOT switched on — {why}."
        with self._changing() as state:
            state["off_until"] = None
        return f"{ui.OK} AnyDesk is on."

    # ─── the owner's devices and "it was me" ─────────────────────

    def _pick_screen(self, ref: str) -> Screen:
        state = self._read()
        rec = _by_ref(state, ref)
        if rec is None or not rec.get("peer"):
            return (f"{ui.INFO} That session is no longer in the list. Nothing was changed.",
                    [ui.nav_row(self._cb("d"))])
        lines = [ui.title(ICON, "AnyDesk", "this is mine"), f"AnyDesk id: {rec['peer']}"]
        if rec.get("alias"):
            lines.append(f"It calls itself “{rec['alias']}”.")
        lines.append("Only say yes if this is the id in AnyDesk on your own device. Its sessions "
                     "then give a quiet message instead of an alarm.")
        lines.append("What is it?")
        names = [ui.button(n, self._cb(f"g:{ref}:{i}")) for i, n in enumerate(NAMES)]
        return "\n".join(lines), [*(names[i:i + 2] for i in range(0, len(names), 2)),
                                  [ui.button(f"{ui.CANCELLED} Cancel", self._cb("d"))]]

    def _give_name(self, chat_id: int, message_id: int, arg: str,
                   ack: Callable[..., None]) -> None:
        ref, _, index = arg.partition(":")
        name = ""
        if index.isdecimal() and int(index) < len(NAMES):
            with self._changing() as state:
                rec = _by_ref(state, ref)
                if rec is not None and rec.get("peer"):
                    others = {d.get("name") for p, d in state["devices"].items()
                              if p != rec["peer"]}
                    base = name = NAMES[int(index)]
                    n = 2
                    while name in others:
                        name, n = f"{base} {n}", n + 1
                    state["devices"][rec["peer"]] = {"name": name, "ref": _ref(),
                                                     "seen": rec["start"]}
        ack("Saved" if name else "No longer in the list")
        note = (f"{ui.OK} Saved as {name}." if name else
                f"{ui.INFO} That session is no longer in the list. Nothing was changed.")
        self._show(chat_id, message_id, *_noted(note, self._devices_screen()))

    def _forget(self, chat_id: int, message_id: int, ref: str, ack: Callable[..., None]) -> None:
        name = ""
        with self._changing() as state:
            peer = next((p for p, d in state["devices"].items() if d.get("ref") == ref), None)
            if peer is not None:
                name = str(state["devices"].pop(peer).get("name") or "the device")
        ack("Done" if name else "Already gone")
        note = (f"{ui.OK} {name} is no longer one of your devices." if name
                else ui.NOTHING_CHANGED)
        self._show(chat_id, message_id, *_noted(note, self._devices_screen()))

    def _it_was_me(self, chat_id: int, message_id: int, verb: str, ref: str, data: str,
                   ack: Callable[..., None]) -> None:
        done = False
        with self._changing() as state:
            pending = state.get("settings_new")
            if pending and pending.get("ref") == ref:     # exactly the change that was shown
                state["settings"], state["settings_new"] = pending["facts"], None
                done = True
        ack("Noted" if done else "The settings changed again or went back; nothing to confirm here")
        if verb == "wp":
            self._show(chat_id, message_id, *self._protection_screen())
        elif done:
            ui.mark_tapped(self.ctx, self.notifier, chat_id, message_id, data, "✔ It was me",
                           self._cb("noop"))

    # ─── screens ─────────────────────────────────────────────────

    def _not_set_up(self) -> Screen:
        return (ui.title(ICON, "AnyDesk", "not set up") + "\nNo PC is set up. AnyDesk is watched "
                "through the workstation plugin: give it host, user and ssh_key "
                "(docs/WORKSTATION.md).", [ui.integrations_row(self.ctx)])

    def _back_rows(self, *extra: list) -> list:
        return ui.rows(*extra, [ui.refresh_button(self._cb("h")),
                                ui.button("⬅ PC", "workstation:v")],
                       ui.integrations_row(self.ctx)) or []

    def _fresh_main(self) -> Screen:
        self._take_look()
        return self._main_screen()

    def _main_screen(self) -> Screen:
        """From the last look."""
        state = self._read()
        icon, words, why = self._verdict(state)
        lines = [ui.title(ICON, f"AnyDesk on {self._pc()}", f"{icon} {words}")]
        if why:
            lines.append(f"{why[0].upper()}{why[1:]}.")
        look = self._look
        st = look[2] if look is not None else None
        if st is None:
            last_open = [s for s in state["sessions"] if s.get("open")]
            lines += [f"At the last look: {self._who(state, s)} since {self._at(s['start'])}."
                      for s in last_open]
            return "\n".join(lines), self._back_rows(
                [ui.button("🕘 Last sessions", self._cb("s"))])
        now = self._now()
        for s in st.active or ():
            lines.append(f"{'From' if s.dir == 'in' else 'This PC is connected to'} "
                         f"{self._who(state, {'peer': s.peer})} since {self._at(s.start)} "
                         f"({ui.duration(now - s.start)})")
            if s.dir == "in":
                lines.append(f"Let in by: {_AUTH.get(s.auth, 'not known')}")
        if st.active and st.unexplained:
            lines.append("Someone else may be connected too.")
        if st.install == "none":
            lines.append("AnyDesk is not installed on this PC.")
        else:
            lines += self._fact_lines(state, st)
        if state.get("settings_new"):
            lines.append(f"{ui.ATTENTION} The protection settings changed. See ⚙ Protection.")
        lines += ui.integration_note(self.ctx, "NetSentry can look and switch AnyDesk off for a "
                                               "while. It cannot connect through it or change "
                                               "its settings.")
        return "\n".join(lines), self._main_rows(state, st)

    def _fact_lines(self, state: State, st: AnyDeskStatus) -> list[str]:
        lines = []
        if st.running is False:
            until = state.get("off_until")
            if until and until > self._now():
                lines.append(f"It comes back by itself at {self._at(until)}.")
            elif until:
                lines.append(f"{ui.ATTENTION} It should have come back at {self._at(until)}.")
            elif st.install == "service":
                lines.append("No time is set for it to come back.")
        if st.install == "portable":
            lines.append("It is the portable program, without a Windows service: NetSentry can "
                         "watch it, but not switch it off.")
        link = {True: "online", False: "no link to AnyDesk's network", None: ""}[st.online] \
            if st.running else ""
        facts = [f for f in (f"Version {st.version}" if st.version else "", link) if f]
        if facts:
            lines.append(" · ".join(facts))
        if st.settings is not None:
            acl = st.settings.acl
            lines.append("Protection: allow-list " + ("on" if acl else "off" if acl is False
                                                      else "not set")
                         + (" · password set" if st.settings.password_profiles
                            else " · no password"))
        return lines

    def _main_rows(self, state: State, st: AnyDeskStatus) -> list:
        rows: list = []
        if st.install == "service":
            if st.running is False:
                rows.append([ui.button("▶ Switch on now", self._cb("on"))])
                rows.append([ui.button("⏸ Off for 2 h", self._cb("a:120"))])
            if st.running is not False or st.processes:
                if st.active or st.active is None:
                    rows.append([ui.button("⛔ End and keep off 30 min", self._cb("a:30"))])
                else:
                    rows.append([ui.button("⏸ Off for 30 min", self._cb("a:30"))])
                if st.running is not False:
                    rows.append([ui.button("⏸ Off for 2 h", self._cb("a:120"))])
        muted = state.get("muted") is True
        rows += [[ui.button("🕘 Last sessions", self._cb("s")),
                  ui.button("📱 My devices", self._cb("d"))],
                 [ui.button("⚙ Protection", self._cb("p"))],
                 [ui.button(f"{'🔕' if muted else '🔔'} My devices' messages: "
                            f"{'off' if muted else 'on'}", self._cb(f"q:{1 if muted else 0}"))]]
        return self._back_rows(*rows)

    def _sessions_screen(self) -> Screen:
        state = self._read()
        sessions = sorted(state["sessions"], key=lambda s: -s["start"])
        lines = [ui.title(ICON, "AnyDesk", "last sessions")]
        for s in sessions[:15]:
            who = self._who(state, s)
            span = f"since {self._at(s['start'])}" if s.get("open") else self._span(s)
            lines.append(ui.item(f"{USED_ICON if s.get('open') else '•'} "
                                 f"{'' if s['dir'] == 'in' else 'To '}{who}",
                                 span, _AUTH.get(s.get("auth") or "", "")))
        if not sessions:
            lines.append("None known.")
        elif ui.more(15, len(sessions)):
            lines.append(ui.more(15, len(sessions)))
        lines += ["", f"Kept for {KEEP_DAYS} days."]
        return "\n".join(lines), ui.rows([ui.button("📱 My devices", self._cb("d"))],
                                         ui.nav_row(self._cb("h"))) or []

    def _devices_screen(self) -> Screen:
        state = self._read()
        lines = [ui.title(ICON, "AnyDesk", "my devices")]
        rows: list = []
        for peer, d in state["devices"].items():
            name = str(d.get("name") or "device")
            lines.append(ui.item(f"📱 {name}", f"id {peer}",
                                 f"last session {self._at(float(d.get('seen') or 0))}"))
            rows.append([ui.button(f"🗑 Forget {name}", self._cb(f"f:{d.get('ref')}"))])
        if not state["devices"]:
            lines.append("None yet. A session from any device gives an alarm.")
        strangers: dict[str, dict] = {}
        for s in sorted(state["sessions"], key=lambda s: -s["start"]):
            if s["dir"] == "in" and s.get("peer") and s["peer"] not in state["devices"]:
                strangers.setdefault(s["peer"], s)
        if strangers:
            lines += ["", "Not known"]
            for peer, s in list(strangers.items())[:5]:
                lines.append(ui.item(f"❔ {peer}", f"last session {self._at(s['start'])}"))
                rows.append([ui.button(f"📱 {peer} is mine", self._cb(f"k:{s['ref']}"))])
            if ui.more(5, len(strangers)):
                lines.append(ui.more(5, len(strangers)))
        if state["devices"]:
            lines += ["", "Forget a device you no longer own: its sessions then give an alarm."]
        return "\n".join(lines), ui.rows(*rows, ui.nav_row(self._cb("h"))) or []

    def _protection_screen(self) -> Screen:
        state = self._read()
        look = self._look
        st = look[2] if look is not None else None
        lines = [ui.title("⚙", "AnyDesk", "protection")]
        rows: list = []
        if st is None:
            _, _, why = self._verdict(state)
            lines.append(f"{UNKNOWN_ICON} Not known: {why}.")
        else:
            lines += self._checklist(st)
            lines += ["", "NetSentry only looks. Change these in AnyDesk at the PC, not through "
                          "AnyDesk, and keep a second way in."]
        pending = state.get("settings_new")
        if pending:
            lines += ["", f"{ui.ATTENTION} Changed, not confirmed by you:",
                      *_changes(state["settings"], pending["facts"])]
            rows.append([ui.button("✅ It was me", self._cb(f"wp:{pending['ref']}"))])
        return "\n".join(lines), ui.rows(*rows, [ui.refresh_button(self._cb("p"))],
                                         ui.nav_row(self._cb("h"))) or []

    @staticmethod
    def _checklist(st: AnyDeskStatus) -> list[str]:
        s = st.settings
        lines = []
        if s is None:
            lines.append(f"{UNKNOWN_ICON} Allow-list and password: not known, AnyDesk's settings "
                         "could not be read.")
        else:
            if s.acl:
                count = f", {ui.plural(s.acl_count, 'entry', 'entries')}" if s.acl_count else ""
                lines.append(f"{ui.OK} Allow-list: on{count}")
            else:
                lines.append(f"{ui.ATTENTION} Allow-list: {'off' if s.acl is False else 'not set'}")
                lines.append("   Any device can try to connect. In AnyDesk's security settings, "
                             "turn on the access control list and add only your own devices.")
            if s.password_profiles:
                names = ", ".join(_PROFILES.get(p, p) for p in s.password_profiles)
                lines.append(f"{ui.OK if s.acl else ui.ATTENTION} Saved password: set ({names})")
                lines.append("   Who knows it gets in without a click at the PC. Use a long one "
                             "with two-factor, or remove it if you do not need it. A new password "
                             "also cancels saved logins.")
            else:
                lines.append(f"{ui.OK} Saved password: none")
        if not st.version:
            lines.append(f"{UNKNOWN_ICON} Version: not known")
        elif tuple(int(n) for n in st.version.split(".")) < _SAFE_VERSION:
            lines.append(f"{ui.ATTENTION} Version: {st.version}, with a known serious hole")
            lines.append("   Update it from anydesk.com.")
        else:
            lines.append(f"{ui.INFO} Version: {st.version}")
            lines.append("   NetSentry does not know the newest one. Check in AnyDesk or on "
                         "anydesk.com.")
        if st.signer_ok is False:
            lines.append(f"{ui.ATTENTION} The program is NOT signed by AnyDesk")
            lines.append("   Do not use it. Install it again from anydesk.com.")
        return lines

    # ─── health ──────────────────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            return self._health()
        except Exception as e:
            self._failed("the AnyDesk health check", e)
            return [HealthCheck("AnyDesk watch", False, "could not be checked, see the log")]

    def _health(self) -> list[HealthCheck]:
        name = "AnyDesk watch"
        if self._agent() is None:
            return []
        look = self._look
        if look is None:
            return [HealthCheck(name, True, "not checked yet")]
        ts, reply, st = look
        when = ui.when_text(ts, self._clock())
        if reply.outcome == OFF:
            return [HealthCheck(name, True, f"the PC is off or asleep (that's fine), {when}")]
        if reply.refused:
            return [HealthCheck(name, True, f"{_OLD_AGENT[0].lower()}{_OLD_AGENT[1:]}")]
        state = self._read()
        if not reply.ok or st is None:
            # A PC that turns every request away is the workstation check's news.
            own = self._faults >= _BAD_LOOKS and self._workstation().last_state() != "fault"
            return [HealthCheck(name, not own, reply.detail or "no usable answer")]
        checks = []
        if int(state.get("bad_looks") or 0) >= _BAD_LOOKS:
            checks.append(HealthCheck(name, False, f"{_TRACE_WHY.get(st.trace, 'no log')}, so "
                                                   "sessions are not seen"))
        else:
            checks.append(HealthCheck(name, True, f"looked {when}"))
        until = state.get("off_until")
        if until:
            late = st.running is False and ts > until + _OVERDUE_S
            checks.append(HealthCheck(
                "AnyDesk comes back", not late,
                f"should have come back at {self._at(until)}, still off" if late
                else f"off until {self._at(until)}"))
        return checks


# ─── helpers ─────────────────────────────────────────────────────

def _ref() -> str:
    """Random, so a button says nothing about the id it stands for."""
    return secrets.token_hex(4)


def _record(s: AdSession, *, told: bool) -> dict[str, Any]:
    is_open = s.end is None
    return {"ref": _ref(), "dir": s.dir, "peer": s.peer, "alias": s.alias, "start": s.start,
            "end": s.end, "auth": s.auth, "open": is_open, "told": told, "told_end": told}


def _find(state: State, s: AdSession) -> dict | None:
    """The record of this session: direction, start and peer. A peer that could
    only be read on one of the two looks is still the same session."""
    same = [r for r in state["sessions"] if r.get("dir") == s.dir and r["start"] == s.start]
    return next((r for r in same if r.get("peer") == s.peer), None) \
        or next((r for r in same if not r.get("peer") or not s.peer), None)


def _fill_in(rec: dict, s: AdSession) -> None:
    for key in ("peer", "alias", "auth"):
        if not rec.get(key):
            rec[key] = getattr(s, key)


def _by_ref(state: State, ref: str) -> dict | None:
    return next((s for s in state["sessions"] if ref and s.get("ref") == ref), None)


def _keys(st: AnyDeskStatus | None) -> frozenset:
    return frozenset((s.dir, s.peer, s.start) for s in (st.active or ())) if st else frozenset()


def _length(minutes: int) -> str:
    return ui.duration(minutes * 60)


def _noted(note: str, screen: Screen) -> Screen:
    return f"{note}\n\n{screen[0]}", screen[1]


def _changes(old: dict, new: dict) -> list[str]:
    """What changed between two sets of settings, in plain words."""
    on = {True: "on", False: "off", None: "not set"}
    out = []
    if old.get("acl") != new.get("acl"):
        out.append(f"• Allow-list: {on[old.get('acl')]} → {on[new.get('acl')]}")
    if old.get("acl_count") != new.get("acl_count"):
        out.append(f"• Entries on the allow-list: {old.get('acl_count') or 0} → "
                   f"{new.get('acl_count') or 0}")
    if old.get("passwords") != new.get("passwords"):
        names = ", ".join(_PROFILES.get(p, p) for p in new.get("passwords") or []) or "nothing"
        out.append(f"• A password is now set for: {names}")
    if old.get("interactive") != new.get("interactive"):
        out.append(f"• Asks at the PC when someone wants to connect: "
                   f"{_INTERACTIVE.get(new.get('interactive') or '', 'not known')}")
    if old.get("direct") != new.get("direct"):
        out.append(f"• Direct connections: {new.get('direct') or 'not known'}")
    if old.get("signer_ok") != new.get("signer_ok"):
        out.append("• The program is signed by AnyDesk again" if new.get("signer_ok")
                   else "• The program is NOT signed by AnyDesk any more")
    return out or ["• A password, the allow-list's entries or what a visitor may do"]
