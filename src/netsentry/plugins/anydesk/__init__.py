"""
anydesk — is AnyDesk on your PCs only available, or is someone using it?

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

That PC is the ``workstation`` plugin's (``pc_agent()``): one host, one key. The
``anydesk …`` actions need the pc-agent.ps1 of NetSentry 0.47.0 or newer.

Other PCs can send reports (tools/anydesk-reporter, connected through
``connected_apps``): see ``reported.py``. They are watched the same way, but
NetSentry cannot switch AnyDesk off there. With more than one PC `/anydesk` opens
with one line for each, and every message names its PC. Sessions, settings and
alerts belong to one PC; the owner's named devices are the same for all.

Peer ids can belong to other people. They are in this plugin's state file
(0600; sessions 90 days, named devices until forgotten by a tap) and in the
owner's chat, nowhere else: not in the log, not in the first line of an alert
(which the alert journal keeps and read access and connected apps show), not in
``callback_data`` — buttons carry a random reference. There is no ``card()``.

Config keys:
    poll_minutes   the gaming PC; default 2; 0 = only look when asked
"""

from __future__ import annotations

import copy
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from ...core import ui
from ...core.jsonstore import read_json, write_json
from ...core.pc_agent import (
    ANYDESK_OFF,
    FAULT,
    OFF,
    AgentReply,
    AnyDeskStatus,
    PcAgent,
    parse_utc,
)
from ...core.plugin import HealthCheck, Integration, Plugin, ScheduledTask
from .reported import ReportedPc
from .watch import (
    BAD_LOOKS,
    DAY_S,
    FREE_ICON,
    ICON,
    KEEP_DAYS,
    MAX_SESSIONS,
    OFF_ICON,
    OLD_AGENT,
    TRACE_WHY,
    UNKNOWN_ICON,
    USED_ICON,
    Look,
    PcWatch,
    Screen,
    State,
    by_ref,
    new_ref,
    noted,
)

NAMES = ("Phone", "Tablet", "Laptop", "Work PC", "Other PC")

_STALE_S = 600.0                 # /pc: an older look no longer says "now"
_OLD_AGENT_PAUSE_S = 3600.0      # an agent without these actions: ask once an hour
_ASK_VALID_S = 300.0             # a "Yes" button older than this asks again
_OVERDUE_S = 600.0
_REPORTS_EVERY_S = 5.0           # one small local file per PC

_ASKING = f"{ui.WORKING} Asking the PC…"
_NOT_OFF = {
    "no_service": "AnyDesk is not installed as a Windows service there",
    "disabled": "its Windows service is disabled, so it could not be started again",
    "no_task": "the PC could not set up the automatic restart, so nothing was stopped",
    "not_stopped": "its service did not stop in time and was started again",
}


class AnyDeskPlugin(PcWatch, Plugin):
    """The gaming PC's watch, and the way to those of the PCs that report."""

    COMMANDS = [
        {"command": "anydesk", "description": "🪟 AnyDesk on your PCs"},
    ]

    def on_load(self) -> None:
        self._poll_minutes = min(59, max(0, int(self.cfg.get("poll_minutes", 2))))
        self._state_file = Path(self.ctx.state_dir) / "state.json"
        self._state_lock = threading.RLock()
        self._apply_lock = threading.Lock()     # one look is taken in and told at a time
        self._lock = threading.Lock()
        self._ticket = self._applied = 0
        self._busy = False
        self._look: Look | None = None
        self._quiet_until = 0.0                 # an older agent: no scheduled looks until then
        self._faults = 0
        self._asked: dict[str, tuple[int, float, frozenset]] = {}
        self._now = time.time                   # tests set their own
        self._spawn = self._thread
        self._reported: dict[str, ReportedPc] = {}      # by the machine's stable id
        self._list_known = False                # _reported is what connected_apps says
        self._sync_lock = threading.Lock()
        self._minute_at = 0.0
        self._stop = threading.Event()
        if self.ctx.scheduler is not None:      # a running service, not a test
            self._spawn(self._reports_loop)

    def on_unload(self) -> None:
        self._stop.set()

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

    def _own(self, verb: str) -> str:
        return self._cb(verb)

    def _subject(self) -> str:
        return f"AnyDesk on {self._pc()}" if self.several() else "AnyDesk"

    def _stop_rows(self, text: str) -> list:
        return [[ui.button(text, self._cb("e"))]]

    # ─── the PCs that report (connected_apps') ───────────────────

    def connected_apps(self) -> Any:
        plugin = ui.plugin_named(self.ctx, "connected_apps")
        return plugin if callable(getattr(plugin, "reporters", None)) else None

    def _sync(self) -> list[ReportedPc]:
        """The PCs that may report now. connected_apps is asked before any lock here is
        taken: it may be calling this plugin while it holds its own."""
        apps = self.connected_apps()
        listed = apps.reporters() if apps is not None else []
        with self._sync_lock:
            found: dict[str, ReportedPc] = {}
            for r in listed:
                pc = self._reported.get(r.stable_id)
                if pc is None:
                    pc = ReportedPc(self, r)
                pc.reporter = r
                found[r.stable_id] = pc
            self._reported, self._list_known = found, apps is not None
        return list(found.values())

    def _watched(self) -> list[PcWatch]:
        return [*([self] if self._agent() is not None else []), *self._reported.values()]

    def several(self) -> bool:
        return len(self._watched()) > 1

    def _reports_loop(self) -> None:
        # The other plugins are handed over once all of them have loaded.
        for _ in range(50):
            if getattr(self.ctx, "_all_plugins", None) or self._stop.wait(0.2):
                break
        while not self._stop.wait(_REPORTS_EVERY_S):
            self.look_at_reports()

    def look_at_reports(self) -> None:
        """Take in what is new; once a minute also notice what is missing."""
        now = self._now()
        minute = not 0 <= now - self._minute_at < 60
        if minute:
            self._minute_at = now
        try:
            pcs = self._sync()
            if minute and self._read()["reported"]:
                with self._changing():          # forgets what is older than 90 days
                    pass
        except Exception as e:
            self._failed("the look at the AnyDesk reports", e)
            return
        for pc in pcs:
            self._take_report(pc)
            if minute:
                try:
                    pc.each_minute()
                except Exception as e:
                    self._failed("the check for AnyDesk reports", e)

    def _take_report(self, pc: ReportedPc) -> None:
        try:
            pc.refresh()
        except Exception as e:
            self._failed("taking in an AnyDesk report", e)

    # ─── state ───────────────────────────────────────────────────

    def _read(self) -> State:
        with self._state_lock:
            raw = read_json(self._state_file, {})
        state: State = dict(raw)
        devices = state.get("devices")
        state["devices"] = {str(k): v for k, v in devices.items() if isinstance(v, dict)} \
            if isinstance(devices, dict) else {}
        sessions = state.get("sessions")
        state["sessions"] = _good_sessions(sessions)
        reported = state.get("reported")
        state["reported"] = {str(k): {**v, "sessions": _good_sessions(v.get("sessions"))}
                             for k, v in reported.items() if isinstance(v, dict)} \
            if isinstance(reported, dict) else {}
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
        def forget(part: State, keep_open: bool) -> None:
            kept = [s for s in part["sessions"]
                    if (keep_open and s.get("open")) or s["start"] >= oldest]
            part["sessions"] = sorted(kept, key=lambda s: s["start"])[-MAX_SESSIONS:]

        oldest = self._now() - KEEP_DAYS * DAY_S
        forget(state, True)
        for key, part in list(state["reported"].items()):
            pc = self._reported.get(key)
            # Without news nobody says that a session is still open.
            forget(part, pc is not None and pc.fresh())
            if pc is None and not part["sessions"] and self._list_known:
                del state["reported"][key]      # removed by the owner, and nothing left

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

    def _stale(self, age: float) -> bool:
        return age > max(_STALE_S, 180.0 * self._poll_minutes)

    def integrations(self) -> list[Integration]:
        """From the last look, without anybody's id or name."""
        others = [self._reported_entry(pc) for pc in self._sync()]
        if self._agent() is None:
            return others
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
                            self._cb("h")), *others]

    def _reported_entry(self, pc: ReportedPc) -> Integration:
        known, st = pc._read(), pc._status()
        icon, words, why = pc._verdict(known)
        state = {OFF_ICON: "off", FREE_ICON: "ok", USED_ICON: "ok"}.get(icon, "unknown")
        summary = words if words.startswith("no news") else f"{words}, {why}" if why else words
        if pc.reporter.paused:
            state, summary = "off", "paused"
        elif known.get("silent") and not pc.fresh():
            state, summary = "attention", f"{words}, but it was online"
        elif st is not None and any(s.dir == "in" and not self._name(known, s.peer)
                                    for s in st.active or ()):
            state, summary = "attention", "in use by an unknown device"
        return Integration(f"anydesk-{pc.ref}", f"AnyDesk on {pc._pc()}", ICON, state, summary,
                           pc._own("h"))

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
            words = self._used_by(state, look[2])
        elif look[1].refused:
            words = f"not known, {why[0].lower()}{why[1:]}"
        return f"{ICON} AnyDesk: {icon} {words} · {ui.ago(age)}"

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command != "/anydesk":
            return
        if self._agent() is not None:
            self.notifier.send_to(chat_id, _ASKING)
        self._show(chat_id, None, *self._safe(self._fresh_home))

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # anydesk:<verb>[:<arg>] — l (all PCs, or the only one) | r (the same, refresh) |
        # h (main, refresh) | new (main, new message) | s (last sessions) |
        # p (protection) | d (devices) | q:1|0 (messages about my devices) |
        # qa (stop them, under an alert) | a:<min> (ask: off) |
        # e (ask: off 30, under an alert) | y:<min>:<token> (off) | on | n (cancel) |
        # m:<ref> / k:<ref> (this is mine: under an alert / in a screen) |
        # g:<ref>:<i> (its name) | f:<ref> (forget a device) |
        # w:<ref> / wp:<ref> (it was me: under an alert / in a screen).
        # h, new, s, p and q:1|0 of a PC that reports end in its reference.
        _, verb, arg = (data.split(":", 2) + ["", ""])[:3]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        try:
            self._sync()
            if not self._watched():
                ack("Not set up")
                self._show(chat_id, message_id, *self._not_set_up())
            elif not self._reported_callback(verb, arg, chat_id, message_id, ack):
                self._callback(verb, arg, data, chat_id, message_id, ack)
        except Exception as e:                  # the bot would log the error's text
            self._failed("an AnyDesk button", e)
            self._show(chat_id, None, *self._broken())

    def _reported_callback(self, verb: str, arg: str, chat_id: int, message_id: int,
                           ack: Callable[..., None]) -> bool:
        """A screen of a PC that reports, or the list. False: another button."""
        ref = arg.rpartition(":")[2]
        if verb in ("l", "r"):
            ack()
            if verb == "r" and self._agent() is not None:
                self._show(chat_id, message_id, _ASKING, [])
            self._show(chat_id, message_id,
                       *self._safe(self._fresh_home if verb == "r" else self._home))
            return True
        if not ref or (verb, arg) in (("q", "0"), ("q", "1")) \
                or verb not in ("h", "new", "s", "p", "q"):
            return False
        pc = next((p for p in self._reported.values() if p.ref == ref), None)
        if pc is None:
            ack("That PC no longer reports")
            self._show(chat_id, message_id, *self._safe(self._home))
            return True
        if verb == "q":
            self._mute(arg.startswith("1"), ack)
        else:
            ack()
        self._take_report(pc)
        build = {"s": pc._sessions_screen, "p": pc._protection_screen}.get(verb, pc._main_screen)
        self._show(chat_id, None if verb == "new" else message_id, *self._safe(build))
        return True

    def _mute(self, on: bool, ack: Callable[..., None]) -> None:
        with self._changing() as state:
            state["muted"] = not on
        ack("Messages about your devices are " + ("on" if on else "off"))

    def _callback(self, verb: str, arg: str, data: str, chat_id: int, message_id: int,
                  ack: Callable[..., None]) -> None:
        where = (chat_id, message_id)
        if verb not in ("d", "q", "qa", "noop", "m", "k", "g", "f", "w", "wp") \
                and self._agent() is None:
            ack("Not available")                # the gaming PC is no longer set up
            self._show(*where, *self._safe(self._home))
        elif verb == "new":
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
            self._mute(verb == "q" and arg == "1", ack)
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
            self._show(*where, *noted(ui.NOTHING_CHANGED, self._main_screen()))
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
        token = new_ref()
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
            self._show(chat_id, message_id, *noted(note, self._ask_off(minutes)))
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
            screen = noted(note, self._main_screen())
        except Exception as e:
            self._failed("switching AnyDesk", e)
            screen = self._broken()
        finally:
            with self._lock:
                self._busy = False
        self._show(chat_id, message_id, *screen)

    def _no_answer(self, reply: AgentReply, what: str) -> str:
        if reply.refused:
            return f"{ui.FAILED} {what}. {OLD_AGENT}."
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

    def _all_sessions(self) -> list[dict]:
        state = self._read()
        return [*state["sessions"], *(s for part in state["reported"].values()
                                      for s in part["sessions"])]

    def _pick_screen(self, ref: str) -> Screen:
        rec = by_ref({"sessions": self._all_sessions()}, ref)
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
                rec = by_ref({"sessions": self._all_sessions()}, ref)
                if rec is not None and rec.get("peer"):
                    others = {d.get("name") for p, d in state["devices"].items()
                              if p != rec["peer"]}
                    base = name = NAMES[int(index)]
                    n = 2
                    while name in others:
                        name, n = f"{base} {n}", n + 1
                    state["devices"][rec["peer"]] = {"name": name, "ref": new_ref(),
                                                     "seen": rec["start"]}
        ack("Saved" if name else "No longer in the list")
        note = (f"{ui.OK} Saved as {name}." if name else
                f"{ui.INFO} That session is no longer in the list. Nothing was changed.")
        self._show(chat_id, message_id, *noted(note, self._devices_screen()))

    def _forget(self, chat_id: int, message_id: int, ref: str, ack: Callable[..., None]) -> None:
        name = ""
        with self._changing() as state:
            peer = next((p for p, d in state["devices"].items() if d.get("ref") == ref), None)
            if peer is not None:
                name = str(state["devices"].pop(peer).get("name") or "the device")
        ack("Done" if name else "Already gone")
        note = (f"{ui.OK} {name} is no longer one of your devices." if name
                else ui.NOTHING_CHANGED)
        self._show(chat_id, message_id, *noted(note, self._devices_screen()))

    def _it_was_me(self, chat_id: int, message_id: int, verb: str, ref: str, data: str,
                   ack: Callable[..., None]) -> None:
        done = False
        pc: PcWatch = self
        for watched in self._watched():
            with watched._changing() as state:
                pending = state.get("settings_new")
                if pending and pending.get("ref") == ref:     # exactly the change that was shown
                    state["settings"], state["settings_new"] = pending["facts"], None
                    done, pc = True, watched
        ack("Noted" if done else "The settings changed again or went back; nothing to confirm here")
        if verb == "wp":
            self._show(chat_id, message_id, *(
                pc._protection_screen() if pc is not self or self._agent() else self._home()))
        elif done:
            ui.mark_tapped(self.ctx, self.notifier, chat_id, message_id, data, "✔ It was me",
                           self._cb("noop"))

    # ─── screens ─────────────────────────────────────────────────

    def _not_set_up(self) -> Screen:
        return (ui.title(ICON, "AnyDesk", "not set up") + "\nNo PC is set up. AnyDesk is watched "
                "through the workstation plugin: give it host, user and ssh_key "
                "(docs/WORKSTATION.md). Another PC can send reports: /integrations → ➕ Add.",
                [ui.integrations_row(self.ctx)])

    def _back_rows(self, *extra: list) -> list:
        return ui.rows(*extra, [ui.refresh_button(self._cb("h")),
                                ui.button("⬅ PC", "workstation:v")],
                       [ui.button("⬅ All PCs", self._cb("l"))] if self.several() else [],
                       ui.integrations_row(self.ctx)) or []

    def _fresh_home(self) -> Screen:
        for pc in self._sync():
            self._take_report(pc)
        if self._agent() is not None:
            self._take_look()
        return self._home()

    def _home(self) -> Screen:
        """All PCs, or the screen of the only one; from what is known."""
        watched = self._watched()
        if not watched:
            return self._not_set_up()
        if len(watched) == 1:
            return watched[0]._main_screen()
        lines, rows = [ui.title(ICON, "AnyDesk", ui.plural(len(watched), "PC"))], []
        for pc in watched:
            state, st = pc._read(), pc._status()
            icon, words, why = pc._verdict(state)
            if icon == USED_ICON and st is not None and st.active:
                words, why = pc._used_by(state, st), ""
            elif words.startswith("no news"):
                why = ""
            if pc is self and self._look is not None and self._stale(self._now() - self._look[0]):
                icon, words, why = (UNKNOWN_ICON, "not known",
                                    f"last look {ui.ago(self._now() - self._look[0])}")
            lines.append(ui.item(f"{icon} {pc._pc()}", words, why))
            if state.get("settings_new"):
                lines.append(f"   {ui.ATTENTION} Its protection settings changed.")
            rows.append([ui.button(f"{ICON} {pc._pc()}", pc._own("h"))])
        return "\n".join(lines), [
            *rows, [ui.button("📱 My devices", self._cb("d"))], [ui.refresh_button(self._cb("r"))],
            ui.integrations_row(self.ctx)]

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
        st = self._status()
        if st is None:
            last_open = [s for s in state["sessions"] if s.get("open")]
            lines += [f"At the last look: {self._who(state, s)} since {self._at(s['start'])}."
                      for s in last_open]
            return "\n".join(lines), self._back_rows(
                [ui.button("🕘 Last sessions", self._cb("s"))])
        lines += self._session_lines(state, st)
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
        rows += [[ui.button("🕘 Last sessions", self._cb("s")),
                  ui.button("📱 My devices", self._cb("d"))],
                 [ui.button("⚙ Protection", self._cb("p"))], self._mute_row(state)]
        return self._back_rows(*rows)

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
        for s in sorted(self._all_sessions(), key=lambda s: -s["start"]):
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
        return "\n".join(lines), ui.rows(
            *rows, ui.nav_row(self._cb("l" if self._reported else "h"))) or []

    # ─── health ──────────────────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            return [*self._health(), *(c for pc in self._sync() for c in pc.health())]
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
            return [HealthCheck(name, True, f"{OLD_AGENT[0].lower()}{OLD_AGENT[1:]}")]
        state = self._read()
        if not reply.ok or st is None:
            # A PC that turns every request away is the workstation check's news.
            own = self._faults >= BAD_LOOKS and self._workstation().last_state() != "fault"
            return [HealthCheck(name, not own, reply.detail or "no usable answer")]
        checks = []
        if int(state.get("bad_looks") or 0) >= BAD_LOOKS:
            checks.append(HealthCheck(name, False, f"{TRACE_WHY.get(st.trace, 'no log')}, so "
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

def _keys(st: AnyDeskStatus | None) -> frozenset:
    return frozenset((s.dir, s.peer, s.start) for s in (st.active or ())) if st else frozenset()


def _length(minutes: int) -> str:
    return ui.duration(minutes * 60)


def _good_sessions(raw: Any) -> list[dict]:
    return [s for s in raw if isinstance(s, dict) and isinstance(s.get("start"), (int, float))
            and isinstance(s.get("ref"), str) and s.get("dir") in ("in", "out")] \
        if isinstance(raw, list) else []
