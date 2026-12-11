"""
One PC with AnyDesk: what is known about it, what the owner was told, and the parts
of its screens that do not depend on how NetSentry hears from it.

The plugin itself is the gaming PC's ``PcWatch`` (it asks over ssh); a ``ReportedPc``
is the one of a PC that sends reports.
"""

from __future__ import annotations

import logging
import secrets
import threading
import traceback
from contextlib import AbstractContextManager
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from ...core import notify, ui
from ...core.events import security_event
from ...core.pc_agent import OFF, AgentReply, AdSession, AnyDeskStatus

if TYPE_CHECKING:
    from ...core.notifier import Notifier
    from ...core.plugin import PluginContext

ICON = "🪟"
OFF_ICON, FREE_ICON, USED_ICON, UNKNOWN_ICON = "⚪", "🟢", "🟠", "❔"
KEEP_DAYS = 90

DAY_S = 86400.0
MAX_SESSIONS = 1000
BAD_LOOKS = 3
_SAFE_VERSION = (9, 0, 5)        # older ones have CVE-2025-27918

OLD_AGENT = "The agent on the PC needs an update"
_AUTH = {"user": "a click on Accept at the PC", "password": "password", "token": "saved login"}
TRACE_WHY = {
    "missing": "AnyDesk's log was not found on the PC",
    "unreadable": "AnyDesk's log could not be read",
    "unfamiliar": "AnyDesk's log looks different from what NetSentry knows",
}
_PROFILES = {"_unattended_access": "unattended access", "_full_access": "full access",
             "_default": "default", "_screen_sharing": "screen sharing"}
_INTERACTIVE = {"always": "always", "window": "only while its window is open",
                "never": "never", "default": "AnyDesk's default", "": "not known"}

Screen = tuple[str, list]
State = dict[str, Any]
Look = tuple[float, AgentReply, AnyDeskStatus | None]


class PcWatch:
    """Needs from its subclass: the attributes below, ``_pc``, ``_read``, ``_changing``,
    ``_own``, ``_back_rows`` and, for alerts, ``_stop_rows`` and ``_at_the_pc``."""

    ctx: "PluginContext"
    log: logging.Logger
    notifier: "Notifier"
    _now: Callable[[], float]
    _look: Look | None
    _apply_lock: threading.Lock

    def _pc(self) -> str:
        """What the owner calls it."""
        raise NotImplementedError

    def _read(self) -> State:
        """This PC's state, with the owner's ``devices`` and ``muted`` of all PCs."""
        raise NotImplementedError

    def _changing(self) -> AbstractContextManager[State]:
        """The same, stored afterwards when something in it changed."""
        raise NotImplementedError

    def _cb(self, verb: str) -> str:
        return f"{self.ctx.name}:{verb}"

    def _own(self, verb: str) -> str:
        """``callback_data`` of a screen of this PC."""
        raise NotImplementedError

    def _back_rows(self, *extra: list) -> list:
        raise NotImplementedError

    def _subject(self) -> str:
        """How messages and lists call it: with the PC's name when there are several."""
        return f"AnyDesk on {self._pc()}"

    def _stop_rows(self, text: str) -> list:
        """The button under an alert that switches AnyDesk off; [] when there is none."""
        return []

    def _at_the_pc(self) -> list[str]:
        """What to do instead, where there is no such button."""
        return []

    def _failed(self, what: str, error: BaseException) -> None:
        """Log where it broke, but not the error's text: that could hold a peer id."""
        where = traceback.extract_tb(error.__traceback__)
        at = f"{Path(where[-1].filename).name}:{where[-1].lineno}" if where else "?"
        self.log.error("%s failed: %s at %s", what, type(error).__name__, at)

    # ─── taking in what the PC says ──────────────────────────────

    def _note_sessions(self, state: State, status: AnyDeskStatus, quiet_ends: bool) -> None:
        first = not state.get("baseline")
        oldest = self._now() - KEEP_DAYS * DAY_S
        active_now: list[dict] = []
        for s in status.active or ():
            rec = find(state, s)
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
            rec = find(state, s)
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
                if s.end is not None and getattr(s, "late", False):
                    rec["late"] = True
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
            state["settings_new"] = {"facts": facts, "ref": new_ref(), "told": False}

    def _note_rest(self, state: State, status: AnyDeskStatus) -> None:
        alive = status.processes != 0
        state["bad_looks"] = min(BAD_LOOKS, int(state.get("bad_looks") or 0) + 1) \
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
            sent = self.notifier.notify(kind, text, buttons=buttons) is not False
        except Exception as e:
            self._failed("an AnyDesk message", e)
            return False
        if sent and kind == notify.URGENT:
            # The first line never holds a peer id or a visitor's name (see above).
            title = notify.first_line(text, 120).lstrip("🚨 ")
            security_event(self.ctx, f"AnyDesk: {title}", key=f"anydesk:{title}")
        return sent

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
            rec = by_ref(state, ref)
            if rec is not None:
                rec.update(fields)

    def _start_message(self, s: dict, name: str) -> tuple[str, str, list | None]:
        is_open = bool(s.get("open"))
        when = f"On {self._pc()} " + (f"since {self._at(s['start'])}." if is_open
                                      else f"{self._span(s)}.")
        let_in = f"Let in by: {_AUTH.get(s.get('auth') or '', 'not known')}."
        verb = f"{'connected' if is_open else 'was connected'}{_earlier(s)}"
        if name:
            return (notify.INFO, "\n".join([
                ui.header(ui.INFO, self._subject(), f"{name} {verb}"), when, let_in]),
                [[ui.button(f"{ICON} Open AnyDesk", self._own("new")),
                  ui.button("🔕 Stop these messages", self._cb("qa"))]])
        lines = [ui.header(ui.ATTACK, self._subject(), f"unknown device {verb}"),
                 when, f"AnyDesk id: {s.get('peer') or 'not known'}"]
        if s.get("alias"):
            lines.append(f"It calls itself “{s['alias']}” (anyone can choose any name).")
        lines += [let_in, *self._at_the_pc()]
        return (notify.URGENT, "\n".join(lines), ui.rows(
            *self._stop_rows("⛔ End and keep off 30 min" if is_open else "⏸ Keep off 30 min"),
            [ui.button("📱 This is mine", self._cb(f"m:{s['ref']}"))] if s.get("peer") else [],
            [ui.button(f"{ICON} Open AnyDesk", self._own("new"))]))

    def _many_message(self, state: State, late: list[dict]) -> tuple[str, list | None]:
        earlier = _earlier({"late": all(s.get("late") for s in late)})
        lines = [ui.header(ui.ATTACK, self._subject(),
                           f"{len(late)} sessions by unknown devices{earlier}"),
                 f"On {self._pc()}, all ended:"]
        lines += [ui.item(self._who(state, s), self._span(s)) for s in late[-10:]]
        lines += self._at_the_pc()
        return "\n".join(lines), [*self._stop_rows("⏸ Keep off 30 min"),
                                  [ui.button(f"{ICON} Open AnyDesk", self._own("new"))]]

    def _end_message(self, s: dict, name: str) -> tuple[str, str, list | None]:
        how_long = (f"after {ui.duration(s['end'] - s['start'])}" if s.get("end")
                    else "(when is not known)") + _earlier(s)
        if name:
            return notify.INFO, ui.header(ui.INFO, self._subject(), f"{name} left {how_long}"), None
        return (notify.RECOVERY,
                ui.header(ui.OK, self._subject(), f"the unknown device left {how_long}"), None)

    def _maybe_message(self) -> tuple[str, str, list | None]:
        return (notify.ATTENTION, "\n".join([
            ui.header(ui.ATTENTION, self._subject(), "someone may be connected"),
            f"On {self._pc()} AnyDesk runs the program it uses for a visitor, but its log "
            "does not say who it is. It can also be a request nobody answered.",
            *self._at_the_pc()]),
            [*self._stop_rows("⛔ End and keep off 30 min"),
             [ui.button(f"{ICON} Open AnyDesk", self._own("new"))]])

    def _settings_message(self, old: dict, pending: dict) -> tuple[str, str, list | None]:
        stop = self._stop_rows("⏸ Keep off 30 min")
        return (notify.ATTENTION, "\n".join([
            ui.header(ui.ATTENTION, self._subject(), "protection settings changed"),
            f"On {self._pc()}:", *_changes(old, pending["facts"]),
            f"If it was not you, {'switch AnyDesk off' if stop else 'close AnyDesk'} and check "
            "them at the PC."]),
            [[ui.button("✅ It was me", self._cb(f"w:{pending['ref']}"))],
             [*(stop[0] if stop else []), ui.button(f"{ICON} Open AnyDesk", self._own("new"))]])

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
            return UNKNOWN_ICON, "not known", OLD_AGENT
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
            return UNKNOWN_ICON, "not known", TRACE_WHY[st.trace]
        if st.active is None:
            return (UNKNOWN_ICON, "not known", "an AnyDesk program runs that NetSentry "
                    "does not know")
        return FREE_ICON, "available, nobody connected", ""

    # ─── screens ─────────────────────────────────────────────────

    def _status(self) -> AnyDeskStatus | None:
        """What the PC said last, when that still counts as now."""
        return self._look[2] if self._look is not None else None

    def _main_screen(self) -> Screen:
        raise NotImplementedError

    def _session_lines(self, state: State, st: AnyDeskStatus) -> list[str]:
        now = self._now()
        lines = []
        for s in st.active or ():
            lines.append(f"{'From' if s.dir == 'in' else 'This PC is connected to'} "
                         f"{self._who(state, {'peer': s.peer})} since {self._at(s.start)} "
                         f"({ui.duration(now - s.start)})")
            if s.dir == "in":
                lines.append(f"Let in by: {_AUTH.get(s.auth, 'not known')}")
        if st.active and st.unexplained:
            lines.append("Someone else may be connected too.")
        return lines

    def _mute_row(self, state: State) -> list:
        muted = state.get("muted") is True
        return [ui.button(f"{'🔕' if muted else '🔔'} My devices' messages: "
                          f"{'off' if muted else 'on'}", self._own(f"q:{1 if muted else 0}"))]

    def _used_by(self, state: State, st: AnyDeskStatus) -> str:
        """``in use by Phone since 14:05``: the first of its sessions."""
        assert st.active
        first = st.active[0]
        more = ui.more(1, len(st.active))
        return (f"in use {'by' if first.dir == 'in' else 'to reach'} "
                f"{self._who(state, {'peer': first.peer})} since {self._at(first.start)}"
                + (f" {more}" if more else ""))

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
        if st.install == "portable" and not self._at_the_pc():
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

    def _sessions_screen(self) -> Screen:
        state = self._read()
        sessions = sorted(state["sessions"], key=lambda s: -s["start"])
        lines = [ui.title(ICON, self._subject(), "last sessions")]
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
                                         ui.nav_row(self._own("h"))) or []

    def _protection_screen(self) -> Screen:
        state = self._read()
        st = self._status()
        lines = [ui.title("⚙", self._subject(), "protection")]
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
        return "\n".join(lines), ui.rows(*rows, [ui.refresh_button(self._own("p"))],
                                         ui.nav_row(self._own("h"))) or []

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
            lines.append(f"{UNKNOWN_ICON} Version: not known"
                         + (" while AnyDesk is closed" if st.processes == 0 else ""))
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


# ─── helpers ─────────────────────────────────────────────────────

def new_ref() -> str:
    """Random, so a button says nothing about the id it stands for."""
    return secrets.token_hex(4)


def _record(s: AdSession, *, told: bool) -> dict[str, Any]:
    is_open = s.end is None
    rec = {"ref": new_ref(), "dir": s.dir, "peer": s.peer, "alias": s.alias, "start": s.start,
            "end": s.end, "auth": s.auth, "open": is_open, "told": told, "told_end": told}
    if getattr(s, "raw", s.start) != s.start:
        rec["raw"] = getattr(s, "raw")          # what its own PC calls the start
    if getattr(s, "late", False):
        rec["late"] = True
    return rec


def _earlier(s: dict) -> str:
    return ", happened earlier" if s.get("late") else ""


def find(state: State, s: AdSession) -> dict | None:
    """The record of this session: direction, start and peer. A peer that could
    only be read on one of the two looks is still the same session."""
    start = getattr(s, "raw", s.start)
    same = [r for r in state["sessions"]
            if r.get("dir") == s.dir and r.get("raw", r["start"]) == start]
    return next((r for r in same if r.get("peer") == s.peer), None) \
        or next((r for r in same if not r.get("peer") or not s.peer), None)


def _fill_in(rec: dict, s: AdSession) -> None:
    for key in ("peer", "alias", "auth"):
        if not rec.get(key):
            rec[key] = getattr(s, key)


def by_ref(state: State, ref: str) -> dict | None:
    return next((s for s in state["sessions"] if ref and s.get("ref") == ref), None)


def noted(note: str, screen: Screen) -> Screen:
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
