"""AnyDesk on the gaming PC (`/anydesk`): the parser, what the screen may claim,
alerts, off and on, and that peer ids stay where they belong."""

from __future__ import annotations

import json
import logging
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

from netsentry.core import notify
from netsentry.core.ai import DisabledAI
from netsentry.core.notifier import Notifier
from netsentry.core.pc_agent import FAULT, OFF, PcAgent, parse_anydesk
from netsentry.core.plugin import PluginContext
from netsentry.plugins.anydesk import AnyDeskPlugin
from netsentry.plugins.workstation import WorkstationPlugin

CHAT = 42
PHONE, OTHER = "100200300", "400500600"          # invented
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc).timestamp()
FP, FP2 = "a" * 64, "b" * 64


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def act(peer=PHONE, ago=600, **kw) -> dict:
    return {"dir": "in", "peer": peer, "alias": "", "since": iso(NOW - ago), "auth": "token", **kw}


def past(peer=PHONE, ago=7200, lasted=900, **kw) -> dict:
    return {"dir": "in", "peer": peer, "alias": "", "start": iso(NOW - ago),
            "end": None if lasted is None else iso(NOW - ago + lasted), "auth": "token", **kw}


class _Pc:
    """The agent on the PC, as pc-agent.ps1 answers."""

    def __init__(self) -> None:
        self.on = True
        self.old_agent = False
        self.raw: str | None = None
        self.rc = 0
        self.actions: list[str] = []
        self.answer: dict = {}                   # what off / on say
        self.off_works = True
        self.data = {
            "schema": "netsentry.anydesk/1", "time": iso(NOW), "install": "service",
            "version": "9.8.1", "signer_ok": True, "running": True, "online": True,
            "off_until": None, "processes": 2, "trace": "ok", "unexplained": None,
            "active": [], "recent": [],
            "settings": {"acl": None, "acl_count": 0, "interactive": "default",
                         "direct": "default", "password_profiles": ["_unattended_access"],
                         "fingerprint": FP}}

    def __call__(self, argv, **kw):
        action = argv[-1]
        self.actions.append(action)

        def done(rc, out="", err=""):
            return subprocess.CompletedProcess(argv, rc, out, err)

        if not self.on:
            return done(255, "", "ssh: connect to host 192.0.2.40 port 22: timed out")
        if action == "status":
            return done(0, json.dumps({"host": "PC", "logged_on": True, "services": []}))
        if self.old_agent:
            return done(64, "", "netsentry-pc-agent: that action is not on the list")
        if self.raw is not None or self.rc:
            return done(self.rc, self.raw or "", f"trouble with {PHONE}")
        if action == "anydesk status":
            return done(0, json.dumps(self.data))
        if action.startswith("anydesk off "):
            until = iso(NOW + int(action.split()[-1]) * 60)
            if self.off_works:
                self.data.update(running=False, processes=0, active=[], off_until=until)
            return done(0, json.dumps({"ok": self.off_works, "reason": None,
                                       "running": not self.off_works,
                                       "off_until": until if self.off_works else None,
                                       "left": 0, "session_left": False, **self.answer}))
        if action == "anydesk on":
            self.data.update(running=True, processes=2, off_until=None)
            return done(0, json.dumps({"ok": True, "running": True, **self.answer}))
        raise AssertionError(action)


class _Chat(Notifier):
    """A real notifier (journal, modes) that keeps what it would send."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str, list]] = []       # (kind, text, buttons)
        self.screens: list[tuple[str, list]] = []
        self.toasts: list[str] = []
        self.up = True

    def send(self, text, *, buttons=None, photo_path=None, silent=False, html=False) -> bool:
        return self.up

    def notify(self, kind, text, **kw) -> bool:
        ok = super().notify(kind, text, **kw)
        if ok:
            self.sent.append((kind, text, kw.get("buttons") or []))
        return ok

    def send_to(self, chat_id, text, *, buttons=None, **kw) -> bool:
        self.screens.append((text, buttons or []))
        return True

    def edit_message(self, chat_id, message_id, text, *, buttons=None, **kw) -> bool:
        self.screens.append((text, buttons or []))
        return True

    def answer_callback(self, callback_id, text="") -> None:
        self.toasts.append(text)


class _Rig:
    def __init__(self, tmp_path: Path, configured: bool = True, **config) -> None:
        self.pc, self.chat, self.t = _Pc(), _Chat(), NOW
        self.tmp = tmp_path
        cfg = {"host": "192.0.2.40", "user": "pcuser", "ssh_key": "/keys/pc"} if configured else {}
        self.station = WorkstationPlugin(self._ctx("workstation", cfg))
        self.plugin = AnyDeskPlugin(self._ctx("anydesk", config))
        for p in (self.station, self.plugin):
            p.ctx._all_plugins = [self.station, self.plugin]  # type: ignore[attr-defined]
            p.on_load()
            p._now = lambda: self.t
            p._spawn = lambda func, *args: func(*args)
        if configured:
            self.station._agent._run = self.pc
            self.station._fetch()
            self.pc.actions.clear()

    def _ctx(self, name: str, config: dict) -> PluginContext:
        folder = self.tmp / name
        folder.mkdir(exist_ok=True)
        return PluginContext(name=name, config=config, router=Mock(), notifier=self.chat,
                             vault=Mock(), logger=logging.getLogger(f"test.{name}"),
                             state_dir=str(folder), ai=DisabledAI())

    def look(self, minutes: float = 2, **data) -> list[tuple[str, str, list]]:
        """The next scheduled look; what it sent."""
        self.t += minutes * 60
        self.pc.data.update(data)
        self.chat.sent.clear()
        self.plugin.watch()
        return list(self.chat.sent)

    def tap(self, data: str) -> tuple[str, dict[str, str]]:
        self.plugin.on_callback(data, CHAT, 7, "cb")
        return self.screen()

    def open(self) -> tuple[str, dict[str, str]]:
        self.plugin.on_command("/anydesk", "", CHAT)
        return self.screen()

    def screen(self) -> tuple[str, dict[str, str]]:
        text, rows = self.chat.screens[-1] if self.chat.screens else ("", [])
        return text, buttons(rows)

    def state(self) -> dict:
        return json.loads((self.tmp / "anydesk" / "state.json").read_text(encoding="utf-8"))


def buttons(rows) -> dict[str, str]:
    return {b["text"]: b["callback_data"] for row in rows for b in row}


@pytest.fixture
def rig(tmp_path: Path) -> _Rig:
    return _Rig(tmp_path)


def mine(rig: _Rig) -> None:
    """The first look, with one old session of the phone, which is then named."""
    rig.look(recent=[past()])
    ref = rig.state()["sessions"][0]["ref"]
    rig.tap(f"anydesk:g:{ref}:0")


# ─── the parser ─────────────────────────────────────────────────

def test_parser_takes_powershells_single_objects_and_keeps_limits() -> None:
    st = parse_anydesk({"active": act(alias="a‮b\nc"), "recent": past(), "running": True,
                        "version": "9.8.1", "trace": "ok"})
    assert len(st.active) == 1 and st.active[0].alias == "a b c" and len(st.recent) == 1
    many = parse_anydesk({"active": [act(ago=i) for i in range(50)],
                          "recent": [past(ago=9000 + i) for i in range(500)], "trace": "ok"})
    assert len(many.active) == 10 and len(many.recent) == 20


@pytest.mark.parametrize("data", [None, [], "x", {}, {"active": None}, {"active": "none"},
                                  {"active": [5]}, {"active": [{"dir": "in", "peer": PHONE}]},
                                  {"active": [], "unexplained": "backend"},
                                  {"active": [], "unexplained": 7}])
def test_what_cannot_be_read_is_never_nobody(data) -> None:
    assert parse_anydesk(data).active is None


def test_a_session_without_a_usable_id_stays_a_session() -> None:
    for peer in (None, "12", "x" * 9, "1234567890123", 100200300, "１２３４５６７"):
        st = parse_anydesk({"active": [act(peer=peer)], "trace": "ok"})
        assert [s.peer for s in st.active] == [""]
    mixed = parse_anydesk({"active": [act(), {"dir": "?"}], "trace": "ok"})
    assert len(mixed.active) == 1 and mixed.unexplained == "other"


def test_odd_values_become_not_known() -> None:
    st = parse_anydesk({"install": 5, "version": "9.8; x", "signer_ok": "yes", "running": 1,
                        "processes": -1, "trace": "new", "off_until": "soon", "active": [],
                        "settings": {"acl": "on", "interactive": "x", "password_profiles": "a b",
                                     "fingerprint": "zz"}})
    assert (st.install, st.version, st.signer_ok, st.running, st.processes, st.off_until) == \
        ("", "", None, None, None, None)
    assert st.trace == "unfamiliar"
    assert st.settings.acl is None and st.settings.password_profiles == ()
    assert st.settings.interactive == "" and st.settings.fingerprint == ""


def test_client_only_sends_the_fixed_words() -> None:
    pc = _Pc()
    agent = PcAgent("192.0.2.40", "pcuser", "/keys/pc", runner=pc)
    assert agent.anydesk_off(45).outcome == FAULT
    for action in ("anydesk off 31", "anydesk", "anydesk status x", "Anydesk on"):
        assert agent.run(action).outcome == FAULT
    assert pc.actions == []
    agent.anydesk()
    agent.anydesk_off(120)
    agent.anydesk_on()
    assert pc.actions == ["anydesk status", "anydesk off 120", "anydesk on"]
    pc.data["schema"] = "something/9"
    assert agent.anydesk()[0].outcome == FAULT


def test_a_late_off_may_still_happen_but_a_late_look_changes_nothing() -> None:
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired("ssh", kw["timeout"])
    agent = PcAgent("192.0.2.40", "pcuser", "/keys/pc", runner=slow)
    assert agent.anydesk_off(30).late and not agent.anydesk()[0].late


# ─── the first line ─────────────────────────────────────────────

def test_the_three_states(rig: _Rig) -> None:
    text, keys = rig.open()
    assert text.startswith("🪟 AnyDesk on Gaming PC — 🟢 available, nobody connected\n")
    assert "Version 9.8.1 · online" in text and "allow-list not set · password set" in text
    assert "⏸ Off for 30 min" in keys and keys["⬅ PC"] == "workstation:v"

    rig.pc.data["active"] = [act()]
    text, keys = rig.tap("anydesk:h")
    assert "— 🟠 in use\n" in text and f"From unknown device {PHONE} since " in text
    assert "(10 min)" in text and "Let in by: saved login" in text
    assert "⛔ End and keep off 30 min" in keys

    rig.pc.data.update(active=[], running=False, processes=0)
    text, keys = rig.tap("anydesk:h")
    assert "— ⚪ off\n" in text and "▶ Switch on now" in keys


@pytest.mark.parametrize("data, why", [
    ({"active": None, "unexplained": "backend"}, "Someone may be connected"),
    ({"active": None, "unexplained": "other"}, "does not know"),
    ({"active": None, "trace": "missing"}, "log was not found"),
    ({"active": None, "trace": "unfamiliar", "version": "12.0.0"}, "looks different"),
    ({"active": [], "trace": "unreadable"}, "could not be read"),
    ({"active": None, "processes": None}, "could not list its programs"),
    ({"running": None}, "starting or stopping"),
    ({"running": False, "processes": 1}, "1 AnyDesk program still runs"),
    ({"active": "nobody"}, "does not know")])
def test_without_evidence_it_is_not_known(rig: _Rig, data: dict, why: str) -> None:
    rig.pc.data.update(data)
    text, _ = rig.open()
    assert "— ❔ not known\n" in text and why in text
    assert "nobody" not in text.lower().replace("nobody answered", "")
    assert "❔ not known" in rig.plugin.pc_line()


def test_pc_off_old_agent_and_fault_are_not_known_with_a_reason(rig: _Rig) -> None:
    rig.pc.on = False
    assert "❔ not known\n" in rig.open()[0] and "off or asleep" in rig.screen()[0]
    rig.pc.on, rig.pc.old_agent = True, True
    assert "The agent on the PC needs an update" in rig.open()[0]
    assert [c.ok for c in rig.plugin.health()] == [True]
    rig.pc.old_agent, rig.pc.rc = False, 1
    assert "❔ not known\n" in rig.open()[0]
    assert rig.chat.sent == []


def test_not_set_up_says_so_and_never_looks(tmp_path: Path) -> None:
    rig = _Rig(tmp_path, configured=False)
    assert "not set up" in rig.open()[0]
    assert rig.look() == [] and rig.plugin.health() == [] and rig.plugin.pc_line() == ""


# ─── /pc ────────────────────────────────────────────────────────

def test_pc_shows_the_last_look_with_a_button(rig: _Rig) -> None:
    def pc_screen():
        rig.station.on_callback("workstation:v", CHAT, 7, "cb")
        return rig.screen()

    text, keys = pc_screen()
    assert "🪟 AnyDesk: ❔ not known yet" in text and keys["🪟 AnyDesk"] == "anydesk:h"
    rig.look()
    assert "🪟 AnyDesk: 🟢 available, nobody connected · just now" in pc_screen()[0]
    assert "anydesk status" not in rig.pc.actions[2:]                  # /pc itself does not look
    rig.look(active=[act()])
    assert f"🟠 in use by unknown device {PHONE} since " in pc_screen()[0]
    rig.t += 3600
    assert "❔ not known · last look 1 h ago" in pc_screen()[0]


# ─── when it looks ──────────────────────────────────────────────

def test_it_only_looks_at_a_pc_known_to_be_on(rig: _Rig) -> None:
    rig.station._last = None
    rig.look()
    assert rig.pc.actions == []                                        # nothing known yet
    rig.station._fetch()
    rig.pc.actions.clear()
    rig.look()
    rig.pc.on = False
    rig.look()                                                         # notices that it is off
    rig.look()
    rig.look()
    assert rig.pc.actions == ["anydesk status"] * 2                    # and leaves it alone
    rig.pc.on = True
    rig.station._fetch()
    rig.look()
    assert rig.pc.actions[-1] == "anydesk status"


def test_the_workstations_off_is_enough(rig: _Rig) -> None:
    rig.look(active=[act()])
    rig.pc.on = False
    rig.t += 60
    rig.station._fetch()
    rig.pc.actions.clear()
    assert rig.look() == [] and rig.pc.actions == []
    (s,) = rig.state()["sessions"]
    assert s["open"] is False and s["end"] is None                     # ended, time not known


def test_an_old_agent_is_asked_once_an_hour_without_an_alert(rig: _Rig) -> None:
    rig.pc.old_agent = True
    for _ in range(30):
        assert rig.look() == []
    assert len(rig.pc.actions) == 1
    rig.station._fetch()
    rig.look(minutes=5)
    assert rig.pc.actions.count("anydesk status") == 2


def test_schedule(tmp_path: Path) -> None:
    assert [t.cron for t in _Rig(tmp_path).plugin.scheduled_tasks()] == ["*/2 * * * *"]
    assert _Rig(tmp_path, poll_minutes=0).plugin.scheduled_tasks() == []


# ─── alerts ─────────────────────────────────────────────────────

def test_first_run_only_announces_a_session_that_is_active_now(rig: _Rig) -> None:
    sent = rig.look(recent=[past(), past(OTHER, ago=9000)], active=[act(OTHER)])
    assert [(k, t.splitlines()[0]) for k, t, _ in sent] == [
        (notify.URGENT, "🚨 AnyDesk — unknown device connected")]
    assert rig.look() == []                                            # and only once


def test_unknown_device_is_urgent_with_both_buttons(rig: _Rig) -> None:
    rig.look()
    ((kind, text, rows),) = rig.look(active=[act(OTHER, alias="Support <b>")])
    keys = buttons(rows)
    assert kind == notify.URGENT and OTHER in text and "“Support <b>”" in text
    assert keys["⛔ End and keep off 30 min"] == "anydesk:e"
    assert keys["📱 This is mine"].startswith("anydesk:m:")
    ((kind, text, _),) = rig.look(active=[], recent=[past(OTHER, ago=600, lasted=300)])
    assert kind == notify.RECOVERY and text == "✅ AnyDesk — the unknown device left after 5 min"
    assert rig.look() == []


def test_known_device_is_quiet_and_can_be_switched_off(rig: _Rig) -> None:
    mine(rig)
    ((kind, text, rows),) = rig.look(active=[act()])
    assert kind == notify.INFO and text.startswith("ℹ️ AnyDesk — Phone connected")
    assert PHONE not in text
    ((kind, text, _),) = rig.look(active=[], recent=[past(ago=600, lasted=720)])
    assert (kind, text) == (notify.INFO, "ℹ️ AnyDesk — Phone left after 12 min")
    rig.tap(buttons(rows)["🔕 Stop these messages"])
    assert rig.look(active=[act(ago=-300)]) == []
    assert rig.look(active=[act(ago=-300), act(OTHER, ago=-310)])[0][0] == notify.URGENT
    text, keys = rig.tap("anydesk:h")
    rig.tap(keys["🔕 My devices' messages: off"])
    assert "🔔 My devices' messages: on" in rig.screen()[1]


def test_a_session_between_two_looks_is_told_once(rig: _Rig) -> None:
    rig.look()
    ((kind, text, rows),) = rig.look(recent=[past(OTHER, ago=-30, lasted=40)])
    assert kind == notify.URGENT and "unknown device was connected" in text and "(40 s)" in text
    assert "⏸ Keep off 30 min" in buttons(rows)
    assert rig.look() == []


def test_many_missed_sessions_are_one_message(rig: _Rig) -> None:
    rig.look()
    sent = rig.look(recent=[past(OTHER, ago=1000 + i * 100, lasted=50) for i in range(9)])
    assert len(sent) == 1 and "9 sessions by unknown devices" in sent[0][1]
    assert rig.look() == []


def test_a_message_that_failed_is_sent_at_the_next_look(rig: _Rig) -> None:
    rig.look()
    rig.chat.up = False
    assert rig.look(active=[act(OTHER)]) == []
    rig.chat.up = True
    assert [k for k, _, _ in rig.look()] == [notify.URGENT]
    assert rig.look() == []


def test_a_replaced_log_ends_the_session_without_a_time_and_without_a_repeat(rig: _Rig) -> None:
    rig.look(active=[act(OTHER)])
    assert rig.look(active=None, unexplained="backend") == []          # the start line is gone
    assert rig.look() == []                                            # it may still be that one
    assert rig.state()["sessions"][0]["open"] is True
    ((_, text, _),) = rig.look(active=[], unexplained=None)
    assert "left (when is not known)" in text
    # The id could only be read on one of two looks: still the same session.
    again = act(OTHER, ago=-400)
    assert len(rig.look(active=[again])) == 1
    assert rig.look(active=[{**again, "peer": None}]) == []
    assert rig.state()["sessions"][-1]["peer"] == OTHER


def test_a_short_network_gap_does_not_announce_the_session_again(rig: _Rig) -> None:
    rig.look(active=[act(OTHER)])
    rig.pc.on = False
    assert rig.look() == []
    rig.pc.on = True
    rig.station._fetch()
    assert rig.look() == []
    assert rig.state()["sessions"][0]["open"] is True


def test_someone_may_be_connected_is_said_once_after_two_looks(rig: _Rig) -> None:
    rig.look()
    assert rig.look(active=None, unexplained="backend") == []          # maybe only a request
    ((kind, text, _),) = rig.look()
    assert kind == notify.ATTENTION and "someone may be connected" in text
    assert rig.look() == []


def test_outgoing_sessions_are_shown_but_not_announced(rig: _Rig) -> None:
    rig.look()
    assert rig.look(active=[act(OTHER, dir="out")]) == []
    assert f"This PC is connected to unknown device {OTHER}" in rig.tap("anydesk:h")[0]
    assert rig.look(active=[]) == []


# ─── settings ───────────────────────────────────────────────────

def test_changed_protection_asks_until_it_was_me(rig: _Rig) -> None:
    rig.look()
    settings = dict(rig.pc.data["settings"])
    ((kind, text, rows),) = rig.look(settings={**settings, "fingerprint": FP2})
    assert kind == notify.ATTENTION and "protection settings changed" in text
    assert FP2 not in text
    assert rig.look() == []
    first = buttons(rows)["✅ It was me"]
    ((_, text, rows),) = rig.look(settings={
        **settings, "fingerprint": "c" * 64, "acl": True, "acl_count": 1,
        "password_profiles": ["_full_access", "_unattended_access"]})
    assert "Allow-list: not set → on" in text and "full access, unattended access" in text
    rig.tap(first)                                                     # the older change
    assert rig.state()["settings_new"]
    assert "⚠️ The protection settings changed" in rig.tap("anydesk:h")[0]
    rig.tap(buttons(rows)["✅ It was me"])
    assert rig.state()["settings_new"] is None and rig.look() == []


def test_unreadable_settings_are_not_a_change(rig: _Rig) -> None:
    rig.look()
    settings = dict(rig.pc.data["settings"])
    assert rig.look(settings=None) == []
    assert rig.look(settings={**settings, "fingerprint": None}) == []
    assert rig.look(settings=settings, signer_ok=None) == []
    assert "NOT signed" in rig.look(signer_ok=False)[0][1]
    assert rig.look(signer_ok=True) == [] and rig.state()["settings_new"] is None   # went back


def test_protection_is_a_checklist_without_switches(rig: _Rig) -> None:
    text, keys = rig.tap("anydesk:p")
    assert "⚠️ Allow-list: not set" in text and "⚠️ Saved password: set (unattended access)" in text
    assert "Version: 9.8.1" in text
    assert set(keys) == {"🔄 Refresh", "⬅ Back", "🏠 Menu"}
    rig.pc.data.update(version="9.0.4")
    assert "known serious hole" in rig.tap("anydesk:p")[0]


# ─── off and on ─────────────────────────────────────────────────

def test_off_takes_two_taps_and_says_whose_session_ends(rig: _Rig) -> None:
    mine(rig)
    rig.look(active=[act()])
    rig.pc.actions.clear()
    text, keys = rig.tap("anydesk:a:30")
    assert rig.pc.actions == ["anydesk status"]
    assert "A session from Phone is active since" in text and "This ends it." in text
    assert "If that is you, you are cut off." in text and "comes back by itself at about" in text
    rig.chat.sent.clear()
    rig.pc.data["recent"] = []
    text, keys = rig.tap(keys["⛔ Yes, end and switch off"])
    assert rig.pc.actions[1:] == ["anydesk status", "anydesk off 30", "anydesk status"][1:]
    assert text.startswith("✅ AnyDesk is off until ") and "— ⚪ off" in text
    assert "It comes back by itself at" in text
    assert rig.chat.sent == []                                         # said on the screen already
    text, _ = rig.tap(keys["▶ Switch on now"])
    assert text.startswith("✅ AnyDesk is on.") and "🟢" in text


def test_alert_button_asks_first_too(rig: _Rig) -> None:
    ((_, _, rows),) = rig.look(active=[act(OTHER)])
    text, keys = rig.tap(buttons(rows)["⛔ End and keep off 30 min"])
    assert f"from unknown device {OTHER}" in text and "anydesk off 30" not in rig.pc.actions
    assert rig.tap(keys["✖ Cancel"])[0].startswith("✖ Nothing changed.")


def test_an_old_or_overtaken_yes_asks_again(rig: _Rig) -> None:
    yes = rig.tap("anydesk:a:120")[1]["⛔ Yes, switch off"]
    rig.t += 301
    assert "too old" in rig.tap(yes)[0]
    assert "too old" in rig.tap(yes)[0]                                # a token works once
    yes = rig.tap("anydesk:a:120")[1]["⛔ Yes, switch off"]
    rig.look(minutes=1, active=[act(OTHER)])                           # someone came in
    text, _ = rig.tap(yes)
    assert "Someone connected meanwhile" in text and OTHER in text
    for bad in ("anydesk:y:31:x", "anydesk:y", "anydesk:y:120:", "anydesk:a:31", "anydesk:y:²:x"):
        rig.tap(bad)
    assert not any(a.startswith("anydesk off") for a in rig.pc.actions)


def _off(rig: _Rig) -> str:
    keys = rig.tap("anydesk:a:30")[1]
    return rig.tap(next(v for k, v in keys.items() if "Yes" in k))[0]


@pytest.mark.parametrize("reason, words", [
    ("no_task", "could not set up the automatic restart, so nothing was stopped"),
    ("not_stopped", "was started again"), ("disabled", "is disabled"), ("x<y", "could not do it")])
def test_off_that_failed_says_what_is_still_true(rig: _Rig, reason: str, words: str) -> None:
    rig.pc.off_works, rig.pc.answer = False, {"reason": reason}
    text = _off(rig)
    assert "❌ AnyDesk was NOT switched off" in text and words in text and "🟢" in text
    assert not rig.state().get("off_until")


def test_off_reports_a_session_that_may_still_run(rig: _Rig) -> None:
    rig.pc.answer = {"left": 2, "session_left": True}
    assert "The session may NOT have ended" in _off(rig)
    rig.pc.answer = {"left": 1}
    assert "1 AnyDesk program on the PC did not close" in _off(rig)


def test_one_change_at_a_time(rig: _Rig) -> None:
    rig.plugin._busy = True
    rig.tap("anydesk:on")
    assert rig.chat.toasts[-1] == "Still busy with the last action" and rig.pc.actions == []


# ─── health ─────────────────────────────────────────────────────

def test_health_after_three_looks_without_a_log(rig: _Rig) -> None:
    for expected in (True, True, False, False):
        rig.look(active=None, trace="unfamiliar")
        assert rig.plugin.health()[0].ok is expected
    rig.look(active=[], trace="ok")
    assert rig.plugin.health()[0].ok


def test_health_when_anydesk_does_not_come_back(rig: _Rig) -> None:
    _off(rig)
    rig.look(minutes=35)
    assert all(c.ok for c in rig.plugin.health())
    rig.look(minutes=6)
    assert [c.ok for c in rig.plugin.health()] == [True, False]
    assert "should have come back" in rig.tap("anydesk:h")[0]
    rig.look(running=True, processes=2, off_until=None)
    assert [c.ok for c in rig.plugin.health()] == [True]


def test_a_task_left_from_last_week_is_not_overdue(rig: _Rig) -> None:
    rig.look(running=False, processes=0, off_until=iso(NOW - 7 * 86400))
    assert all(c.ok for c in rig.plugin.health())


# ─── devices, 90 days, time ─────────────────────────────────────

def test_naming_and_forgetting_a_device(rig: _Rig) -> None:
    rig.look(recent=[past(), past(OTHER, ago=9000)])
    text, keys = rig.tap("anydesk:d")
    assert "Not known" in text
    names = rig.tap(keys[f"📱 {PHONE} is mine"])[1]
    assert "Saved as Phone." in rig.tap(names["Phone"])[0]
    names = rig.tap(rig.screen()[1][f"📱 {OTHER} is mine"])[1]
    text, keys = rig.tap(names["Phone"])
    assert "Saved as Phone 2." in text
    assert "Phone 2 is no longer one of your devices" in rig.tap(keys["🗑 Forget Phone 2"])[0]
    assert "Nothing changed" in rig.tap(keys["🗑 Forget Phone 2"])[0]
    assert "no longer in the list" in rig.tap("anydesk:m:00000000")[0]
    assert "Phone — from " in rig.tap("anydesk:s")[0]


def test_a_named_device_stays_after_90_days(rig: _Rig) -> None:
    mine(rig)
    rig.pc.on = False
    rig.look(minutes=200 * 1440)
    assert list(rig.state()["devices"]) == [PHONE]
    assert rig.state()["sessions"] == []


def test_ids_are_gone_after_90_days_also_while_the_pc_is_off(rig: _Rig) -> None:
    rig.look(recent=[past()])
    rig.pc.on = False
    rig.look()
    rig.look(minutes=89 * 1440)
    assert PHONE in json.dumps(rig.state())
    rig.look(minutes=2 * 1440)
    assert PHONE not in json.dumps(rig.state())
    rig.pc.on = True
    rig.station._fetch()
    assert rig.look() == []                                # still in the PC's log, but too old
    assert PHONE not in json.dumps(rig.state())


def test_lengths_are_right_across_a_clock_change(rig: _Rig, monkeypatch) -> None:
    if hasattr(time, "tzset"):
        monkeypatch.setenv("TZ", "Europe/Athens")
        time.tzset()
    try:
        start = datetime(2026, 10, 25, 0, 30, tzinfo=timezone.utc).timestamp()     # 03:30 summer
        rig.t = start + 7200
        rig.station._fetch()
        rig.look()
        ((_, text, _),) = rig.look(recent=[{**past(OTHER), "start": iso(start),
                                            "end": iso(start + 3600)}])
        assert "(1 h)" in text
        assert f"from {datetime.fromtimestamp(start):%H:%M} to " in text
    finally:
        monkeypatch.undo()
        if hasattr(time, "tzset"):
            time.tzset()


def test_damaged_state_starts_again(rig: _Rig) -> None:
    for content in ("{", "[]", '{"sessions": 5, "devices": [1]}',
                    '{"sessions": [1, {"start": "x"}, {"start": 5}], "devices": {"1": 2}}'):
        (rig.tmp / "anydesk" / "state.json").write_text(content, encoding="utf-8")
        assert rig.look() == []
        assert "🟢" in rig.open()[0]


# ─── where peer ids may not be ──────────────────────────────────

def test_no_peer_id_in_logs_journal_callbacks_health_or_the_dashboard(rig: _Rig, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    everything: list = []
    mine(rig)
    alias = "Visitor"
    for data in ({"active": [act(), act(OTHER, alias=alias)]}, {"active": None, "unexplained": "backend"},
                 {}, {}, {"active": [], "unexplained": None,
                          "recent": [past(OTHER, ago=-400 - i, lasted=1, alias=alias) for i in range(6)]}):
        everything += rig.look(**data)
    for verb in ("h", "s", "d", "p", "new", "a:30", "e"):
        rig.tap(f"anydesk:{verb}")
    _off(rig)
    rig.tap("anydesk:on")
    rig.chat.policy.set_mode(notify.RELAXED)                           # "not sent" is logged
    rig.look(active=[act(ago=-5000)])
    for raw, rc in ((f'{{"active": "{PHONE}', 0), (f"{PHONE}", 1)):    # unreadable, failed
        rig.pc.raw, rig.pc.rc = raw, rc
        rig.look()
    rig.pc.raw, rig.pc.rc = None, 0
    rig.plugin._verdict = Mock(side_effect=KeyError(PHONE))            # a bug in our own code
    rig.open()
    rig.tap("anydesk:h")
    rig.plugin.pc_line()

    assert any(PHONE in t or OTHER in t for t, _ in rig.chat.screens)  # the owner does see them
    calls = [b["callback_data"] for rows in [r for _, r in rig.chat.screens]
             + [r for _, _, r in everything] for row in rows for b in row]
    private = {
        "log": caplog.text,
        "journal": json.dumps(rig.chat.journal.recent(200)),
        "callbacks": json.dumps(calls),
        "health": repr(rig.plugin.health()),
        "dashboard": json.dumps(rig.station.api_status()),
    }
    for where, text in private.items():
        assert text and PHONE not in text and OTHER not in text and alias not in text, where
    assert rig.plugin.card() is None


def test_client_outcomes() -> None:
    pc = _Pc()
    agent = PcAgent("192.0.2.40", "pcuser", "/keys/pc", runner=pc)
    pc.old_agent = True
    assert agent.anydesk()[0].refused
    pc.on = False
    assert agent.anydesk()[0].outcome == OFF
