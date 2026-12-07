"""`/integrations`: the list, what can be added, and the way back from each plugin's
screen. Connecting an app through it is in test_connected_apps.py."""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from netsentry.core import hidway_ops as ops
from netsentry.core import ui
from netsentry.core.pc_agent import FAULT, OFF, OK, AgentReply, parse_anydesk, parse_status
from netsentry.core.plugin import Integration, IntegrationOffer, Plugin, PluginContext
from netsentry.core.remote_input import RelayView
from netsentry.plugins.access import AccessPlugin
from netsentry.plugins.ai_control import AiControlPlugin
from netsentry.plugins.anydesk import AnyDeskPlugin
from netsentry.plugins.connected_apps import ConnectedAppsPlugin
from netsentry.plugins.hidway_ops import HidwayOpsPlugin
from netsentry.plugins.home_assistant import HomeAssistantPlugin
from netsentry.plugins.integrations import _BY_HAND, IntegrationsPlugin
from netsentry.plugins.menu import MenuPlugin
from netsentry.plugins.remote_keyboard import RemoteKeyboardPlugin
from netsentry.plugins.telegram_bot import TelegramBotPlugin
from netsentry.plugins.workstation import WorkstationPlugin

CHAT, MESSAGE, NOW = 42, 7, 1_796_000_000.0
PC = {"host": "192.0.2.40", "user": "pcuser", "ssh_key": "/keys/pc"}
BACK = {"text": "⬅ Integrations", "callback_data": "integrations:l"}


class Chat:
    def __init__(self) -> None:
        self.screen: tuple[str, list] = ("", [])
        self.sent = 0

    def send_to(self, _chat, text, *, buttons=None, html=False, **_k) -> bool:
        self.sent += 1
        self.screen = (ui.strip_html(text) if html else text, buttons or [])
        return True

    def edit_message(self, _chat, _message, text, buttons=None, *, html=False) -> None:
        self.screen = (ui.strip_html(text) if html else text, buttons or [])

    def answer_callback(self, *_a) -> None:
        pass

    @property
    def text(self) -> str:
        return self.screen[0]

    @property
    def buttons(self) -> list[dict[str, str]]:
        return [b for row in self.screen[1] for b in row]


class Rig:
    """Plugins wired as the runtime does it; a tap goes where the bot sends it."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp, self.chat = tmp_path, Chat()
        self.plugins: list[Any] = []
        self.add(IntegrationsPlugin)

    def add(self, cls: type[Plugin], config: dict | None = None, name: str = "") -> Any:
        name = name or cls.__module__.rsplit(".", 1)[-1]
        folder = self.tmp / name
        folder.mkdir(exist_ok=True)
        ctx = PluginContext(name=name, config=config or {}, router=Mock(), notifier=self.chat,  # type: ignore[arg-type]
                            vault=Mock(), logger=logging.getLogger(f"test.{name}"),
                            state_dir=str(folder), ai=Mock(spec=[]))
        plugin = cls(ctx)
        self.plugins.append(plugin)
        ctx._all_plugins = self.plugins  # type: ignore[attr-defined]
        plugin.on_load()
        plugin._now = lambda: NOW  # type: ignore[attr-defined]
        return plugin

    def open(self) -> str:
        self.plugins[0].on_command("/integrations", "", CHAT)
        return self.chat.text

    def send(self, data: str) -> str:
        target = next(p for p in self.plugins if p.ctx.name == data.split(":")[0])
        target.on_callback(data, CHAT, MESSAGE, "cb")
        return self.chat.text

    def tap(self, label: str) -> str:
        found = [b for b in self.chat.buttons if label in b["text"]]
        assert len(found) == 1, (label, self.chat.buttons)
        return self.send(found[0]["callback_data"])


@pytest.fixture()
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def _fake(entries: Any = (), offers: Any = ()) -> type[Plugin]:
    class Fake(Plugin):
        def integrations(self):
            return entries() if callable(entries) else list(entries)

        def integration_offers(self):
            return offers() if callable(offers) else list(offers)

    return Fake


def _entry(n: int, state: str = "ok", **changes: str) -> Integration:
    return Integration(**{"id": f"x{n}", "title": f"Thing {n}", "icon": "🔗", "state": state,
                          "summary": "works", "open": f"fake:{n}", **changes})


# ─── the list ────────────────────────────────────────────────────────

def test_the_list_with_nothing_connected(rig: Rig) -> None:
    assert rig.open() == f"🧩 Integrations\n{ui.RULE}\nNothing is connected yet."
    assert [b["text"] for b in rig.chat.buttons] == ["➕ Add", "🔄 Refresh", "🏠 Menu"]


def test_the_list_with_one_and_with_many_is_edited_in_place(rig: Rig) -> None:
    entries = [_entry(0)]
    rig.add(_fake(lambda: entries), name="fake")
    assert rig.open().endswith("✅ Thing 0 — works")
    entries += [_entry(1, "attention"), _entry(2, "bad"), _entry(3, "off", summary="paused"),
                _entry(4, "unknown"), _entry(5, "new-state", title="A name that is rather long")]
    rig.tap("Refresh")
    assert rig.chat.text.splitlines()[2:] == [
        "✅ Thing 0 — works", "⚠️ Thing 1 — works", "🚨 Thing 2 — works", "⏸ Thing 3 — paused",
        "❔ Thing 4 — works", "❔ A name that is rather long — works"]
    assert [len(row) for row in rig.chat.screen[1]] == [2, 2, 1, 1, 1, 1, 1]
    assert rig.chat.sent == 1


def test_names_cannot_format_the_list(rig: Rig) -> None:
    rig.add(_fake([_entry(0, title="<b>Bank</b> & co", summary="x" * 500)]), name="fake")
    text, _ = rig.plugins[0].list_screen()
    assert "&lt;b&gt;Bank&lt;/b&gt; &amp; co" in text and len(text) < 250


def _boom() -> list:
    raise RuntimeError("id 100200300 at http://192.0.2.9/?token=x")


@pytest.mark.parametrize("bad", [
    _boom, lambda: None, lambda: ["x"], lambda: [_entry(0, open="fake:" + "x" * 80)]])
def test_a_plugin_that_fails_costs_only_its_own_line(rig: Rig, caplog, bad) -> None:
    rig.add(_fake(bad, bad), name="hidway_ops")
    rig.add(_fake([_entry(1)], [IntegrationOffer("Other", "🔗", "fake:n")]), name="fake")
    text = rig.open()
    assert "❔ HIDway — not known, see the log" in text and "✅ Thing 1 — works" in text
    text = rig.tap("Add")
    assert "🔗 Other" in [b["text"] for b in rig.chat.buttons]
    assert "enable hidway_ops" not in text                      # it is enabled, only broken
    assert "integrations of hidway_ops failed" in caplog.text
    assert "100200300" not in caplog.text and "192.0.2.9" not in caplog.text


# ─── adding ──────────────────────────────────────────────────────────

def test_what_needs_the_config_file_is_text_not_a_button(rig: Rig) -> None:
    rig.open()
    text = rig.tap("Add")
    for _, icon, title, how, guide in _BY_HAND:
        assert f"{icon} {title}\n{how}\nThen restart NetSentry. Guide: {guide}" in text
        assert (Path(__file__).resolve().parents[1] / guide).is_file()
    assert [b["callback_data"] for b in rig.chat.buttons] == ["integrations:l", "menu:h"]


def test_what_is_set_up_is_not_offered_again(rig: Rig) -> None:
    rig.add(HomeAssistantPlugin, {"url": "http://192.0.2.10:8123"})
    rig.add(AiControlPlugin)                                    # enabled, but no PC
    rig.open()
    text = rig.tap("Add")
    assert "Home Assistant" not in text and "AI controls on the gaming PC" in text


def test_everything_set_up(rig: Rig) -> None:
    for row in _BY_HAND:
        rig.add(_fake([_entry(0)]), name=row[0])
    rig.open()
    assert rig.tap("Add").endswith("Everything NetSentry can connect to is set up.")


# ─── commands ────────────────────────────────────────────────────────

def _bot(rig: Rig) -> TelegramBotPlugin:
    bot = rig.add(TelegramBotPlugin)
    bot._tg, bot._command_map, bot._confirm_cmds = Mock(), {}, set()
    bot._cp_lock = threading.Lock()
    bot._build_dispatch_table(rig.plugins)
    return bot


def test_apps_opens_the_same_screen_but_is_not_listed(rig: Rig) -> None:
    rig.add(ConnectedAppsPlugin)
    rig.add(MenuPlugin)
    bot = _bot(rig)
    listed = [c["command"] for c in bot._tg.set_commands.call_args.args[0]]
    assert "integrations" in listed and "apps" not in listed
    assert "/apps" not in [c for c, _, _ in bot.command_catalog()]
    bot._send_help(CHAT)
    assert "/apps" not in bot._tg.send_to.call_args.args[1]
    rig.send("menu:c:sys")
    assert [b["callback_data"] for b in rig.chat.buttons if "menu:r" in b["callback_data"]][:1] == [
        "menu:r:/integrations"]
    for run in (lambda: bot.dispatch_command("/apps", "", CHAT), lambda: rig.send("menu:r:/apps")):
        rig.chat.screen = ("", [])
        run()
        assert rig.chat.text.startswith("🧩 Integrations")


def test_without_the_integrations_plugin_apps_is_as_before(rig: Rig) -> None:
    rig.plugins.clear()
    apps = rig.add(ConnectedAppsPlugin)
    bot = _bot(rig)
    assert "apps" in [c["command"] for c in bot._tg.set_commands.call_args.args[0]]
    apps.on_command("/apps", "", CHAT)
    assert rig.chat.text.startswith("🔗 Connected apps") and BACK not in rig.chat.buttons


def test_access_leads_to_integrations(rig: Rig) -> None:
    access = rig.add(AccessPlugin)
    rig.add(ConnectedAppsPlugin)
    rig.add(MenuPlugin)
    data = [b.get("callback_data") for row in access._main_rows() for b in row]
    assert "menu:r:/integrations" in data and "menu:r:/apps" not in data
    del rig.plugins[0]
    assert "menu:r:/apps" in [b.get("callback_data") for row in access._main_rows() for b in row]


# ─── the plugins' own entries ────────────────────────────────────────

def _states(rig: Rig) -> dict[str, tuple[str, str]]:
    return {e.id: (e.state, e.summary) for p in rig.plugins for e in p.integrations()}


def _pc(rig: Rig) -> tuple[WorkstationPlugin, AiControlPlugin, AnyDeskPlugin, Mock]:
    """The three plugins of the PC, and the ssh call they must not make."""
    station = rig.add(WorkstationPlugin, dict(PC))
    ssh = Mock(side_effect=AssertionError("the list asked the PC"))
    station._agent._run = ssh
    return station, rig.add(AiControlPlugin), rig.add(AnyDeskPlugin), ssh


def test_the_pc_and_its_programs_from_what_is_known(rig: Rig) -> None:
    station, _, anydesk, ssh = _pc(rig)
    assert {s for s, _ in _states(rig).values()} == {"unknown"}
    station._last = (NOW - 180, AgentReply(OK), parse_status({"host": "pc"}))
    anydesk._look = (NOW - 60, AgentReply(OK), parse_anydesk(
        {"install": "service", "running": True, "processes": 2, "trace": "ok", "active": []}))
    assert _states(rig) == {"pc": ("ok", "on, 3 min ago"), "ai_control": ("ok", "ready, 3 min ago"),
                            "anydesk": ("ok", "available, nobody connected, 1 min ago")}
    station._last = (NOW, AgentReply(OK), parse_status({"host": "pc", "error": "no launcher"}))
    assert _states(rig)["ai_control"][0] == "attention"
    station._last = (NOW, AgentReply(OFF), None)
    assert _states(rig)["pc"] == ("off", "off or asleep, just now")
    assert _states(rig)["ai_control"] == ("off", "the PC is off or asleep")
    station._last = (NOW, AgentReply(FAULT, detail="x"), None)
    assert _states(rig)["pc"][0] == "attention" and _states(rig)["ai_control"][0] == "unknown"
    station._last = (NOW - 7200, AgentReply(OK), parse_status({"host": "pc"}))
    anydesk._look = (NOW - 7200, *anydesk._look[1:])
    assert {s for s, _ in _states(rig).values()} == {"unknown"}         # too old to say "now"
    rig.open()
    rig.tap("Add")
    assert not ssh.called


def test_an_unknown_visitor_needs_attention_without_its_id(rig: Rig) -> None:
    *_, anydesk, _ = _pc(rig)
    peer = "100200300"
    anydesk._look = (NOW, AgentReply(OK), parse_anydesk(
        {"install": "service", "running": True, "processes": 3, "trace": "ok",
         "active": [{"dir": "in", "peer": peer, "since": "2026-11-29T10:00:00Z"}]}))
    assert _states(rig)["anydesk"] == ("attention", "in use by an unknown device, just now")
    with anydesk._changing() as state:
        state["devices"][peer] = {"name": "Phone", "ref": "0a0a0a0a", "seen": NOW}
    assert _states(rig)["anydesk"] == ("ok", "in use, just now")


def test_wrong_pc_settings_are_shown(rig: Rig) -> None:
    rig.add(WorkstationPlugin, {**PC, "host": "not a host"})
    assert _states(rig)["pc"] == ("attention", "its settings in config.yaml are not usable")


def _hidway(rig: Rig, monkeypatch) -> tuple[HidwayOpsPlugin, Path, Path]:
    monkeypatch.setattr(HidwayOpsPlugin, "_start_watcher", lambda self: None)
    devices, update = rig.tmp / "devices.json", rig.tmp / "update.json"
    return rig.add(HidwayOpsPlugin, {"devices_path": str(devices), "update_path": str(update),
                                     "inbox_dir": str(rig.tmp)}), devices, update


def test_hidway_from_the_watchers_last_look(rig: Rig, monkeypatch) -> None:
    p, devices, update = _hidway(rig, monkeypatch)
    assert _states(rig)["hidway"] == ("unknown", "not checked yet")
    p.poll()
    assert _states(rig)["hidway"] == ("attention", "the relay is not running")
    devices.write_text(json.dumps({"schema": 1, "devices": [{"name": "A", "online": True}, {}]}))
    p.poll()
    assert _states(rig)["hidway"] == ("ok", "relay running, 1 of 2 PCs online")
    p._cache[str(update)] = ((), ops.OK, ops.parse_update(
        {"schema": 1, "request": {"id": "0a1b2c3d", "state": "deferred"}}))
    assert _states(rig)["hidway"] == ("attention", "relay running, an update waits for your answer")
    for status in (ops.DENIED, ops.BAD, ops.UNSUPPORTED):
        p._cache[str(devices)] = ((), status, None)
        assert _states(rig)["hidway"][0] == "attention"


def test_the_remote_keyboard_has_a_screen(rig: Rig) -> None:
    p = rig.add(RemoteKeyboardPlugin)
    assert p.integrations() == []
    p.remote = SimpleNamespace(transport=SimpleNamespace(
        view=lambda: RelayView(True, serial_open=True, transport="local")))
    link = "https://dash.example/auth?next=/remote"
    rig.plugins.append(SimpleNamespace(ctx=SimpleNamespace(name="lan_dashboard"),
                                       deep_link=lambda path: link))
    assert "✅ Remote keyboard — relay running (local), Pico connected" in rig.open()
    text = rig.tap("Remote keyboard")
    assert "✅ ready" in text and "Nothing is typed through Telegram" in text and link not in text
    assert rig.chat.buttons[0] == {"text": "⌨️ Open remote keyboard", "url": link}
    assert BACK in rig.chat.buttons
    p.remote.transport.view = lambda: RelayView(False, problem="The relay is not running.")
    assert "⚠️ not ready" in rig.tap("Refresh")


# ─── the way back ────────────────────────────────────────────────────

def test_every_screen_opened_from_the_list_leads_back(rig: Rig, monkeypatch) -> None:
    station, _, _, _ = _pc(rig)
    _hidway(rig, monkeypatch)
    rig.add(HomeAssistantPlugin, {"url": "http://192.0.2.10:8123"})
    for outcome in (OFF, FAULT):
        reply = SimpleNamespace(**{name: (lambda *_a: (AgentReply(outcome, detail="x"), None))
                                   for name in ("status", "summary", "anydesk", "mc_models")})
        station._agent = reply
        rig.open()
        titles = [b["text"] for b in rig.chat.buttons[:-3]]
        assert len(titles) == 5
        for title in titles:
            rig.open()
            assert not rig.tap(title).startswith("🧩")
            assert "⬅ Integrations" in [b["text"] for b in rig.chat.screen[1][-1]], title
            assert rig.tap("⬅ Integrations").startswith("🧩 Integrations")


def test_the_pc_screen_says_what_netsentry_may_do_only_as_an_integration(rig: Rig) -> None:
    station, *_ = _pc(rig)
    status = parse_status({"host": "pc"})
    assert "a fixed list of actions" in station._screen(AgentReply(OK), status)[0]
    del rig.plugins[0]
    text, rows = station._screen(AgentReply(OK), status)
    assert "fixed list" not in text and rows[-1] == ui.nav_row()


def test_a_hidway_update_is_not_written_over_the_screen_opened_after_it(
        rig: Rig, monkeypatch) -> None:
    p, devices, update = _hidway(rig, monkeypatch)
    inbox = rig.tmp / "inbox"
    inbox.mkdir()
    p._inbox = str(inbox)
    request = {"id": "0a1b2c3d", "state": "deferred"}
    update.write_text(json.dumps({"schema": 1, "request": request}))
    rig.send("hidway_ops:a:0a1b2c3d:l")
    assert "Answer sent: later" in rig.chat.text
    rig.tap("⬅ Integrations")
    update.write_text(json.dumps({"schema": 1, "request": {**request, "state": "updating"}}))
    p.poll()
    assert rig.chat.text.startswith("🧩 Integrations")


def test_going_back_ends_the_wait_for_a_slow_ai_action(rig: Rig) -> None:
    """Otherwise its result would be written over the screen opened meanwhile."""
    _, ai, _, _ = _pc(rig)
    ai._pause = lambda _s: rig.send("ai_control:i")
    ai._read_summary = Mock(side_effect=AssertionError)
    ai._follow(CHAT, MESSAGE, Mock(), ai._taps)
    assert rig.chat.text.startswith("🧩 Integrations")
