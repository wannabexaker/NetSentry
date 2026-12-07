"""AnyDesk on PCs that send reports: from the code in `/integrations` through the real
read service to the messages and screens of `/anydesk`, next to the gaming PC."""

from __future__ import annotations

import json
import logging
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from netsentry.core import app_link, notify, ui
from netsentry.core.ai import DisabledAI
from netsentry.core.plugin import Plugin, PluginContext
from netsentry.plugins.anydesk import AnyDeskPlugin
from netsentry.plugins.connected_apps import ConnectedAppsPlugin
from netsentry.plugins.integrations import IntegrationsPlugin
from netsentry.plugins.workstation import WorkstationPlugin
from read_service_kit import IDS, LAPTOP, PC, TOKEN, Clock, FakeTailscaled, Running, sample, sha
from test_anydesk import NOW, OTHER, PHONE, _Chat, _Pc, buttons, iso

CHAT, MESSAGE, DAY, MINUTE = 42, 7, 86400, 60
TELLER, TELLER2 = "R" * 43, "S" * 43
GAMING = {"host": "192.0.2.40", "user": "pcuser", "ssh_key": "/keys/pc"}


class Chat(_Chat):
    """HTML screens arrive as the owner reads them."""

    def send_to(self, chat_id, text, *, buttons=None, html=False, **kw) -> bool:
        return super().send_to(chat_id, ui.strip_html(text) if html else text, buttons=buttons)

    def edit_message(self, chat_id, message_id, text, *, buttons=None, html=False, **kw) -> bool:
        return super().edit_message(chat_id, message_id, ui.strip_html(text) if html else text,
                                    buttons=buttons)


class Home:
    def __init__(self, tmp_path: Path, *, gaming: bool = False, before: dict | None = None) -> None:
        self.tmp, self.gaming = tmp_path, gaming
        self.dir = tmp_path / "shared"
        for folder in (self.dir / "export", self.dir / "inbox", tmp_path / "state" / "anydesk"):
            folder.mkdir(parents=True)
        if before is not None:
            self.state_file.write_text(json.dumps(before), encoding="utf-8")
        self.clock, self.tailscaled = Clock(NOW), FakeTailscaled()
        self.online = {IDS[LAPTOP], IDS[PC]}
        self.pc = _Pc()
        self.load()
        self.service = Running(self.dir, self.clock, self.tailscaled)
        self.service.api.flush()

    @property
    def state_file(self) -> Path:
        return self.tmp / "state" / "anydesk" / "state.json"

    def status(self) -> dict | None:
        status = self.tailscaled.status()
        for peer in (status or {}).get("Peer", {}).values():
            peer["Online"] = peer["ID"] in self.online
        return status

    def load(self, *, anydesk: bool = True, apps: bool = True) -> None:
        """NetSentry starts (again)."""
        self.chat = Chat()
        self.plugins: list[Any] = []
        self._add(IntegrationsPlugin, "integrations", {})
        if self.gaming:
            self.station = self._add(WorkstationPlugin, "workstation", dict(GAMING))
            self.station._agent._run = self.pc
            self.station._fetch()
        if apps:
            self.apps = self._add(ConnectedAppsPlugin, "connected_apps", {"dir": str(self.dir)})
            self.apps._tailscale = self.status
            self.apps.tick()
        if anydesk:
            self.anydesk = self._add(AnyDeskPlugin, "anydesk", {})

    def _add(self, cls: type[Plugin], name: str, config: dict) -> Any:
        folder = self.tmp / "state" / name
        folder.mkdir(parents=True, exist_ok=True)
        ctx = PluginContext(name=name, config=config, router=Mock(), notifier=self.chat,
                            vault=Mock(all=dict), logger=logging.getLogger(f"test.{name}"),
                            state_dir=str(folder), ai=DisabledAI())
        plugin = cls(ctx)
        self.plugins.append(plugin)
        ctx._all_plugins = self.plugins  # type: ignore[attr-defined]
        plugin.on_load()
        plugin._now = self.clock  # type: ignore[attr-defined]
        plugin._spawn = (lambda *_a: None) if name == "connected_apps" \
            else (lambda f, *a: f(*a))  # type: ignore[attr-defined]
        return plugin

    # ─── the owner ───────────────────────────────────────────────

    @property
    def text(self) -> str:
        return self.chat.screens[-1][0]

    @property
    def keys(self) -> dict[str, str]:
        return buttons(self.chat.screens[-1][1])

    def send(self, data: str) -> str:
        assert len(data.encode()) <= 64
        target = next(p for p in self.plugins if p.ctx.name == data.split(":")[0])
        target.on_callback(data, CHAT, MESSAGE, "cb")
        return self.text

    def tap(self, label: str, keys: dict[str, str] | None = None) -> str:
        found = [v for k, v in (keys or self.keys).items() if label in k]
        assert len(found) == 1, (label, keys or self.keys)
        return self.send(found[0])

    def open(self) -> str:
        self.anydesk.on_command("/anydesk", "", CHAT)
        return self.text

    # ─── the PC that reports ─────────────────────────────────────

    def ask(self, token: str = TELLER, ip: str = LAPTOP) -> str:
        """The code, and the reporter's request with it. Returns the number it shows."""
        self.send("integrations:a")
        self.tap("AnyDesk on another PC")
        self.tap("Get the code")
        code = re.search(r"\w{4}-\w{4}(?=\n)", self.text)
        assert code, self.text
        status, data, _ = self.service.ask("POST", "/v1/report/pair", ip=ip, body={
            "Code": code[0], "App": "AnyDesk reporter", "TokenHash": sha(token)})
        assert status == 202
        self.look()
        return data["Number"]

    def look(self) -> bool:
        pairing = self.apps._pairing
        return pairing is not None and self.apps.look(pairing.id)

    def connect(self, token: str = TELLER, ip: str = LAPTOP) -> str:
        self.ask(token, ip)
        self.tap("Allow")
        return self.apps._reporters.apps[-1].id

    def post(self, token: str = TELLER, ip: str = LAPTOP, **data: Any) -> tuple[int, Any]:
        self.service.mono.now += 10
        body = {**sample("anydesk-report.json"), "time": iso(self.clock.now), "active": [],
                "recent": [], **data}
        status, answer, _ = self.service.ask("POST", "/v1/report/anydesk", ip=ip, token=token,
                                             body=body)
        self.service.api.flush()
        return status, answer.get("Error")

    def report(self, minutes: float = 5, *, token: str = TELLER, ip: str = LAPTOP,
               **data: Any) -> list[tuple[str, str, list]]:
        """The next report; what NetSentry sent because of it."""
        self.clock.now += minutes * MINUTE
        assert self.post(token, ip, **data) == (200, None)
        self.chat.sent.clear()
        self.anydesk.look_at_reports()
        return list(self.chat.sent)

    def wait(self, minutes: int, *, heartbeat: bool = True) -> list[tuple[str, str, list]]:
        """Minutes without a report."""
        self.chat.sent.clear()
        for _ in range(minutes):
            self.clock.now += MINUTE
            if heartbeat:
                self.service.api.flush()
            self.anydesk.look_at_reports()
        return list(self.chat.sent)

    def part(self, ip: str = LAPTOP) -> dict[str, Any]:
        return json.loads(self.state_file.read_text(encoding="utf-8"))["reported"][IDS[ip]]


def act(home: Home, peer: str | None = OTHER, ago: float = 1, **kw: Any) -> dict[str, Any]:
    return {"dir": "in", "peer": peer, "alias": "", "auth": "token",
            "since": iso(home.clock.now + (5 - ago) * MINUTE), **kw}


def past(at: float, lasted: float | None = 5, peer: str = OTHER, **kw: Any) -> dict[str, Any]:
    return {"dir": "in", "peer": peer, "alias": "", "auth": "token", "start": iso(at),
            "end": None if lasted is None else iso(at + lasted * MINUTE), **kw}


@pytest.fixture()
def home(tmp_path: Path):
    it = Home(tmp_path)
    yield it
    it.service.stop()


@pytest.fixture()
def both(tmp_path: Path):
    it = Home(tmp_path, gaming=True)
    yield it
    it.service.stop()


# ─── connecting ──────────────────────────────────────────────────────

def test_connecting_a_reporter_with_buttons(home: Home) -> None:
    number = home.ask()
    assert home.text.startswith("AnyDesk reporter may tell NetSentry about AnyDesk on laptop. "
                                "It can see nothing here.")
    assert f"Number: {number}" in home.text and "wants to see" not in home.text
    assert home.post() == (401, "unknown-token")                # nothing before the tap
    home.tap("Allow")
    assert "✅ AnyDesk reporter on laptop is connected." in home.text
    assert "Change cards" not in str(home.keys)
    assert home.post() == (200, None)
    for path in ("/v1/cards", "/v1/capabilities"):
        assert home.service.ask("GET", path, ip=LAPTOP, token=TELLER)[0] == 401
    assert home.apps._list.apps == ()
    exported = json.loads((home.dir / "export" / "reporters.json").read_text())
    (row,) = exported["Reporters"]
    assert set(row) == {"Id", "StableID", "TokenHash", "Paused"}
    assert TELLER not in json.dumps(exported)


def test_refusing_a_reporter(home: Home) -> None:
    home.ask()
    home.tap("Refuse")
    assert "🚫 Refused AnyDesk reporter on laptop. Nothing changed." in home.text
    assert home.service.ask("GET", "/v1/report/pair", ip=LAPTOP, token=TELLER)[1]["State"] == "refused"
    assert "➕ Connect AnyDesk on another PC" in home.keys
    assert home.apps.reporters() == []


def _app_code(home: Home) -> str:
    """The code for a program that sees cards."""
    home.send("connected_apps:n")
    home.tap("Recent alerts")
    home.tap("Get the code")
    return _code(home)


def _code(home: Home) -> str:
    return re.search(r"\w{4}-\w{4}(?=\n)", home.text)[0]        # type: ignore[index]


def test_a_viewer_with_a_reporters_code_and_the_reverse_end_up_nowhere(home: Home) -> None:
    home.send("integrations:a")
    home.tap("AnyDesk on another PC")
    home.tap("Get the code")
    code = _code(home)
    assert home.service.pair(code)[1]["Error"] == "wrong-role"
    assert home.look() and code in home.text                    # still good for the right one
    home.tap("Cancel")
    body = {"Code": _app_code(home), "App": "AnyDesk reporter", "TokenHash": sha(TELLER)}
    assert home.service.ask("POST", "/v1/report/pair", ip=LAPTOP, body=body)[1]["Error"] == "wrong-role"
    assert home.apps._everyone() == ()


@pytest.mark.parametrize("button, role", [
    ("AnyDesk on another PC", None), ("AnyDesk on another PC", "viewer"), ("Another app", "reporter")])
def test_a_service_that_passes_on_the_wrong_role_is_not_believed(
        home: Home, button: str, role: str | None) -> None:
    """``None``: the service of 0.48.0, which knows no roles."""
    home.send("integrations:a")
    home.tap(button)
    if role == "reporter":
        home.tap("Recent alerts")
    home.tap("Get the code")
    request = {"Schema": "netsentry.pair-request/1", "Pairing": home.apps._pairing.id,
               "App": "AnyDesk reporter", "TokenHash": sha(TELLER), "StableID": IDS[LAPTOP],
               "Machine": "laptop", "At": NOW, **({"Role": role} if role else {})}
    (home.dir / "inbox" / "request.json").write_text(json.dumps(request))
    assert not home.look()
    assert "Nothing was connected." in home.text and "✅ Allow" not in home.keys
    assert home.apps._everyone() == ()


def test_a_token_cannot_have_both_roles(home: Home) -> None:
    home.connect()
    assert home.service.pair(_app_code(home), TELLER, ip=LAPTOP)[0] == 202  # it only knows its own list
    assert not home.look() and "was not valid" in home.text
    assert home.apps._list.apps == ()


def test_one_reporter_per_machine_replaced_after_the_tap(home: Home) -> None:
    first = home.connect()
    home.report()
    home.report(active=[act(home)])
    home.ask(TELLER2)
    assert "It replaces the one that reports from that PC now." in home.text
    assert home.post() == (200, None)                           # until the tap nothing changes
    home.tap("Allow")
    (only,) = home.apps.reporters()
    assert only.id != first
    assert home.post() == (401, "unknown-token") and home.post(TELLER2) == (200, None)
    assert not (home.dir / "inbox" / f"anydesk-{first}.json").exists()
    home.connect("T" * 43, PC)
    assert [r.machine for r in home.apps.reporters()] == ["laptop", "pc"]


def test_connected_again_keeps_sessions_and_settings_but_takes_a_new_fingerprint(home: Home) -> None:
    home.connect()
    settings = sample("anydesk-report.json")["settings"]
    home.report()
    session = act(home)
    assert len(home.report(active=[session])) == 1
    home.connect(TELLER2)
    again = {**settings, "fingerprint": "cd" * 32}
    assert home.report(token=TELLER2, active=[session], settings=again) == []
    ((_, text, _),) = home.report(token=TELLER2, active=[session],
                                  settings={**again, "fingerprint": "ef" * 32})
    assert "protection settings changed" in text
    home.connect("T" * 43)                                      # an open question stays open
    assert home.report(token="T" * 43, active=[session],
                       settings={**settings, "fingerprint": "12" * 32}) == []
    assert "The protection settings changed" in home.open()


def test_pause_remove_and_copied_token_as_for_apps(home: Home) -> None:
    app_id = home.connect()
    home.report()
    home.tap("Pause")
    assert "its reports are refused" in home.text and home.post() == (403, "paused")
    assert "⏸ AnyDesk on laptop — paused" in home.send("integrations:l")
    assert "you paused its reports" in home.open().lower()
    home.send(f"connected_apps:a:{app_id}")
    home.tap("Resume")
    assert home.post() == (200, None)
    for verb in ("c", "k"):                                     # it has no cards, whatever is sent
        assert "It can see nothing here." in home.send(f"connected_apps:{verb}:{app_id}:health")
    assert home.apps._reporters.apps[0].cards == ()
    assert home.post(ip=PC) == (403, "wrong-machine")
    home.chat.sent.clear()
    home.apps.tick()
    ((_, text, _),) = home.chat.sent
    assert "pc sent the token that belongs to AnyDesk reporter on laptop" in ui.strip_html(text)
    home.send(f"connected_apps:d:{app_id}")
    assert "no longer watched" in home.text
    home.tap("Yes, remove")
    assert home.post() == (401, "unknown-token")
    assert list((home.dir / "inbox").glob("anydesk-*")) == []
    assert "not set up" in home.open()


def test_remove_all_and_the_list_cover_both(home: Home) -> None:
    home.connect()
    home.service.pair(_app_code(home))
    home.look()
    home.tap("Allow")
    text = home.send("connected_apps:l")
    assert "Connected apps — 2" in text and "Tells NetSentry about AnyDesk there. Sees nothing." in text
    assert home.apps.access_line() == ("🔗 Connected apps: 1, may only read · 1 AnyDesk reporter, "
                                       "may only report")
    home.tap("Remove all…")
    home.tap("Yes, remove all")
    assert "🗑 Removed 2 apps." in home.text
    assert home.post() == (401, "unknown-token")
    assert home.service.ask("GET", "/v1/cards", token=TOKEN)[0] == 401


def test_a_restored_list_of_reporters_is_paused_until_confirmed(home: Home) -> None:
    home.connect()
    state, backup = home.tmp / "state" / "connected_apps", home.tmp / "backup"
    shutil.copytree(state, backup)
    home.send("connected_apps:z")
    home.tap("Yes, remove all")
    shutil.copytree(backup, state, dirs_exist_ok=True)
    home.load()
    assert home.post() == (403, "paused")
    home.apps.tick()
    ((kind, text, rows),) = home.chat.sent                      # asked once, in one message
    assert kind == notify.ATTENTION and "restored from a backup" in text and "laptop" in text
    assert home.apps._list.unconfirmed is False                 # the apps' own list was right
    home.tap("Keep this list", buttons(rows))
    assert "List confirmed" in home.text and home.post() == (200, None)
    home.load()
    home.apps.tick()
    assert home.chat.sent == []


def test_updating_from_0_48_changes_nothing_for_the_apps(home: Home) -> None:
    home.service.pair(_app_code(home))
    home.look()
    home.tap("Allow")
    (home.dir / "export" / "reporters.json").unlink()
    (home.tmp / "state" / "connected_apps" / "reporters.json").unlink()
    old = json.loads((home.tmp / "state" / "connected_apps" / "apps.json").read_text())
    del old["apps"][0]["role"]
    (home.tmp / "state" / "connected_apps" / "apps.json").write_text(json.dumps(old))
    assert home.service.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    home.load()
    home.apps.tick()
    assert home.chat.sent == [] and home.service.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    assert (home.dir / "export" / "reporters.json").exists()


def test_a_reporter_without_the_anydesk_plugin(home: Home) -> None:
    home.connect()
    home.load(anydesk=False)
    assert "nobody looks at its reports" in home.send("integrations:l")
    home.tap("AnyDesk on laptop")
    assert "Last report" in home.text and "🪟 AnyDesk" not in home.keys
    assert "AnyDesk on another PC" not in str(home.send("integrations:a")) + str(home.keys)
    assert "Enable the anydesk plugin" in home.send("connected_apps:n:ad")


def test_no_reports_for_90_days_is_asked_about_once(home: Home) -> None:
    home.connect()
    home.clock.now += 91 * DAY
    home.chat.sent.clear()
    home.apps.tick()
    home.apps.tick()
    ((_, text, _),) = home.chat.sent
    assert "no report for 91 days" in text and "cards" not in text


# ─── the screen and the alerts ───────────────────────────────────────

def test_a_single_reported_pc(home: Home) -> None:
    home.connect()
    assert "❔ not known" in home.open() and "No report has come yet" in home.text
    home.report()
    text = home.open()
    assert text.startswith("🪟 AnyDesk on laptop — 🟢 available, nobody connected\n")
    assert "takes no commands, so there is no off button" in text
    assert not [k for k in home.keys if "Off" in k or "off 30" in k or "Switch" in k or "All PCs" in k]
    assert home.keys["🔗 Connection"].startswith("connected_apps:a:")
    home.report(running=False, processes=0, version=None, signer_ok=None)
    assert "— ⚪ off\n" in home.tap("Refresh")
    assert "Version: not known while AnyDesk is closed" in home.tap("Protection")
    home.tap("Back")
    home.report(active=None, unexplained="other")
    assert "❔ not known" in home.tap("Refresh")
    assert "None known." in home.tap("Last sessions")
    for old in ("anydesk:a:30", "anydesk:e", "anydesk:y:30:x", "anydesk:on", "anydesk:n", "anydesk:h"):
        assert home.send(old).startswith("🪟 AnyDesk on laptop")    # buttons of the gaming PC
    assert home.pc.actions == []


def test_unknown_device_on_a_reported_pc_says_what_to_do_there(home: Home) -> None:
    home.connect()
    home.report()
    ((kind, text, rows),) = home.report(active=[act(home, alias="Support")])
    assert kind == notify.URGENT
    assert text.splitlines()[0] == "🚨 AnyDesk on laptop — unknown device connected"
    assert "close AnyDesk on laptop" in text and "cannot switch it off there" in text
    keys = buttons(rows)
    assert not [k for k in keys if "off" in k.lower()]
    assert "— 🟠 in use" in home.tap("Open AnyDesk", keys)
    assert "in use by an unknown device" in home.send("integrations:l")
    ((kind, text, _),) = home.report(recent=[past(home.clock.now - 60, 4)])
    assert (kind, text) == (notify.RECOVERY, "✅ AnyDesk on laptop — the unknown device left after 4 min")


def test_the_first_report_only_announces_what_is_active_now(home: Home) -> None:
    home.connect()
    ((_, text, _),) = home.report(recent=[past(NOW - DAY), past(NOW - 2 * DAY)], active=[act(home)])
    assert "unknown device connected" in text


def test_changed_settings_are_asked_about_for_that_pc(both: Home) -> None:
    both.connect()
    both.anydesk.watch()
    both.report()
    settings = sample("anydesk-report.json")["settings"]
    ((_, text, rows),) = both.report(settings={**settings, "fingerprint": "cd" * 32})
    assert "AnyDesk on laptop — protection settings changed" in text and "close AnyDesk" in text
    assert "Its protection settings changed" in both.send("anydesk:l")
    both.tap("It was me", buttons(rows))
    assert both.part()["settings_new"] is None and both.part()["settings"]["fingerprint"] == "cd" * 32
    state = json.loads(both.state_file.read_text())
    assert state["settings"]["fingerprint"] == "a" * 64         # the gaming PC's own


# ─── two PCs ─────────────────────────────────────────────────────────

def _watch(home: Home, minutes: float = 2, **data: Any) -> list[tuple[str, str, list]]:
    home.clock.now += minutes * MINUTE
    home.pc.data.update(data)
    home.chat.sent.clear()
    home.anydesk.watch()
    return list(home.chat.sent)


def test_two_pcs_with_sessions_at_once(both: Home) -> None:
    both.connect()
    _watch(both)
    both.report()
    text = both.open()
    assert text.splitlines()[0] == "🪟 AnyDesk — 2 PCs"
    assert "🟢 Gaming PC — available, nobody connected" in text
    assert "🟢 laptop — available, nobody connected" in text

    same = iso(both.clock.now + 60)                             # the same visitor, the same second
    ((_, text, rows),) = _watch(both, active=[{**act(both), "since": same}])
    assert text.startswith("🚨 AnyDesk on Gaming PC — unknown device connected")
    assert "⛔ End and keep off 30 min" in buttons(rows)
    ((_, text, rows),) = both.report(active=[{**act(both), "since": same}])
    assert text.startswith("🚨 AnyDesk on laptop — unknown device connected")

    both.tap("This is mine", buttons(rows))                     # named once, known on both
    both.tap("Phone")
    text = both.send("anydesk:l")
    assert "🟠 Gaming PC — in use by Phone since" in text and "🟠 laptop — in use by Phone since" in text
    ((kind, text, _),) = _watch(both, active=[], recent=[{**past(0), "start": same,
                                                          "end": iso(both.clock.now)}])
    assert kind == notify.INFO and text.startswith("ℹ️ AnyDesk on Gaming PC — Phone left after")
    assert both.part()["sessions"][0]["open"] is True           # the laptop's goes on
    both.tap("laptop")
    assert "From Phone since" in both.text and "⬅ All PCs" in both.keys
    both.tap("My devices' messages: on")
    assert "🔕 My devices' messages: off" in both.keys          # one switch for all
    assert both.report() == []
    both.tap("All PCs")
    both.tap("Gaming PC")
    assert "🔕 My devices' messages: off" in both.keys and "⬅ All PCs" in both.keys
    assert "⏸ Off for 2 h" in both.keys


def test_strangers_of_all_pcs_can_be_named(both: Home) -> None:
    both.connect()
    _watch(both, recent=[past(NOW - DAY, peer=PHONE)])
    both.report(recent=[past(NOW - DAY, peer=OTHER)])
    text = both.send("anydesk:d")
    assert PHONE in text and OTHER in text
    both.tap(f"{OTHER} is mine")
    assert "Saved as Laptop." in both.tap("Laptop")
    assert both.text.count("Laptop — id") == 1
    both.tap("Back")
    assert both.text.startswith("🪟 AnyDesk — 2 PCs")


def test_the_gaming_pc_is_not_named_while_it_is_the_only_one(both: Home) -> None:
    _watch(both)
    ((_, text, _),) = _watch(both, active=[act(both)])
    assert text.startswith("🚨 AnyDesk — unknown device connected\nOn Gaming PC since")
    assert both.open().startswith("🪟 AnyDesk on Gaming PC —") and "⬅ All PCs" not in both.keys


OLD = {"devices": {PHONE: {"name": "Phone", "ref": "0a0a0a0a", "seen": NOW - 600}},
       "sessions": [
           {"ref": "0b0b0b0b", "dir": "in", "peer": OTHER, "alias": "", "start": NOW - 600, "end": None,
            "auth": "token", "open": True, "told": True, "told_end": False},
           {"ref": "0c0c0c0c", "dir": "in", "peer": PHONE, "alias": "", "start": NOW - DAY,
            "end": NOW - DAY + 60, "auth": "", "open": False, "told": True, "told_end": True}],
       "settings": {"acl": None, "acl_count": 0, "interactive": "default", "direct": "default",
                    "passwords": ["_unattended_access"], "fingerprint": "a" * 64, "signer_ok": True},
       "settings_new": None, "bad_looks": 0, "maybe": 0, "maybe_told": False, "off_until": None,
       "baseline": True, "muted": True}


def test_the_state_of_0_48_is_carried_over(tmp_path: Path) -> None:
    home = Home(tmp_path, gaming=True, before=OLD)
    try:
        home.connect()
        active = [{**act(home), "since": iso(NOW - 600)}]
        assert _watch(home, active=active,
                      recent=[past(NOW - DAY, 1, PHONE)]) == []         # nothing is new
        # The laptop knows the named phone, and that messages about it are off.
        assert home.report(active=[act(home, PHONE)]) == []
        state = json.loads(home.state_file.read_text())
        assert {k: state[k] for k in OLD if k not in ("devices", "sessions")} == {
            k: OLD[k] for k in OLD if k not in ("devices", "sessions")}
        assert state["devices"][PHONE]["name"] == "Phone" and len(state["sessions"]) == 2
        assert [s["ref"] for s in state["sessions"]] == ["0c0c0c0c", "0b0b0b0b"]
    finally:
        home.service.stop()


# ─── no news, silent, late ───────────────────────────────────────────

def test_old_news_is_no_news_never_nobody(home: Home) -> None:
    home.connect()
    home.report()
    home.online.clear()                                         # the lid was closed
    since = f"{datetime.fromtimestamp(home.clock.now):%H:%M}"
    home.wait(12)
    assert "nobody connected" in home.open()
    home.wait(1)
    for text in (home.open(), home.send("integrations:l"), repr(home.anydesk.health())):
        assert f"no news since {since}" in text
        assert "nobody" not in text.lower() and "⚪" not in text
    assert "asleep, off or without internet" in home.open()
    assert all(c.ok for c in home.anydesk.health())
    home.report(active=[act(home)])
    home.online.clear()
    home.wait(13)
    text = home.open()
    assert "no news since" in text and "At the last report: unknown device" in text
    assert home.part()["sessions"][-1]["open"] is True          # not "ended" either


def test_asleep_or_away_for_hours_gives_no_message_nor_does_waking_up(home: Home) -> None:
    home.connect()
    home.report()
    home.online.clear()
    assert home.wait(300) == []
    home.online.add(IDS[LAPTOP])
    assert home.wait(5) == []                                   # awake; the reporter needs a moment
    assert home.report(0) == []


def test_silent_but_online_is_said_once_and_so_is_its_end(home: Home) -> None:
    home.connect()
    home.report()
    assert home.wait(14) == []
    ((kind, text, _),) = home.wait(3)
    assert kind == notify.ATTENTION
    assert text.splitlines()[0] == "⚠️ AnyDesk on laptop — online, but silent"
    assert "AnyDesk there is not watched now" in text
    (check,) = home.anydesk.health()
    assert not check.ok and check.notified and "laptop" in check.name
    assert "⚠️ AnyDesk on laptop — no news since" in home.send("integrations:l")
    assert home.wait(120) == []
    home.load()
    assert home.wait(30) == []                                  # also not after a restart
    ((kind, text, _),) = home.report()
    assert (kind, text) == (notify.RECOVERY, "✅ AnyDesk on laptop — reports again")
    assert home.anydesk.health()[0].ok and home.report() == []


def test_the_watchdog_announces_the_end_when_there_is_one(home: Home) -> None:
    home.connect()
    home.report()
    home.plugins.append(Mock(ctx=Mock()))
    home.plugins[-1].ctx.name = "self_check"
    assert len(home.wait(17)) == 1
    assert home.report() == [] and home.anydesk.health()[0].ok


def test_a_new_reporter_that_never_reports(home: Home) -> None:
    home.connect()
    ((_, text, _),) = home.wait(30)
    assert "no report has come yet" in text


@pytest.mark.parametrize("trouble", ["service", "tailscale", "paused"])
def test_no_blame_when_reports_cannot_arrive(home: Home, trouble: str) -> None:
    app_id = home.connect()
    home.report()
    home.tailscaled.down = trouble == "tailscale"
    if trouble == "paused":
        home.send(f"connected_apps:p:{app_id}:1")
    assert home.wait(60, heartbeat=trouble != "service") == []
    if trouble == "service":
        assert "read service is not running" in home.open()
    home.tailscaled.down = False
    if trouble == "paused":
        home.send(f"connected_apps:p:{app_id}:0")
    assert home.wait(10) == []                                  # it may need 5 minutes to notice


def test_sessions_from_a_time_without_news_happened_earlier(home: Home) -> None:
    home.connect()
    home.report()
    home.online.clear()
    at = home.clock.now + 3600
    home.wait(180)
    ((kind, text, _),) = home.report(recent=[past(at)])
    assert kind == notify.URGENT
    assert text.splitlines()[0] == "🚨 AnyDesk on laptop — unknown device was connected, happened earlier"
    assert "(5 min)" in text
    assert home.report(recent=[past(at)]) == []
    # One that ended a moment ago did not.
    ((_, text, _),) = home.report(recent=[past(home.clock.now + 60, 3), past(at)])
    assert "happened earlier" not in text
    ((_, text, _),) = home.report(400, recent=[past(home.clock.now + 600 * n, 5) for n in range(1, 7)])
    assert "6 sessions by unknown devices, happened earlier" in text


def test_a_session_that_ended_without_news(home: Home) -> None:
    home.connect()
    home.report()
    session = act(home)
    home.report(active=[session])
    start = datetime.fromisoformat(session["since"]).timestamp()
    ((_, text, _),) = home.report(240, recent=[past(start, 30)])
    assert text == "✅ AnyDesk on laptop — the unknown device left after 30 min, happened earlier"


# ─── a clock that is wrong, and other lies ───────────────────────────

@pytest.mark.parametrize("off", [-7200, -600, 600, 7200, 400 * DAY])
def test_a_wrong_clock_is_corrected_and_said(home: Home, off: float) -> None:
    home.connect()
    wrong = {"time": iso(home.clock.now + 300 + off)}
    home.report(**wrong)
    begin = home.clock.now + 60
    ((_, text, _),) = home.report(time=iso(home.clock.now + 300 + off),
                                  active=[{**act(home), "since": iso(begin + off)}])
    assert f"since {datetime.fromtimestamp(begin):%H:%M}." in text
    (rec,) = home.part()["sessions"]
    assert abs(rec["start"] - begin) < 2
    text = home.open()
    assert "Its clock is wrong by" in text and "(4 min)" in text
    # The next report comes a little faster or slower: still the same session.
    ((_, text, _),) = home.report(time=iso(home.clock.now + 297 + off),
                                  recent=[past(begin + off, 8)])
    assert "left after 8 min" in text and "earlier" not in text
    assert len(home.part()["sessions"]) == 1


def test_times_in_the_future_never_stay_there(home: Home) -> None:
    home.connect()
    home.report()
    far = "9999-12-31T23:59:59Z"
    sent = home.report(active=[{**act(home), "since": far}],
                       recent=[{**past(0), "start": far, "end": far}])
    assert len(sent) >= 1
    for s in home.part()["sessions"]:
        assert s["start"] <= home.clock.now
    assert "9999" not in home.open()
    assert home.report(active=[{**act(home), "since": far}]) == []
    home.clock.now += 91 * DAY                                  # and they are forgotten in time
    home.anydesk.look_at_reports()
    assert OTHER not in home.state_file.read_text()


def test_ancient_times(home: Home) -> None:
    home.connect()
    home.report()
    old = "0001-01-01T00:00:00Z"
    home.report(active=[{**act(home), "since": old}], recent=[{**past(0), "start": old, "end": old}])
    assert len(home.part()["sessions"]) == 1 and "in use" in home.open()


def test_the_pcs_clock_goes_back(home: Home) -> None:
    home.connect()
    home.report()
    session = act(home)
    home.report(active=[session])
    home.clock.now += 300
    assert home.post(time=iso(home.clock.now - 3600), active=[session]) == (200, None)
    home.chat.sent.clear()
    home.anydesk.look_at_reports()
    assert home.chat.sent == [] and len(home.part()["sessions"]) == 1
    assert "🟠 in use" in home.open()


def _inbox(home: Home, received: float, **data: Any) -> None:
    """What a service that lies could leave."""
    report = {**sample("anydesk-report.json"), "time": iso(home.clock.now), "active": [], "recent": [], **data}
    (home.dir / "inbox" / f"anydesk-{home.apps.reporters()[0].id}.json").write_text(json.dumps(
        {"Schema": "netsentry.anydesk-report/1", "Received": received, "Report": report}))


def test_an_older_or_future_report_in_the_inbox_is_not_news(home: Home) -> None:
    home.connect()
    home.report(active=[act(home)])
    home.wait(3)
    for received in (home.clock.now - 900, home.clock.now + 3600, 1e300):
        _inbox(home, received)
        home.anydesk.look_at_reports()
        assert "🟠 in use" in home.open()
    home.wait(13)
    assert "no news since" in home.open()


@pytest.mark.parametrize("data", [
    {"schema": "x"}, {"time": None}, {"settings": {"acl_count": 10 ** 400}}, {"processes": 10 ** 400}])
def test_a_report_that_cannot_be_read_is_not_news(home: Home, caplog, data: dict) -> None:
    home.connect()
    home.report()
    home.wait(1)
    _inbox(home, home.clock.now, active=[act(home)], **data)
    for _ in range(3):
        home.anydesk.look_at_reports()
    assert "nobody connected" in home.open() and caplog.text.count("reading an AnyDesk report") == 1


def test_hostile_content_from_the_inbox_is_capped(home: Home) -> None:
    home.connect()
    home.report()
    home.wait(1)
    many = [{**past(home.clock.now - 60 * n, 0), "alias": "<b>" + "x" * 300 + "\u202e"}
            for n in range(1, 100)]
    _inbox(home, home.clock.now, recent=many, settings={
        "acl": True, "acl_count": 10 ** 200, "password_profiles": ["a"] * 500})
    home.anydesk.look_at_reports()
    assert len(home.part()["sessions"]) == 20
    assert all(len(s["alias"]) <= 40 for s in home.part()["sessions"])
    assert all(len(t) < 2000 for t in (home.open(), home.tap("Protection")))
    for content in (b"", b"[]", b"{", b"[" * 5000, b" " * 70000, b'{"Schema": NaN}'):
        next((home.dir / "inbox").glob("anydesk-*")).write_bytes(content)
        home.anydesk.look_at_reports()
        home.open()


def test_a_restart_takes_the_last_report_again_without_news(home: Home) -> None:
    home.connect()
    home.report()
    home.report(active=None, unexplained="backend")
    home.load()
    home.anydesk.look_at_reports()
    assert home.chat.sent == []                                 # one look, not two
    ((_, text, _),) = home.report(active=None, unexplained="backend")
    assert "AnyDesk on laptop — someone may be connected" in text and "close AnyDesk" in text


def test_a_message_that_failed_is_sent_a_minute_later(home: Home) -> None:
    home.connect()
    home.report()
    home.chat.up = False
    assert home.report(active=[act(home)]) == []
    home.chat.up = True
    assert [k for k, _, _ in home.wait(1)] == [notify.URGENT]
    assert home.wait(3) == []


def test_three_reports_without_a_log_are_a_problem(home: Home) -> None:
    home.connect()
    for bad in (1, 1, 2):
        home.report(active=None, trace="unfamiliar")
        assert len(home.anydesk.health()) == bad
    assert "AnyDesk log on laptop" in home.anydesk.health()[1].name


# ─── where ids may not be, and for how long ──────────────────────────

def test_no_id_token_or_name_outside_the_owners_chat(both: Home, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    both.connect()
    everything = list(both.report())
    everything += both.report(active=[act(both, alias="Visitor")])
    everything += both.report(recent=[past(both.clock.now - 60 * n, 1, alias="Visitor")
                                      for n in range(20, 26)])
    both.service.ask("POST", "/v1/report/anydesk", ip=LAPTOP, token=TELLER, body={"peer": OTHER})
    for verb in ("l", "r", "d", "h"):
        both.send(f"anydesk:{verb}")
    both.send("anydesk:l")
    both.tap("laptop")
    both.tap("Last sessions")
    assert OTHER in both.text
    _inbox(both, both.clock.now, schema=OTHER)
    both.anydesk.look_at_reports()
    (both.dir / "inbox" / f"anydesk-{both.apps.reporters()[0].id}.json").write_text(f'{{"{OTHER}')
    both.anydesk.look_at_reports()
    both.apps.tick()
    both.wait(30)
    calls = [b["callback_data"] for rows in [r for _, r in both.chat.screens]
             + [r for _, _, r in everything] for row in rows for b in row]
    entries = [repr(e) for p in both.plugins if hasattr(p, "integrations") for e in p.integrations()]
    private = {"log": caplog.text, "journal": json.dumps(both.chat.journal.recent(200)),
               "callbacks": json.dumps(calls), "health": repr(both.anydesk.health()),
               "integrations": "".join(entries), "access": both.apps.access_line(),
               "cards": (both.dir / "export" / "cards.json").read_text(),
               "reporters": (both.dir / "export" / "reporters.json").read_text()}
    for where, text in private.items():
        assert text, where
        for secret in (OTHER, "Visitor", TELLER):
            assert secret not in text, where
    assert sha(TELLER) not in caplog.text


def test_ids_of_a_removed_pc_are_gone_after_90_days(home: Home) -> None:
    app_id = home.connect()
    home.report()
    home.report(active=[act(home)])
    home.send(f"connected_apps:D:{app_id}")
    home.clock.now += 89 * DAY
    home.anydesk.look_at_reports()
    assert OTHER in home.state_file.read_text()
    home.clock.now += 2 * DAY
    home.anydesk.look_at_reports()
    state = json.loads(home.state_file.read_text())
    assert state["reported"] == {}


def test_a_lost_plugin_list_forgets_nothing_early(home: Home) -> None:
    home.connect()
    home.report()
    ref = home.part()["ref"]
    home.load(apps=False)
    home.anydesk.look_at_reports()
    assert home.part()["ref"] == ref and "not set up" in home.open()


def test_times_are_utc_on_the_way() -> None:
    assert iso(NOW) == datetime.fromtimestamp(NOW, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert app_link.parse_report({"Schema": "netsentry.anydesk-report/1", "Received": NOW,
                                  "Report": {}}, NOW) == (NOW, {})
