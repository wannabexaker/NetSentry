"""`/apps` (connected_apps): connecting, changing and removing apps, with the real
read service on the other side of the shared folder."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import stat
from itertools import count
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from netsentry import __version__
from netsentry.core import app_link, ui
from netsentry.core.notify import AlertJournal
from netsentry.core.plugin import Card, PluginContext
from netsentry.plugins import connected_apps
from netsentry.plugins.access import AccessPlugin
from netsentry.plugins.connected_apps import CHECK_EXPORT, CHECK_SERVICE, ConnectedAppsPlugin
from netsentry.plugins.integrations import IntegrationsPlugin
from read_service_kit import (
    FRIEND,
    IDS,
    LAPTOP,
    PC,
    TOKEN,
    Clock,
    FakeTailscaled,
    Running,
    sha,
)

CHAT, MESSAGE = 42, 7
NOW = 1_796_000_000.0
BOT_SECRET = "123456789:AAH-fake-telegram-bot-token-0123456789"
DAY = 86400


class FakeNotifier:
    def __init__(self) -> None:
        self.token = BOT_SECRET
        self.chat_id, self.allowed_chats = "1234567", {1234567}
        self.journal = AlertJournal(clock=lambda: NOW)
        self.screen: tuple[str, list] = ("", [])
        self.sent = self.edits = 0
        self.toasts: list[str] = []
        self.alerts: list[tuple[str, str, list]] = []
        self.fails = False

    def send_to(self, chat_id, text, *, buttons=None, html=False, **_k) -> bool:
        assert html and chat_id == CHAT
        self.sent += 1
        self.screen = (text, buttons or [])
        return True

    def edit_message(self, chat_id, message_id, text, buttons=None, *, html=False) -> None:
        assert html and (chat_id, message_id) == (CHAT, MESSAGE)
        self.edits += 1
        self.screen = (text, buttons or [])

    def answer_callback(self, _cb, text="") -> None:
        self.toasts.append(text)

    def notify(self, kind, text, *, buttons=None, html=False) -> bool:
        assert html
        if self.fails:
            return False
        self.alerts.append((kind, text, buttons or []))
        return True


def _other(name: str, card: Any) -> SimpleNamespace:
    return SimpleNamespace(ctx=SimpleNamespace(name=name, config={}),
                           card=card if callable(card) else lambda: card)


CARDS = [
    _other("self_check", Card("health", "Health and last backup", "ok", "All 12 checks OK",
                              (("NetSentry self-backup", "last backup Sun 6 Dec"),), NOW - 20)),
    _other("threat_detector", Card("findings", "Open findings", "attention", "1 finding to review",
                                   (("Suspicious", f"see https://x.example/?t={BOT_SECRET}"),), NOW)),
    _other("energy", Card("energy", "Energy", "ok", "84 W now", (("Now", "84 W"),), NOW)),
    _other("menu", None),
]


class Home:
    """NetSentry's side, the read service's side and the folder between them."""

    def __init__(self, tmp_path: Path) -> None:
        self.dir, self.state = tmp_path / "shared", tmp_path / "state"
        for folder in (self.dir / "export", self.dir / "inbox", self.state):
            folder.mkdir(parents=True)
        self.clock, self.tailscaled = Clock(NOW), FakeTailscaled()
        self.plugin = self.load()
        self.plugin.tick()
        self.service = Running(self.dir, self.clock, self.tailscaled)
        self.service.api.flush()

    def load(self, config: dict | None = None) -> ConnectedAppsPlugin:
        ctx = PluginContext(
            name="connected_apps", config=config if config is not None else {"dir": str(self.dir)},
            router=SimpleNamespace(), notifier=FakeNotifier(),  # type: ignore[arg-type]
            vault=SimpleNamespace(all=dict), logger=logging.getLogger("test.connected_apps"),  # type: ignore[arg-type]
            state_dir=str(self.state))
        plugin = ConnectedAppsPlugin(ctx)
        plugin.on_load()
        plugin._now, plugin._tailscale = self.clock, self.tailscaled.status
        plugin._spawn = lambda *_a: None        # the tests look for themselves
        ctx._all_plugins = [plugin, *CARDS]  # type: ignore[attr-defined]
        self.plugin = plugin
        return plugin

    @property
    def said(self) -> FakeNotifier:
        return self.plugin.notifier  # type: ignore[return-value]

    @property
    def text(self) -> str:
        return ui.strip_html(self.said.screen[0])

    def labels(self) -> list[str]:
        return [b["text"] for row in self.said.screen[1] for b in row]

    def tap(self, label: str, rows: list | None = None) -> None:
        found = [b for row in (rows or self.said.screen[1]) for b in row if label in b["text"]]
        assert len(found) == 1, (label, self.labels())
        self.send(found[0]["callback_data"])

    def send(self, data: str) -> None:
        assert len(data.encode()) <= 64
        target = next(p for p in self.plugin.ctx._all_plugins  # type: ignore[attr-defined]
                      if p.ctx.name == data.split(":")[0])
        target.on_callback(data, CHAT, MESSAGE, "cb")

    def with_integrations(self) -> None:
        ctx = PluginContext(
            name="integrations", config={}, router=SimpleNamespace(), notifier=self.said,  # type: ignore[arg-type]
            vault=SimpleNamespace(), logger=logging.getLogger("test.integrations"),  # type: ignore[arg-type]
            state_dir=str(self.state))
        plugins = self.plugin.ctx._all_plugins  # type: ignore[attr-defined]
        plugins.append(IntegrationsPlugin(ctx))
        ctx._all_plugins = plugins  # type: ignore[attr-defined]

    def open_code(self, *extra: str) -> str:
        self.plugin.on_command("/apps", "", CHAT)
        self.tap("Connect an app")
        for label in extra:
            self.tap(label)
        self.tap("Get the code")
        found = re.search(r"<code>([A-Z0-9]{4}-[A-Z0-9]{4})</code>", self.said.screen[0])
        assert found, self.text
        return found[1]

    def look(self) -> bool:
        pairing = self.plugin._pairing
        return pairing is not None and self.plugin.look(pairing.id)

    def connect(self, *extra: str, token: str = TOKEN, ip: str = PC,
                app: str = "Mission Control") -> str:
        code = self.open_code(*extra)
        assert self.service.pair(code, token, ip=ip, app=app)[0] == 202
        assert self.look()
        self.tap("Allow")
        return self.plugin._list.apps[-1].id

    def get(self, token: str = TOKEN, ip: str = PC) -> tuple[int, Any]:
        status, data, _ = self.service.ask("GET", "/v1/cards", token=token, ip=ip)
        return status, [c["Id"] for c in data["Cards"]] if status == 200 else data["Error"]

    def export(self, name: str) -> dict[str, Any]:
        return json.loads((self.dir / "export" / name).read_text(encoding="utf-8"))

    def inbox(self, name: str, content: Any) -> None:
        raw = content if isinstance(content, bytes) else json.dumps(content).encode()
        (self.dir / "inbox" / name).write_bytes(raw)


@pytest.fixture()
def home(tmp_path: Path):
    it = Home(tmp_path)
    yield it
    it.service.stop()


# ─── connecting ──────────────────────────────────────────────────────

def test_connecting_an_app_with_buttons_in_one_message(home: Home) -> None:
    home.plugin.on_command("/apps", "", CHAT)
    assert home.text.startswith("🔗 Connected apps — none yet")
    home.tap("Connect an app")
    assert home.labels()[:4] == ["☐ Recent alerts", "☑ Health and last backup",
                                 "☑ Open findings", "☐ Energy"]
    home.tap("Open findings")
    home.tap("Energy")
    home.tap("Get the code")
    assert "choose the machine host (port 8790)" in home.text
    assert "It will see: Health and last backup, Energy." in home.text
    code = re.search(r"\w{4}-\w{4}(?=\n)", home.text)[0]  # type: ignore[index]
    on_disk = (home.dir / "export" / "pairing.json").read_text(encoding="utf-8")
    assert code not in on_disk and code.replace("-", "") not in on_disk

    status, pending = home.service.pair(code.lower())
    assert status == 202 and home.get() == (401, "unknown-token")
    assert home.look()
    assert home.text.startswith("Mission Control on pc wants to see: Health and last backup, "
                                "Energy.")
    assert f"Number: {pending['Number']}" in home.text and code not in home.text
    assert home.labels() == ["✅ Allow", "🚫 Refuse"]
    home.tap("Allow")
    assert "✅ Mission Control on pc is connected." in home.text
    assert home.get() == (200, ["health", "energy"])
    assert home.service.ask("GET", "/v1/pair", token=TOKEN)[1]["State"] == "allowed"
    assert home.export("pairing.json") == {"Schema": "netsentry.pairing/1", "Open": None, "Done": []}
    assert home.said.sent == 1                  # everything else was edited in place
    home.plugin.on_command("/apps", "", CHAT)
    assert "🟢 Mission Control on pc\n   Sees: Health and last backup, Energy\n" in home.text


def test_refusing_cancelling_and_old_buttons(home: Home) -> None:
    code = home.open_code()
    home.service.pair(code)
    home.look()
    question = home.said.screen[1]
    home.tap("Refuse")
    assert "🚫 Refused Mission Control on pc. It sees nothing." in home.text
    assert home.service.ask("GET", "/v1/pair", token=TOKEN)[1]["State"] == "refused"
    home.tap("Allow", question)                 # the old message, tapped again
    assert "no longer open" in home.text and home.plugin._list.apps == ()
    code = home.open_code()
    home.tap("Cancel")
    assert home.text == ui.NOTHING_CHANGED
    assert home.service.pair(code)[1]["Error"] == "no-pairing"
    home.send("connected_apps:g:deadbeef")      # a tick screen from before a restart
    assert home.said.toasts[-1] == "Expired, start again" and home.plugin._pairing is None


def test_allow_cannot_be_tapped_before_an_app_asked(home: Home) -> None:
    home.open_code()
    home.send(f"connected_apps:y:{home.plugin._pairing.id}")  # type: ignore[union-attr]
    assert home.plugin._list.apps == ()


def test_at_least_one_card_and_one_pairing_at_a_time(home: Home) -> None:
    home.plugin.on_command("/apps", "", CHAT)
    home.tap("Connect an app")
    home.tap("Health")
    home.tap("Open findings")
    home.tap("Get the code")
    assert home.said.toasts[-1] == "Tick at least one card" and home.plugin._pairing is None
    home.tap("Energy")
    home.tap("Get the code")
    first = home.plugin._pairing
    home.plugin.on_command("/apps", "", CHAT)
    home.tap("Connect an app")
    assert "A connection is open already" in home.text and home.plugin._pairing is first


def test_the_code_ends_after_ten_minutes(home: Home) -> None:
    code = home.open_code()
    home.clock.now += 599
    assert home.look()
    home.clock.now += 1
    assert home.service.pair(code)[1]["Error"] == "no-pairing"
    home.clock.now += 5
    assert not home.look()
    assert "The code has ended. Nothing was connected." in home.text
    assert home.export("pairing.json")["Open"] is None


def test_the_owner_has_time_to_answer_a_late_request(home: Home) -> None:
    code = home.open_code()
    home.clock.now += 598
    assert home.service.pair(code)[0] == 202
    home.clock.now += 3
    assert home.service.ask("GET", "/v1/pair", token=TOKEN)[1]["State"] == "pending"
    assert home.look()
    question = home.said.screen[1]
    home.clock.now += 299
    assert home.look()
    home.clock.now += 1
    assert not home.look()
    assert "No answer in time for Mission Control on pc." in home.text
    assert home.service.ask("GET", "/v1/pair", token=TOKEN)[1]["State"] == "expired"
    home.tap("Allow", question)
    assert home.plugin._list.apps == ()


def test_wrong_codes_are_shown_and_five_end_it(home: Home) -> None:
    code = home.open_code()
    home.service.pair("AAAA-AAAA")
    home.service.pair("AAAA-AAAA", ip=LAPTOP)
    assert home.look()
    assert "Wrong codes so far: 2 of 5." in home.text and code in home.text
    edits = home.said.edits
    assert home.look() and home.said.edits == edits         # nothing new, nothing sent
    for _ in range(3):
        home.service.pair("AAAA-AAAA")
    assert not home.look()
    assert "5 wrong codes, so this code no longer works." in home.text
    assert home.service.pair(code)[1]["Error"] == "no-pairing"


def test_no_code_without_tailscale(home: Home) -> None:
    home.tailscaled.down = True
    home.plugin.on_command("/apps", "", CHAT)
    home.tap("Connect an app")
    home.tap("Get the code")
    assert "Tailscale does not answer" in home.text and home.plugin._pairing is None


def test_the_machine_name_is_tailscales_word_not_the_services(home: Home) -> None:
    code = home.open_code()
    home.service.pair(code)
    path = home.dir / "inbox" / "request.json"
    path.write_text(path.read_text().replace('"Machine":"pc"', '"Machine":"laptop"'))
    home.tailscaled.down = True
    edits = home.said.edits
    assert home.look() and "does not say which machine" in home.text
    assert home.look() and home.said.edits == edits + 1     # said once, still trying
    assert "✅ Allow" not in home.labels()
    home.tailscaled.down = False
    assert home.look() and home.text.startswith("Mission Control on pc wants")


# ─── an inbox that lies ──────────────────────────────────────────────

def _request(home: Home, **changes: Any) -> dict[str, Any]:
    return {"Schema": "netsentry.pair-request/1", "Pairing": home.plugin._pairing.id,  # type: ignore[union-attr]
            "App": "Mission Control", "TokenHash": sha(TOKEN), "StableID": IDS[PC],
            "Machine": "pc", "At": NOW, **changes}


@pytest.mark.parametrize("changes", [
    {"Schema": "x"}, {"App": ""}, {"App": 5}, {"App": "x" * 41}, {"App": "a\nb"}, {"App": "a\u202eb"},
    {"App": None}, {"TokenHash": "ab"}, {"TokenHash": sha(TOKEN).upper()}, {"TokenHash": ["x"]},
    {"StableID": "../x"}, {"StableID": ""}, {"StableID": "nNobodyCNTRL"}, {"StableID": IDS[FRIEND]},
], ids=count())
def test_a_request_with_a_wrong_field_ends_the_pairing(home: Home, changes: dict) -> None:
    home.open_code()
    home.inbox("request.json", _request(home, **changes))
    assert not home.look()
    assert "Nothing was connected." in home.text and "✅ Allow" not in home.labels()
    assert home.plugin._pairing is None and home.plugin._list.apps == ()


@pytest.mark.parametrize("content", [
    b"", b"{", b"[]", b"[" * 5000, b"\xff", b'{"Pairing": NaN}', b" " * 70000, b"{}"], ids=count())
def test_files_that_are_not_readable_are_ignored(home: Home, content: bytes) -> None:
    home.open_code()
    home.inbox("request.json", content)
    home.inbox("usage.json", content)
    assert home.look()                          # still waiting, still the code
    home.plugin.tick()
    assert [c.ok for c in home.plugin.health() if c.name == CHECK_SERVICE] == [False]
    home.plugin.on_command("/apps", "", CHAT)
    assert "The read service is not running" in home.text


def test_the_number_belongs_to_what_netsentry_was_handed(home: Home) -> None:
    """A service that swaps the token cannot make NetSentry show the app's number."""
    code = home.open_code()
    _, pending = home.service.pair(code)
    home.inbox("request.json", _request(home, TokenHash=sha("Z" * 43), Number=pending["Number"]))
    assert home.look()
    assert pending["Number"] not in home.text
    assert app_link.pairing_number(home.plugin._pairing.id, sha("Z" * 43), IDS[PC]) in home.text  # type: ignore[union-attr]


def test_a_request_changed_after_the_question_changes_nothing(home: Home) -> None:
    code = home.open_code()
    home.service.pair(code)
    home.look()
    home.inbox("request.json", _request(home, TokenHash=sha("Z" * 43), StableID=IDS[LAPTOP]))
    home.look()
    home.tap("Allow")
    app = home.plugin._list.apps[0]
    assert (app.token_hash, app.stable_id, app.machine) == (sha(TOKEN), IDS[PC], "pc")


def test_names_cannot_format_the_message(home: Home) -> None:
    code = home.open_code()
    home.service.pair(code, app="<b>Bank</b> & https://x.example/a")
    home.look()
    assert "&lt;b&gt;Bank&lt;/b&gt; &amp; [link]" in home.said.screen[0]


def _usage(home: Home, app_id: str, **changes: Any) -> dict[str, Any]:
    app = {"LastUsed": NOW, "Hours": {}, "Refused": {}, "WrongMachine": None, **changes}
    return {"Schema": "netsentry.usage/1", "Heartbeat": home.clock.now, "Apps": {app_id: app},
            "Refused": {}, "Pairing": {"Id": "", "Wrong": 0}}


@pytest.mark.parametrize("changes", [
    {"LastUsed": "now"}, {"LastUsed": True}, {"LastUsed": -1}, {"Hours": []}, {"Hours": {"x": 1}},
    {"Hours": {str(int(NOW)): 1.5}}, {"Hours": {str(int(NOW)): -1}}, {"Refused": {"<b>": 1}},
    {"Refused": {"paused": 10 ** 13}}, {"WrongMachine": 5},
    {"WrongMachine": {"At": NOW, "StableID": "<b>"}}], ids=count())
def test_usage_with_a_wrong_field_is_not_used(home: Home, changes: dict) -> None:
    app_id = home.connect()
    data = _usage(home, app_id, **changes)
    with pytest.raises(ValueError):
        app_link.parse_usage(data, NOW)
    home.inbox("usage.json", data)
    home.plugin.tick()
    assert home.said.alerts == []


def test_usage_from_the_future_counts_as_never(home: Home) -> None:
    raw = json.dumps(_usage(home, "0a1b2c3d", LastUsed=1)).replace('"LastUsed": 1', '"LastUsed": 1e11')
    assert app_link.parse_usage(json.loads(raw), NOW).apps["0a1b2c3d"].last_used is None
    with pytest.raises(ValueError):             # 1e999 is infinity to Python's parser
        app_link.parse_usage(json.loads(raw.replace("1e11", "1e999")), NOW)


@pytest.mark.skipif(os.name != "posix", reason="POSIX rights and links")
def test_links_and_pipes_in_the_inbox_and_rights_of_the_export(home: Home, tmp_path: Path) -> None:
    home.open_code()
    real = tmp_path / "elsewhere.json"
    real.write_text(json.dumps(_request(home)))
    path = home.dir / "inbox" / "request.json"
    path.symlink_to(real)
    assert home.look() and home.plugin._pairing.request is None  # type: ignore[union-attr]
    path.unlink()
    os.mkfifo(path)
    assert home.look() and home.plugin._pairing.request is None  # type: ignore[union-attr]
    group = (home.dir / "export").stat().st_gid
    for name in ("cards.json", "apps.json", "pairing.json"):
        info = (home.dir / "export" / name).stat()
        assert stat.S_IMODE(info.st_mode) == 0o640 and info.st_gid == group
    assert stat.S_IMODE((home.state / "apps.json").stat().st_mode) == 0o600


# ─── changing and removing ───────────────────────────────────────────

def test_change_cards_pause_resume_remove_count_on_the_next_request(home: Home) -> None:
    home.connect()
    assert home.get() == (200, ["health", "findings"])
    home.tap("Change cards")
    home.tap("Open findings")
    home.tap("Energy")
    assert home.get() == (200, ["health", "energy"])
    home.tap("Back")
    home.tap("Pause")
    assert home.get() == (403, "paused") and "Paused: it gets no answers." in home.text
    home.tap("Resume")
    assert home.get()[0] == 200
    home.tap("Remove…")
    assert home.get()[0] == 200 and "Remove Mission Control on pc?" in home.text
    home.tap("Yes, remove")
    assert "🗑 Removed Mission Control on pc." in home.text
    assert home.get() == (401, "unknown-token")
    assert json.loads((home.state / "apps.json").read_text())["apps"] == []


def test_remove_all_asks_once_and_only_for_the_list_it_showed(home: Home) -> None:
    home.connect()
    home.plugin.on_command("/apps", "", CHAT)
    home.tap("Remove all…")
    old = home.said.screen[1]
    home.connect(token="Z" * 43, ip=LAPTOP, app="Other")
    home.tap("Yes, remove all", old)
    assert "The list changed, so nothing was done." in home.text
    assert len(home.plugin._list.apps) == 2
    home.tap("Remove all…")
    home.tap("Yes, remove all")
    assert "🗑 Removed 2 apps." in home.text
    assert home.get() == (401, "unknown-token")


def test_a_failed_write_says_so_and_changes_nothing(home: Home, monkeypatch) -> None:
    home.connect()

    def full(*_a) -> None:
        raise OSError(28, "No space left on device")

    before = home.plugin._list
    with monkeypatch.context() as m:
        m.setattr(app_link, "write_export", full)
        for first, second in (("Pause", None), ("Remove…", "Yes, remove")):
            home.tap(first)
            if second:
                home.tap(second)
            assert "NOT" in home.text and home.plugin._list == before
            home.send(f"connected_apps:a:{before.apps[0].id}")
        check = next(c for c in home.plugin.health() if c.name == CHECK_EXPORT)
        assert not check.ok and "No space left" in check.detail
    home.plugin.tick()
    assert all(c.ok for c in home.plugin.health() if c.name == CHECK_EXPORT)


def test_the_list_and_the_app_screen_show_the_use(home: Home) -> None:
    app_id = home.connect()
    home.get()
    home.get(ip=LAPTOP)
    home.service.api.flush()
    home.clock.now += 3 * 60
    home.send(f"connected_apps:a:{app_id}")
    assert "Last used: 3 min ago" in home.text
    assert "Last 24 h: 1 request · refused so far: 1" in home.text


# ─── after a restore ─────────────────────────────────────────────────

def test_a_normal_restart_changes_nothing(home: Home) -> None:
    home.connect()
    home.load().tick()
    assert home.get()[0] == 200 and home.said.alerts == []


def test_a_restored_list_is_paused_until_the_owner_confirms_it(home: Home, tmp_path: Path) -> None:
    home.connect()
    backup = tmp_path / "backup"
    shutil.copytree(home.state, backup)
    home.plugin.on_command("/apps", "", CHAT)
    home.tap("Mission Control")
    home.tap("Remove…")
    home.tap("Yes, remove")
    shutil.copytree(backup, home.state, dirs_exist_ok=True)

    home.load()
    assert home.get() == (403, "paused")        # at once, before anything is asked
    home.said.fails = True
    home.plugin.tick()
    home.said.fails = False
    home.plugin.tick()
    home.plugin.tick()
    assert len(home.said.alerts) == 1           # asked once, and not lost when not sent
    kind, text, rows = home.said.alerts[0]
    assert kind == "attention" and "Looks like NetSentry was restored from a backup." in text
    assert "Mission Control" in text
    home.load().tick()                          # a restart meanwhile: still paused, not asked again
    assert home.get() == (403, "paused") and home.said.alerts == []
    home.plugin.on_command("/apps", "", CHAT)
    assert "All paused" in home.text
    home.tap("Connect an app")
    assert "Confirm the list first" in home.text
    home.tap("Keep this list", rows)            # the button of the first message still works
    assert "List confirmed" in home.text and home.get()[0] == 200


def test_restoring_to_a_new_machine_pauses_too(home: Home) -> None:
    home.connect()
    for path in (home.dir / "export").iterdir():
        path.unlink()
    home.load()
    assert home.get() == (403, "paused")


def test_a_lost_master_list_removes_everyone(home: Home) -> None:
    home.connect()
    (home.state / "apps.json").write_text("{", encoding="utf-8")
    home.load().tick()
    assert home.get() == (401, "unknown-token") and home.said.alerts == []


def test_an_edited_master_list_is_not_trusted(home: Home) -> None:
    home.connect()
    home.connect(token="Z" * 43, ip=LAPTOP, app="Other")
    data = json.loads((home.state / "apps.json").read_text())
    data["apps"][0]["token_hash"] = "short"
    (home.state / "apps.json").write_text(json.dumps(data))
    home.load()
    assert home.get() == (401, "unknown-token")
    assert home.get("Z" * 43, LAPTOP) == (403, "paused")


def test_every_change_has_a_fresh_revision_in_both_places(home: Home) -> None:
    seen = set()
    home.connect()
    for label in ("Pause", "Resume"):
        home.tap(label)
        revision = home.export("apps.json")["Revision"]
        assert json.loads((home.state / "apps.json").read_text())["revision"] == revision
        seen.add(revision)
    assert len(seen) == 2


def test_a_lost_export_is_written_again_while_running(home: Home) -> None:
    home.connect()
    for path in (home.dir / "export").iterdir():
        path.unlink()
    assert home.get() == (503, "not-ready")
    home.plugin.tick()
    assert home.get()[0] == 200


# ─── notices and health ──────────────────────────────────────────────

def test_a_copied_token_is_reported_once_a_day(home: Home) -> None:
    home.connect()
    for hours in (0, 1, 2):
        home.clock.now = NOW + hours * 60
        assert home.get(ip=LAPTOP) == (403, "wrong-machine")
        home.service.api.flush()
        home.plugin.tick()
    assert len(home.said.alerts) == 1
    kind, text, rows = home.said.alerts[0]
    assert kind == "attention"
    assert "laptop sent the token that belongs to Mission Control on pc." in ui.strip_html(text)
    sent = home.said.sent
    home.tap("Open Mission Control", rows)
    assert home.said.sent == sent + 1           # the alert itself stays readable
    home.load().tick()                          # a restart does not repeat it
    assert home.said.alerts == []
    home.clock.now = NOW + DAY
    home.service.mono.now += DAY
    home.get(ip=LAPTOP)
    home.service.api.flush()
    home.plugin.tick()
    assert len(home.said.alerts) == 1


def test_an_unused_app_is_reported_once(home: Home) -> None:
    home.connect()
    home.get()
    home.service.api.flush()
    home.clock.now = NOW + 89 * DAY
    home.plugin.tick()
    assert home.said.alerts == []
    home.clock.now = NOW + 91 * DAY
    home.plugin.tick()
    home.plugin.tick()
    assert [ui.strip_html(a[1]).splitlines()[0] for a in home.said.alerts] == [
        "⚠️ Mission Control — not used for 91 days"]
    home.service.mono.now += 91 * DAY
    home.get()                                  # used again: the count starts again
    home.service.api.flush()
    home.plugin.tick()
    home.clock.now += 91 * DAY
    home.plugin.tick()
    assert len(home.said.alerts) == 2


def test_health_follows_the_heartbeat(home: Home) -> None:
    def check() -> tuple[bool, str]:
        return next((c.ok, c.detail) for c in home.plugin.health() if c.name == CHECK_SERVICE)

    assert check() == (True, "running")
    home.clock.now += 181
    assert check() == (False, "no sign of life from netsentry-read for 3 min")
    home.service.api.flush()
    assert check()[0]
    (home.dir / "inbox" / "usage.json").unlink()
    assert not check()[0]


def test_without_a_folder_it_does_nothing(home: Home) -> None:
    plugin = home.load({})
    plugin.tick()
    assert plugin.health() == [] and plugin.access_line() == ""
    plugin.on_command("/apps", "", CHAT)
    assert "not set up" in home.text
    home.send("connected_apps:n")
    assert "not set up" in home.text


def test_the_folder_is_never_made_here(home: Home) -> None:
    shutil.rmtree(home.dir / "export")
    home.load().tick()
    assert not (home.dir / "export").exists()
    assert not next(c.ok for c in home.plugin.health() if c.name == CHECK_EXPORT)


def test_one_line_in_access(home: Home) -> None:
    assert home.plugin.access_line() == "🔗 Connected apps: none"
    home.connect()
    home.tap("Pause")
    ctx = PluginContext(name="access", config={}, router=SimpleNamespace(), notifier=None,  # type: ignore[arg-type]
                        vault=SimpleNamespace(), logger=logging.getLogger("t"), state_dir=str(home.state))  # type: ignore[arg-type]
    access = AccessPlugin(ctx)
    access.on_load()
    access._tailscale = lambda: None
    access._repo_url = "https://example.com/x"
    ctx._all_plugins = [access, home.plugin]  # type: ignore[attr-defined]
    text, _ = access._main_screen(access.gather())
    assert text.endswith("\n\n🔗 Connected apps: 1, may only read (1 paused)")


# ─── cards ───────────────────────────────────────────────────────────

def test_the_exported_cards(home: Home) -> None:
    doc = home.export("cards.json")
    assert (doc["Schema"], doc["Version"], doc["IntervalSec"]) == (
        "netsentry.cards/1", __version__, 60)
    assert [c["Id"] for c in doc["Cards"]] == ["alerts", "health", "findings", "energy"]
    for moment in (doc["Generated"], doc["Cards"][1]["Updated"]):
        assert re.search(r"[+-]\d\d:\d\d$", moment)
    assert doc["Cards"][2]["Lines"] == [{"Label": "Suspicious", "Value": "see [link]"}]
    assert BOT_SECRET not in json.dumps(doc)


def test_a_card_that_fails_costs_only_itself(home: Home, caplog) -> None:
    def broken() -> Card:
        raise RuntimeError("no")

    home.plugin.ctx._all_plugins = [  # type: ignore[attr-defined]
        _other("bad", broken), _other("odd", {"Id": "x"}), SimpleNamespace(), *CARDS]
    for _ in range(3):
        home.plugin.tick()
    assert [c["Id"] for c in home.export("cards.json")["Cards"]] == ["health", "findings", "energy"]
    assert caplog.text.count("the card of bad failed") == 1


def _document(cards: list[Card]) -> dict[str, Any]:
    from netsentry.plugins.read_access import Redactor
    return app_link.cards_document(cards, Redactor().clean, version="1", interval_s=60, now=NOW)


def test_the_limits_of_a_card() -> None:
    long = "€🔥" * 500
    doc = _document([Card("big", long, "fine?", long, tuple((long, long) for _ in range(30)), None),
                     Card("big", "twice", "ok", ""), Card("Not An Id", "", "ok", ""),
                     Card("x" * 33, "", "ok", "")])
    assert len(doc["Cards"]) == 1
    card = doc["Cards"][0]
    assert card["State"] == "unknown" and card["Updated"] is None
    assert len(card["Title"]) == 60 and len(card["Summary"]) == 200 and len(card["Lines"]) == 20
    assert all(len(x["Label"]) == 60 and len(x["Value"]) == 200 for x in card["Lines"])


def test_the_whole_answer_stays_under_64_kb(home: Home) -> None:
    long = "🔥" * 300                            # twelve bytes each once escaped
    home.plugin.ctx._all_plugins = [  # type: ignore[attr-defined]
        _other(f"p{n}", Card(f"card{n}", long, "ok", long, tuple((long, long) for _ in range(20)), NOW))
        for n in range(30)]
    home.plugin.tick()
    raw = (home.dir / "export" / "cards.json").read_bytes()
    doc = json.loads(raw)
    assert len(raw) <= 64 * 1024 and raw.isascii() and 0 < len(doc["Cards"]) <= 24
    home.plugin._catalog = {c["Id"]: c["Title"] for c in doc["Cards"]}
    home.plugin._list = connected_apps.AppList(apps=(connected_apps.App(
        "0a1b2c3d", "A", "pc", IDS[PC], sha(TOKEN), tuple(home.plugin._catalog), NOW),))
    home.plugin._commit(home.plugin._list)
    status, data, headers = home.service.ask("GET", "/v1/cards", token=TOKEN)
    assert status == 200 and len(data["Cards"]) == len(doc["Cards"])
    assert int(headers["Content-Length"]) <= 64 * 1024


def test_the_alerts_card(home: Home) -> None:
    card = home.plugin.card()
    assert card is not None and (card.state, card.summary) == ("ok", "None in the last 24 h")
    home.said.journal.record("info", "silent", "🆕 New device — joined the network")
    home.said.journal.record("urgent", "sound", "🚨 Internet — down")
    card = home.plugin.card()
    assert card is not None and (card.state, card.summary) == ("attention", "2 in the last 24 h, 1 serious")
    assert card.lines[0][0].endswith(" · urgent") and card.lines[0][1] == "🚨 Internet — down"
    home.said.journal = None  # type: ignore[assignment]
    card = home.plugin.card()
    assert card is not None and card.state == "unknown"


def test_nothing_secret_is_logged(home: Home, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    code = home.open_code()
    home.service.pair(code)
    home.look()
    assert code not in repr(home.plugin._pairing) and sha(TOKEN) not in repr(home.plugin._pairing)
    home.tap("Allow")
    home.get()
    home.plugin.tick()
    home.inbox("request.json", f'{{"TokenHash": "{sha(TOKEN)}"'.encode())
    home.open_code()
    home.look()
    for secret in (code, code.replace("-", ""), TOKEN, sha(TOKEN), BOT_SECRET):
        assert secret not in caplog.text


# ─── from /integrations ──────────────────────────────────────────────

def _code(home: Home) -> str:
    found = re.search(r"<code>([A-Z0-9]{4}-[A-Z0-9]{4})</code>", home.said.screen[0])
    assert found, home.text
    return found[1]


def test_add_ai_mission_control_in_one_message(home: Home) -> None:
    home.with_integrations()
    home.plugin.on_command("/apps", "", CHAT)
    assert home.text.startswith("🧩 Integrations") and "Nothing is connected yet." in home.text
    home.tap("➕ Add")
    assert home.labels()[:2] == ["🤖 AI Mission Control", "🔗 Another app"]
    home.tap("AI Mission Control")
    assert home.text.startswith("➕ Connect AI Mission Control — what may it see?")
    home.tap("Back")
    assert home.text.startswith("➕ Integrations — add")
    home.tap("AI Mission Control")
    home.tap("Energy")
    home.tap("Get the code")
    assert "In AI Mission Control, connect to NetSentry: choose the machine host " \
           "(port 8790) and type this code:" in home.text
    _, pending = home.service.pair(_code(home), app="AI Mission Control")
    assert home.look()
    assert home.text.startswith("AI Mission Control on pc wants to see: ")
    assert f"Number: {pending['Number']}" in home.text and "calls itself" not in home.text
    home.tap("Allow")
    assert "✅ AI Mission Control on pc is connected." in home.text
    assert "It can only look at these cards." in home.text
    assert home.get() == (200, ["health", "findings", "energy"])
    home.tap("Back")
    assert "✅ AI Mission Control on pc — connected, not used yet" in home.text
    home.service.api.flush()
    home.tap("Refresh")
    assert "✅ AI Mission Control on pc — last used just now" in home.text
    home.tap("AI Mission Control on pc")
    home.tap("Pause")
    home.tap("Back")
    assert "⏸ AI Mission Control on pc — paused" in home.text and home.said.sent == 1
    home.tap("AI Mission Control on pc")
    home.tap("Remove…")
    home.tap("Yes, remove")
    home.tap("⬅ Integrations")
    assert "Nothing is connected yet." in home.text and home.get() == (401, "unknown-token")


@pytest.mark.parametrize("name", ["Other", "Mission Control", "<b>AI Mission Control</b>",
                                  "\u0410I Mission Control"])
def test_another_name_than_chosen_is_said(home: Home, name: str) -> None:
    home.with_integrations()
    home.send("integrations:a")
    home.tap("AI Mission Control")
    home.tap("Get the code")
    _, pending = home.service.pair(_code(home), app=name)
    assert home.look()
    assert home.text.startswith(f"{name} on pc wants to see: ")
    assert f"⚠️ You chose AI Mission Control, but this app calls itself “{name}”." in home.text
    assert pending["Number"] in home.text and "<b>AI" not in home.said.screen[0]
    home.tap("Refuse")
    assert home.plugin._list.apps == ()
    home.tap("➕ Connect AI Mission Control")           # the same choice again
    assert home.text.startswith("➕ Connect AI Mission Control")


def test_another_app_may_have_any_name(home: Home) -> None:
    home.with_integrations()
    home.send("integrations:a")
    home.tap("Another app")
    assert home.text.startswith("➕ Connect an app")
    home.tap("Get the code")
    assert "In the app, choose the machine host" in home.text
    home.service.pair(_code(home), app="Desk clock")
    assert home.look() and "calls itself" not in home.text
    home.tap("Refuse")
    home.tap("Back")
    assert home.text.startswith("🧩 Integrations")


def test_old_buttons_work_next_to_integrations(home: Home) -> None:
    app_id = home.connect()
    home.with_integrations()
    for data, start in (("l", "🔗 Connected apps — 1"), ("n", "➕ Connect an app"),
                        (f"a:{app_id}", "🟢 Mission Control — on pc"), ("z", "🗑 Remove")):
        home.send(f"connected_apps:{data}")
        assert home.text.startswith(start)
    home.send(f"connected_apps:a:{app_id}")
    home.tap("All connected apps")
    assert "🗑 Remove all…" in home.labels()
    home.tap("⬅ Integrations")
    assert home.text.startswith("🧩 Integrations")


def test_the_list_after_a_restore_is_reached_from_integrations(home: Home) -> None:
    home.connect()
    for path in (home.dir / "export").iterdir():
        path.unlink()
    home.load()
    home.with_integrations()
    home.plugin.on_command("/apps", "", CHAT)
    assert "⚠️ Connected apps — all paused, is the list still right?" in home.text
    assert "⏸ Mission Control on pc — paused" in home.text
    home.tap("➕ Add")
    home.tap("AI Mission Control")
    assert "Confirm the list first" in home.text and home.get() == (403, "paused")
    home.tap("Keep this list")
    home.plugin.tick()
    assert home.get()[0] == 200


def test_integrations_says_when_the_read_service_is_silent(home: Home) -> None:
    home.connect()
    home.with_integrations()
    home.clock.now += 181
    home.plugin.on_command("/apps", "", CHAT)
    assert "⚠️ Connected apps — the read service is not running" in home.text
    assert "⚠️ Mission Control on pc — gets no answers now" in home.text


def test_codes_have_no_look_alikes() -> None:
    codes = {app_link.new_code() for _ in range(300)}
    assert len(codes) == 300
    assert not set("".join(codes)) & set("01258BILOSZ") - {"L"}
    assert all(len(c) == 8 for c in codes)
