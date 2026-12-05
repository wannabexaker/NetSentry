"""/hidway — HIDway+ devices, update approvals and the inbox, all offline."""

from __future__ import annotations

import errno
import json
import logging
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from netsentry.core import hidway_ops as ops
from netsentry.core.plugin import PluginContext
from netsentry.plugins.hidway_ops import HidwayOpsPlugin

CHAT = 42
NOW = 1764950060.0

DEVICES = {
    "schema": 1,
    "relay": {"version": "v0.10.5", "fingerprint": "DRH6-OL2O-3DCU-HLQN"},
    "target": {"state": "on", "serial": "open"},
    "control": {"by": "OFFICE-PC"},
    "devices": [
        {"name": "OFFICE-PC", "fingerprint": "6EJ4-45YY-H6FY-7AMM", "online": True,
         "in_control": True, "address": "100.64.0.7", "last_seen": 1764950000,
         "version": "v0.10.5"},
        {"name": "GAMING-PC", "fingerprint": "AAAA-BBBB-CCCC-DDDD", "online": False,
         "in_control": False, "address": "100.64.0.9", "last_seen": 1764940000,
         "version": None},
    ],
    "unknown": [
        {"fingerprint": "WXYZ-2345-WXYZ-2345", "address": "100.64.0.12",
         "first_seen": 1764949000, "last_seen": 1764949900, "attempts": 4},
    ],
}

NO_UNKNOWN = dict(DEVICES, unknown=[])

REQUEST = {"id": "0a1b2c3d", "by": "telegram:owner", "state": "asking",
           "asked_at": 1764950000, "deadline": 1764950120, "controller": "OFFICE-PC",
           "answered_by": "", "release": "v0.10.5"}
LAST = {"id": "09f8e7d6", "by": "laptop", "result": "updated", "detail": "running v0.10.4",
        "answered_by": "pc:OFFICE-PC", "at": 1764900000}


def _update(request: dict | None = None, last: dict | None = LAST, **kw: Any) -> dict:
    data = {"schema": 1, "running": "v0.10.4", "checked": 1764950000, "result": "held",
            "detail": "...", "available": "v0.10.5", "system_files_pending": False,
            "request": request, "last_request": last}
    data.update(kw)
    return data


class FakeNotifier:
    def __init__(self) -> None:
        self.notified: list[tuple[str, str, list | None]] = []
        self.sent: list[tuple[int, str, list | None]] = []
        self.edited: list[tuple[int, int, str, list | None]] = []
        self.answered: list[tuple[str, str]] = []

    def notify(self, kind, text, *, buttons=None, html=False, **_):
        assert html
        self.notified.append((kind, text, buttons))
        return True

    def send_to(self, chat_id, text, *, buttons=None, html=False, **_):
        self.sent.append((chat_id, text, buttons))
        return True

    def edit_message(self, chat_id, message_id, text, buttons=None, *, html=False):
        self.edited.append((chat_id, message_id, text, buttons))

    def answer_callback(self, callback_id, text=""):
        self.answered.append((callback_id, text))


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.devices = tmp_path / "run" / "devices.json"
        self.update = tmp_path / "opt" / "update.json"
        self.inbox = tmp_path / "inbox"
        self.state = tmp_path / "state" / "hidway_ops"
        for d in (self.devices.parent, self.update.parent, self.inbox, self.state):
            d.mkdir(parents=True, exist_ok=True)
        self.clock = NOW

    def write(self, path: Path, data: Any) -> None:
        text = data if isinstance(data, str) else json.dumps(data)
        path.write_bytes(text.encode())
        st = path.stat()                     # make every rewrite look changed
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000 * (int(self.clock) % 997 + 1)))

    def plugin(self, **config: Any) -> HidwayOpsPlugin:
        cfg = {"devices_path": str(self.devices), "update_path": str(self.update),
               "inbox_dir": str(self.inbox), **config}
        ctx = PluginContext(name="hidway_ops", config=cfg, router=None,  # type: ignore[arg-type]
                            notifier=FakeNotifier(), vault=None,  # type: ignore[arg-type]
                            logger=logging.getLogger("test.hidway_ops"),
                            state_dir=str(self.state))
        plugin = HidwayOpsPlugin(ctx)
        plugin._now = lambda: self.clock
        plugin.on_load()
        plugin._now = lambda: self.clock
        return plugin

    def inbox_files(self) -> list[Path]:
        return sorted(self.inbox.iterdir())


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    monkeypatch.setattr(HidwayOpsPlugin, "_start_watcher", lambda self: None)
    return Env(tmp_path)


def _texts(plugin: HidwayOpsPlugin) -> list[str]:
    return [t for _, t, _ in plugin.notifier.notified]


def _all_buttons(rows: list | None) -> list[dict]:
    return [b for row in rows or [] for b in row]


# ─── parsing ─────────────────────────────────────────────────────────

def test_parses_the_contract_examples() -> None:
    dev = ops.parse_devices(DEVICES)
    assert dev.relay_version == "v0.10.5" and dev.relay_fingerprint == "DRH6-OL2O-3DCU-HLQN"
    assert (dev.target_state, dev.target_serial, dev.control_by) == ("on", "open", "OFFICE-PC")
    office, gaming = dev.devices
    assert office.online and office.in_control and office.version == "v0.10.5"
    assert not gaming.online and gaming.version == "" and gaming.last_seen == 1764940000
    assert dev.unknown[0].attempts == 4 and dev.unknown[0].address == "100.64.0.12"

    upd = ops.parse_update(_update(REQUEST))
    assert upd.running == "v0.10.4" and upd.available == "v0.10.5"
    assert upd.request is not None and upd.request.id == "0a1b2c3d"
    assert upd.request.state == "asking" and upd.request.answerable
    assert upd.last_request is not None and upd.last_request.result == "updated"
    assert not upd.can_request                       # a request is open
    assert ops.parse_update(_update(None)).can_request


def test_garbage_is_coerced_not_trusted() -> None:
    with pytest.raises(ValueError):
        ops.parse_devices([1, 2])
    with pytest.raises(ValueError):
        ops.parse_update("x")
    dev = ops.parse_devices({
        "schema": 1, "future_key": {"x": 1},
        "relay": "nope", "target": {"state": "exploded", "serial": 7},
        "control": {"by": ["x"]},
        "devices": ["str", None, {"name": 5, "online": "yes", "last_seen": "soon",
                                  "address": "a" * 500, "version": {"v": 1}},
                    {"name": "PC‮evil\x1b[31m", "last_seen": True}] + [{}] * 100,
        "unknown": [{"fingerprint": None}, {"fingerprint": "F", "attempts": -3}],
    })
    assert dev.relay_version == "" and dev.target_state == "unknown"
    assert dev.target_serial == "none" and dev.control_by == ""
    first = dev.devices[0]
    assert first.name == "(no name)" and not first.online and first.last_seen is None
    assert len(first.address) == ops.TEXT_MAX and first.version == ""
    assert "‮" not in dev.devices[1].name and "\x1b" not in dev.devices[1].name
    assert dev.devices[1].last_seen is None
    assert len(dev.devices) == ops.MAX_DEVICES
    assert [u.fingerprint for u in dev.unknown] == ["F"] and dev.unknown[0].attempts == 0
    upd = ops.parse_update({"schema": 1, "request": {"id": "../../etc", "state": "asking"},
                            "last_request": {"id": "<b>", "result": "pwned", "at": 1.5}})
    assert upd.request is not None and upd.request.id == "" and not upd.request.answerable
    assert upd.last_request is not None and upd.last_request.result == ""
    assert upd.last_request.id == ""
    assert upd.last_request.at == 1


def test_bad_json_keeps_the_last_good_copy(env: Env) -> None:
    env.write(env.devices, DEVICES)
    p = env.plugin()
    p.poll()
    env.clock += 1
    env.write(env.devices, "{ not json")
    status, view = p._devices()
    assert status == ops.BAD and view is not None and view.relay_version == "v0.10.5"


# ─── the screen ──────────────────────────────────────────────────────

def test_screen_shows_everything_and_escapes_file_values(env: Env) -> None:
    devices = json.loads(json.dumps(DEVICES))
    devices["devices"][0]["name"] = "<b>OFFICE</b>&"
    env.write(env.devices, devices)
    env.write(env.update, _update(None))
    p = env.plugin()
    p.on_command("/hidway", "", CHAT)
    chat, text, rows = p.notifier.sent[-1]
    assert chat == CHAT
    assert "&lt;b&gt;OFFICE&lt;/b&gt;&amp;" in text and "<b>OFFICE</b>" not in text
    assert "relay running" in text and "🟢" in text and "⚪" in text and "🎮 ARMED" in text
    assert "older than v0.10.5" in text and "1 min ago" in text
    assert "WXYZ-2345-WXYZ-2345" in text and "4 attempts" in text
    assert "Running v0.10.4" in text and "available v0.10.5" in text
    labels = [b["text"] for b in _all_buttons(rows)]
    assert "⬆️ Update to v0.10.5" in labels and "🔄 Refresh" in labels


def test_screen_says_relay_down_when_devices_json_is_missing(env: Env) -> None:
    p = env.plugin()
    p.on_command("/hidway", "", CHAT)
    text = p.notifier.sent[-1][1]
    assert "relay down" in text and "No update info." in text
    assert "Update" not in "".join(b["text"] for b in _all_buttons(p.notifier.sent[-1][2]))
    assert all(c.ok for c in p.health() if c.name == "HIDway files readable")


@pytest.mark.parametrize("schema", [2, None, "1", 0])
def test_unknown_schema_is_refused_whole(env: Env, schema: Any) -> None:
    for data, parse in ((DEVICES, ops.parse_devices), (_update(REQUEST), ops.parse_update)):
        bad = dict(data, schema=schema)
        if schema is None:
            bad.pop("schema")
        with pytest.raises(ops.UnsupportedSchema):
            parse(bad)
    env.write(env.devices, dict(DEVICES, schema=schema))
    env.write(env.update, _update(REQUEST, schema=schema))
    p = env.plugin(down_grace_s=0)
    for _ in range(2):
        p.poll()
        env.clock += 120
    assert p.notifier.notified == []                     # no prompt, no key alert, no "down"
    p.on_command("/hidway", "", CHAT)
    _, text, rows = p.notifier.sent[-1]
    assert "HIDway update info: unsupported format" in text
    assert "HIDway device info: unsupported format" in text
    assert "WXYZ" not in text and "OFFICE-PC" not in text
    assert [b["callback_data"] for b in _all_buttons(rows)] == ["hidway_ops:s"]
    p.on_callback("hidway_ops:a:0a1b2c3d:n", CHAT, 9, "cb")
    p.on_callback("hidway_ops:ug", CHAT, 9, "cb")
    assert env.inbox_files() == []


def test_waiting_service_files_offer_an_install(env: Env) -> None:
    env.write(env.devices, NO_UNKNOWN)
    env.write(env.update, _update(None, available="", running="v0.10.5",
                                  system_files_pending=True))
    p = env.plugin()
    p.on_command("/hidway", "", CHAT)
    _, text, rows = p.notifier.sent[-1]
    assert ops.SYSTEM_FILES_TEXT in text
    labels = [b["text"] for b in _all_buttons(rows)]
    assert "⬆️ Install HIDway service files" in labels
    p.on_callback("hidway_ops:u", CHAT, 7, "cb")
    assert "service files" in p.notifier.edited[-1][2]
    p.on_callback("hidway_ops:ug", CHAT, 7, "cb")
    assert [f.read_bytes() for f in env.inbox_files()] == [b"request telegram:owner\n"]


def test_newer_release_and_service_files_show_the_release_button(env: Env) -> None:
    upd = ops.parse_update(_update(None, system_files_pending=True))
    assert upd.can_request and upd.button_label == "⬆️ Update to v0.10.5"
    assert not ops.parse_update(_update(REQUEST, system_files_pending=True)).can_request
    assert not ops.parse_update(_update(None, available="")).can_request


def test_no_access_names_the_group_and_the_service_user(env: Env,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ops.getpass, "getuser", lambda: "svcuser")
    assert ops.no_access_text() == ("No access: the owner must run sudo usermod -aG "
                                    "hidway-ops svcuser and restart NetSentry")

    def nobody() -> str:
        raise OSError("no user")
    monkeypatch.setattr(ops.getpass, "getuser", nobody)
    assert "hidway-ops the service user and restart" in ops.no_access_text()
    monkeypatch.setattr(ops, "signature", lambda path: ops.DENIED)
    p = env.plugin()
    p.on_command("/hidway", "", CHAT)
    _, text, rows = p.notifier.sent[-1]
    assert text.count("No access: the owner must run sudo usermod -aG hidway-ops") == 2
    assert [b["callback_data"] for b in _all_buttons(rows)] == ["hidway_ops:s"]


def test_update_needs_a_confirmation_then_writes_one_request(env: Env) -> None:
    env.write(env.devices, DEVICES)
    env.write(env.update, _update(None))
    p = env.plugin()
    p.on_callback("hidway_ops:u", CHAT, 7, "cb")
    text, rows = p.notifier.edited[-1][2], p.notifier.edited[-1][3]
    assert "asked first" in text and "10 s" in text
    assert env.inbox_files() == []
    data = [b["callback_data"] for b in _all_buttons(rows)]
    assert data == ["hidway_ops:ug", "hidway_ops:x"]
    p.on_callback("hidway_ops:ug", CHAT, 7, "cb")
    files = env.inbox_files()
    assert len(files) == 1 and not files[0].name.startswith(".")
    assert files[0].read_bytes() == b"request telegram:owner\n"
    p.on_callback("hidway_ops:ug", CHAT, 7, "cb")             # double tap
    assert len(env.inbox_files()) == 1


# ─── the watcher ─────────────────────────────────────────────────────

def test_asking_prompts_once(env: Env) -> None:
    env.write(env.devices, NO_UNKNOWN)
    env.write(env.update, _update(None))
    p = env.plugin()
    p.poll()
    assert p.notifier.notified == []
    env.write(env.update, _update(REQUEST))
    for _ in range(3):
        p.poll()
        env.clock += 1
    prompts = [n for n in p.notifier.notified if "is being asked" in n[1]]
    assert len(prompts) == 1
    assert "v0.10.5" in prompts[0][1] and "OFFICE-PC" in prompts[0][1]
    assert "Time left: 1m 0s" in prompts[0][1]
    data = [b["callback_data"] for b in _all_buttons(prompts[0][2])]
    assert data == ["hidway_ops:a:0a1b2c3d:n", "hidway_ops:a:0a1b2c3d:l"]
    # a restart does not prompt again for the same request
    q = env.plugin()
    q.poll()
    assert q.notifier.notified == []


def test_startup_does_not_announce_and_each_result_is_announced_once(env: Env) -> None:
    env.write(env.devices, NO_UNKNOWN)
    env.write(env.update, _update(None))
    p = env.plugin()
    p.poll()
    assert p.notifier.notified == []
    cases = [("updated", "✅ HIDway updated to v0.10.5"),
             ("failed", "HIDway update failed — rolled back, running v0.10.5"),
             ("up-to-date", "HIDway is already up to date (v0.10.5)")]
    for n, (result, expected) in enumerate(cases):
        env.clock += 10
        last = dict(LAST, id=f"0000000{n}", result=result, at=1764950100 + n)
        env.write(env.update, _update(None, last, running="v0.10.5"))
        p.poll()
        p.poll()
        texts = _texts(p)
        assert len(texts) == n + 1 and expected in texts[-1]
    assert p.notifier.notified[1][0] == "attention"
    # a restart remembers what was announced
    q = env.plugin()
    q.poll()
    assert q.notifier.notified == []


def test_new_at_with_the_same_id_is_a_new_outcome(env: Env) -> None:
    env.write(env.update, _update(None))
    p = env.plugin()
    p.poll()
    env.clock += 5
    env.write(env.update, _update(None, dict(LAST, at=LAST["at"] + 60)))
    p.poll()
    assert len(_texts(p)) == 1


def test_unknown_key_alerts_once_per_fingerprint(env: Env) -> None:
    env.write(env.devices, DEVICES)
    p = env.plugin()
    p.poll()
    p.poll()
    alerts = [t for t in _texts(p) if "Unknown HIDway key" in t]
    assert len(alerts) == 1
    assert "WXYZ-2345-WXYZ-2345" in alerts[0] and "100.64.0.12" in alerts[0]
    assert "4 attempts" in alerts[0] and "not possible from here" in alerts[0]
    devices = json.loads(json.dumps(DEVICES))
    devices["unknown"].append({"fingerprint": "QQQQ-<i>-QQQQ", "address": "192.0.2.5",
                               "attempts": 1})
    env.clock += 1
    env.write(env.devices, devices)
    p.poll()
    alerts = [t for t in _texts(p) if "Unknown HIDway key" in t]
    assert len(alerts) == 2 and "QQQQ-&lt;i&gt;-QQQQ" in alerts[1]
    assert env.plugin()._state["seen_unknown"] == ["WXYZ-2345-WXYZ-2345", "QQQQ-<i>-QQQQ"]


def test_unknown_key_alert_can_be_switched_off(env: Env) -> None:
    env.write(env.devices, DEVICES)
    p = env.plugin(alert_unknown_keys=False)
    p.poll()
    assert p.notifier.notified == []


def test_relay_down_and_back_after_the_grace(env: Env) -> None:
    env.write(env.devices, NO_UNKNOWN)
    p = env.plugin(down_grace_s=60)
    p.poll()
    env.devices.unlink()
    p.poll()
    env.clock += 30
    p.poll()
    assert p.notifier.notified == []                     # an update restart is quiet
    env.clock += 31
    p.poll()
    p.poll()
    assert [t for t in _texts(p) if "relay stopped" in t] != []
    assert len(_texts(p)) == 1
    env.write(env.devices, NO_UNKNOWN)
    p.poll()
    p.poll()
    assert len(_texts(p)) == 2 and "back" in _texts(p)[1]


def test_relay_never_seen_is_not_reported_down(env: Env) -> None:
    p = env.plugin(down_grace_s=0)
    env.clock += 3600
    p.poll()
    assert p.notifier.notified == []


# ─── answering ───────────────────────────────────────────────────────

def test_stale_answer_writes_nothing(env: Env) -> None:
    env.write(env.update, _update(dict(REQUEST, id="aaaaaaaa")))
    p = env.plugin()
    p.on_callback("hidway_ops:a:0a1b2c3d:n", CHAT, 9, "cb")
    assert env.inbox_files() == []
    assert "no longer open" in p.notifier.edited[-1][2]
    env.write(env.update, _update(dict(REQUEST, state="updating")))
    p.on_callback("hidway_ops:a:0a1b2c3d:n", CHAT, 9, "cb")
    assert env.inbox_files() == []
    p.on_callback("hidway_ops:a:../../x:n", CHAT, 9, "cb")
    assert env.inbox_files() == [] and p.notifier.answered[-1][1] == "Unknown action"


@pytest.mark.parametrize("choice,word", [("n", "now"), ("l", "later")])
def test_valid_answer_writes_exactly_one_line(env: Env, choice: str, word: str) -> None:
    env.write(env.update, _update(REQUEST))
    p = env.plugin()
    p.on_callback(f"hidway_ops:a:0a1b2c3d:{choice}", CHAT, 9, "cb")
    p.on_callback(f"hidway_ops:a:0a1b2c3d:{choice}", CHAT, 9, "cb")      # double tap
    files = env.inbox_files()
    assert len(files) == 1 and not files[0].name.startswith(".")
    assert files[0].read_bytes() == f"answer 0a1b2c3d {word} telegram:owner\n".encode()
    assert f"Answer sent: {word}" in p.notifier.edited[0][2]
    assert p.notifier.edited[0][3] == []


def test_deferred_can_still_be_answered_and_updating_edits_the_prompt(env: Env) -> None:
    env.write(env.update, _update(dict(REQUEST, state="deferred")))
    p = env.plugin()
    p.on_callback("hidway_ops:a:0a1b2c3d:n", CHAT, 9, "cb")
    assert len(env.inbox_files()) == 1
    env.clock += 1
    env.write(env.update, _update(dict(REQUEST, state="updating")))
    p.poll()
    p.poll()
    updating = [e for e in p.notifier.edited if "updating" in e[2]]
    assert len(updating) == 1 and updating[0][1] == 9


def test_who_is_validated(env: Env) -> None:
    assert ops.valid_who("telegram:owner") and ops.valid_who("telegram:ops.bot@home")
    for bad in ("owner", "telegram:own er", "telegram:x\nrequest y", "telegram:" + "a" * 50,
                "", None, 123456789):
        assert not ops.valid_who(bad)
    env.write(env.update, _update(REQUEST))
    p = env.plugin(who="telegram:bad who")
    p.on_callback("hidway_ops:a:0a1b2c3d:n", CHAT, 9, "cb")
    assert env.inbox_files() == []
    assert any(not c.ok for c in p.health() if c.name == "HIDway inbox writable")


def test_inbox_lines_are_checked() -> None:
    with pytest.raises(ops.InboxError):
        ops.answer_line("0A1B2C3D", True, "telegram:owner")
    with pytest.raises(ops.InboxError):
        ops.request_line("telegram:a b")


def test_inbox_symlink_is_refused(env: Env, tmp_path: Path) -> None:
    real = tmp_path / "real-inbox"
    real.mkdir()
    link = tmp_path / "link-inbox"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    with pytest.raises(ops.InboxError) as err:
        ops.write_inbox(link, "request telegram:owner")
    assert err.value.kind == "unsafe" and list(real.iterdir()) == []


def test_inbox_symlink_is_refused_without_creating_one(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    # Windows runners usually may not create symlinks; fake what lstat reports.
    monkeypatch.setattr(ops.os, "lstat",
                        lambda path: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777))
    with pytest.raises(ops.InboxError) as err:
        ops.write_inbox(tmp_path, "request telegram:owner")
    assert err.value.kind == "unsafe" and list(tmp_path.iterdir()) == []


def test_inbox_that_is_a_file_or_missing_is_refused(tmp_path: Path) -> None:
    f = tmp_path / "file"
    f.write_bytes(b"")
    with pytest.raises(ops.InboxError) as err:
        ops.write_inbox(f, "request telegram:owner")
    assert err.value.kind == "unsafe"
    with pytest.raises(ops.InboxError) as err:
        ops.write_inbox(tmp_path / "nope", "request telegram:owner")
    assert err.value.kind == "missing"


def test_permission_error_names_the_group(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(ops.os, "open", deny)
    env.write(env.update, _update(REQUEST))
    p = env.plugin()
    p.on_callback("hidway_ops:a:0a1b2c3d:n", CHAT, 9, "cb")
    assert "hidway-ops" in p.notifier.edited[-1][2]
    assert env.inbox_files() == []


def test_read_only_sandbox_names_read_write_paths(env: Env,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    def readonly(*_a, **_k):
        raise OSError(errno.EROFS, "Read-only file system")
    monkeypatch.setattr(ops.os, "open", readonly)
    with pytest.raises(ops.InboxError) as err:
        ops.write_inbox(env.inbox, "request telegram:owner")
    assert err.value.kind == "readonly" and "ReadWritePaths" in str(err.value)


# ─── buttons, health, thread ─────────────────────────────────────────

def test_every_callback_fits_in_64_bytes(env: Env) -> None:
    env.write(env.devices, DEVICES)
    env.write(env.update, _update(None))
    p = env.plugin()
    p.ctx._all_plugins = [p, SimpleNamespace(ctx=SimpleNamespace(name="menu"))]  # type: ignore[attr-defined]
    p.on_command("/hidway", "", CHAT)
    p.on_callback("hidway_ops:u", CHAT, 1, "cb")
    env.write(env.update, _update(REQUEST))
    p.poll()
    p.on_callback("hidway_ops:s", CHAT, 1, "cb")
    rows = ([r for _, _, r in p.notifier.sent] + [e[3] for e in p.notifier.edited]
            + [b for _, _, b in p.notifier.notified])
    buttons = [b for r in rows for b in _all_buttons(r)]
    assert buttons
    for b in buttons:
        assert len(b["callback_data"].encode()) <= 64


def test_health_reports_files_and_inbox(env: Env) -> None:
    p = env.plugin()
    checks = {c.name: c for c in p.health()}
    assert checks["HIDway files readable"].ok                     # relay down is not a fault
    assert "relay down" in checks["HIDway files readable"].detail
    assert checks["HIDway inbox writable"].ok
    env.inbox.rmdir()
    assert not {c.name: c for c in p.health()}["HIDway inbox writable"].ok


def test_health_fails_on_permission_denied(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    p = env.plugin()
    monkeypatch.setattr(ops, "read_json_file", lambda path: (ops.DENIED, None))
    check = {c.name: c for c in p.health()}["HIDway files readable"]
    assert not check.ok and "hidway-ops" in check.detail


def test_poll_seconds_is_clamped_and_the_watcher_stops(tmp_path: Path) -> None:
    env = Env(tmp_path)
    p = env.plugin(poll_seconds=0.01)
    try:
        assert p._poll_s == 2.0 and p._thread is not None and p._thread.is_alive()
    finally:
        p.on_unload()
    assert not p._thread.is_alive()
    assert env.plugin(poll_seconds=999)._poll_s == 30.0


def test_null_version_unseen_pc_is_unknown_not_old() -> None:
    from netsentry.core.hidway_ops import Device, _device_line
    unseen = Device("PC", "AAAA", False, False, "100.64.0.9", None, "")
    seen_old = Device("PC", "AAAA", False, False, "100.64.0.9", 1764940000, "")
    assert "version unknown" in str(_device_line(unseen, 1764950000.0))
    assert "older than v0.10.5" in str(_device_line(seen_old, 1764950000.0))
