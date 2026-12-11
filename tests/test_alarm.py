"""Alarm mode: arming by hand and by itself, loudness while armed, relaying,
auto-disarm, router logins, and the defenses — each only after a confirm tap."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from netsentry.core import maint, notify
from netsentry.core.events import SECURITY_EVENT, EventBus, security_event
from netsentry.core.notify import NotifyPolicy
from netsentry.core.plugin import PluginContext
from netsentry.core.router import LOCKABLE_SERVICES, WifiClient
from netsentry.plugins.alarm import AlarmPlugin

CHAT = 42
MAC = "02:00:5E:00:00:01"
MACID = "02005e000001"


class Notifier:
    def __init__(self) -> None:
        self.policy = NotifyPolicy("relaxed")
        self.notes: list[tuple[str, str, list | None]] = []
        self.sent: list[tuple[str, list | None]] = []
        self.edited: list[tuple[str, list | None]] = []

    def notify(self, kind, text, *, buttons=None, **_):
        self.notes.append((kind, text, buttons))
        return True

    def send_to(self, chat_id, text, *, buttons=None, **_):
        self.sent.append((text, buttons))
        return True

    def edit_message(self, chat_id, message_id, text, buttons=None, **_):
        self.edited.append((text, buttons))

    def answer_callback(self, cb, text=""):
        pass


class Router:
    user = "netsentry-svc"
    host = "192.0.2.1"

    def __init__(self) -> None:
        self.services = {"telnet": True, "ftp": True, "www": False, "ssh": False,
                         "www-ssl": False, "api": True, "winbox": False, "api-ssl": False}
        self.calls: list = []
        self.log: list[str] = []
        self.cloud = {"back-to-home-vpn": "enabled"}
        self.fail_set = False

    def ip_services(self):
        return dict(self.services)

    def set_ip_services(self, changes):
        self.calls.append(("set", dict(changes)))
        assert "ssh" not in changes
        if self.fail_set:
            return False
        self.services.update(changes)
        return True

    def cloud_settings(self):
        return dict(self.cloud)

    def bth_disable(self):
        self.calls.append(("bth",))
        self.cloud["back-to-home-vpn"] = "revoked-and-disabled"
        return True

    def wifi_clients(self):
        return [WifiClient(MAC, "Home", "wifi1", -50, "2ghz", "wpa2")]

    def dhcp_leases(self):
        return []

    def block_mac(self, mac, comment=""):
        self.calls.append(("block", mac))
        return True

    def unblock_mac(self, mac):
        self.calls.append(("unblock", mac))
        return True

    def log_tail(self, n=50, topic_filter=None):
        return list(self.log)


class Clock:
    def __init__(self) -> None:
        self.t = 1_765_400_000.0

    def __call__(self) -> float:
        return self.t


def _alarm(tmp_path: Path, config: dict | None = None) -> AlarmPlugin:
    bus = EventBus()
    state = tmp_path / "alarm"
    state.mkdir(exist_ok=True)
    ctx = PluginContext(name="alarm", config=dict({"helper_dir": str(tmp_path / "out"),
                                                    "poll_s": 0.01, "helper_wait_s": 0.3,
                                                    "result_wait_s": 2}, **(config or {})),
                        router=Router(), notifier=Notifier(), vault=None,
                        logger=logging.getLogger("test.alarm"), state_dir=str(state),
                        events=bus)
    p = AlarmPlugin(ctx)
    p.on_load()
    p._now = Clock()
    p._background = lambda func, *a: func(*a)
    ctx._all_plugins = [p]  # type: ignore[attr-defined]
    return p


def _state(p: AlarmPlugin) -> dict:
    return json.loads(Path(p.ctx.state_dir, "state.json").read_text(encoding="utf-8"))


def _datas(rows) -> list[str]:
    return [b.get("callback_data", "") for row in (rows or []) for b in row]


def _labels(rows) -> list[str]:
    return [b["text"] for row in (rows or []) for b in row]


# ─── arming and loudness ───────────────────────────────────────────

def test_armed_makes_every_alert_loud_in_any_mode() -> None:
    for kind in (notify.URGENT, notify.ATTENTION, notify.INFO):
        assert notify.delivery(kind, "relaxed", armed=True) == notify.SOUND
    assert notify.delivery(notify.INFO, "relaxed") is None
    assert notify.delivery(notify.REPORT, "relaxed", armed=True) == notify.SILENT
    assert notify.delivery(notify.SUCCESS, "normal", armed=True) is None


def test_arm_by_hand_then_disarm(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.on_command("/alarm", "", CHAT)
    text, rows = p.notifier.sent[-1]
    assert "Alarm — off" in text and "alarm:a" in _datas(rows)
    p.on_callback("alarm:a", CHAT, 7, "cb")
    assert p.armed and p.notifier.policy.armed
    assert p.notifier.policy.delivery(notify.INFO) == notify.SOUND
    text, rows = p.notifier.edited[-1]
    assert "Alarm — armed" in text and "armed by you" in text
    assert {"alarm:c", "alarm:s", "alarm:l", "alarm:d"} <= set(_datas(rows))
    p.on_callback("alarm:d", CHAT, 7, "cb")
    assert not p.armed and not p.notifier.policy.armed


def test_a_serious_event_arms_it_with_defense_buttons(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.ctx.events.publish(SECURITY_EVENT, {"source": "remote_watch", "high": True,
                                          "title": "New tailnet device stranger",
                                          "key": "tailnet_new:n2"})
    assert p.armed and _state(p)["how"] == "auto"
    kind, text, rows = p.notifier.notes[-1]
    assert kind == "urgent" and text.startswith("🚨 Alarm armed — New tailnet device")
    assert {"alarm:c:n", "alarm:s:n", "alarm:l:n", "alarm:d:n"} <= set(_datas(rows))
    assert "Nothing below runs unless you tap it and confirm." in text


def test_minor_events_only_count_while_armed_and_repeats_are_quiet(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    minor = {"title": "Suspicious TLD: x.example", "key": "tld:x", "high": False}
    p.trigger(minor)
    assert not p.armed and p.notifier.notes == []
    p.arm("test", auto=False)
    p.trigger(minor)
    assert p.notifier.notes[-1][1].startswith("🚨 Alarm — Suspicious TLD")
    p.trigger(minor)                                           # the same within 10 min
    assert len(p.notifier.notes) == 1
    p._now.t += 11 * 60
    p.trigger(minor)
    assert len(p.notifier.notes) == 2


def test_it_warns_then_disarms_after_a_quiet_day(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.trigger({"title": "Router login by admin", "key": "k", "high": True})
    p._now.t += 22 * 3600
    p.tick()
    assert len(p.notifier.notes) == 1                         # nothing yet
    p._now.t += 1.5 * 3600
    p.tick()
    kind, text, rows = p.notifier.notes[-1]
    assert kind == "attention" and text.startswith("⚠️ Alarm disarms soon")
    assert _labels(rows) == ["🔔 Keep armed 24h more", "🔕 Disarm now"]
    p.tick()
    assert len(p.notifier.notes) == 2                         # warned once
    p._now.t += 3600
    p.tick()
    kind, text, rows = p.notifier.notes[-1]
    assert not p.armed and text.startswith("✅ Alarm disarmed")
    assert "🔔 Keep armed 24h more" in _labels(rows)
    p.on_callback("alarm:k", CHAT, 3, "cb")
    assert p.armed


def test_a_new_serious_event_keeps_it_armed(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.trigger({"title": "a", "key": "a", "high": True})
    p._now.t += 20 * 3600
    p.trigger({"title": "b", "key": "b", "high": True})
    p._now.t += 20 * 3600
    p.tick()
    assert p.armed


# ─── router logins ─────────────────────────────────────────────────

def test_a_login_by_another_account_arms_it(tmp_path: Path) -> None:
    p = _alarm(tmp_path, {"service_users": ["rotation-account"]})
    p.router.log = ["01:00:00 system,info,account user admin logged in from 192.0.2.9 via winbox"]
    p.check_logins()                                          # first read: learns only
    assert not p.armed
    p.router.log += [
        "02:00:00 system,info,account user netsentry-svc logged in from 192.0.2.5 via ssh",
        "02:00:05 system,info,account user rotation-account logged in from 192.0.2.5 via ssh"]
    p.check_logins()
    assert not p.armed
    p.router.log.append("03:00:00 system,info,account user admin logged in from "
                        "192.0.2.9 via winbox")
    p.check_logins()
    assert p.armed
    assert "Router login by admin" in p.notifier.notes[-1][1]
    assert "from 192.0.2.9 via winbox" in p.notifier.notes[-1][1]
    assert p.health()[0].ok


def test_other_plugins_reach_it_through_the_bus(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    security_event(p.ctx, "Known-malicious domain: bad.example", key="km:bad", high=True)
    assert p.armed


# ─── defenses: confirm first ───────────────────────────────────────

def test_lock_asks_first_records_the_state_and_unlock_restores_it(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    before = dict(p.router.services)
    p.on_callback("alarm:l:n", CHAT, 9, "cb")
    text, rows = p.notifier.sent[-1]                           # a new message under the alert
    assert text.startswith("🔐 Lock the router?") and "ssh stays on" in text
    assert _labels(rows) == ["🔐 Yes, lock it", "✖ Cancel"]
    assert p.router.calls == []                                # nothing yet
    p.on_callback("alarm:x", CHAT, 10, "cb")
    assert p.notifier.edited[-1][0] == "✖ Nothing changed." and p.router.calls == []
    p.on_callback("alarm:L", CHAT, 10, "cb")
    assert p.router.calls == [("set", {s: True for s in LOCKABLE_SERVICES})]
    assert _state(p)["locked"] == {s: before[s] for s in LOCKABLE_SERVICES}
    assert p.router.services["ssh"] is False
    assert p.notifier.edited[-1][0].startswith("🔐 Router locked")
    p.on_callback("alarm:L", CHAT, 10, "cb")                   # again: the record stays
    assert _state(p)["locked"] == {s: before[s] for s in LOCKABLE_SERVICES}
    p.on_callback("alarm:ul", CHAT, 10, "cb")
    assert p.router.services == before
    assert "locked" not in _state(p)


def test_a_failed_lock_keeps_the_record_for_unlock(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.router.fail_set = True
    p.on_callback("alarm:L", CHAT, 10, "cb")
    assert "may NOT be fully locked" in p.notifier.edited[-1][0]
    assert "locked" in _state(p)


def test_cut_a_device_asks_then_blocks_and_undo_unblocks(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.on_callback("alarm:c:n", CHAT, 9, "cb")
    text, rows = p.notifier.sent[-1]
    assert f"alarm:cm:{MACID}" in _datas(rows)
    p.on_callback(f"alarm:cm:{MACID}", CHAT, 11, "cb")
    text, rows = p.notifier.edited[-1]
    assert text.startswith(f"✂️ Cut {MAC}?") and p.router.calls == []
    assert _datas(rows) == [f"alarm:CM:{MACID}", "alarm:x"]
    p.on_callback(f"alarm:CM:{MACID}", CHAT, 11, "cb")
    assert p.router.calls == [("block", MAC)]
    assert _state(p)["cut"] == {MACID: MAC}
    p.on_callback(f"alarm:u:{MACID}", CHAT, 11, "cb")
    assert p.router.calls[-1] == ("unblock", MAC) and not _state(p).get("cut")
    p.on_callback("alarm:CM:not-a-mac", CHAT, 11, "cb")      # forged: ignored as unknown
    assert p.router.calls[-1] == ("unblock", MAC)


def test_close_access_hands_one_word_to_the_helper_and_turns_bth_off(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    request = Path(p._request)
    p.on_callback("alarm:s:n", CHAT, 9, "cb")
    text, rows = p.notifier.sent[-1]
    assert text.startswith("🛡 Close access from outside?") and "Telegram keeps working" in text
    assert _labels(rows) == ["🛡 Yes, close it", "✖ Cancel"]
    assert not request.exists()

    def helper_answers(*_a) -> None:                           # the root helper, simulated
        word = request.read_text().strip()
        request.unlink()
        assert word == "ts-shields-up"
        (out / "result.json").write_text(json.dumps(
            {"action": word, "exit": 0, "started": p._now(), "finished": p._now()}))

    orig = p._helper

    def helper(word: str):
        import threading
        threading.Timer(0.05, helper_answers).start()
        return orig(word)

    p._helper = helper
    p.on_callback("alarm:S", CHAT, 12, "cb")
    text, rows = p.notifier.edited[-1]
    assert "Tailscale shields are up" in text and "Back to Home VPN revoked" in text
    assert ("bth",) in p.router.calls and _state(p)["shields"] is True
    assert "alarm:o" in _datas(rows)


def test_close_access_without_the_helper_says_so(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.router.cloud = {"back-to-home-vpn": "revoked-and-disabled"}
    p.on_callback("alarm:S", CHAT, 12, "cb")
    text, _ = p.notifier.edited[-1]
    assert "root helper isn't installed" in text and "already off" in text
    assert not _state(p).get("shields") and ("bth",) not in p.router.calls


def test_every_alarm_button_fits_telegram(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    p.arm("x", auto=False)
    _, rows = p.screen()
    for data in _datas(rows) + _datas(p._defense_rows(new=True)):
        assert len(data.encode()) <= 64


def test_summary_line_for_the_morning_briefing(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    assert p.summary_line() == ""
    p.trigger({"title": "Back to Home VPN is enabled", "key": "b", "high": True})
    assert p.summary_line().startswith("🚨 Alarm armed since")
    p.disarm("test")
    assert "armed itself" in p.summary_line()
    p._now.t += 2 * 86400
    assert p.summary_line() == ""


# ─── the root helper words ─────────────────────────────────────────

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "netsentry-maintenance-helper.sh"


def test_helper_accepts_exactly_the_known_words() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    case = re.search(r"\n    ([a-z|-]+)\) ;;\n", text).group(1).split("|")
    actions = set(re.findall(r'"([a-z-]+)": do_', text))
    assert set(case) == actions == set(maint.WORDS)
    assert {"ts-shields-up", "ts-shields-down"} <= set(case)
    assert '["tailscale", "set", "--shields-up=" + value]' in text
    assert all(re.fullmatch(r"[a-z-]{1,31}", w) for w in case)   # survive tr -cd 'a-z-'


def test_helper_words_in_the_alarm_are_known(tmp_path: Path) -> None:
    p = _alarm(tmp_path)
    ok, text = p._helper("rm-rf")
    assert not ok and "Unknown request" in text
    assert not Path(p._request).exists()
