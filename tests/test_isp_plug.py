"""Restarting the ISP router through a smart plug: the Shelly client, the one
narrow router forward that reaches it, and the Telegram flow around both."""

from __future__ import annotations

import email.message
import hashlib
import io
import json
import logging
import urllib.error
from urllib.parse import unquote, urlsplit
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from netsentry.core.events import EventBus
from netsentry.core.plugin import PluginContext
from netsentry.core.router import MikroTikRouter
from netsentry.core.shelly import (PlugAuthError, PlugError, PlugState, ShellyPlug,
                                   digest_authorization, parse_challenge, password_ha1)
from netsentry.plugins.power import PLUG_PASSWORD_KEY, PowerPlugin

CHAT = 42
URLOPEN = "netsentry.core.shelly.urllib.request.urlopen"


# ─── the plug ────────────────────────────────────────────────────

def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class _FakePlugHttp:
    """Answers Shelly RPC calls from a small in-memory device.

    With ``ha1`` set it behaves like a plug with a password: every RPC without a
    correct digest answer gets 401 + a challenge. It checks the answer the way
    the plug does, from the stored ha1 only — it never knows the password.
    """

    DEVICE_ID = "shellyplugsg3-000000000000"
    NONCE = "AAAAAAAAAAAAAAAA"

    def __init__(self, output=True, apower=7.4, initial_state="restore_last",
                 ha1: str | None = None, setauth_fails=False, setauth_ignored=False,
                 disable_fails=False):
        self.device = {"output": output, "apower": apower, "initial_state": initial_state}
        self.ha1 = ha1
        self.setauth_fails = setauth_fails
        self.setauth_ignored = setauth_ignored
        self.disable_fails = disable_fails
        self.urls: list[str] = []
        self.auth_headers: list[str | None] = []

    def __call__(self, req, timeout=None):
        url = getattr(req, "full_url", req)
        auth = req.get_header("Authorization") if hasattr(req, "get_header") else None
        self.urls.append(url)
        self.auth_headers.append(auth)
        split = urlsplit(url)
        if split.path == "/shelly":
            return self._answer({"id": self.DEVICE_ID, "gen": 3, "auth_en": self.ha1 is not None,
                                 "auth_domain": self.DEVICE_ID if self.ha1 else None})
        if self.ha1 is not None and not self._authorized(auth, split):
            headers = email.message.Message()
            headers["WWW-Authenticate"] = (f'Digest qop="auth", realm="{self.DEVICE_ID}", '
                                           f'nonce="{self.NONCE}", algorithm=SHA-256')
            raise urllib.error.HTTPError(url, 401, "Unauthorized", headers, io.BytesIO(b""))
        method = split.path.split("/rpc/")[1]
        query = dict(p.split("=", 1) for p in split.query.split("&")) if split.query else {}
        if method == "Switch.GetStatus":
            body = {"id": 0, "output": self.device["output"], "apower": self.device["apower"]}
        elif method == "Switch.GetConfig":
            body = {"id": 0, "initial_state": self.device["initial_state"]}
        elif method == "Switch.Set":
            body = {"was_on": self.device["output"]}
            self.device["output"] = query["on"] == "true"
        elif method == "Switch.SetConfig":
            if "+" in url:          # a real plug does not read "+" as a space
                raise urllib.error.HTTPError(url, 500, "Internal Server Error", None, None)
            self.device.update(json.loads(unquote(query["config"])))
            body = {"restart_required": False}
        elif method == "Sys.GetConfig":
            assert "id" not in query
            body = {"device": {"name": None}}
        elif method == "Shelly.SetAuth":
            assert "id" not in query
            args = {k: json.loads(unquote(v)) for k, v in query.items()}
            assert args["user"] == "admin" and args["realm"] == self.DEVICE_ID
            if args["ha1"] is None and self.disable_fails:
                raise urllib.error.HTTPError(url, 500, "Internal Server Error", None, None)
            if args["ha1"] is not None and self.setauth_fails:
                raise urllib.error.HTTPError(url, 500, "Internal Server Error", None, None)
            if not self.setauth_ignored:
                self.ha1 = args["ha1"]
            body = None
        else:
            raise AssertionError(f"unexpected call {method}")
        return self._answer(body)

    def _authorized(self, auth: str | None, split) -> bool:
        fields = parse_challenge(auth or "")
        if not fields:
            return False
        uri = split.path + (f"?{split.query}" if split.query else "")
        assert fields["uri"] == uri and fields["username"] == "admin"
        assert fields["realm"] == self.DEVICE_ID and fields["algorithm"] == "SHA-256"
        expected = _sha(f"{self.ha1}:{fields['nonce']}:{fields['nc']}:{fields['cnonce']}:"
                        f"auth:{_sha('GET:' + uri)}")
        return fields["nonce"] == self.NONCE and fields["qop"] == "auth" \
            and fields["response"] == expected

    @staticmethod
    def _answer(body):
        response = Mock()
        response.read.return_value = json.dumps(body).encode()
        response.__enter__ = lambda s: s
        response.__exit__ = lambda *a: False
        return response


def test_plug_state_and_cycle() -> None:
    http = _FakePlugHttp()
    with patch(URLOPEN, side_effect=http):
        plug = ShellyPlug("http://192.0.2.50")
        assert plug.state() == PlugState(on=True, watts=7.4, after_power_cut="restore_last")
        plug.cycle(10)
    assert http.urls[-1] == "http://192.0.2.50/rpc/Switch.Set?id=0&on=false&toggle_after=10"


@pytest.mark.parametrize("asked, sent", [(10, 10), (0, 3), (-5, 3), (99999, 120)])
def test_off_time_is_kept_within_sane_bounds(asked: int, sent: int) -> None:
    http = _FakePlugHttp()
    with patch(URLOPEN, side_effect=http):
        ShellyPlug("http://192.0.2.50:8108", switch=1).cycle(asked)
    assert http.urls[-1].endswith(f"/rpc/Switch.Set?id=1&on=false&toggle_after={sent}")


@pytest.mark.parametrize("state, ok", [("on", True), ("restore_last", True),
                                       ("off", False), ("match_input", False), ("", False)])
def test_only_some_plugs_power_up_again_after_a_power_cut(state: str, ok: bool) -> None:
    assert PlugState(True, 5.0, state).comes_back_by_itself is ok


def test_fixing_the_power_cut_behaviour() -> None:
    http = _FakePlugHttp(initial_state="off")
    with patch(URLOPEN, side_effect=http):
        plug = ShellyPlug("http://192.0.2.50")
        plug.come_back_on_after_power_cut()
        assert plug.state().after_power_cut == "on"
    # Exactly the form a real Plug S G3 accepted; with a "+" in it, it answers 500.
    assert http.urls[0] == ("http://192.0.2.50/rpc/Switch.SetConfig"
                            "?id=0&config=%7B%22initial_state%22%3A%22on%22%7D")


@pytest.mark.parametrize("address", [
    "https://192.0.2.50", "http://192.0.2.50/admin", "http://192.0.2.50?x=1",
    "ftp://192.0.2.50", "192.0.2.50", "http://user:pw@192.0.2.50", "http://",
    "file:///etc/passwd", "http://192.0.2.50:80/../x",
])
def test_only_plain_http_addresses_are_accepted(address: str) -> None:
    with pytest.raises(PlugError):
        ShellyPlug(address)


def test_plug_failures_become_readable_messages() -> None:
    plug = ShellyPlug("http://192.0.2.50")
    with patch(URLOPEN, side_effect=urllib.error.URLError("timed out")):
        with pytest.raises(PlugError, match="did not answer"):
            plug.state()
    unauthorized = urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b""))
    with patch(URLOPEN, side_effect=unauthorized):
        with pytest.raises(PlugAuthError, match="has a password; NetSentry does not know it"):
            plug.state()
    html = Mock()
    html.read.return_value = b"<html>router login</html>"
    html.__enter__ = lambda s: s
    html.__exit__ = lambda *a: False
    with patch(URLOPEN, return_value=html):
        with pytest.raises(PlugError, match="not understood"):
            plug.state()


# ─── the router forward ──────────────────────────────────────────

def _router(answer: str, host: str = "192.0.2.1"):
    router = MikroTikRouter(host, "netsentry", "key")
    router._ssh = Mock(return_value=(0, answer))  # type: ignore[method-assign]
    return router


def test_forward_is_added_once_and_is_as_narrow_as_possible() -> None:
    router = _router("FORWARD 0 1\n")
    assert router.port_forward_ensure("isp-plug", "192.0.2.10", 8108, "198.51.100.8") == "added"
    command = router._ssh.call_args.args[0]
    assert ("chain=dstnat action=dst-nat protocol=tcp src-address=192.0.2.10 "
            "dst-address=192.0.2.1 dst-port=8108 to-addresses=198.51.100.8 to-ports=80") in command
    assert 'comment="netsentry-forward isp-plug"' in command
    assert _router("FORWARD 1 1\n").port_forward_ensure(
        "isp-plug", "192.0.2.10", 8108, "198.51.100.8") == "exists"


def test_forward_failures_are_reported() -> None:
    assert _router("failure: something\n").port_forward_ensure(
        "isp-plug", "192.0.2.10", 8108, "198.51.100.8") == "failed"
    assert _router("FORWARD 0 0\n").port_forward_ensure(
        "isp-plug", "192.0.2.10", 8108, "198.51.100.8") == "failed"
    assert _router("").port_forward_ensure(
        "isp-plug", "192.0.2.10", 8108, "198.51.100.8") == "failed"


@pytest.mark.parametrize("name, src, port, to", [
    ("isp-plug", "192.0.2.10; /system reset", 8108, "198.51.100.8"),
    ("isp-plug", "192.0.2.10", 8108, 'x" comment="y'),
    ('x" ; /user add', "192.0.2.10", 8108, "198.51.100.8"),
    ("isp-plug", "192.0.2.10", 0, "198.51.100.8"),
    ("isp-plug", "192.0.2.10", 70000, "198.51.100.8"),
    ("isp-plug", "", 8108, "198.51.100.8"),
])
def test_forward_rejects_anything_that_is_not_plain_addresses(name, src, port, to) -> None:
    router = _router("FORWARD 0 1\n")
    assert router.port_forward_ensure(name, src, port, to) == "failed"
    router._ssh.assert_not_called()


def test_forward_needs_the_router_by_address_and_can_be_removed() -> None:
    by_name = _router("FORWARD 0 1\n", host="router.invalid")
    assert by_name.port_forward_ensure("isp-plug", "192.0.2.10", 8108, "198.51.100.8") == "failed"
    router = _router("0\n")
    assert router.port_forward_remove("isp-plug") is True
    assert 'remove [find comment="netsentry-forward isp-plug"]' in router._ssh.call_args.args[0]
    assert router.port_forward_remove("bad name!") is False


# ─── the Telegram flow ───────────────────────────────────────────

class _FakeVault:
    def __init__(self, fail_set=False):
        self.data: dict[str, str] = {}
        self.fail_set = fail_set
        self.calls: list[str] = []

    def get(self, name, default=None):
        return self.data.get(name, default)

    def set(self, name, value):
        self.calls.append(f"set {name}")
        if self.fail_set:
            raise PermissionError("read-only file system")
        self.data[name] = value

    def delete(self, name):
        self.calls.append(f"delete {name}")
        return self.data.pop(name, None) is not None


def _power(tmp_path: Path, plug: dict | None = None, vault: _FakeVault | None = None,
           **device) -> tuple[PowerPlugin, _FakePlugHttp]:
    config = {"isp_plug": plug} if plug is not None else {}
    router = Mock()
    router.host = "192.0.2.1"
    router.port_forward_ensure.return_value = "exists"
    ctx = PluginContext(
        name="power", config=config, router=router, notifier=Mock(),
        vault=vault if vault is not None else _FakeVault(),
        logger=logging.getLogger("test.power"), state_dir=str(tmp_path), events=EventBus())
    p = PowerPlugin(ctx)
    p._after = Mock()  # type: ignore[method-assign]  (no real timers in tests)
    p.on_load()
    return p, _FakePlugHttp(**device)


def _press(p: PowerPlugin, http: _FakePlugHttp, data: str) -> tuple[str, list[dict]]:
    p.notifier.edit_message.reset_mock()
    with patch(URLOPEN, side_effect=http):
        p.on_callback(data, CHAT, 7, "cb1")
    call = p.notifier.edit_message.call_args
    return call.args[2], [b for row in (call.kwargs.get("buttons") or []) for b in row]


def _html(p: PowerPlugin) -> bool:
    return p.notifier.edit_message.call_args.kwargs.get("html", False)


def test_the_button_only_exists_when_a_plug_is_configured(tmp_path: Path) -> None:
    without, _ = _power(tmp_path / "a")
    without.on_command("/restart", "", CHAT)
    labels = [b["text"] for row in without.notifier.send_to.call_args.kwargs["buttons"] for b in row]
    assert not any("Internet router" in t for t in labels)
    without.on_callback("power:isp:go", CHAT, 7, "cb")        # crafted callback: ignored
    assert not (tmp_path / "a" / "pending.json").exists()

    with_plug, _ = _power(tmp_path / "b", {"host": "192.0.2.50"})
    with_plug.on_command("/restart", "", CHAT)
    labels = [b["text"] for row in with_plug.notifier.send_to.call_args.kwargs["buttons"] for b in row]
    assert "🌐 Internet router (smart plug)" in labels


def test_looking_first_then_restarting(tmp_path: Path) -> None:
    p, http = _power(tmp_path, {"host": "192.0.2.50", "off_seconds": 12})
    text, buttons = _press(p, http, "power:isp:look")
    assert "— power on" in text and "7.4 W" in text and "12 seconds" in text
    assert not any("Switch.Set" in u for u in http.urls)                # looking changes nothing
    go = next(b["callback_data"] for b in buttons if "Restart it now" in b["text"])

    text, buttons = _press(p, http, go)
    assert "off for 12 s" in text and buttons == []
    assert http.urls[-1].endswith("Switch.Set?id=0&on=false&toggle_after=12")
    assert json.loads((tmp_path / "pending.json").read_text("utf-8"))["target"] == "isp"
    delay, func, chat, started = p._after.call_args.args
    assert delay == 32 and func == p._wait_for_internet and chat == CHAT


def test_a_plug_that_would_stay_off_after_a_power_cut_must_be_fixed_first(tmp_path: Path) -> None:
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, initial_state="off")
    text, buttons = _press(p, http, "power:isp:look")
    assert "stays OFF" in text
    assert not any("Restart it now" in b["text"] for b in buttons)
    # a stale "go" button from an earlier screen does not get around it
    text, _ = _press(p, http, "power:isp:go")
    assert "Not restarted" in text and http.device["output"] is True
    assert not (tmp_path / "pending.json").exists()

    text, buttons = _press(p, http, "power:isp:fix")
    assert http.device["initial_state"] == "on"
    assert any("Restart it now" in b["text"] for b in buttons)


def test_a_plug_that_is_off_offers_to_switch_on(tmp_path: Path) -> None:
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, output=False, apower=0.0)
    text, buttons = _press(p, http, "power:isp:look")
    assert "— power off" in text and not any("Restart it now" in b["text"] for b in buttons)
    text, buttons = _press(p, http, "power:isp:on")
    assert http.device["output"] is True and "— power on" in text


def test_nothing_plugged_in_is_pointed_out(tmp_path: Path) -> None:
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, apower=0.0)
    text, buttons = _press(p, http, "power:isp:look")
    assert "Nothing seems to be drawing power" in text
    assert any("Restart it now" in b["text"] for b in buttons)          # still allowed


def test_unreachable_plug_switches_nothing(tmp_path: Path) -> None:
    p, _ = _power(tmp_path, {"host": "192.0.2.50"})
    p.notifier.edit_message.reset_mock()
    with patch(URLOPEN, side_effect=urllib.error.URLError("no route")):
        p.on_callback("power:isp:go", CHAT, 7, "cb1")
    text = p.notifier.edit_message.call_args.args[2]
    assert "did not answer" in text and "Nothing was switched" in text
    assert not (tmp_path / "pending.json").exists()


def test_plug_behind_the_router_is_reached_through_one_forward(tmp_path: Path) -> None:
    p, http = _power(tmp_path, {"host": "198.51.100.8", "via_router_port": 8108})
    p.router.port_forward_ensure.return_value = "added"
    events: list = []
    p.ctx.events.subscribe("router.config.expected_change", events.append)
    with patch("netsentry.plugins.power._own_address_towards", return_value="192.0.2.10"):
        _press(p, http, "power:isp:look")
    p.router.port_forward_ensure.assert_called_once_with(
        "isp-plug", "192.0.2.10", 8108, "198.51.100.8", 80)
    assert all(u.startswith("http://192.0.2.1:8108/") for u in http.urls)   # via the router
    assert len(events) == 1                                            # our own change, announced

    p.router.port_forward_ensure.return_value = "failed"
    with patch("netsentry.plugins.power._own_address_towards", return_value="192.0.2.10"):
        text, _ = _press(p, http, "power:isp:look")
    assert "would not set up the path" in text


def test_internet_back_is_reported_when_telegram_answers_again(tmp_path: Path) -> None:
    import time
    p, _ = _power(tmp_path, {"host": "192.0.2.50"})
    p._remember("isp", CHAT)
    p.notifier.api_get.side_effect = [None, None, {"ok": True}]
    with patch("netsentry.plugins.power.time.sleep"):
        p._wait_for_internet(CHAT, time.time() - 150)
    assert p.notifier.api_get.call_count == 3
    kind, text = p.notifier.notify.call_args.args
    assert kind == "recovery" and p.notifier.notify.call_args.kwargs["chat_id"] == CHAT
    assert "internet is back — 2 min after" in text
    assert not (tmp_path / "pending.json").exists()


def test_giving_up_waiting_is_logged_not_looped_forever(tmp_path: Path, caplog) -> None:
    import time
    p, _ = _power(tmp_path, {"host": "192.0.2.50"})
    p.notifier.api_get.return_value = None
    with caplog.at_level(logging.ERROR):
        p._wait_for_internet(CHAT, time.time() - 10_000)               # already past the limit
    p.notifier.send_to.assert_not_called()
    assert "did not come back" in caplog.text


def test_a_restart_of_netsentry_meanwhile_still_reports_the_router(tmp_path: Path) -> None:
    p, _ = _power(tmp_path, {"host": "192.0.2.50"})
    p._remember("isp", CHAT)
    p._announce_back()
    assert "The internet router is back" in p.notifier.notify.call_args.args[1]


# ─── the plug's password ─────────────────────────────────────────

def test_digest_answer_matches_the_documented_algorithm() -> None:
    # Worked by hand from shelly-api-docs gen2/General/Authentication:
    # ha1 = sha256(admin:realm:password), ha2 = sha256(GET:uri),
    # response = sha256(ha1:nonce:nc:cnonce:auth:ha2)
    realm, password = "shellyplugsg3-000000000000", "mysecretpassword"
    assert password_ha1(realm, password) == (
        "88361ad0a4d7b6a96c0b8efa8d6c9f42b48ec701efa068608e65bcfe2036ffa6")
    challenge = parse_challenge(f'Digest qop="auth", realm="{realm}", '
                                'nonce="AAAAAAAAAAAAAAAA", algorithm=SHA-256')
    assert challenge == {"qop": "auth", "realm": realm, "nonce": "AAAAAAAAAAAAAAAA",
                         "algorithm": "SHA-256"}
    header = digest_authorization(challenge, password, "GET", "/rpc/Sys.GetConfig",
                                  cnonce="313273957")
    fields = parse_challenge(header)
    assert fields["response"] == (
        "7483de94d589d985cd53e10c1f04ff1028196b4fb3452f0270a7c75d13167a50")
    assert fields["nc"] == "00000001" and fields["qop"] == "auth"
    assert fields["username"] == "admin" and fields["uri"] == "/rpc/Sys.GetConfig"
    assert parse_challenge("Basic realm=x") == {}


def test_a_plug_with_a_password_is_answered_and_the_request_repeated() -> None:
    password = "correct-horse"
    http = _FakePlugHttp(ha1=password_ha1(_FakePlugHttp.DEVICE_ID, password))
    with patch(URLOPEN, side_effect=http):
        plug = ShellyPlug("http://192.0.2.50:8108", password=password)
        assert plug.state().on is True
        plug.cycle(10)
    # each call: refused once without a header, then accepted with the digest
    assert http.auth_headers[0] is None and http.auth_headers[1].startswith("Digest ")
    assert http.urls[-1] == "http://192.0.2.50:8108/rpc/Switch.Set?id=0&on=false&toggle_after=10"
    assert http.device["output"] is False
    assert password not in repr(plug)


def test_a_password_the_plug_does_not_know_is_reported_as_such() -> None:
    http = _FakePlugHttp(ha1=password_ha1(_FakePlugHttp.DEVICE_ID, "the-real-one"))
    with patch(URLOPEN, side_effect=http):
        with pytest.raises(PlugAuthError, match="did not accept NetSentry's password"):
            ShellyPlug("http://192.0.2.50", password="a-wrong-one").state()
        with pytest.raises(PlugAuthError, match="NetSentry does not know it"):
            ShellyPlug("http://192.0.2.50").state()
    assert len(http.urls) == 3                         # one retry, never a loop


def test_status_line_and_protect_button_follow_the_plug(tmp_path: Path) -> None:
    p, http = _power(tmp_path / "a", {"host": "192.0.2.50"})
    text, buttons = _press(p, http, "power:isp:look")
    assert "Plug password: off" in text
    assert any(b["callback_data"] == "power:isp:lock" for b in buttons)

    vault = _FakeVault()
    vault.data[PLUG_PASSWORD_KEY] = "known"
    p, http = _power(tmp_path / "b", {"host": "192.0.2.50"}, vault=vault,
                     ha1=password_ha1(_FakePlugHttp.DEVICE_ID, "known"))
    text, buttons = _press(p, http, "power:isp:look")
    assert "Plug password: on" in text and "— power on" in text
    assert not any("Protect" in b["text"] for b in buttons)


def test_plug_with_unknown_password_says_so_on_the_screen(tmp_path: Path) -> None:
    p, http = _power(tmp_path, {"host": "192.0.2.50"},
                     ha1=password_ha1(_FakePlugHttp.DEVICE_ID, "someone-elses"))
    text, _ = _press(p, http, "power:isp:look")
    assert "the plug has a password; NetSentry does not know it" in text


def test_protecting_the_plug(tmp_path: Path, caplog) -> None:
    vault = _FakeVault()
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, vault=vault)
    text, buttons = _press(p, http, "power:isp:lock")
    assert "will need a password" in text
    assert "NetSentry keeps working" in text and "Shelly cloud" in text and "once" in text
    assert [b["callback_data"] for b in buttons] == ["power:isp:lockgo", "power:isp:look"]
    assert http.ha1 is None                                     # asking changes nothing

    with caplog.at_level(logging.DEBUG):
        text, buttons = _press(p, http, "power:isp:lockgo")
    password = vault.data[PLUG_PASSWORD_KEY]
    assert len(password) == 24                                  # token_urlsafe(18)
    assert http.ha1 == password_ha1(_FakePlugHttp.DEVICE_ID, password)
    assert _html(p) and f"<code>{password}</code>" in text and "encrypted vault" in text
    assert text.startswith("<b>✅ Plug password — on</b>")
    # the password itself never travelled to the plug, and never hit the log
    assert not any(password in u for u in http.urls)
    assert password not in caplog.text and http.ha1 not in caplog.text
    assert not any(h and h in caplog.text for h in http.auth_headers)
    # verified: a bare Sys.GetConfig was refused, an answered one went through
    getconfig = [h for u, h in zip(http.urls, http.auth_headers) if "Sys.GetConfig" in u]
    assert getconfig[0] is None and getconfig[-1].startswith("Digest ")

    text, _ = _press(p, http, buttons[0]["callback_data"])     # "saved it — hide"
    assert password not in text and "vault" in text

    text, buttons = _press(p, http, "power:isp:look")         # and the plug still obeys
    assert "Plug password: on" in text
    assert any("Restart it now" in b["text"] for b in buttons)


def test_protect_on_a_plug_that_already_has_one_changes_nothing(tmp_path: Path) -> None:
    vault = _FakeVault()
    vault.data[PLUG_PASSWORD_KEY] = "known"
    ha1 = password_ha1(_FakePlugHttp.DEVICE_ID, "known")
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, vault=vault, ha1=ha1)
    text, _ = _press(p, http, "power:isp:lockgo")             # a stale button
    assert "already has a password" in text
    assert vault.data[PLUG_PASSWORD_KEY] == "known" and http.ha1 == ha1


def test_vault_that_cannot_be_written_leaves_the_plug_alone(tmp_path: Path) -> None:
    vault = _FakeVault(fail_set=True)
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, vault=vault)
    text, _ = _press(p, http, "power:isp:lockgo")
    assert "could not save a password" in text and "still has no password" in text
    assert http.ha1 is None and not any("SetAuth" in u for u in http.urls)


def test_setauth_failure_removes_the_vault_key(tmp_path: Path) -> None:
    vault = _FakeVault()
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, vault=vault, setauth_fails=True)
    text, _ = _press(p, http, "power:isp:lockgo")
    assert vault.calls == [f"set {PLUG_PASSWORD_KEY}", f"delete {PLUG_PASSWORD_KEY}"]
    assert PLUG_PASSWORD_KEY not in vault.data and http.ha1 is None
    assert "did not take the password" in text and "<code>" not in text


def test_failed_verification_turns_auth_off_again_and_removes_the_key(tmp_path: Path) -> None:
    vault = _FakeVault()
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, vault=vault, setauth_ignored=True)
    text, _ = _press(p, http, "power:isp:lockgo")
    setauth = [unquote(u) for u in http.urls if "Shelly.SetAuth" in u]
    assert len(setauth) == 2 and setauth[-1].endswith("ha1=null")
    assert PLUG_PASSWORD_KEY not in vault.data
    assert "did not check out" in text and "<code>" not in text


def test_plug_that_keeps_a_password_it_cannot_lose_keeps_it_in_the_vault(tmp_path: Path) -> None:
    # SetAuth took, but the check fails and so does turning it off: forgetting the
    # password now would lock the owner out of local control, so it is kept + shown.
    vault = _FakeVault()
    p, http = _power(tmp_path, {"host": "192.0.2.50"}, vault=vault, disable_fails=True)
    with patch.object(PowerPlugin, "_verified", return_value=False):
        text, _ = _press(p, http, "power:isp:lockgo")
    password = vault.data[PLUG_PASSWORD_KEY]
    assert http.ha1 == password_ha1(_FakePlugHttp.DEVICE_ID, password)
    assert "check the plug" in text and f"<code>{password}</code>" in text
