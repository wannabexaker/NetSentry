"""home_assistant: one look at a real HTTP server on loopback, and what is said about it."""

from __future__ import annotations

import http.server
import json
import logging
import threading
import time
from itertools import count
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netsentry.core.plugin import PluginContext
from netsentry.plugins import home_assistant
from netsentry.plugins.home_assistant import MAX_BYTES, HomeAssistantPlugin

CHAT, NOW = 42, 1_796_000_000.0
URL, LINK = "http://192.0.2.10:8123", "https://home.example.com/lovelace"
MANIFEST = json.dumps({"name": "Home Assistant", "short_name": "Home Assistant",
                       "start_url": "/?homescreen=1"}).encode()


class Web:
    """Answers every GET with ``answer(handler)`` and keeps what it was asked."""

    def __init__(self) -> None:
        self.asked: list[tuple[str, dict[str, str]]] = []
        self.answer = lambda h: self.say(h, 200, MANIFEST)
        web = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                web.asked.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                try:
                    web.answer(self)
                except OSError:
                    pass                        # the client hung up, as it should

            def log_message(self, *_a) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    @staticmethod
    def say(h, status: int, body: bytes, **headers: str) -> None:
        h.send_response(status)
        for name, value in headers.items():
            h.send_header(name, value)
        h.end_headers()
        h.wfile.write(body)

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def web():
    it = Web()
    yield it
    it.stop()


def _plugin(tmp_path, *, hub: bool = True, **config) -> HomeAssistantPlugin:
    ctx = PluginContext(name="home_assistant", config=config, router=Mock(), notifier=Mock(),
                        vault=Mock(), logger=logging.getLogger("test.home_assistant"),
                        state_dir=str(tmp_path))
    p = HomeAssistantPlugin(ctx)
    p.on_load()
    p._now = lambda: p.clock                    # type: ignore[attr-defined]
    p.clock = NOW                               # type: ignore[attr-defined]
    ctx._all_plugins = [p] + (                  # type: ignore[attr-defined]
        [SimpleNamespace(ctx=SimpleNamespace(name="integrations"))] if hub else [])
    return p


def _state(p: HomeAssistantPlugin) -> tuple[str, str]:
    entry, = p.integrations()
    return entry.state, entry.summary


def _ok(p: HomeAssistantPlugin) -> bool:
    check, = p.health()
    return check.ok


# ─── one look ────────────────────────────────────────────────────────

def test_it_runs_and_is_asked_without_a_login(tmp_path, web: Web) -> None:
    p = _plugin(tmp_path, url=web.url + "/")
    assert _state(p) == ("unknown", "not checked yet") and _ok(p)
    p.look()
    assert _state(p) == ("ok", "works") and _ok(p)
    (path, headers), = web.asked
    assert path == "/manifest.json"
    assert not {"authorization", "cookie", "referer"} & set(headers)


def test_down_needs_two_bad_looks_then_recovers(tmp_path, web: Web) -> None:
    p = _plugin(tmp_path, url=web.url)
    real, p._ask = p._ask, Mock(side_effect=ConnectionRefusedError)
    p.look()
    assert _state(p) == ("attention", "connection refused, checking again soon") and _ok(p)
    p.clock += 300                              # type: ignore[attr-defined]
    p.look()
    state, words = _state(p)
    assert state == "bad" and words.startswith("connection refused, since ") and not _ok(p)
    p._ask = real
    p.look()
    assert _state(p) == ("ok", "works") and _ok(p)


@pytest.mark.parametrize("status,body", [
    (200, b"<html>Router login</html>"), (200, b'{"name": "Grafana"}'), (200, b"[]"), (200, b""),
    (200, b"\xff\xfe"), (200, b"[" * 60000), (200, b'["Home Assistant"]')], ids=count())
def test_something_else_on_that_address(tmp_path, web: Web, status: int, body: bytes) -> None:
    web.answer = lambda h: web.say(h, status, body)
    p = _plugin(tmp_path, url=web.url)
    p.look()
    p.look()
    assert _state(p)[1].startswith("something else answers at its address") and not _ok(p)


@pytest.mark.parametrize("status", [401, 404, 502])
def test_an_error_page_is_not_up_even_with_the_right_body(tmp_path, web: Web, status: int) -> None:
    web.answer = lambda h: web.say(h, status, MANIFEST)
    p = _plugin(tmp_path, url=web.url)
    p.look()
    assert f"HTTP {status}" in _state(p)[1]


def test_a_redirect_is_not_followed(tmp_path, web: Web) -> None:
    other = Web()
    try:
        web.answer = lambda h: web.say(h, 302, b"", Location=other.url + "/manifest.json")
        p = _plugin(tmp_path, url=web.url)
        p.look()
        assert "leads to another one" in _state(p)[1]
        assert len(web.asked) == 1 and other.asked == []
    finally:
        other.stop()


def test_a_huge_answer_is_cut(tmp_path, web: Web) -> None:
    sent = []

    def flood(h) -> None:
        web.say(h, 200, MANIFEST[:-1])
        while len(sent) < 2000:                 # up to 128 MB, if somebody reads it
            h.wfile.write(b" " * MAX_BYTES)
            sent.append(1)

    web.answer = flood
    p = _plugin(tmp_path, url=web.url)
    status, body = home_assistant.ask(web.url + "/manifest.json", 5)
    assert status == 200 and len(body) == MAX_BYTES + 1
    p.look()
    assert _state(p)[1].startswith("something else answers") and len(sent) < 2000


@pytest.mark.parametrize("part", ["headers", "body"])
def test_an_answer_drop_by_drop_is_cut_off(web: Web, part: str) -> None:
    stop = threading.Event()

    def drip(h) -> None:
        if part == "body":
            web.say(h, 200, b"")
        else:
            h.wfile.write(b"HTTP/1.1 200 OK\r\nX: ")
        while not stop.wait(0.1):
            h.wfile.write(b"x")
            h.wfile.flush()

    web.answer = drip
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            home_assistant.ask(web.url + "/manifest.json", 1.0)
        assert time.monotonic() - started < 5
    finally:
        stop.set()


def test_an_old_look_says_nothing_about_now(tmp_path) -> None:
    p = _plugin(tmp_path, url=URL)
    p._ask = lambda *_a: (200, MANIFEST)
    p.look()
    p.clock += 3600                             # type: ignore[attr-defined]
    assert _state(p) == ("unknown", "not known, last look 1 h ago")


# ─── settings ────────────────────────────────────────────────────────

def test_without_a_url_it_does_nothing(tmp_path) -> None:
    p = _plugin(tmp_path)
    p.look()
    assert p.scheduled_tasks() == [] and p.health() == [] and p.integrations() == []
    assert "not set up" in p.screen()[0]


@pytest.mark.parametrize("url", [
    "192.0.2.10:8123", "ftp://192.0.2.10", "http://", "http://user:word@192.0.2.10",
    "http://192.0.2.10:99999", "http://192.0.2.10/?x=1", "http://a b", "file:///etc/passwd"])
def test_a_wrong_url_is_said_and_never_asked_or_logged(tmp_path, caplog, url: str) -> None:
    p = _plugin(tmp_path, url=url)
    p._ask = Mock()
    p.look()
    p.on_callback("home_assistant:c", CHAT, 7, "cb")
    assert not p._ask.called and p.scheduled_tasks() == [] and not _ok(p)
    assert "not usable" in _state(p)[1]
    assert "not usable" in caplog.text and url not in caplog.text.replace("http://host:8123", "")


# ─── the screen ──────────────────────────────────────────────────────

def _screen(p: HomeAssistantPlugin, data: str) -> tuple[str, list[dict]]:
    p.on_callback(data, CHAT, 7, "cb")
    call = p.notifier.edit_message.call_args    # type: ignore[attr-defined]
    return call.args[2], [b for row in call.kwargs["buttons"] for b in row]


def test_the_screen_opens_it_checks_now_and_leads_back(tmp_path) -> None:
    p = _plugin(tmp_path, url=URL, link=LINK)
    p._ask = Mock(return_value=(200, MANIFEST))
    text, buttons = _screen(p, "home_assistant:v")
    assert "❔ not checked yet" in text and not p._ask.called
    assert "NetSentry only checks that it runs." in text
    assert buttons[0] == {"text": "🏡 Open Home Assistant", "url": LINK}
    assert [b["callback_data"] for b in buttons[1:]] == [
        "home_assistant:c", "integrations:l", "menu:h"]
    text, _ = _screen(p, "home_assistant:c")
    assert text.startswith("🏡 Home Assistant — ✅ works") and "Checked just now" in text
    assert LINK not in text and URL not in text


@pytest.mark.parametrize("config,opens", [
    ({"url": URL}, URL), ({"url": "http://127.0.0.1:8123"}, ""), ({"url": "http://[::1]:8123"}, ""),
    ({"url": "http://homeassistant:8123"}, ""), ({"url": URL, "link": "tg://x"}, ""),
    ({"url": "http://localhost:8123", "link": LINK}, LINK)])
def test_only_an_address_a_phone_can_open_gets_a_button(tmp_path, config, opens: str) -> None:
    text, rows = _plugin(tmp_path, **config).screen()
    urls = [b["url"] for row in rows for b in row if "url" in b]
    assert urls == ([opens] if opens else []) and ("set link in config.yaml" in text) is not opens


def test_no_address_in_the_log(tmp_path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    p = _plugin(tmp_path, url=URL, link=LINK)
    for error in (OSError(f"no route to {URL}"), ValueError(LINK), TimeoutError()):
        p._ask = Mock(side_effect=error)
        p.look()
    assert "192.0.2.10" not in caplog.text and "home.example.com" not in caplog.text
    assert "timeout after 10 s" in caplog.text
