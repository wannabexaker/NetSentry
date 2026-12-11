"""VirusTotal lookups: what may be sent, the HTTP client (offline, fake opener),
cache and limits, the plugin's screens and buttons, and that the key never
shows up anywhere but the request header."""

from __future__ import annotations

import http.server
import io
import json
import logging
import secrets
import threading
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from netsentry.core import ui
from netsentry.core import virustotal as vt
from netsentry.core.plugin import PluginContext
from netsentry.plugins.virustotal import VirusTotalPlugin

CHAT = 42
DAY0 = 1_765_411_200.0          # 2025-12-11 00:00 UTC


def _key() -> str:
    return secrets.token_hex(32)          # built at run time: never a literal


def _body(malicious: int = 0, *, analysed: bool = True, **attrs) -> bytes:
    a = {"last_analysis_stats": {"malicious": malicious, "suspicious": 0,
                                 "harmless": 60, "undetected": 20, "timeout": 0},
         "reputation": -3, "total_votes": {"harmless": 1, "malicious": 2},
         "last_analysis_results": {"EngA": {"category": "malicious", "engine_name": "EngA"},
                                   "EngB": {"category": "harmless", "engine_name": "EngB"}},
         "categories": {"v1": "phishing", "v2": "Phishing", "v3": "malware"}}
    if analysed:
        a["last_analysis_date"] = DAY0 - 3600
    a.update(attrs)
    return json.dumps({"data": {"id": "x", "type": "domain", "attributes": a}}).encode()


class _Resp:
    def __init__(self, data: bytes, status: int = 200) -> None:
        self._data = data
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._data if n < 0 else self._data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a) -> None:
        return None


class FakeOpener:
    """Answers each request with the next item: bytes (200) or an int (HTTP error)."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.requests: list = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        a = self.answers.pop(0) if self.answers else _body()
        if isinstance(a, Exception):
            raise a
        if isinstance(a, tuple):
            status, code = a
            body = json.dumps({"error": {"code": code, "message": "x"}}).encode()
            raise urllib.error.HTTPError(req.full_url, status, "err", {}, io.BytesIO(body))
        return _Resp(a)


class Clock:
    def __init__(self, t: float = DAY0 + 10 * 3600) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _client(tmp_path: Path, opener: FakeOpener, *, key: str | None = "",
            clock: Clock | None = None, **kw) -> vt.VirusTotalClient:
    k = _key() if key == "" else key
    return vt.VirusTotalClient(lambda: k, tmp_path, opener=opener,
                               clock=clock or Clock(), **kw)


# ─── what may be looked up ─────────────────────────────────────────

@pytest.mark.parametrize("text", [
    "10.1.2.3", "172.16.0.1", "192.168.0.5", "192.168.216.5", "100.100.100.100",
    "127.0.0.1", "169.254.1.1", "224.0.0.251", "0.0.0.0", "192.0.2.1", "203.0.113.9",
    "::1", "fe80::1", "fd7a:115c:a1e0::1", "::ffff:10.0.0.1", "2001:db8::1",
    "printer.local", "x.lan", "1.2.0.192.in-addr.arpa", "google.com.onion",
    "pi.tail1234.ts.net", "box.home.arpa", "single", "a..example.com",
    "bücher.example", "nas.internal", "",
])
def test_inside_private_and_local_targets_are_refused(text: str) -> None:
    assert isinstance(vt.check_target(text), vt.Refusal)


@pytest.mark.parametrize("text,kind,value", [
    ("8.8.8.8", "ip", "8.8.8.8"),
    ("2606:4700::1111", "ip", "2606:4700::1111"),
    ("Example.COM.", "domain", "example.com"),
    ("xn--bcher-kva.com", "domain", "xn--bcher-kva.com"),
    ("::ffff:8.8.4.4", "ip", "8.8.4.4"),
])
def test_outside_targets_are_normalised(text: str, kind: str, value: str) -> None:
    assert vt.check_target(text) == vt.Target(kind, value)


def test_never_check_takes_addresses_networks_and_names() -> None:
    never = ["8.8.8.0/24", "example.org", "9.9.9.9"]
    assert isinstance(vt.check_target("8.8.8.8", never), vt.Refusal)
    assert isinstance(vt.check_target("9.9.9.9", never), vt.Refusal)
    assert isinstance(vt.check_target("cdn.example.org", never), vt.Refusal)
    assert vt.check_target("example.net", never) == vt.Target("domain", "example.net")


def test_the_main_domain_is_the_default_scope() -> None:
    assert vt.main_domain(vt.Target("domain", "a.b.example.co.uk")).value == "example.co.uk"
    assert vt.main_domain(vt.Target("domain", "cdn.example.com")).value == "example.com"
    assert vt.main_domain(vt.Target("ip", "8.8.8.8")).value == "8.8.8.8"


# ─── HTTP ──────────────────────────────────────────────────────────

def test_a_report_is_parsed_and_the_key_goes_only_in_the_header(tmp_path: Path) -> None:
    key = _key()
    op = FakeOpener(_body(5))
    c = _client(tmp_path, op, key=key)
    r = c.lookup(vt.Target("domain", "example.com"))
    assert r.status == vt.OK and r.malicious == 5 and r.harmless == 60
    assert r.flagged_by == ["EngA"] and r.categories == ["phishing", "malware"]
    assert r.reputation == -3 and r.votes_malicious == 2
    req = op.requests[0]
    assert req.get_method() == "GET" and req.data is None
    assert req.full_url == "https://www.virustotal.com/api/v3/domains/example.com"
    assert key not in req.full_url
    assert req.unredirected_hdrs.get("X-apikey") == key
    assert "X-apikey" not in req.headers                 # never copied to a redirect


def test_hostile_strings_are_cleaned_and_cut(tmp_path: Path) -> None:
    hostile = _body(0, as_owner="<b>Evil</b> & co‮\nline2" + "x" * 200,
                    country="US<script>", registrar="R\u0000eg",
                    last_analysis_results={"e": {"category": "malicious",
                                                 "engine_name": "x" * 500}})
    r = _client(tmp_path, FakeOpener(hostile)).lookup(vt.Target("ip", "8.8.8.8"))
    assert "\n" not in r.as_owner and "‮" not in r.as_owner and len(r.as_owner) <= 60
    assert r.country == "" and r.registrar == "R eg" and r.flagged_by == ["x" * 40]


def test_refused_key_stops_further_calls_until_the_key_changes(tmp_path: Path) -> None:
    key = {"v": _key()}
    op = FakeOpener((401, "WrongCredentialsError"), _body())
    c = vt.VirusTotalClient(lambda: key["v"], tmp_path, opener=op, clock=Clock())
    t = vt.Target("domain", "example.com")
    assert c.lookup(t).error == "refused"
    assert c.lookup(t).error == "refused" and len(op.requests) == 1
    assert c.key_refused_at() > 0
    key["v"] = _key()
    assert c.key_refused_at() == 0
    assert c.lookup(t).status == vt.OK and len(op.requests) == 2


def test_not_found_is_cached_for_six_hours(tmp_path: Path) -> None:
    clock = Clock()
    op = FakeOpener((404, "NotFoundError"), _body())
    c = _client(tmp_path, op, clock=clock)
    t = vt.Target("domain", "example.com")
    assert c.lookup(t).status == vt.NONE
    clock.t += 5 * 3600
    again = c.lookup(t)
    assert again.status == vt.NONE and again.cached and len(op.requests) == 1
    clock.t += 2 * 3600
    assert c.lookup(t).status == vt.OK and len(op.requests) == 2


def test_daily_quota_from_virustotal_waits_until_utc_midnight(tmp_path: Path) -> None:
    clock = Clock()
    op = FakeOpener((429, "QuotaExceededError"))
    c = _client(tmp_path, op, clock=clock)
    r = c.lookup(vt.Target("domain", "example.com"))
    assert r.error == "daily" and r.retry_in_s == 14 * 3600
    assert c.lookup(vt.Target("domain", "example.net")).error == "daily"
    assert len(op.requests) == 1 and c.left_today() == 0
    clock.t = DAY0 + 86400 + 60
    assert c.lookup(vt.Target("domain", "example.net")).status == vt.OK


def test_too_many_requests_pauses_a_minute(tmp_path: Path) -> None:
    clock = Clock()
    op = FakeOpener((429, "TooManyRequestsError"))
    c = _client(tmp_path, op, clock=clock)
    assert c.lookup(vt.Target("domain", "example.com")).error == "minute"
    clock.t += 61
    assert c.lookup(vt.Target("domain", "example.com")).status == vt.OK


@pytest.mark.parametrize("answer,error", [
    ((503, "TransientError"), "busy"),
    ((400, "InvalidArgumentError"), "bad_request"),
    ((302, ""), "no_answer"),
    (TimeoutError("slow"), "no_answer"),
    (b"not json", "bad_answer"),
    (b"x" * (vt.MAX_BODY + 10), "bad_answer"),
], ids=["busy", "bad_request", "redirect", "timeout", "not_json", "too_large"])
def test_failures_are_one_sentence_and_never_retried(tmp_path: Path, answer, error) -> None:
    op = FakeOpener(answer)
    r = _client(tmp_path, op).lookup(vt.Target("domain", "example.com"))
    assert r.status == vt.ERROR and r.error == error and len(op.requests) == 1


def test_the_minute_bucket_and_the_daily_budget(tmp_path: Path) -> None:
    clock = Clock()
    op = FakeOpener()
    c = _client(tmp_path, op, clock=clock, daily_budget=6)
    for i in range(4):
        assert c.lookup(vt.Target("domain", f"e{i}.example.com")).status == vt.OK
    r = c.lookup(vt.Target("domain", "e9.example.com"))
    assert r.error == "minute" and len(op.requests) == 4
    assert c.lookup(vt.Target("domain", "e0.example.com")).cached     # the cache is free
    clock.t += 61
    for i in (5, 6):
        c.lookup(vt.Target("domain", f"e{i}.example.com"))
    r = c.lookup(vt.Target("domain", "e7.example.com"))
    assert r.error == "daily" and len(op.requests) == 6 and c.left_today() == 0


def test_no_key_and_a_malformed_key_send_nothing(tmp_path: Path) -> None:
    op = FakeOpener()
    assert _client(tmp_path, op, key=None).lookup(
        vt.Target("domain", "example.com")).error == "no_key"
    assert _client(tmp_path, op, key="short").lookup(
        vt.Target("domain", "example.com")).error == "bad_key"
    assert op.requests == []


def test_the_key_and_the_target_never_reach_the_log(tmp_path: Path, caplog) -> None:
    key = _key()
    caplog.set_level(logging.DEBUG)
    c = _client(tmp_path, FakeOpener(_body(), (401, "WrongCredentialsError")), key=key)
    c.lookup(vt.Target("domain", "secret-name.example.com"))
    c.lookup(vt.Target("domain", "other.example.com"), fresh=True)
    assert key not in caplog.text
    assert "secret-name" not in caplog.text
    for f in tmp_path.iterdir():
        assert key not in f.read_text(encoding="utf-8")


def test_a_real_socket_sees_one_get_with_the_header(tmp_path: Path) -> None:
    seen: list = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.command, self.path, self.headers.get("x-apikey"),
                         self.headers.get("Content-Length")))
            data = _body(1)
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        key = _key()
        c = vt.VirusTotalClient(lambda: key, tmp_path, clock=Clock(),
                                opener=vt.default_opener(),
                                base=f"http://127.0.0.1:{srv.server_port}/api/v3")
        r = c.lookup(vt.Target("ip", "8.8.8.8"))
    finally:
        srv.shutdown()
    assert r.malicious == 1
    assert seen == [("GET", "/api/v3/ip_addresses/8.8.8.8", key, None)]


def test_a_redirect_is_not_followed(tmp_path: Path) -> None:
    hits: list = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append((self.path, self.headers.get("x-apikey")))
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = vt.VirusTotalClient(_key, tmp_path, clock=Clock(), opener=vt.default_opener(),
                                base=f"http://127.0.0.1:{srv.server_port}/api/v3")
        r = c.lookup(vt.Target("ip", "8.8.8.8"))
    finally:
        srv.shutdown()
    assert r.status == vt.ERROR and len(hits) == 1


# ─── the plugin ────────────────────────────────────────────────────

class FakeNotifier:
    def __init__(self) -> None:
        self.sent: list = []
        self.edited: list = []
        self.answered: list = []

    def send_to(self, chat_id, text, *, buttons=None, html=False, **_):
        self.sent.append((text, buttons))
        return True

    def edit_message(self, chat_id, message_id, text, buttons=None, *, html=False):
        self.edited.append((text, buttons))

    def answer_callback(self, cb, text=""):
        self.answered.append(text)


def _plugin(tmp_path: Path, *, key: str | None = "", opener: FakeOpener | None = None,
            others=(), config: dict | None = None) -> VirusTotalPlugin:
    k = _key() if key == "" else key
    vault = Mock()
    vault.get.side_effect = lambda name, default=None: k if name == vt.KEY_NAME else default
    vault.key_path = vault.vault_path = None
    state = tmp_path / "virustotal"
    state.mkdir(exist_ok=True)
    ctx = PluginContext(name="virustotal", config=config or {},
                        router=SimpleNamespace(host="192.0.2.1"), notifier=FakeNotifier(),
                        vault=vault, logger=logging.getLogger("test.vt"),
                        state_dir=str(state))
    p = VirusTotalPlugin(ctx)
    p.on_load()
    p.client._opener = opener or FakeOpener()
    p._background = lambda func, *a: func(*a)
    ctx._all_plugins = [p, *others]  # type: ignore[attr-defined]
    return p


def _keys(rows) -> list[dict]:
    return [b for row in (rows or []) for b in row]


def test_button_only_for_outside_targets_and_fits_telegram(tmp_path: Path) -> None:
    p = _plugin(tmp_path)
    assert p.button("192.168.50.5") is None and p.button("printer.local") is None
    assert p.button("192.0.2.1") is None                      # the router
    b = p.button("example.com")
    assert b["callback_data"] == "virustotal:c:dexample.com"
    long = "a" * 50 + ".very-long-subdomain-name.example.com"
    b = p.button(long, back="who_asked:c:" + "x" * 40)
    assert b["callback_data"].startswith("virustotal:c:#")
    assert len(b["callback_data"].encode()) <= 64


def test_a_tap_answers_with_the_main_domain_and_follow_ups(tmp_path: Path) -> None:
    who = SimpleNamespace(ctx=SimpleNamespace(name="who_asked"),
                          block_button=lambda d: ui.button(f"⛔ Block {d}", "who_asked:b:" + d),
                          ask_button=lambda d: ui.button("🔎 Who asked?", "who_asked:q:" + d))
    threats = SimpleNamespace(ctx=SimpleNamespace(name="threat_detector"),
                              trust_button=lambda d: ui.button(f"✅ Trust {d}",
                                                               "threat_detector:allow:" + d),
                              api_recent_findings=lambda: [])
    op = FakeOpener(_body(7))
    p = _plugin(tmp_path, opener=op, others=[who, threats])
    p.on_callback("virustotal:c:dcdn.example.com", CHAT, 5, "cb")
    assert op.requests[0].full_url.endswith("/domains/example.com")
    text, rows = p.notifier.sent[-1]
    assert text.startswith("<b>⚠️ example.com — 7 of 87 engines flag it</b>")
    assert "main domain example.com, not the full name cdn.example.com" in text
    labels = [b["text"] for b in _keys(rows)]
    assert labels[:2] == ["🌐 Open on VirusTotal", "🔍 Check full name"]
    assert "⛔ Block example.com" in labels and "✅ Trust example.com" in labels
    assert "🔎 Who asked?" in labels
    url = next(b for b in _keys(rows) if "url" in b)["url"]
    assert url == "https://www.virustotal.com/gui/domain/example.com"
    full = next(b for b in _keys(rows) if b["text"] == "🔍 Check full name")
    p.on_callback(full["callback_data"], CHAT, 6, "cb2")
    assert op.requests[1].full_url.endswith("/domains/cdn.example.com")
    for b in _keys(rows):
        assert len(b.get("callback_data", "").encode()) <= 64


def test_without_a_key_the_button_opens_how_to_set_it(tmp_path: Path) -> None:
    op = FakeOpener()
    p = _plugin(tmp_path, key=None, opener=op)
    assert p.button("example.com") is not None
    p.on_callback("virustotal:c:dexample.com", CHAT, 5, "cb")
    text, _ = p.notifier.sent[-1]
    assert "VirusTotal key not set" in text and "netsentry secret set VIRUSTOTAL_API_KEY" in text
    assert op.requests == []
    p.on_command("/vt", "", CHAT)
    assert "VirusTotal key not set" in p.notifier.sent[-1][0]
    assert p.health() == []
    assert p.integrations()[0].state == "off"


def test_a_key_set_later_works_without_a_restart(tmp_path: Path, monkeypatch) -> None:
    from netsentry.core.vault import Vault
    key_path, vault_path = tmp_path / "k", tmp_path / "v"
    v = Vault(key_path, vault_path)
    v.init()
    p = _plugin(tmp_path, key=None)
    p.vault = Vault(key_path, vault_path)
    p.vault.get("anything")                       # the process's copy is now cached
    assert not p.has_key()
    Vault(key_path, vault_path).set(vt.KEY_NAME, _key())
    assert p.has_key()


def test_refs_survive_a_reload_and_an_unknown_ref_says_too_old(tmp_path: Path) -> None:
    p = _plugin(tmp_path)
    data = p.button("example.com", back="device_modes:al:tok:0")["callback_data"]
    p2 = _plugin(tmp_path, opener=FakeOpener(_body()))
    p2.on_callback(data, CHAT, 5, "cb")
    text, rows = p2.notifier.sent[-1]
    assert "example.com" in text
    assert _keys(rows)[-2]["callback_data"] == "device_modes:al:tok:0"     # its Back
    p2.on_callback("virustotal:c:#deadbeef", CHAT, 5, "cb")
    assert "too old" in p2.notifier.sent[-1][0]


def test_the_typed_form_refuses_inside_names_and_checks_outside_ones(tmp_path: Path) -> None:
    op = FakeOpener(_body())
    p = _plugin(tmp_path, opener=op)
    p.on_command("/vt", "nas.lan", CHAT)
    assert "local, private or Tailscale" in p.notifier.sent[-1][0] and op.requests == []
    p.on_command("/vt", "8.8.8.8", CHAT)
    assert op.requests[0].full_url.endswith("/ip_addresses/8.8.8.8")


def test_home_lists_flagged_and_recent_and_health_counts(tmp_path: Path) -> None:
    threats = SimpleNamespace(ctx=SimpleNamespace(name="threat_detector"),
                              api_recent_findings=lambda: [{"subject": "bad.example.com"},
                                                           {"subject": "192.168.0.9"}])
    p = _plugin(tmp_path, others=[threats], config={"daily_budget": 10})
    p.on_callback("virustotal:c:dexample.net", CHAT, 1, "cb")
    text, rows = p.home_screen()
    assert "9 of 10 checks left today" in text
    labels = [b["text"] for b in _keys(rows)]
    assert "🧪 bad.example.com" in labels and not any("192.168" in x for x in labels)
    assert "🕘 example.net" in labels
    assert p.health()[0].ok and p.health()[0].detail == "9 checks left today"
    assert p.integrations()[0].state == "ok"


def test_a_refused_key_shows_in_health(tmp_path: Path) -> None:
    p = _plugin(tmp_path, opener=FakeOpener((403, "ForbiddenError")))
    p.on_callback("virustotal:c:dexample.net", CHAT, 1, "cb")
    assert "refused the key" in p.notifier.sent[-1][0]
    assert not p.health()[0].ok and p.integrations()[0].state == "bad"


def test_sent_messages_never_carry_the_key(tmp_path: Path) -> None:
    key = _key()
    p = _plugin(tmp_path, key=key, opener=FakeOpener(_body(), (401, "x")))
    p.on_callback("virustotal:c:dexample.net", CHAT, 1, "cb")
    p.on_callback("virustotal:r:dexample.net", CHAT, 1, "cb")
    p.on_command("/vt", "", CHAT)
    p.on_callback("virustotal:k", CHAT, 1, "cb")
    for text, rows in p.notifier.sent + p.notifier.edited:
        assert key not in text and key not in json.dumps(rows)


# ─── the CLI ───────────────────────────────────────────────────────

def test_secret_set_without_a_value_asks_hidden(tmp_path: Path, monkeypatch) -> None:
    from netsentry import cli
    from netsentry.core.vault import Vault
    monkeypatch.setenv("NETSENTRY_CONFIG_DIR", str(tmp_path))
    Vault().init()
    key = _key()
    result = CliRunner().invoke(cli.main, ["secret", "set", vt.KEY_NAME],
                                input=f"{key}\n{key}\n")
    assert result.exit_code == 0, result.output
    assert key not in result.output
    assert Vault().get(vt.KEY_NAME) == key
