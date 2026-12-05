"""/dns — encrypted DNS status, watchdog and the escape hatch, all offline."""

from __future__ import annotations

import json
import logging
import socket
import struct
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netsentry.core import dnsprobe
from netsentry.core.plugin import PluginContext
from netsentry.core.router import DnsSettings, parse_dns_settings
from netsentry.plugins import dns_privacy as mod
from netsentry.plugins.dns_privacy import DnsPrivacyPlugin

CHAT = 42

_TOML_ENC = """\
[dns]
  upstreams = [
    "127.0.0.1#5335"
  ] ### CHANGED, default = []
  domainNeeded = false
"""
_TOML_PLAIN = '[dns]\nupstreams = ["9.9.9.9", "149.112.112.112"]\n'


# ─── DNS packets ─────────────────────────────────────────────────

def _reply(qid: int, *, rcode: int = 0, ad: bool = False, answers: int = 1,
           qr: bool = True) -> bytes:
    flags = (0x8000 if qr else 0) | 0x0100 | 0x0080 | (0x0020 if ad else 0) | rcode
    return struct.pack(">HHHHHH", qid, flags, 1, answers, 0, 0) + b"\0" * 8


def test_query_packet_is_a_recursive_a_query_asking_for_ad() -> None:
    q = dnsprobe.build_query("example.org", 0x1234)
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", q[:12])
    assert (qid, qd, an, ns, ar) == (0x1234, 1, 0, 0, 0)
    assert flags & 0x0100 and flags & 0x0020 and not flags & 0x8000
    assert q[12:] == b"\x07example\x03org\x00" + struct.pack(">HH", 1, 1)


def test_bad_names_are_refused() -> None:
    with pytest.raises(ValueError):
        dnsprobe.encode_name("a..b")
    with pytest.raises(ValueError):
        dnsprobe.encode_name("x" * 64 + ".org")


def test_reply_header_gives_rcode_ad_and_answers() -> None:
    r = dnsprobe.parse_reply(_reply(7, ad=True, answers=2), 7)
    assert (r.rcode, r.ad, r.answers, r.rcode_name) == (0, True, 2, "NOERROR")
    r = dnsprobe.parse_reply(_reply(7, rcode=2, answers=0), 7)
    assert r.rcode_name == "SERVFAIL" and not r.ad
    for bad in (_reply(8), _reply(7, qr=False), b"\0" * 5):
        with pytest.raises(ValueError):
            dnsprobe.parse_reply(bad, 7)


def test_probe_against_a_local_udp_server() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve() -> None:
        data, addr = srv.recvfrom(512)
        qid = struct.unpack(">H", data[:2])[0]
        srv.sendto(_reply(qid ^ 1), addr)            # a stray reply is skipped
        srv.sendto(_reply(qid, ad=True), addr)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        p = dnsprobe.query("127.0.0.1", port, "example.org", timeout=2)
    finally:
        t.join(3)
        srv.close()
    assert p.ok and p.reply is not None and p.reply.ad
    assert p.describe().startswith("answers in")


def test_probe_reports_silence_instead_of_raising() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    try:
        p = dnsprobe.query("127.0.0.1", port, "example.org", timeout=0.2)
    finally:
        srv.close()
    assert not p.ok and not p.answered and p.error


# ─── /proc/net/tcp ───────────────────────────────────────────────

_PROC_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid
   0: 0100007F:14EF 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101
   1: 0200A8C0:D2F0 09090909:0355 01 00000000:00000000 02:000A7E2C 00000000   101
   2: 0200A8C0:D2F2 01010101:0355 01 00000000:00000000 02:000A7E2C 00000000   101
   3: 0200A8C0:D2F4 01010101:0355 06 00000000:00000000 00:00000000 00000000   101
   4: 0200A8C0:D2F6 01010101:01BB 01 00000000:00000000 00:00000000 00000000   101
"""


def test_proc_net_tcp_counts_established_connections_to_853(tmp_path: Path) -> None:
    assert dnsprobe.parse_proc_tcp(_PROC_TCP, 853) == 2
    (tmp_path / "tcp").write_text(_PROC_TCP)
    v6 = ("  sl  local_address                         remote_address                        st\n"
          "   0: 00000000000000000000000000000000:D000 00000000000000000000000001000000:0355 01\n")
    (tmp_path / "tcp6").write_text(v6)
    files = (str(tmp_path / "tcp"), str(tmp_path / "tcp6"))
    assert dnsprobe.established_to_port(853, files) == 3
    assert dnsprobe.established_to_port(853, (str(tmp_path / "missing"),)) is None


# ─── Pi-hole upstreams and the router ────────────────────────────

def test_upstreams_are_read_from_the_toml_and_classified(tmp_path: Path) -> None:
    f = tmp_path / "pihole.toml"
    f.write_text(_TOML_ENC)
    assert mod.read_upstreams(f) == ["127.0.0.1#5335"]
    assert mod.classify_upstreams(mod.read_upstreams(f), ["127.0.0.1#5335"]) == "encrypted"
    f.write_text(_TOML_PLAIN)
    assert mod.classify_upstreams(mod.read_upstreams(f), ["127.0.0.1#5335"]) == "plain"
    assert mod.classify_upstreams(["127.0.0.1#5335", "8.8.8.8"], ["127.0.0.1#5335"]) == "plain"
    assert mod.classify_upstreams([], ["127.0.0.1#5335"]) == "plain"
    f.write_text("not = [toml")
    assert mod.read_upstreams(f) is None
    assert mod.classify_upstreams(None, ["x"]) == "unknown"
    assert mod.read_upstreams(tmp_path / "missing.toml") is None


def test_router_fallback_parsing_and_warning() -> None:
    s = parse_dns_settings("DNS-SERVERS=192.0.2.2;9.9.9.9\nDNS-DYNAMIC=\nPEERDNS=false\n")
    assert s == DnsSettings(("192.0.2.2", "9.9.9.9"), (), False)
    assert mod.fallback_warning(s) == ""
    s = parse_dns_settings("DNS-SERVERS=192.0.2.2\r\nDNS-DYNAMIC=203.0.113.53,203.0.113.54\r\n"
                           "PEERDNS=true\r\n")
    assert s is not None and s.dynamic_servers == ("203.0.113.53", "203.0.113.54")
    assert mod.fallback_warning(s) == ("dynamic servers 203.0.113.53, 203.0.113.54; "
                                       "use-peer-dns is on")
    assert parse_dns_settings("DNS-SERVERS=1.1.1.1\nDNS-DYNAMIC=\nPEERDNS=\n").use_peer_dns is None
    assert parse_dns_settings("bad command name") is None
    assert mod.fallback_warning(None) == ""


def test_dnssec_verdict() -> None:
    def probe(rcode: int, ad: bool = False, answers: int = 1) -> dnsprobe.Probe:
        return dnsprobe.Probe("127.0.0.1", 5335, "x", dnsprobe.Reply(rcode, ad, answers))

    silent = dnsprobe.Probe("127.0.0.1", 5335, "x", None, error="timeout")
    assert mod.dnssec_verdict(probe(0, ad=True), probe(2, answers=0)) == "validating"
    assert mod.dnssec_verdict(probe(0, ad=False), probe(2, answers=0)) == "not validating"
    assert mod.dnssec_verdict(probe(0, ad=True), probe(0)) == "not validating"
    assert mod.dnssec_verdict(silent, probe(2)) == "unknown"


# ─── the plugin ──────────────────────────────────────────────────

def _ok(ad: bool = True) -> dnsprobe.Probe:
    return dnsprobe.Probe("127.0.0.1", 5335, "x", dnsprobe.Reply(0, ad, 1), latency_ms=12)


def _servfail() -> dnsprobe.Probe:
    return dnsprobe.Probe("127.0.0.1", 53, "x", dnsprobe.Reply(2, False, 0), latency_ms=3)


def _silent() -> dnsprobe.Probe:
    return dnsprobe.Probe("127.0.0.1", 5335, "x", None, error="no answer (timed out)")


class _Probes:
    """Stands in for dnsprobe.query: answers per (port, name)."""

    def __init__(self) -> None:
        self.resolver = _ok()
        self.pihole = _ok()
        self.broken = _servfail()

    def __call__(self, host: str, port: int, name: str, timeout: float) -> dnsprobe.Probe:
        if port == 53:
            return self.pihole
        return self.broken if name == "dnssec-failed.org" else self.resolver


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    probes = _Probes()
    monkeypatch.setattr(mod.dnsprobe, "query", probes)
    monkeypatch.setattr(mod.dnsprobe, "established_to_port", lambda port: 2)
    toml = tmp_path / "pihole.toml"
    toml.write_text(_TOML_ENC)
    (tmp_path / "helper").mkdir()
    state = tmp_path / "state" / "dns_privacy"
    state.mkdir(parents=True)
    router = Mock()
    router.dns_settings.return_value = DnsSettings(("192.0.2.2", "9.9.9.9"), (), False)
    ctx = PluginContext(
        name="dns_privacy", config={"pihole_toml": str(toml),
                                    "helper_dir": str(tmp_path / "helper"), "poll_s": 0,
                                    "result_wait_s": 5},
        router=router, notifier=Mock(), vault=Mock(),
        logger=logging.getLogger("test.dns_privacy"), state_dir=str(state))
    p = DnsPrivacyPlugin(ctx)
    p.on_load()
    spawned: list = []
    p._spawn = lambda func, *args: spawned.append((func, args))  # type: ignore[method-assign]
    return SimpleNamespace(p=p, probes=probes, toml=toml, tmp=tmp_path, spawned=spawned,
                           request=tmp_path / "state" / "power" / "request",
                           helper=tmp_path / "helper")


def _texts(p: DnsPrivacyPlugin) -> list[str]:
    out = []
    for m in p.notifier.mock_calls:
        if m[0] == "edit_message":
            out.append(m.args[2])
        elif m[0] in ("send_to", "notify"):
            out.append(m.args[1])
    return out


def _last_keys(p: DnsPrivacyPlugin) -> list[dict]:
    call = [m for m in p.notifier.mock_calls
            if m[0] in ("edit_message", "send_to", "notify")][-1]
    return [b for row in (call.kwargs.get("buttons") or []) for b in row]


def _notifies(p: DnsPrivacyPlugin) -> list:
    return [m for m in p.notifier.mock_calls if m[0] == "notify"]


def test_status_screen_all_good(env) -> None:
    env.p.on_command("/dns", "", CHAT)
    text = _texts(env.p)[-1]
    assert text.startswith("✅ Encrypted DNS — private")
    assert "Pi-hole upstream: encrypted (127.0.0.1#5335)" in text
    assert "Encrypted resolver (127.0.0.1:5335): answers in 12 ms" in text
    assert "DNSSEC: validating" in text
    assert "port 853): 2 open" in text
    assert "Router fallback: none — servers 192.0.2.2, 9.9.9.9" in text
    assert "What the ISP can still see" in text
    env.p.router.dns_settings.assert_called_once_with("ether1")
    assert [k["callback_data"] for k in _last_keys(env.p)] == ["dns_privacy:b:7",
                                                               "dns_privacy:s"]


def test_status_screen_warns_about_plain_upstream_and_router_fallback(env) -> None:
    env.toml.write_text(_TOML_PLAIN)
    env.probes.resolver = _ok(ad=False)
    env.p.router.dns_settings.return_value = DnsSettings(("192.0.2.2",), ("203.0.113.53",), True)
    env.p.on_command("/dns", "", CHAT)
    text = _texts(env.p)[-1]
    assert text.startswith("⚠️ Encrypted DNS — off")
    assert "UNENCRYPTED (9.9.9.9, 149.112.112.112)" in text
    assert "DNSSEC: not validating" in text
    assert "the ISP's DNS is back as a fallback (dynamic servers 203.0.113.53; " \
           "use-peer-dns is on)" in text
    assert _last_keys(env.p)[0]["callback_data"] == "dns_privacy:e"   # back to encrypted


def test_status_screen_survives_an_unreachable_router_and_a_dead_resolver(env) -> None:
    env.p.router.dns_settings.side_effect = OSError("ssh")
    env.probes.resolver = _silent()
    env.p.on_command("/dns", "", CHAT)
    text = _texts(env.p)[-1]
    assert text.startswith("🚨 Encrypted DNS — not answering")
    assert "Router fallback: unknown (router not reachable)" in text
    assert "DNSSEC: unknown" in text
    assert _last_keys(env.p)[0]["callback_data"] == "dns_privacy:p"


def test_watchdog_alerts_once_after_the_threshold_and_recovers_once(env) -> None:
    env.probes.resolver = _silent()
    env.probes.pihole = _servfail()            # Pi-hole replies: not its own outage
    env.p.watch()
    assert _notifies(env.p) == []              # one bad reading is a blip
    env.p.watch()
    alerts = _notifies(env.p)
    assert len(alerts) == 1 and alerts[0].args[0] == "urgent"
    assert alerts[0].args[1].startswith("🚨 Encrypted DNS — not answering")
    keys = [b["callback_data"] for row in alerts[0].kwargs["buttons"] for b in row]
    assert keys == ["dns_privacy:p", "dns_privacy:o"]
    env.p.watch()
    env.p.watch()
    assert len(_notifies(env.p)) == 1          # still down: no second alert
    health = {c.name: c for c in env.p.health()}
    assert not health[mod.CHECK_RESOLVER].ok and health[mod.CHECK_RESOLVER].notified

    env.probes.resolver = _ok()
    env.p.watch()
    rec = _notifies(env.p)[1:]
    assert len(rec) == 1 and rec[0].args[0] == "recovery"  # no self_check loaded: we say it
    env.p.watch()
    assert len(_notifies(env.p)) == 2
    state = json.loads((env.tmp / "state" / "dns_privacy" / "watch.json").read_text())
    assert state["alerted"] == {} and state["streak"] == {}


def test_recovery_in_plain_mode_offers_back_to_encrypted(env) -> None:
    env.probes.resolver = _silent()
    env.p.watch()
    env.p.watch()
    env.toml.write_text(_TOML_PLAIN)           # the owner switched meanwhile
    env.probes.resolver = _ok()
    env.p.watch()
    rec = _notifies(env.p)[-1]
    assert "answers again" in rec.args[1] and "still uses unencrypted" in rec.args[1]
    keys = [b["callback_data"] for row in rec.kwargs["buttons"] for b in row]
    assert keys[0] == "dns_privacy:e"


def test_pihole_down_is_its_own_alert_without_the_switch_button(env) -> None:
    env.probes.pihole = _silent()
    env.p.watch()
    env.p.watch()
    alerts = _notifies(env.p)
    assert len(alerts) == 1 and "Pi-hole — not answering DNS" in alerts[0].args[1]
    keys = [b["callback_data"] for row in alerts[0].kwargs["buttons"] for b in row]
    assert keys == ["dns_privacy:o"]
    env.probes.pihole = _ok()
    env.p.watch()
    assert "Pi-hole — answers again" in _notifies(env.p)[-1].args[1]


def test_with_the_self_check_watchdog_the_recovery_is_left_to_it(env) -> None:
    env.p.ctx._all_plugins = [SimpleNamespace(ctx=SimpleNamespace(name="self_check"))]  # type: ignore[attr-defined]
    env.p.ctx.events = Mock()
    env.probes.resolver = _silent()
    env.p.watch()
    env.p.watch()
    env.p.ctx.events.publish.assert_called_once_with("health.alerted",
                                                     {"check": mod.CHECK_RESOLVER})
    env.probes.resolver = _ok()
    env.p.watch()
    assert len(_notifies(env.p)) == 1          # only the alert


def test_switch_to_plain_needs_a_confirm_and_then_writes_the_word(env) -> None:
    env.p.on_callback("dns_privacy:p", CHAT, 7, "cb")
    assert not env.request.exists()            # first tap only asks
    assert "ISP can see every lookup" in _texts(env.p)[-1]
    assert [k["callback_data"] for k in _last_keys(env.p)] == ["dns_privacy:p:go",
                                                               "dns_privacy:x"]
    env.p.on_callback("dns_privacy:x", CHAT, 7, "cb")
    assert not env.request.exists() and _texts(env.p)[-1] == "✖ Nothing changed."

    env.p.on_callback("dns_privacy:p:go", CHAT, 7, "cb")
    assert env.request.read_bytes() == b"dns-plain\n"
    assert "Switching Pi-hole to unencrypted DNS" in _texts(env.p)[-1]
    env.p.on_callback("dns_privacy:p:go", CHAT, 7, "cb")      # a double tap
    assert "already on its way" in _texts(env.p)[-1]

    env.request.unlink()                       # the helper consumed it and answered
    (env.helper / "result.json").write_text(json.dumps({
        "action": "dns-plain", "exit": 0, "started": time.time() + 1,
        "finished": time.time() + 2, "upstreams": ["9.9.9.9", "149.112.112.112"]}))
    func, args = env.spawned[0]
    func(*args)
    assert _texts(env.p)[-1].startswith("✅ Pi-hole now uses unencrypted DNS")
    env.toml.write_text(_TOML_PLAIN)
    health = {c.name: c for c in env.p.health()}
    up = health[mod.CHECK_UPSTREAM]
    assert not up.ok and up.notified and "switched by you" in up.detail


def test_back_to_encrypted_refused_by_the_helper(env) -> None:
    env.p.on_callback("dns_privacy:e", CHAT, 7, "cb")
    assert env.request.read_bytes() == b"dns-encrypted\n"
    env.request.unlink()
    (env.helper / "result.json").write_text(json.dumps({
        "action": "dns-encrypted", "exit": None, "refused": True,
        "error": ["the DNS server on 127.0.0.1:5335 does not answer"],
        "started": time.time() + 1, "finished": time.time() + 2}))
    func, args = env.spawned[0]
    func(*args)
    assert _texts(env.p)[-1].startswith("✖ Not switched back")
    assert _last_keys(env.p)[0]["callback_data"] == "dns_privacy:e"


def test_without_the_helper_nothing_is_requested(env) -> None:
    env.helper.rmdir()
    env.p.on_callback("dns_privacy:e", CHAT, 7, "cb")
    assert not env.request.exists()
    assert "root helper isn't installed" in _texts(env.p)[-1]


def test_unencrypted_upstream_not_chosen_by_the_owner_is_a_real_problem(env) -> None:
    env.toml.write_text(_TOML_PLAIN)
    health = {c.name: c for c in env.p.health()}
    up = health[mod.CHECK_UPSTREAM]
    assert not up.ok and not up.notified and "UNENCRYPTED" in up.detail
    assert health[mod.CHECK_RESOLVER].ok
