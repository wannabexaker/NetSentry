"""Who bypasses Pi-hole: the router parser, classification, the day store,
the once-only alert and the report — all offline."""

from __future__ import annotations

import json
import logging
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netsentry.core import dns_bypass as bp
from netsentry.core import ui
from netsentry.core.plugin import PluginContext
from netsentry.core.router import (
    DhcpLease,
    DnsFlow,
    DnsSettings,
    MikroTikRouter,
    dns_connections_command,
    parse_dns_connections,
)
from netsentry.plugins import dns_privacy as mod
from netsentry.plugins.dns_privacy import DnsPrivacyPlugin

CHAT = 42
MAC_A = "02:00:5E:10:00:01"
MAC_B = "02:00:5E:10:00:02"

_TERSE = (
    " 0  SAC  protocol=udp src-address=192.0.2.241 src-port=41642 dst-address=198.51.100.7 "
    "dst-port=53 reply-src-address=198.51.100.7 reply-src-port=53 "
    "reply-dst-address=203.0.113.9 reply-dst-port=41642 timeout=2m47s "
    "orig-packets=9 069 orig-bytes=612 340 repl-packets=9 001\n"
    " 1 SACFs protocol=tcp src-address=192.0.2.15:50123 dst-address=1.1.1.1:443 "
    "timeout=23h59m orig-packets=12\n"
    " 2  SAC  protocol=udp src-address=192.0.2.30 dst-address=198.51.100.9 timeout=10s\n"
    "garbage line without fields\n"
    " 3  SAC  protocol=tcp src-address=192.0.2.31 src-port=40000 dst-address=203.0.113.53 "
    "dst-port=853\n"
)


# ─── the router read ─────────────────────────────────────────────

def test_terse_parser_reads_fields_numbers_with_spaces_and_ports_in_addresses() -> None:
    flows = parse_dns_connections(_TERSE)
    assert len(flows) == 3                       # line 2 has no port, line 4 is noise
    a, b, c = flows
    assert a == DnsFlow("udp", "192.0.2.241", 41642, "198.51.100.7", 53, 9069, "198.51.100.7")
    assert (b.src, b.src_port, b.dst, b.dst_port, b.orig_packets) == \
        ("192.0.2.15", 50123, "1.1.1.1", 443, 12)
    assert (c.dst_port, c.orig_packets, c.reply_src) == (853, 0, "")
    assert parse_dns_connections("") == []


def test_query_is_read_only_and_only_carries_valid_ipv4_doh_addresses() -> None:
    cmd = dns_connections_command(("9.9.9.9", "1.1.1.1", "x; /system reboot", "2001:db8::1"))
    assert cmd.startswith("/ip firewall connection print terse without-paging where (")
    assert 'dst-address~"^(9[.]9[.]9[.]9|1[.]1[.]1[.]1)"' in cmd
    assert "reboot" not in cmd and "2001" not in cmd
    assert "dst-port=443" not in dns_connections_command(())


def test_mikrotik_dns_connections_keeps_443_only_to_listed_addresses(monkeypatch) -> None:
    r = MikroTikRouter("192.0.2.1", "user", "/dev/null")
    out = _TERSE + (" 4 SAC protocol=tcp src-address=192.0.2.15 src-port=1 "
                    "dst-address=1.1.1.10 dst-port=443\n")
    monkeypatch.setattr(r, "_ssh", lambda cmd, timeout=10: (0, out))
    flows = r.dns_connections(("1.1.1.1",))
    assert [f.dst for f in flows] == ["198.51.100.7", "1.1.1.1", "203.0.113.53"]
    monkeypatch.setattr(r, "_ssh", lambda cmd, timeout=10: (255, ""))
    assert r.dns_connections(("1.1.1.1",)) is None


# ─── classification ──────────────────────────────────────────────

def _flow(src: str = "192.0.2.20", dst: str = "198.51.100.7", port: int = 53,
          reply: str = "") -> DnsFlow:
    return DnsFlow("udp", src, 40000, dst, port, 1, reply)


@pytest.mark.parametrize("flow, expected", [
    (_flow(), bp.PLAIN),
    (_flow(port=853), bp.DOT),
    (_flow(dst="1.1.1.1", port=443), bp.DOH),
    (_flow(dst="198.51.100.80", port=443), None),           # ordinary HTTPS
    (_flow(dst=bp.TAILSCALE_DNS), bp.TAILSCALE_OFF),
    (_flow(dst="192.0.2.53"), None),                         # Pi-hole
    (_flow(reply="192.0.2.53"), None),                       # dst-nat redirected to Pi-hole
    (_flow(src="192.0.2.1"), None),                          # the router itself
    (_flow(dst="192.0.2.1"), None),                          # to the router
    (_flow(src="8.8.4.4", dst="192.0.2.99"), None),          # the internet knocking
])
def test_classification(flow: DnsFlow, expected: str | None) -> None:
    assert bp.classify_flow(flow, {"192.0.2.53"}, {"192.0.2.1"}, {"1.1.1.1"}) == expected


# ─── the day store ───────────────────────────────────────────────

def _ts(day: int, hour: int, minute: int = 0) -> float:
    return datetime(2026, 12, day, hour, minute).timestamp()


def test_record_dedupes_within_a_sample_and_builds_the_histogram() -> None:
    days: dict = {}
    h = bp.Hit("192.0.2.20", MAC_A.lower(), "phone", bp.PLAIN, "198.51.100.7")
    assert bp.record(days, [h, h, h], _ts(5, 2)) == 1           # 3 connections, 1 sample
    bp.record(days, [h], _ts(5, 3))
    slot = days["2026-12-05"][f"192.0.2.20|{MAC_A}"]["c"]["plain"]["198.51.100.7"]
    assert slot["n"] == 2 and slot["h"][2] == 1 and slot["h"][3] == 1
    assert slot["first"] == _ts(5, 2) and slot["last"] == _ts(5, 3)


def test_prune_keeps_only_the_last_days() -> None:
    days = {"2026-11-01": {}, "2026-11-06": {}, "2026-12-05": {}, "junk": {}}
    bp.prune(days, 30, date(2026, 12, 5))
    assert sorted(days) == ["2026-11-06", "2026-12-05"]


def test_summarize_periods_and_order() -> None:
    days: dict = {}
    plain = bp.Hit("192.0.2.20", MAC_A, "", bp.PLAIN, "198.51.100.7")
    ts = bp.Hit("192.0.2.21", MAC_B, "", bp.TAILSCALE_OFF, bp.TAILSCALE_DNS)
    doh = bp.Hit("192.0.2.22", "", "", bp.DOH, "1.1.1.1")
    for _ in range(5):
        bp.record(days, [ts], _ts(5, 10))
    bp.record(days, [plain, doh], _ts(5, 11))
    bp.record(days, [doh], _ts(5, 12))
    bp.record(days, [plain], _ts(1, 9))                     # 5 days ago
    rows = bp.summarize(days, 1, date(2026, 12, 5))
    assert [(r.cat, r.samples) for r in rows] == [("doh", 2), ("plain", 1),
                                                  ("tailscale-off", 5)]
    week = bp.summarize(days, 7, date(2026, 12, 5))
    assert [r.samples for r in week if r.cat == "plain"] == [2]


def test_active_hours_words() -> None:
    h = [0] * 24
    assert bp.active_hours(h) == ""
    h[14] = 5
    assert bp.active_hours(h) == "mostly around 14:00"
    h = [0] * 24
    h[2], h[3], h[10] = 4, 4, 1
    assert bp.active_hours(h) == "mostly 02:00–04:00"
    h = [0] * 24
    h[23], h[0], h[12] = 5, 5, 2                 # wraps at midnight
    assert bp.active_hours(h) == "mostly 23:00–01:00"
    assert bp.active_hours([1] * 24) == "spread over the day"


def test_device_names() -> None:
    assert bp.device_name("192.0.2.20", MAC_A, tag="Kitchen plug", host="esp") == "Kitchen plug"
    assert bp.device_name("192.0.2.20", MAC_A, host="esp-1") == "esp-1"
    assert bp.device_name("192.0.2.20", MAC_A.lower()) == \
        "unnamed device 192.0.2.20 (MAC 02:00:5E…)"
    assert bp.device_name("192.0.2.20", "") == "unnamed device 192.0.2.20"


def test_report_fits_telegram_and_says_how_many_were_left_out() -> None:
    days: dict = {}
    hits = [bp.Hit(f"192.0.2.{i}", "", f"some-long-device-host-name-{i:03d}", bp.PLAIN,
                   f"198.51.100.{i}") for i in range(1, 200)]
    bp.record(days, hits, _ts(5, 2))
    rows = bp.summarize(days, 7, date(2026, 12, 5))
    names = {bp.device_key(r.ip, r.mac): r.host for r in rows}
    text = bp.report_text(rows, names, 7, datetime(2026, 12, 5, 12))
    assert ui.tg_len(text) <= ui.TELEGRAM_TEXT_LIMIT
    assert text.startswith("⚠️ Who bypasses Pi-hole — 199 devices, last 7 days")
    assert "more" in text and "Tailscale off = " in text
    empty = bp.report_text([], {}, 1, datetime(2026, 12, 5, 12), sampling_on=False)
    assert empty.startswith("✅ Who bypasses Pi-hole — nobody, today")
    assert "Sampling is off" in empty


# ─── the plugin ──────────────────────────────────────────────────

@pytest.fixture()
def env(tmp_path: Path):
    state = tmp_path / "state" / "dns_privacy"
    state.mkdir(parents=True)
    router = Mock()
    router.dns_settings.return_value = DnsSettings(("192.0.2.53",), (), False)
    router.dhcp_leases.return_value = [DhcpLease(MAC_A, "192.0.2.20", "phone-a"),
                                       DhcpLease(MAC_B, "192.0.2.21", "")]
    router.dns_connections.return_value = []
    ctx = PluginContext(
        name="dns_privacy", config={"pihole_toml": str(tmp_path / "missing.toml"),
                                    "allowed_resolvers": ["192.0.2.1"],
                                    "router_addresses": ["203.0.113.2"]},
        router=router, notifier=Mock(), vault=Mock(),
        logger=logging.getLogger("test.dns_bypass"), state_dir=str(state))
    p = DnsPrivacyPlugin(ctx)
    p.on_load()
    clock = SimpleNamespace(t=_ts(5, 2))
    p._now = lambda: clock.t  # type: ignore[method-assign]
    return SimpleNamespace(p=p, router=router, clock=clock, store=state / "bypass.json")


def _notifies(p: DnsPrivacyPlugin) -> list:
    return [m for m in p.notifier.mock_calls if m[0] == "notify"]


def test_cron_default_and_off() -> None:
    def tasks(cfg: dict) -> list[str]:
        ctx = PluginContext(name="dns_privacy", config=cfg, router=Mock(), notifier=Mock(),
                            vault=Mock(), logger=logging.getLogger("t"), state_dir="unused")
        p = DnsPrivacyPlugin(ctx)
        p.on_load()
        return [(t.name, t.cron) for t in p.scheduled_tasks()]
    assert ("bypass", "*/2 * * * *") in tasks({})
    assert [n for n, _ in tasks({"bypass_cron": ""})] == ["watch"]
    assert tasks({"bypass_cron": "off", "watch_cron": ""}) == []


def test_sample_records_alerts_once_and_never_for_tailscale_off(env) -> None:
    env.router.dns_connections.return_value = [
        _flow("192.0.2.20", "198.51.100.7"), _flow("192.0.2.20", "198.51.100.7"),
        _flow("192.0.2.21", bp.TAILSCALE_DNS),
        _flow("192.0.2.20", "192.0.2.53"),          # the router's own DNS server: fine
        _flow("192.0.2.20", "192.0.2.1"),           # allowed_resolvers
        _flow("203.0.113.2", "198.51.100.7")]       # the router itself
    env.p.bypass()
    env.router.dns_connections.assert_called_once_with(bp.DEFAULT_DOH_IPS)
    alerts = _notifies(env.p)
    assert len(alerts) == 1 and alerts[0].args[0] == "attention"
    text = alerts[0].args[1]
    assert text.startswith("⚠️ phone-a — skips Pi-hole")
    assert "198.51.100.7" in text and "ISP can see" in text
    keys = [b["callback_data"] for row in alerts[0].kwargs["buttons"] for b in row]
    assert keys == ["dns_privacy:bn:7"]

    st = json.loads(env.store.read_text(encoding="utf-8"))
    devs = st["days"]["2026-12-05"]
    assert devs[f"192.0.2.20|{MAC_A}"]["c"]["plain"]["198.51.100.7"]["n"] == 1
    assert devs[f"192.0.2.21|{MAC_B}"]["c"]["tailscale-off"][bp.TAILSCALE_DNS]["n"] == 1
    assert list(st["alerted"]) == [f"{MAC_A}|plain"]

    env.clock.t += 120
    env.p.bypass()                                  # same device, same kind: quiet
    assert len(_notifies(env.p)) == 1
    env.router.dns_connections.return_value = [_flow("192.0.2.20", "198.51.100.7", 853)]
    env.p.bypass()                                  # a new kind: one more
    assert len(_notifies(env.p)) == 2 and "DNS-over-TLS" in _notifies(env.p)[-1].args[1]
    env.router.dhcp_leases.assert_called_once()     # leases cached between samples
    env.router.dns_settings.assert_called_once()


def test_several_new_devices_share_one_message_with_their_names(env) -> None:
    env.p.ctx._all_plugins = [SimpleNamespace(  # type: ignore[attr-defined]
        ctx=SimpleNamespace(name="lan_scanner"),
        tag_for=lambda mac: "Kitchen plug" if mac == MAC_B else None)]
    env.router.dns_connections.return_value = [
        _flow("192.0.2.20", "1.1.1.1", 443), _flow("192.0.2.21", "198.51.100.7"),
        _flow("192.0.2.99", "198.51.100.7")]
    env.p.bypass()
    text = _notifies(env.p)[0].args[1]
    assert text.startswith("⚠️ Pi-hole bypass — 3 new")
    assert "phone-a — DNS-over-HTTPS · → 1.1.1.1" in text
    assert "Kitchen plug — plain DNS" in text
    assert "unnamed device 192.0.2.99 —" in text


def test_nothing_found_writes_nothing_and_failures_reach_health(env) -> None:
    env.p.bypass()
    assert not env.store.exists()
    env.router.dns_connections.return_value = None
    for _ in range(4):
        env.p.bypass()
    assert mod.CHECK_BYPASS not in {c.name for c in env.p.health()}
    env.router.dns_connections.side_effect = OSError("ssh")
    env.p.bypass()
    check = {c.name: c for c in env.p.health()}[mod.CHECK_BYPASS]
    assert not check.ok and "5 times in a row" in check.detail
    env.router.dns_connections.side_effect = None
    env.router.dns_connections.return_value = []
    env.p.bypass()
    assert mod.CHECK_BYPASS not in {c.name for c in env.p.health()}


def test_a_router_without_the_read_is_left_alone(env) -> None:
    class Plain(MikroTikRouter):
        pass
    env.p.router = Plain("192.0.2.1", "u", "/dev/null")
    env.p.ctx.router = env.p.router
    Plain.dns_connections = mod.Router.dns_connections  # type: ignore[method-assign]
    env.p.bypass()
    assert env.p._bypass_fails == 0 and not env.store.exists()


def test_report_screen_buttons_and_periods(env) -> None:
    env.router.dns_connections.return_value = [_flow("192.0.2.20", "198.51.100.7")]
    env.p.bypass()
    env.p.on_callback("dns_privacy:b:30", CHAT, 7, "cb")
    call = env.p.notifier.edit_message.call_args
    text = call.args[2]
    assert text.startswith("⚠️ Who bypasses Pi-hole — 1 device, last 30 days")
    assert "🔓 phone-a — plain DNS · → 198.51.100.7 · 1 sample · mostly around 02:00" in text
    keys = [[b["callback_data"] for b in row] for row in call.kwargs["buttons"]]
    assert keys[0] == ["dns_privacy:b:1", "dns_privacy:b:7", "dns_privacy:b:30"]
    assert call.kwargs["buttons"][0][2]["text"].startswith("▸ ")
    assert keys[-1][0] == "dns_privacy:s"                    # ⬅ Back to /dns
    env.p.on_callback("dns_privacy:bn:99", CHAT, 7, "cb")    # from an alert: new message
    sent = env.p.notifier.send_to.call_args
    assert "last 7 days" in sent.args[1]
