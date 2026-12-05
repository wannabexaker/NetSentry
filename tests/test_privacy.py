"""/privacy — who calls home: catalog matching, our list, the collector against a
temporary FTL-like database, retention, the screens and their buttons — offline."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netsentry.core import telemetry as tm
from netsentry.core.plugin import PluginContext
from netsentry.core.router import ArpEntry, DhcpLease
from netsentry.plugins.privacy import CHECK_DB, CHECK_RUN, ROUTER_LABEL, PrivacyPlugin

CHAT = 42
MAC_A = "02:00:00:00:00:01"
MAC_B = "02:00:00:00:00:02"
IP_A, IP_B, IP_C = "192.0.2.20", "192.0.2.21", "198.51.100.30"
ROUTER = "192.0.2.1"


def _ts(day: int, hour: int, minute: int = 0) -> float:
    return datetime(2026, 12, day, hour, minute).timestamp()


# ─── catalog & classification ────────────────────────────────────

def test_shipped_catalog_loads_with_known_categories() -> None:
    cat = tm.load_catalog()
    assert 120 <= len(cat) <= 260
    assert cat["events.data.microsoft.com"] == tm.Match("Microsoft", tm.TELEMETRY)
    assert {m.cat for m in cat.values()} <= set(tm.CATEGORIES)
    assert all(s == s.lower().strip(".") and "." in s for s in cat)


def test_unknown_category_in_a_catalog_is_refused() -> None:
    with pytest.raises(ValueError):
        tm.load_catalog(json.dumps({"companies": {"X": {"spying": ["x.example"]}}}))


def test_suffix_matching_respects_label_boundaries_and_longest_wins() -> None:
    c = tm.Classifier(tm.load_catalog())
    assert c.classify("v10.events.data.microsoft.com", False).company == "Microsoft"
    assert c.classify("watson.events.data.microsoft.com", False).cat == tm.CRASH
    assert c.classify("events.data.microsoft.com", False).cat == tm.TELEMETRY
    assert c.classify("www.google-analytics.com", False).company == "Google"
    assert c.classify("notgoogle-analytics.com", False) is None
    assert c.classify("google-analytics.com.example.net", False) is None
    assert c.classify("localhost", True) is None


def test_blocked_unknown_is_grouped_by_registrable_domain() -> None:
    c = tm.Classifier(tm.load_catalog())
    assert c.classify("a.b.tracker.example", True) == tm.Match("tracker.example", tm.BLOCKED)
    assert c.classify("x.shop.co.uk", True) == tm.Match("shop.co.uk", tm.BLOCKED)
    assert c.classify("ads.example.com.gr", True).company == "example.com.gr"
    assert c.classify("a.b.tracker.example", False) is None          # allowed + unknown
    assert tm.registrable("example.com") == "example.com"


def test_our_list_wins_over_the_catalog() -> None:
    c = tm.Classifier(tm.load_catalog(), {
        "clarity.ms": {"kind": "fine"},
        "metrics.example.org": {"kind": "tracker", "company": "Example Inc"},
        "example.org": {"kind": "fine"}})
    assert c.classify("www.clarity.ms", True) is None
    assert c.is_fine("www.clarity.ms") and not c.is_fine("google-analytics.com")
    assert c.classify("a.metrics.example.org", False) == tm.Match("Example Inc", tm.OWN)
    assert c.classify("www.example.org", True) is None


# ─── the day store ───────────────────────────────────────────────

def test_add_counts_hours_blocked_and_keeps_top_domains() -> None:
    days: dict = {}
    m = tm.Match("Google", tm.ANALYTICS)
    for i in range(20):
        tm.add(days, MAC_A, m, f"d{i:02d}.example", i % 2 == 0, _ts(5, 9, i))
    tm.add(days, MAC_A, m, "d00.example", False, _ts(5, 23))
    tm.cap_domains(days)
    e = days["2026-12-05"][MAC_A]["Google"]
    assert (e["n"], e["b"]) == (21, 10)
    assert e["h"][9] == 20 and e["h"][23] == 1 and sum(e["h"]) == 21
    assert len(e["d"]) == tm.DOMAINS_KEPT and e["d"]["d00.example"] == 2
    assert e["first"] == _ts(5, 9) and e["last"] == _ts(5, 23)


def test_prune_keeps_keep_days_including_today() -> None:
    days = {"2026-12-05": {}, "2026-12-04": {}, "2026-12-03": {}, "junk": {}}
    tm.prune(days, 2, date(2026, 12, 5))
    assert sorted(days) == ["2026-12-04", "2026-12-05"]


def test_summary_takes_fine_marked_domains_out_again() -> None:
    days: dict = {}
    m = tm.Match("Google", tm.ADS)
    for _ in range(3):
        tm.add(days, MAC_A, m, "ads.example", True, _ts(5, 9))
    tm.add(days, MAC_A, m, "ok.example", False, _ts(5, 10))
    devs = tm.summarize(days, 7, date(2026, 12, 5), lambda d: d == "ads.example")
    c = devs[0].companies["Google"]
    assert (c.calls, c.blocked, c.domains) == (1, 1, {"ok.example": 1})
    assert tm.summarize(days, 7, date(2026, 12, 5), lambda d: True) == []


def test_sparkline_and_counts() -> None:
    hours = [0] * 24
    hours[2], hours[3] = 1, 8
    s = tm.sparkline(hours)
    assert len(s) == 24 and s[0] == "·" and s[3] == "█" and s[2] == "▁"
    assert tm.sparkline([0] * 24) == "·" * 24
    assert (tm.count(950), tm.count(12_300), tm.count(4_100_000)) == ("950", "12.3k", "4.1M")
    assert tm.pct(1, 3) == "33%" and tm.pct(0, 0) == "0%"


# ─── the collector ───────────────────────────────────────────────

def _db(path: Path, rows: list[tuple[float, int, str, str]]) -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE IF NOT EXISTS queries (id INTEGER PRIMARY KEY, "
                "timestamp INTEGER, type INTEGER, status INTEGER, domain TEXT, client TEXT)")
    con.executemany("INSERT INTO queries (timestamp, type, status, domain, client) "
                    "VALUES (?, 1, ?, ?, ?)", rows)
    con.commit()
    con.close()


@pytest.fixture()
def env(tmp_path: Path):
    state = tmp_path / "state" / "privacy"
    state.mkdir(parents=True)
    db = tmp_path / "pihole-FTL.db"
    router = Mock()
    router.dhcp_leases.return_value = [DhcpLease(MAC_A, IP_A, "phone-a"),
                                       DhcpLease(MAC_B, IP_B, "tv-b", comment="Living room TV")]
    router.arp_table.return_value = [ArpEntry("02:00:00:00:00:03", IP_C, "bridge", True)]
    notifier = Mock()
    ctx = PluginContext(
        name="privacy", config={"ftl_db_path": str(db), "router_addresses": [ROUTER],
                                "ignore_clients": ["192.0.2.99"], "max_rows_per_run": 1000},
        router=router, notifier=notifier, vault=Mock(),
        logger=logging.getLogger("test.privacy"), state_dir=str(state))
    p = PrivacyPlugin(ctx)
    p.on_load()
    clock = SimpleNamespace(t=_ts(5, 12))
    p._now = lambda: clock.t  # type: ignore[method-assign]
    p._loaded_at = clock.t
    return SimpleNamespace(p=p, db=db, clock=clock, state=state, notifier=notifier)


def _store(env) -> dict:
    return json.loads((env.state / "privacy.json").read_text(encoding="utf-8"))


def test_collect_first_run_reads_24h_and_classifies_per_device(env) -> None:
    _db(env.db, [
        (_ts(3, 9), 2, "old.google-analytics.com", IP_A),       # older than 24 h
        (_ts(5, 9), 2, "www.google-analytics.com", IP_A),
        (_ts(5, 9, 5), 1, "www.google-analytics.com", IP_A),    # blocked (gravity)
        (_ts(5, 10), 2, "v10.events.data.microsoft.com", IP_B),
        (_ts(5, 10), 9, "cdn.tracker.example", IP_B),           # blocked CNAME, unknown
        (_ts(5, 10), 2, "www.example.com", IP_B),               # allowed, unknown
        (_ts(5, 11), 2, "graph.facebook.com", ROUTER),
        (_ts(5, 11), 2, "graph.facebook.com", "127.0.0.1"),
        (_ts(5, 11), 2, "graph.facebook.com", "::1"),
        (_ts(5, 11), 2, "graph.facebook.com", "192.0.2.99"),    # ignore_clients
        (_ts(5, 11), 2, "sentry.io", IP_C),                     # ARP only
    ])
    env.p.collect()
    st = _store(env)
    day = st["days"]["2026-12-05"]
    assert set(day) == {MAC_A, MAC_B, ROUTER, "02:00:00:00:00:03"}
    g = day[MAC_A]["Google"]
    assert (g["n"], g["b"], g["cat"], g["h"][9]) == (2, 1, tm.ANALYTICS, 2)
    assert day[MAC_B]["tracker.example"]["cat"] == tm.BLOCKED
    assert set(day[MAC_B]) == {"Microsoft", "tracker.example"}
    assert "2026-12-03" not in st["days"]
    assert st["devices"][MAC_B]["name"] == "Living room TV"
    assert st["devices"][ROUTER]["name"] == ROUTER_LABEL
    assert st["cursor"]["id"] == 11


def test_cursor_continues_and_capping_reads_the_rest_next_run(env) -> None:
    env.p._max_rows = 3
    _db(env.db, [(_ts(5, 9, i), 2, "sentry.io", IP_A) for i in range(7)])
    env.p.collect()
    assert _store(env)["cursor"]["id"] == 3
    env.p.collect()
    env.p.collect()
    st = _store(env)
    assert st["cursor"]["id"] == 7
    assert st["days"]["2026-12-05"][MAC_A]["Sentry"]["n"] == 7
    env.p.collect()                                   # nothing new: nothing doubled
    assert _store(env)["days"]["2026-12-05"][MAC_A]["Sentry"]["n"] == 7


def test_a_recreated_database_restarts_from_the_last_timestamp(env) -> None:
    _db(env.db, [(_ts(5, 9, i), 2, "sentry.io", IP_A) for i in range(5)])
    env.p.collect()
    env.db.unlink()
    _db(env.db, [(_ts(5, 9, 2), 2, "sentry.io", IP_A), (_ts(5, 11), 2, "sentry.io", IP_A)])
    env.p.collect()
    assert _store(env)["days"]["2026-12-05"][MAC_A]["Sentry"]["n"] == 6


def test_retention_prunes_old_days(env) -> None:
    env.p._keep_days = 2
    _db(env.db, [(_ts(5, 9), 2, "sentry.io", IP_A)])
    env.p.collect()
    env.clock.t = _ts(8, 12)
    _db(env.db, [(_ts(8, 9), 2, "sentry.io", IP_A)])
    env.p.collect()
    assert list(_store(env)["days"]) == ["2026-12-08"]


def test_a_missing_or_locked_database_is_tolerated_and_reported(env) -> None:
    env.p.collect()                                   # no file at all
    checks = {c.name: c for c in env.p.health()}
    assert not checks[CHECK_DB].ok and checks[CHECK_RUN].ok   # just started
    env.clock.t += 2 * 3600
    assert not {c.name: c for c in env.p.health()}[CHECK_RUN].ok
    _db(env.db, [(env.clock.t - 60, 2, "sentry.io", IP_A)])
    env.p.collect()
    assert all(c.ok for c in env.p.health())


def test_state_file_is_private(env) -> None:
    import os
    _db(env.db, [(_ts(5, 9), 2, "sentry.io", IP_A)])
    env.p.collect()
    if os.name == "posix":
        assert (env.state / "privacy.json").stat().st_mode & 0o777 == 0o600


# ─── screens and buttons ─────────────────────────────────────────

def _all_buttons(rows) -> list[dict]:
    return [b for row in rows or [] for b in row]


def _assert_buttons_fit(rows) -> None:
    for b in _all_buttons(rows):
        assert len(b["callback_data"].encode()) <= 64, b


def _fill(env) -> None:
    long_name = "a" * 50 + "." + "b" * 50 + ".tracker.example"
    rows = []
    for i in range(30):
        ip = f"198.51.100.{100 + i}"
        rows += [(_ts(5, h), 2, "www.google-analytics.com", ip) for h in (1, 2, 3)]
    rows += [(_ts(5, 9), 1, long_name, IP_A), (_ts(5, 9), 2, "watson.microsoft.com", IP_A),
             (_ts(5, 9), 2, "online-metrix.net", IP_B), (_ts(5, 9), 1, "x<b>&.example", IP_B)]
    _db(env.db, rows)
    env.p.collect()


def test_every_screen_renders_on_empty_data_and_buttons_fit(env) -> None:
    for verb in ("h", "d", "c", "C", "l", "w", "m"):
        for days in (1, 7, 30):
            env.p._render(CHAT, None, verb, days, "x")
    for call in env.notifier.send_to.call_args_list:
        assert call.kwargs["html"] is True
        _assert_buttons_fit(call.kwargs["buttons"])


def test_screens_with_data_paginate_escape_and_keep_buttons_short(env) -> None:
    _fill(env)
    text, rows = env.p.home_screen(7)
    assert "31 devices" in text or "32 devices" in text
    assert "<b>" in text and "&lt;" not in text
    labels = [b["text"] for b in _all_buttons(rows)]
    assert any(t.startswith("➡ More") for t in labels)
    assert {"🏢 Companies", "📋 Our list", "❓ How this works"} <= set(labels)
    _assert_buttons_fit(rows)
    text2, rows2 = env.p.home_screen(7, "1")
    _assert_buttons_fit(rows2)

    text, rows = env.p.device_screen(7, MAC_A)
    assert "Microsoft" in text and "tracker.example" in text and "<code>" in text
    _assert_buttons_fit(rows)
    marks = [b for b in _all_buttons(rows) if b["text"].startswith("🚩/✅")]
    assert any(b["callback_data"].startswith("privacy:m:7:#") for b in marks)   # a ref

    text, rows = env.p.device_screen(7, MAC_B)
    assert "x&lt;b&gt;&amp;.example" in text                                   # escaped
    text, rows = env.p.companies_screen(30)
    _assert_buttons_fit(rows)
    text, rows = env.p.company_screen(7, "LexisNexis ThreatMetrix")
    assert "banking" in text
    _assert_buttons_fit(rows)


def test_marking_from_buttons_changes_counting_and_our_list(env) -> None:
    _fill(env)
    env.p.on_callback(f"privacy:d:7:{MAC_A}", CHAT, 7, "cb")
    env.p.on_callback("privacy:m:7:watson.microsoft.com", CHAT, 7, "cb")
    text, rows = env.notifier.edit_message.call_args.args[2], \
        env.notifier.edit_message.call_args.kwargs["buttons"]
    assert "Microsoft" in text
    keys = [b["callback_data"] for b in _all_buttons(rows)]
    assert "privacy:f:7:microsoft.com" in keys and "privacy:t:7:watson.microsoft.com" in keys
    assert f"privacy:d:7:{MAC_A}" in keys                              # back to the device
    _assert_buttons_fit(rows)

    env.p.on_callback("privacy:f:7:watson.microsoft.com", CHAT, 7, "cb")
    env.notifier.answer_callback.assert_called_with("cb", "✅ Marked fine")
    shown = env.notifier.edit_message.call_args.args[2]
    assert "Microsoft" not in shown                                    # taken out again
    our = json.loads((env.state / "our_list.json").read_text(encoding="utf-8"))
    assert our["watson.microsoft.com"]["kind"] == "fine"

    text, rows = env.p.list_screen(7)
    assert "watson.microsoft.com" in text
    env.p.on_callback("privacy:x:7:watson.microsoft.com", CHAT, 7, "cb")
    assert json.loads((env.state / "our_list.json").read_text(encoding="utf-8")) == {}

    env.p.set_mark("graph.facebook.com", tm.TRACKER)
    _db(env.db, [(_ts(5, 11, 30), 2, "graph.facebook.com", IP_A)])
    env.p.collect()
    assert _store(env)["days"]["2026-12-05"][MAC_A]["graph.facebook.com"]["cat"] == tm.OWN


def test_stale_refs_and_bad_callbacks_fall_back_to_home(env) -> None:
    env.p.on_callback("privacy:zz:999:#deadbeef", CHAT, 7, "cb")
    env.p.on_callback("privacy", CHAT, 7, "cb")
    for call in env.notifier.edit_message.call_args_list:
        assert "Who calls home" in call.args[2]


def test_summary_line_for_the_morning_briefing(env) -> None:
    assert env.p.summary_line() == ""
    _db(env.db, [(_ts(4, 22), 2, "sentry.io", IP_A), (_ts(4, 23), 1, "sentry.io", IP_B)])
    env.p.collect()
    line = env.p.summary_line()
    assert line.startswith("📞 Calls home yesterday: 2 from 2 devices (50% blocked)")
    assert "Sentry" in line


def test_command_opens_home(env) -> None:
    env.p.on_command("/privacy", "", CHAT)
    text = env.notifier.send_to.call_args.args[1]
    assert text.startswith("<b>📞 Who calls home — last 7 days</b>")
    assert [t.name for t in env.p.scheduled_tasks()] == ["collect"]
    assert env.p.scheduled_tasks()[0].cron == "*/15 * * * *"
