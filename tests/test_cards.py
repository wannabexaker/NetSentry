"""Plugin.card(): what each plugin says about its area for connected apps. Never
a question to the router or the network, and "not known" is never "ok"."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from netsentry.core.plugin import Card, HealthCheck, Plugin, PluginContext
from netsentry.core.shelly import PlugError, PlugReading
from netsentry.plugins.device_modes import DeviceModesPlugin
from netsentry.plugins.energy import EnergyPlugin
from netsentry.plugins.health_monitor import HealthMonitorPlugin
from netsentry.plugins.self_check import SelfCheckPlugin
from netsentry.plugins.threat_detector import ThreatDetectorPlugin


class Untouchable:
    """Any use of the router fails the test."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"card() asked the router: {name}")


def _load(cls: type[Plugin], name: str, tmp_path: Path, config: dict | None = None) -> Any:
    plugin = cls(PluginContext(
        name=name, config=config or {}, router=Mock(), notifier=Mock(), vault=Mock(),
        logger=logging.getLogger(f"test.{name}"), state_dir=str(tmp_path)))
    plugin.on_load()
    plugin.router = Untouchable()
    return plugin


def _card(plugin: Any) -> Card:
    card = plugin.card()
    assert isinstance(card, Card)
    return card


def test_a_plugin_has_no_card_unless_it_says_so(tmp_path: Path) -> None:
    assert _load(Plugin, "plain", tmp_path).card() is None


def test_health_is_the_last_round_of_checks(tmp_path: Path) -> None:
    p = _load(SelfCheckPlugin, "self_check", tmp_path,
              {"check_router_readings": False, "check_updates": False, "error_window_minutes": 0,
               "disk_max_used_pct": 0, "min_free_mb": 0})
    assert _card(p).state == "unknown"
    backup = HealthCheck("NetSentry self-backup", True, "last backup Sun 6 Dec")
    other = SimpleNamespace(ctx=SimpleNamespace(name="x"), health=lambda: [backup])
    p.ctx._all_plugins = [p, other]
    p.checks()
    card = _card(p)
    assert (card.id, card.state) == ("health", "ok") and card.summary.startswith("All ")
    assert card.lines == (("NetSentry self-backup", "last backup Sun 6 Dec"),)
    other.health = lambda: [HealthCheck("Pi-hole query log", False, "nothing logged"), backup]
    p.checks()
    card = _card(p)
    assert (card.state, card.summary) == ("attention", "1 check needs you")
    assert card.lines[0] == ("Pi-hole query log", "nothing logged")
    p._last_checks = (time.time() - 3600, p._last_checks[1])
    assert _card(p).state == "unknown"          # an hour old says nothing about now
    p.on_unload()


def test_findings(tmp_path: Path) -> None:
    p = _load(ThreatDetectorPlugin, "threat_detector", tmp_path)
    assert _card(p).state == "unknown"          # nothing found because nothing has looked
    p._last_cycle_ts = time.time()
    assert (_card(p).state, _card(p).summary) == ("ok", "Nothing to review")

    def found(kind: str, severity: str) -> None:
        line = {"ts": datetime.now().isoformat(timespec="seconds"), "type": kind, "event": "alert",
                "details": {"subject": "x.example", "detail": "why", "severity": severity}}
        with (tmp_path / "alerts.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")

    found("dns_tunnel", "warning")
    found("dns_tunnel", "warning")
    card = _card(p)
    assert (card.state, card.summary) == ("attention", "1 finding to review")
    assert card.lines[0][0].endswith("(warning)") and card.lines[0][1] == "x.example: why"
    p._last_cycle_ts = time.time() - 86400
    assert _card(p).state == "unknown"
    found("exposure", "attack")
    assert _card(p).state == "bad" and len(_card(p).lines) == 2


def test_internet_and_router(tmp_path: Path) -> None:
    p = _load(HealthMonitorPlugin, "health_monitor", tmp_path)
    assert (_card(p).id, _card(p).state) == ("internet", "unknown")
    now = time.time()
    good = {"internet_up": True, "internet_checked_at": now, "router_answers": True,
            "router_checked_at": now, "router_uptime_s": 7200}

    def state(**changes: Any) -> str:
        p._save({**good, **changes})
        return _card(p).state

    assert state() == "ok"
    assert ("Router up for", "2 h") in _card(p).lines
    assert state(internet_up=False, internet_down_since=now - 600) == "bad"
    assert ("Down for", "10 min") in _card(p).lines
    assert state(router_answers=False) == "attention"
    assert state(router_parse_alerted=True) == "attention"
    assert state(internet_checked_at=now - 3600) == "unknown"
    assert state(router_checked_at=now - 3600) == "unknown"
    assert state(internet_up=False, internet_checked_at=now - 3600) == "unknown"


def test_the_monitor_notes_what_the_internet_card_needs(tmp_path: Path, monkeypatch) -> None:
    p = _load(HealthMonitorPlugin, "health_monitor", tmp_path)
    monkeypatch.setattr("netsentry.plugins.health_monitor.subprocess.run",
                        lambda *a, **k: SimpleNamespace(returncode=0))
    s: dict[str, Any] = {}
    p.router = SimpleNamespace(uptime_seconds=lambda: 0)
    p._check_internet(s)
    p._check_uptime(s)
    assert s["router_answers"] is False and "router_uptime_s" not in s
    p.router = SimpleNamespace(uptime_seconds=lambda: 7200)
    p._check_uptime(s)
    p._save(s)
    p.router = Untouchable()
    assert _card(p).state == "ok"


def test_energy(tmp_path: Path) -> None:
    p = _load(EnergyPlugin, "energy", tmp_path)
    assert p.card() is None                     # no plug: no card
    clock = [datetime(2026, 12, 6, 12, 0).timestamp()]
    p._now = lambda: clock[0]
    plug = Mock()
    plug.reading.return_value = PlugReading(on=True, watts=84.0, volts=230.0, amps=0.4,
                                            total_wh=1000.0, by_minute_mwh=(), temp_c=30.0)
    p._plug_factory = lambda: plug
    plug.reading.side_effect = PlugError("no answer")
    p.sample_once()
    assert _card(p).state == "unknown"
    plug.reading.side_effect = None
    p.sample_once()
    plug.reading.reset_mock()
    card = _card(p)
    assert (card.state, card.summary) == ("ok", "84 W now · 0.00 kWh today")
    assert card.lines[0] == ("Now", "84 W") and card.updated == clock[0]
    assert [label for label, _ in card.lines] == ["Now", "Today", "This month"]
    p._set_episode("left_on", clock[0])
    assert _card(p).state == "attention" and _card(p).summary.startswith("Left on at night")
    clock[0] += 3600
    assert _card(p).state == "unknown" and "Now" not in dict(_card(p).lines)
    plug.reading.assert_not_called()
    p.on_unload()


AC, PLUG, BARE, HIDDEN = (f"AA:BB:CC:00:00:0{n}" for n in range(1, 5))


@pytest.fixture()
def modes(tmp_path: Path) -> Any:
    p = _load(DeviceModesPlugin, "device_modes", tmp_path, {"networks": ["10.0.0.0/24"]})
    names = {AC: "Kitchen AC"}
    p.ctx._all_plugins = [SimpleNamespace(ctx=SimpleNamespace(name="lan_scanner"),
                                          tag_for=names.get)]
    return p


def test_smart_home_before_the_router_was_read(modes: Any) -> None:
    assert _card(modes).state == "unknown"


def test_smart_home_shows_names_and_modes_and_no_address(modes: Any) -> None:
    now = time.time()
    modes._save({"devices": {AC: {"mode": "home", "free_until": now + 600},
                             PLUG: {"mode": "quarantine"}}})
    modes._addr = {AC: ("10.0.0.5", "ac"), PLUG: ("10.0.0.6", "plug-aabbcc000002"),
                   BARE: ("10.0.0.7", ""), HIDDEN: ("10.0.0.8", "10.0.0.8")}
    modes._addr_at = modes._checked_at = now
    modes._router_ok = True
    card = _card(modes)
    assert (card.id, card.state) == ("smarthome", "ok")
    assert card.summary == "4 devices · 2 with limited internet"
    assert sorted(card.lines) == [
        ("Kitchen AC", "Online for now, then Home only"), ("Unnamed device", "Online"),
        ("Unnamed device", "Online"), ("plug", "Quarantine")]
    said = repr(card).lower()
    assert "10.0.0" not in said and "aa:bb" not in said and "aabbcc" not in said
    modes._rules_ok = False
    assert _card(modes).state == "attention"
    modes._router_ok = False
    assert _card(modes).state == "unknown"
    modes._router_ok, modes._addr_at = True, now - 7200
    assert _card(modes).state == "unknown"


def test_smart_home_with_many_devices_says_how_many_more(modes: Any) -> None:
    modes._addr = {f"AA:BB:CC:00:01:{n:02X}": ("10.0.0.9", f"device {n}") for n in range(30)}
    modes._addr_at = modes._checked_at = time.time()
    modes._router_ok = True
    card = _card(modes)
    assert len(card.lines) == 20 and card.lines[-1] == ("More", "11 devices")


def test_no_smart_home_card_without_networks_or_devices(tmp_path: Path) -> None:
    assert _load(DeviceModesPlugin, "device_modes", tmp_path).card() is None
