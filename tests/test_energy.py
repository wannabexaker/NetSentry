"""Energy from the smart plug: readings, counter deltas, aggregation, device
measurements and cycles, alerts, the Telegram screens and the dashboard API.
Offline: the plug is a fake object or a fake HTTP answer."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from netsentry.core.energy import EnergyStore, Session, energy_delta, spread
from netsentry.core.events import EventBus
from netsentry.core.plugin import PluginContext
from netsentry.core.shelly import PlugError, PlugReading, ShellyPlug
from netsentry.plugins.energy import EnergyPlugin
from netsentry.plugins.lan_dashboard import _COOKIE_NAME, LanDashboardPlugin, _safe_next
from netsentry.plugins.power import PowerPlugin

CHAT = 42
URLOPEN = "netsentry.core.shelly.urllib.request.urlopen"
T0 = datetime(2026, 12, 6, 12, 0).timestamp()          # local noon
NIGHT = datetime(2026, 12, 7, 1, 0).timestamp()        # local 01:00


# ─── fakes ───────────────────────────────────────────────────────

def _reading(watts: float, total: float | None, *, on: bool = True) -> PlugReading:
    return PlugReading(on=on, watts=watts, volts=230.0, amps=round(watts / 230, 3),
                       total_wh=total, by_minute_mwh=(), temp_c=31.0)


class FakePlug:
    """Answers ``reading()`` from a counter that grows with the power drawn."""

    def __init__(self) -> None:
        self.watts = 0.0
        self.total = 1000.0
        self.on = True
        self.fail = False
        self.switched: list[str] = []

    def advance(self, seconds: float) -> None:
        self.total += self.watts * seconds / 3600

    def reading(self) -> PlugReading:
        if self.fail:
            raise PlugError("the plug did not answer (timed out)")
        return _reading(self.watts, self.total, on=self.on)

    def turn_off(self) -> None:
        self.switched.append("off")
        self.on, self.watts = False, 0.0

    def turn_on(self) -> None:
        self.switched.append("on")
        self.on = True


class Env:
    def __init__(self, tmp_path: Path, config: dict | None = None, start: float = T0,
                 events: EventBus | None = None) -> None:
        self.plug = FakePlug()
        self.notifier = Mock()
        self.ctx = PluginContext(
            name="energy", config=config or {}, router=Mock(), notifier=self.notifier,
            vault=Mock(), logger=logging.getLogger("test.energy"),
            state_dir=str(tmp_path / "energy"), events=events)
        self.plugin = EnergyPlugin(self.ctx)
        self.plugin.on_load()
        self.clock = [start]
        self.plugin._now = lambda: self.clock[0]  # type: ignore[method-assign]
        self.plugin._started = start
        self.factory_calls = 0

        def factory():
            self.factory_calls += 1
            return self.plug

        self.plugin._plug_factory = factory  # type: ignore[method-assign]
        self.ctx._all_plugins = [self.plugin]  # type: ignore[attr-defined]

    def run(self, watts: float, seconds: float, step: float = 10.0) -> None:
        """The device draws ``watts`` for ``seconds``, read every ``step`` s."""
        self.plug.watts = watts
        t = 0.0
        while t < seconds:
            self.clock[0] += step
            self.plug.advance(step)
            self.plugin.sample_once()
            t += step

    def notified(self) -> list[str]:
        return [c.args[1] for c in self.notifier.notify.call_args_list]

    def press(self, data: str) -> tuple[str, list[dict]]:
        self.notifier.edit_message.reset_mock()
        self.notifier.send_to.reset_mock()
        self.plugin.on_callback(data, CHAT, 7, "cb")
        call = self.notifier.edit_message.call_args or self.notifier.send_to.call_args
        text = call.args[2] if len(call.args) > 2 else call.args[1]
        return text, [b for row in (call.kwargs.get("buttons") or []) for b in row]


@pytest.fixture()
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


# ─── the plug ────────────────────────────────────────────────────

def _http(body: dict, urls: list[str]):
    def answer(req, timeout=None):
        urls.append(req.full_url)
        response = Mock()
        response.read.return_value = json.dumps(body).encode()
        response.__enter__ = lambda s: s
        response.__exit__ = lambda *a: False
        return response
    return answer


def test_one_getstatus_gives_power_voltage_current_counter_and_temperature() -> None:
    urls: list[str] = []
    status = {"id": 0, "output": True, "apower": 1912.4, "voltage": 231.4, "current": 8.27,
              "aenergy": {"total": 274113.5, "by_minute": [31870.4, 31790.0, 31801.2],
                          "minute_ts": 1765000000},
              "temperature": {"tC": 38.2, "tF": 100.8}}
    with patch(URLOPEN, side_effect=_http(status, urls)):
        r = ShellyPlug("http://192.0.2.50:8108").reading()
    assert urls == ["http://192.0.2.50:8108/rpc/Switch.GetStatus?id=0"]
    assert r == PlugReading(on=True, watts=1912.4, volts=231.4, amps=8.27, total_wh=274113.5,
                            by_minute_mwh=(31870.4, 31790.0, 31801.2), temp_c=38.2)


def test_a_plug_without_a_meter_reads_as_unknown_numbers() -> None:
    r = PlugReading.from_status({"output": False, "apower": "x", "aenergy": None})
    assert (r.on, r.watts, r.total_wh, r.temp_c, r.by_minute_mwh) == (False, None, None, None, ())


def test_turn_off_stays_off() -> None:
    urls: list[str] = []
    with patch(URLOPEN, side_effect=_http({"was_on": True}, urls)):
        ShellyPlug("http://192.0.2.50").turn_off()
    assert urls == ["http://192.0.2.50/rpc/Switch.Set?id=0&on=false"]     # no toggle_after


def test_the_power_plugin_hands_out_its_plug(tmp_path: Path) -> None:
    ctx = PluginContext(name="power", config={"isp_plug": {"host": "192.0.2.50"}},
                        router=Mock(), notifier=Mock(), vault=Mock(get=Mock(return_value=None)),
                        logger=logging.getLogger("test.power"), state_dir=str(tmp_path))
    power = PowerPlugin(ctx)
    power.on_load()
    assert repr(power.plug_client()) == "ShellyPlug('http://192.0.2.50', switch=0)"
    bare = PowerPlugin(PluginContext(name="power", config={}, router=Mock(), notifier=Mock(),
                                     vault=Mock(), logger=logging.getLogger("test.power"),
                                     state_dir=str(tmp_path)))
    bare.on_load()
    assert bare.plug_client() is None


# ─── arithmetic ──────────────────────────────────────────────────

def test_energy_comes_from_counter_differences() -> None:
    assert energy_delta(None, 100.0) == (0.0, False)         # the first reading ever
    assert energy_delta(100.0, 100.4) == (pytest.approx(0.4), False)
    assert energy_delta(100.0, 99.8) == (0.0, False)          # jitter, not a reset
    assert energy_delta(5000.0, 3.2) == (3.2, True)           # the plug restarted
    assert energy_delta(100.0, None) == (0.0, False)


def test_an_interval_is_shared_out_over_the_minutes_it_covers() -> None:
    start = 1_000_000_040.0                                   # 20 s into a minute
    parts = spread(start, start + 60, 6.0, 60)
    assert [b for b, _ in parts] == [1_000_000_020, 1_000_000_080]
    assert [round(s, 3) for _, s in parts] == [4.0, 2.0]
    assert spread(None, start, 1.0, 60) == [(1_000_000_020, 1.0)]
    assert spread(start, start + 10, 0.0, 60) == []


# ─── sampling and aggregation ────────────────────────────────────

def test_readings_are_stored_and_a_counter_reset_loses_nothing_after_it(env: Env) -> None:
    env.run(360, 60)                                          # 6 readings at 360 W = 6 Wh
    assert env.plugin.store.wh_since(T0 - 3600) == pytest.approx(5.0)   # the 1st has no previous
    env.plug.total = 0.5                                      # the plug rebooted
    env.clock[0] += 10
    env.plugin.sample_once()
    assert env.plugin.store.wh_since(T0 - 3600) == pytest.approx(5.5)
    env.run(360, 20)
    assert env.plugin.store.wh_since(T0 - 3600) == pytest.approx(7.5)
    rows = env.plugin.store.readings_since(T0)
    assert len(rows) == 9 and rows[-1]["watts"] == 360 and rows[-1]["volts"] == 230.0


def test_a_gap_lands_in_the_hours_it_covers(env: Env) -> None:
    env.plugin.sample_once()
    env.clock[0] += 7200                                      # NetSentry was away 2 h
    env.plug.total += 200.0
    env.plugin.sample_once()
    hours = env.plugin.store._rows("SELECT ts, wh FROM hours ORDER BY ts")
    assert [round(r["wh"], 3) for r in hours] == [100.0, 100.0]


def test_restart_continues_from_the_last_stored_reading(tmp_path: Path) -> None:
    first = Env(tmp_path)
    first.run(100, 30)
    first.plugin.on_unload()
    again = Env(tmp_path, start=first.clock[0] + 10)
    again.plug.total = first.plug.total + 1.0
    again.plugin.sample_once()
    assert again.plugin.store.wh_since(T0 - 3600) == pytest.approx(100 * 20 / 3600 + 1.0)


def test_power_series_days_totals_and_pruning(env: Env) -> None:
    env.run(1200, 600, step=10)                                # 10 min at 1.2 kW = 200 Wh
    store = env.plugin.store
    raw = store.power_series(env.clock[0] - 3600, 10)
    assert len(raw) == 60 and raw[-1][1] == 1200
    five = store.power_series(env.clock[0] - 86400, 300)
    assert sum(w for _, w in five) * 300 / 3600 == pytest.approx(200 - 1200 * 10 / 3600, abs=0.01)
    assert store.daily_wh(T0 - 86400) == [("2026-12-06", pytest.approx(196.667, abs=0.01))]
    totals = env.plugin.totals()
    assert totals["today_wh"] == totals["month_wh"] == totals["year_wh"] == pytest.approx(196.667,
                                                                                         abs=0.01)
    store.prune(env.clock[0] + 8 * 86400, raw_days=7, minute_days=60)
    assert store.readings_since(0) == [] and store.wh_since(0) == pytest.approx(196.667, abs=0.01)
    assert store.power_series(0, 300) != []                   # minutes are kept 60 days


# ─── measuring a device ──────────────────────────────────────────

def test_cycles_need_two_minutes_above_standby_and_survive_short_dips(env: Env) -> None:
    assert env.plugin.start_measuring("  Washing   machine ")[0]
    env.run(2, 60)                                            # standby
    started = env.clock[0] + 10
    env.run(500, 600)                                         # washing …
    env.run(2, 100)                                           # … a pause (under 5 min) …
    env.run(500, 300)                                         # … and on
    last_above = env.clock[0]
    env.run(2, 400)                                           # done: the cycle closes
    env.run(500, 60)                                          # a 1-minute blip: not a cycle
    env.run(2, 400)
    s = env.plugin.stop_measuring()

    assert s is not None and s.name == "Washing machine"
    assert len(s.cycles) == 1
    c = s.cycles[0]
    assert (c.started, c.ended) == (started, last_above)
    assert c.wh == pytest.approx(500 * 890 / 3600 + 2 * 100 / 3600, rel=0.02)
    assert s.run_s == pytest.approx(950, abs=20) and s.standby_s == pytest.approx(960, abs=20)
    assert s.wh == pytest.approx(s.run_wh + s.standby_wh)
    assert s.peak_w == 500
    saved = env.plugin.store.session(s.id)
    assert saved is not None and saved.ended == env.clock[0] and len(saved.cycles) == 1


def test_stopping_mid_cycle_keeps_the_cycle_and_only_one_measurement_runs(env: Env) -> None:
    env.plugin.start_measuring("Dishwasher")
    assert env.plugin.start_measuring("Fridge")[0] is False
    env.run(800, 300)
    s = env.plugin.stop_measuring()
    assert s is not None and len(s.cycles) == 1 and s.open_cycle is None
    assert env.plugin.stop_measuring() is None


def test_a_running_measurement_survives_a_restart(tmp_path: Path) -> None:
    first = Env(tmp_path)
    first.plugin.start_measuring("Fridge")
    first.run(90, 180)                                        # the compressor is running
    first.plugin.on_unload()
    again = Env(tmp_path, start=first.clock[0])
    again.plug.total = first.plug.total
    s = again.plugin.measuring()
    assert s is not None and s.name == "Fridge" and s.open_cycle is not None
    again.run(90, 60)
    again.run(1, 400)
    done = again.plugin.stop_measuring()
    assert done is not None and len(done.cycles) == 1
    assert done.cycles[0].seconds == pytest.approx(240, abs=20)


def test_session_numbers_project_a_month(env: Env) -> None:
    env.plugin.start_measuring("TV")
    env.run(100, 3600, step=60)                                # 100 W for an hour = 0.1 kWh
    s = env.plugin.stop_measuring()
    n = env.plugin.session_numbers(s)
    assert n["avg_w"] == pytest.approx(100, rel=0.03)
    assert n["per_month_kwh"] == pytest.approx(73, rel=0.03)  # 0.1 kWh/h × 730 h
    assert n["per_month_cost"] == pytest.approx(n["per_month_kwh"] * 0.18)


def test_session_step_alone() -> None:
    s = Session(id=1, name="x", started=0, threshold_w=5, min_cycle_s=120, end_after_s=300)
    for t in range(0, 300, 10):
        s.step(float(t), 50.0, 0.1, 30)
    assert s.step(400.0, 1.0, 0.01, 30) is None               # under 5 min below
    cycle = s.step(600.0, 1.0, 0.01, 30)
    assert cycle is not None and (cycle.started, cycle.ended) == (0.0, 290.0)


# ─── alerts ──────────────────────────────────────────────────────

def test_high_power_alerts_once_per_episode_and_says_when_it_is_over(env: Env) -> None:
    env.run(3000, 9 * 60, step=60)
    assert env.notified() == []
    env.run(3000, 5 * 60, step=60)
    assert len(env.notified()) == 1 and env.notified()[0].startswith("⚠️ Unusually high power")
    env.run(100, 60, step=60)
    assert env.notified()[-1].startswith("✅ Power back to normal")
    assert [a["level"] for a in env.plugin.store.alerts(0)] == ["ok", "warn"]


def test_an_alert_that_is_switched_off_stays_quiet(env: Env) -> None:
    env.plugin.set_alert("high_use", False)
    env.run(3000, 20 * 60, step=60)
    env.run(100, 60, step=60)
    assert env.notified() == []


def test_unreachable_once_then_back(env: Env) -> None:
    env.plugin.sample_once()
    env.plug.fail = True
    env.run(0, 9 * 60, step=60)
    assert env.notified() == []
    env.run(0, 10 * 60, step=60)
    assert len(env.notified()) == 1 and "Smart plug — not answering" in env.notified()[0]
    health = {h.name: h for h in env.plugin.health()}
    assert not health["Energy: plug readings"].ok
    env.plug.fail = False
    env.run(0, 60, step=60)
    assert env.notified()[-1].startswith("✅ Smart plug — answering again")
    assert health["Energy: database writable"].ok
    assert {h.name: h for h in env.plugin.health()}["Energy: plug readings"].ok


def test_the_plug_path_is_asked_for_once_and_again_only_after_failures(env: Env) -> None:
    env.run(10, 100)
    assert env.factory_calls == 1
    env.plug.fail = True
    env.run(10, 30)                                           # three failures: forget it
    env.run(10, 300)                                          # not again within 10 min
    assert env.factory_calls == 1
    env.plug.fail = False
    env.run(10, 600)
    assert env.factory_calls == 2


def test_left_on_at_night_offers_to_turn_it_off_after_asking(tmp_path: Path) -> None:
    env = Env(tmp_path, start=NIGHT)
    env.run(60, 4 * 3600 - 600, step=600)
    assert env.notified() == []
    env.run(60, 1200, step=600)
    assert len(env.notified()) == 1 and env.notified()[0].startswith("⚠️ Left on at night")
    buttons = env.notifier.notify.call_args.kwargs["buttons"]
    assert buttons[0][0]["callback_data"] == "energy:off"
    env.run(60, 1200, step=600)
    assert len(env.notified()) == 1                           # once a night

    text, keys = env.press("energy:off")
    assert "Turn the smart plug off?" in text and env.plug.switched == []
    assert [k["callback_data"] for k in keys] == ["energy:offgo", "energy:m"]
    text, keys = env.press("energy:offgo")
    assert env.plug.switched == ["off"] and "stays off" in text
    assert keys[0]["callback_data"] == "energy:on"
    env.run(0, 600, step=600)
    assert env.notified()[-1].startswith("✅ No longer left on")


def test_left_on_is_only_a_night_thing(env: Env) -> None:
    env.run(60, 6 * 3600, step=600)                            # noon to 18:00
    assert env.notified() == []


def test_a_long_cycle_is_reported_once_and_its_end_too(tmp_path: Path) -> None:
    env = Env(tmp_path, config={"long_cycle_h": 1})
    env.plugin.start_measuring("Washing machine")
    env.run(400, 50 * 60, step=60)
    assert env.notified() == []
    env.run(400, 20 * 60, step=60)
    assert len(env.notified()) == 1
    assert env.notified()[0].startswith("⚠️ Washing machine — cycle running long")
    env.run(1, 6 * 60, step=60)
    assert env.notified()[-1].startswith("✅ Washing machine — cycle ended")
    assert len(env.notified()) == 2


def test_a_cycle_twice_as_long_as_usual_is_reported(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.plugin.start_measuring("Dishwasher")
    for _ in range(2):                                        # two 30-minute cycles
        env.run(800, 30 * 60, step=60)
        env.run(1, 10 * 60, step=60)
    env.plugin.stop_measuring()
    env.plugin.start_measuring("dishwasher")
    env.run(800, 59 * 60, step=60)
    assert env.notified() == []
    env.run(800, 3 * 60, step=60)
    assert "usual 29 min" in env.notified()[0]                # first to last reading above


def test_an_unusually_high_day_is_reported_once(env: Env) -> None:
    store = env.plugin.store
    with store._write() as con:                               # ten ordinary days of 1 kWh
        for d in range(1, 11):
            con.execute("INSERT INTO hours VALUES(?, ?)", (int(T0 - d * 86400) // 3600 * 3600,
                                                           1000.0))
    env.clock[0] = datetime(2026, 12, 6, 19, 0).timestamp()
    env.run(2000, 3600, step=600)                              # 1.67 kWh so far today
    assert env.notified() == []
    env.run(2000, 1200, step=600)                              # 2.33 kWh: over 2× the median
    high = [t for t in env.notified() if "Unusually high use today" in t]
    assert len(high) == 1 and "the 30-day median of 1.00 kWh" in high[0]
    env.run(2000, 1800, step=600)
    assert len([t for t in env.notified() if "Unusually high use today" in t]) == 1


def test_the_daily_summary_line_is_off_by_default(env: Env) -> None:
    env.run(1000, 3600, step=60)
    env.clock[0] += 86400
    assert env.plugin.summary_line() == ""
    env.plugin.set_alert("daily_summary", True)
    assert env.plugin.summary_line().startswith("⚡ Energy yesterday: 0.98 kWh · €0.18")


# ─── Telegram ────────────────────────────────────────────────────

def test_price_by_buttons_by_typing_and_back(tmp_path: Path) -> None:
    events = EventBus()
    env = Env(tmp_path, events=events)
    text, keys = env.press("energy:p")
    assert "€0.18" in text
    env.press("energy:p:c")
    env.press("energy:p:d")
    assert env.plugin.price == pytest.approx(0.24)
    env.press("energy:p:t")
    events.publish("telegram.text", {"chat_id": CHAT, "text": "0,215"})
    assert env.plugin.price == pytest.approx(0.215)
    assert json.loads((tmp_path / "energy" / "state.json").read_text())["price_per_kwh"] == 0.215
    env.press("energy:p:t")
    events.publish("telegram.text", {"chat_id": CHAT, "text": "lots"})
    assert env.plugin.price == pytest.approx(0.215)
    assert "isn't a price" in env.notifier.send_to.call_args.args[1]
    env.press("energy:p:r")
    assert env.plugin.price == pytest.approx(0.18)
    again = Env(tmp_path / "x", config={"price_per_kwh": 0.3})
    assert again.plugin.price == pytest.approx(0.3)


def test_measure_by_buttons_and_by_typing(tmp_path: Path) -> None:
    events = EventBus()
    env = Env(tmp_path, events=events)
    text, keys = env.press("energy:ms")
    start = next(k for k in keys if k["text"] == "▶ Fridge")
    text, keys = env.press(start["callback_data"])
    assert "Measuring Fridge" in text and env.plugin.measuring().name == "Fridge"
    env.run(100, 300)
    text, _ = env.press("energy:sp")
    assert text.startswith("📏 Fridge — measured 5 min") and "Cycles: 1" in text
    env.press("energy:ty")
    events.publish("telegram.text", {"chat_id": CHAT, "text": "Kettle"})
    assert env.plugin.measuring().name == "Kettle"
    text, keys = env.press("energy:h")
    assert any(k["callback_data"].startswith("energy:s:") for k in keys)


def test_alert_switches_flip_from_telegram(env: Env) -> None:
    text, keys = env.press("energy:a")
    assert "⚪ Daily summary: OFF" in [k["text"] for k in keys]
    env.press("energy:a:s")
    assert env.plugin.alert_on("daily_summary") is True
    env.press("energy:a:n")
    assert env.plugin.alert_on("left_on") is False


def _all_buttons(env: Env) -> list[dict]:
    env.plugin.start_measuring("A device with a rather long name indeed, really long")
    env.run(500, 300)
    sid = env.plugin.stop_measuring().id
    screens = ["energy:m", "energy:H", "energy:ms", "energy:h", f"energy:s:{sid}", "energy:a",
               "energy:p", "energy:off"]
    keys: list[dict] = []
    for data in screens:
        keys += env.press(data)[1]
    env.plugin.start_measuring("Fridge")
    keys += env.press("energy:ms")[1] + env.press("energy:m")[1]
    return keys


def test_every_button_fits_telegram_and_belongs_to_a_plugin(env: Env) -> None:
    modes = SimpleNamespace(ctx=SimpleNamespace(name="device_modes"),
                            api_devices=lambda: [{"mode": "home"}, {"mode": "online"}])
    dash = SimpleNamespace(ctx=SimpleNamespace(name="lan_dashboard"),
                           deep_link=lambda path: f"https://dash.example{path}")
    env.ctx._all_plugins = [env.plugin, modes, dash]  # type: ignore[attr-defined]
    keys = _all_buttons(env)
    data = [k["callback_data"] for k in keys if "callback_data" in k]
    assert data and all(len(d.encode()) <= 64 for d in data)
    assert all(d.split(":")[0] in ("energy", "device_modes", "menu") for d in data)
    assert "device_modes:l" in data
    assert {"text": "🖥 Open on the dashboard", "url": "https://dash.example/smarthome"} in keys
    text, _ = env.press("energy:H")
    assert "🚦 Internet: 1 device with a mode" in text


def test_main_screen_reads_like_the_preview(env: Env) -> None:
    env.run(1912, 60)
    env.plugin.set_price(0.18)
    text, _ = env.press("energy:m")
    lines = text.split("\n")
    assert lines[0] == "⚡ Energy — 1,912 W now"
    assert lines[2] == "Now: 1,912 W · 230.0 V · 8.31 A · 31 °C · on"
    assert lines[3].startswith("Today: 0.03 kWh · €0.00")


def test_health_without_a_plug(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.plugin._plug_factory = lambda: None  # type: ignore[method-assign]
    env.plugin.sample_once()
    health = {h.name: h for h in env.plugin.health()}
    assert not health["Energy: plug readings"].ok
    assert "no smart plug is configured" in health["Energy: plug readings"].detail
    env.clock[0] += 3600
    env.plugin.sample_once()
    assert env.notified() == []                               # nothing to be unreachable


def test_the_database_lives_in_the_state_folder_in_wal_mode(env: Env) -> None:
    path = Path(env.ctx.state_dir) / "energy.db"
    assert path.exists()
    with env.plugin.store._lock:
        mode = env.plugin.store._con.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode == "wal"
    assert EnergyStore(path).last_sample() is None


# ─── the dashboard ───────────────────────────────────────────────

TOKEN = "test-token-abc123"


@pytest.fixture()
def dash(tmp_path: Path):
    env = Env(tmp_path)
    env.run(500, 120)
    modes = Mock()
    modes.ctx.name = "device_modes"
    modes.api_devices.return_value = [{"mac": "AA:BB:CC:00:00:01", "name": "Kitchen AC",
                                       "ip": "10.0.0.5", "mode": "home", "online_until": None,
                                       "allow": 0}]
    modes.api_meta.return_value = {"networks": ["10.0.0.0/24"], "quarantine_new": False,
                                   "labels": {}, "meaning": {},
                                   "timed": {"1h": 3600, "1d": 86400}}
    modes.set_mode.return_value = (True, "✅ Kitchen AC is now Quarantine.")
    modes.online_for.return_value = (True, "✅ Kitchen AC is online until …")
    ctx = PluginContext(name="lan_dashboard", config={}, router=Mock(), notifier=Mock(),
                        vault=Mock(), logger=logging.getLogger("test.dashboard"),
                        state_dir=str(tmp_path / "dash"))
    plugin = LanDashboardPlugin(ctx)                          # no on_load: no threads
    plugin._token = TOKEN
    ctx._all_plugins = [plugin, env.plugin, modes]  # type: ignore[attr-defined]
    app = plugin._build_app()
    app.config["TESTING"] = True
    return SimpleNamespace(client=app.test_client(), env=env, modes=modes, ctx=ctx)


GETS = ["/smarthome", "/api/home/energy", "/api/home/power?range=1h", "/api/home/energy.csv",
        "/api/home/internet"]
POSTS = [("/api/home/measure", {"action": "start", "name": "Fridge"}),
         ("/api/home/rule", {"key": "left_on", "on": False}),
         ("/api/home/price", {"price": 0.2}),
         ("/api/home/internet", {"mac": "AA:BB:CC:00:00:01", "mode": "quarantine"})]


def test_every_home_route_needs_the_session_cookie(dash) -> None:
    for url in GETS:
        assert dash.client.get(url).status_code == 403, url
    for url, body in POSTS:
        assert dash.client.post(url, json=body).status_code == 403, url
    dash.client.set_cookie(_COOKIE_NAME, "wrong")
    assert dash.client.get("/api/home/energy").status_code == 403
    assert dash.modes.set_mode.call_count == 0 and dash.env.plugin.measuring() is None


def test_writes_must_be_json(dash) -> None:
    dash.client.get("/auth?token=" + TOKEN)
    for url, body in POSTS:
        assert dash.client.post(url, data=body).status_code == 415, url
    assert dash.modes.set_mode.call_count == 0 and dash.env.plugin.measuring() is None


def test_the_page_and_its_api(dash) -> None:
    c = dash.client
    c.get("/auth?token=" + TOKEN)
    page = c.get("/smarthome").get_data(as_text=True)
    assert "🏠 Home" in page and "home.js" in page and "http" not in page.split("<body")[0]
    assert 'href="/smarthome"' in c.get("/").get_data(as_text=True)          # the tab
    data = c.get("/api/home/energy").get_json()
    assert data["reading"]["watts"] == 500 and data["price"] == 0.18
    assert [r["key"] for r in data["rules"]] == ["high_use", "long_cycle", "left_on",
                                                 "unreachable", "daily_summary"]
    assert len(c.get("/api/home/power?range=1h").get_json()["points"]) == 12
    assert c.get("/api/home/power?range=bogus").get_json()["range"] == "24h"
    csv_text = c.get("/api/home/energy.csv").get_data(as_text=True)
    assert csv_text.startswith("date,kwh,cost_€\n2026-12-06,0.015,")

    assert c.post("/api/home/measure", json={"action": "start", "name": "Fridge"}).get_json()["ok"]
    assert dash.env.plugin.measuring().name == "Fridge"
    assert c.post("/api/home/measure", json={"action": "stop"}).get_json()["ok"]
    rules = c.post("/api/home/rule", json={"key": "left_on", "on": False}).get_json()["rules"]
    assert next(r for r in rules if r["key"] == "left_on")["on"] is False
    assert c.post("/api/home/rule", json={"key": "bogus", "on": True}).get_json()["ok"] is False
    assert c.post("/api/home/price", json={"price": 0.21}).get_json() == {"ok": True, "price": 0.21}
    assert c.post("/api/home/price", json={"price": "0.3"}).get_json()["ok"] is False
    assert c.post("/api/home/price", json={"price": 99}).get_json()["ok"] is False

    internet = c.get("/api/home/internet").get_json()
    assert internet["devices"][0]["name"] == "Kitchen AC"
    res = c.post("/api/home/internet", json={"mac": "AA:BB:CC:00:00:01", "mode": "quarantine"})
    assert res.get_json() == {"ok": True, "message": "✅ Kitchen AC is now Quarantine."}
    dash.modes.set_mode.assert_called_once_with("AA:BB:CC:00:00:01", "quarantine", by="dashboard")
    c.post("/api/home/internet", json={"mac": "AA:BB:CC:00:00:01", "mode": "1h"})
    dash.modes.online_for.assert_called_once_with("AA:BB:CC:00:00:01", 3600, by="dashboard")


def test_without_the_energy_plugin_its_api_is_not_there(dash) -> None:
    dash.ctx._all_plugins = [p for p in dash.ctx._all_plugins if p is not dash.env.plugin]
    dash.client.get("/auth?token=" + TOKEN)
    assert dash.client.get("/api/home/energy").status_code == 404
    assert dash.client.post("/api/home/rule", json={"key": "x"}).status_code == 404
    assert dash.client.get("/smarthome").status_code == 200                 # internet only
    dash.ctx._all_plugins = dash.ctx._all_plugins[:1]
    assert 'href="/smarthome"' not in dash.client.get("/").get_data(as_text=True)


def test_telegram_links_may_land_on_the_page() -> None:
    assert _safe_next("/smarthome") == "/smarthome"
    assert _safe_next("/smarthome/../x") == "/"
