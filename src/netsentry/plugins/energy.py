"""
energy — what the device on the smart plug uses, what it costs, and when to worry.

The plug is the Shelly configured for ``power`` (``power.isp_plug``) and is
reached exactly the same way: directly, or through the one narrow router
forward, with the vault password. Every ``interval_s`` (10 s) one
``Switch.GetStatus`` gives power, voltage, current, temperature and the plug's
own energy counter; readings go into a small SQLite file (``energy.db`` in the
plugin's state folder). Energy comes from the counter, never from watts × time
(see ``core/energy.py``).

`/energy`: power now, today / this month / the last 12 months in kWh and money,
and buttons — 📏 Measure a device (start with a name, stop for a summary:
energy, cost, running vs standby, every cycle, a monthly projection),
🗂 Past measurements, 🔔 Alerts (each one a switch), 💶 Price.
`/home`: one screen with Energy and Internet (`/internet`, device_modes).

Alerts — each can be switched off, each is sent once per episode:
  * Unusually high use — today above ``high_use_factor`` × the 30-day median by
    ``high_use_hour``, or above ``high_power_w`` for ``high_power_min`` minutes
    (with a "back under" message).
  * Cycle running too long — while a measurement runs: a cycle longer than
    ``long_cycle_h`` hours, or 2× that device's usual cycle (message when it ends).
  * Left on — above ``left_on_w`` for ``left_on_h`` hours inside the night window,
    with a "Turn off" button (asks first).
  * Plug unreachable — no reading for ``unreachable_min`` minutes (also /health).
  * Daily summary — one line in the morning briefing (off by default).

Config keys (all optional): interval_s 10, price_per_kwh 0.18, currency "€",
standby_w 5, min_cycle_s 120, cycle_end_after_s 300, high_use_factor 2,
high_use_hour 18, high_power_w 2500, high_power_min 10, long_cycle_h 3,
night "00:00-07:00", left_on_w 20, left_on_h 4, unreachable_min 10,
raw_days 7, minute_days 60, alerts {name: true/false} (defaults above).
The price and the alert switches changed from Telegram or the dashboard are
kept in ``state.json`` and win over the config.
"""

from __future__ import annotations

import csv
import io
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from ..core import notify, ui
from ..core.energy import (
    Cycle,
    EnergyStore,
    Session,
    days_in_month,
    energy_delta,
    local_midnight,
    median,
    month_start,
    per_month,
    session_dict,
)
from ..core.jsonstore import read_json, write_json
from ..core.plugin import Card, HealthCheck, Plugin
from ..core.shelly import PlugError, PlugReading, ShellyPlug

ALERTS: dict[str, tuple[str, bool]] = {     # key → (label, on by default)
    "high_use": ("Unusually high use", True),
    "long_cycle": ("Cycle running too long", True),
    "left_on": ("Left on at night", True),
    "unreachable": ("Plug unreachable", True),
    "daily_summary": ("Daily summary", False),
}
ALERT_CODES = {"u": "high_use", "c": "long_cycle", "n": "left_on", "r": "unreachable",
               "s": "daily_summary"}
CHECK_READING = "Energy: plug readings"
CHECK_DB = "Energy: database writable"
PRESET_NAMES = ("Washing machine", "Dishwasher", "Fridge", "TV", "Desktop PC")
PRICE_STEPS = {"a": -0.05, "b": -0.01, "c": 0.01, "d": 0.05}
PRICE_MAX = 5.0
NAME_MAX = 40
TEXT_WAIT_S = 600
PLUG_RETRY_S = 600          # ask the router for the path again at most this often
FAILS_BEFORE_RETRY = 3
DAY_CHECK_S = 300
PRUNE_EVERY_S = 86400
DB_PING_AFTER_S = 300
MIN_DAYS_FOR_MEDIAN = 7
RANGES = {"1h": (3600, 10), "24h": (86400, 300), "7d": (7 * 86400, 1800)}
NOT_CHANGED = ui.NOTHING_CHANGED
_NIGHT_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$")


def _start_thread(func: Callable[[], None]) -> threading.Thread:
    thread = threading.Thread(target=func, daemon=True, name="energy.sampler")
    thread.start()
    return thread


def kwh(wh: float) -> str:
    value = wh / 1000.0
    return f"{value:,.0f} kWh" if value >= 100 else f"{value:,.2f} kWh"


def watts(value: float | None) -> str:
    return "—" if value is None else f"{value:,.0f} W" if value >= 10 else f"{value:.1f} W"


def _night(text: Any) -> tuple[int, int]:
    """``"00:00-07:00"`` → minutes after midnight (start, end)."""
    m = _NIGHT_RE.match(str(text or ""))
    if not m:
        return 0, 7 * 60
    a, b, c, d = (int(x) for x in m.groups())
    return (a % 24) * 60 + min(b, 59), (c % 24) * 60 + min(d, 59)


class EnergyPlugin(Plugin):
    COMMANDS = [
        {"command": "energy", "description": "⚡ Energy use and cost"},
        {"command": "home", "description": "🏠 Home — energy and internet"},
    ]

    # ─── lifecycle ───────────────────────────────────────────────

    def on_load(self) -> None:
        c = self.cfg
        self._interval = max(5.0, float(c.get("interval_s", 10)))
        self._default_price = max(0.0, min(PRICE_MAX, float(c.get("price_per_kwh", 0.18))))
        self.currency = str(c.get("currency", "€"))[:4]
        self._standby_w = max(0.0, float(c.get("standby_w", 5)))
        self._min_cycle_s = max(10.0, float(c.get("min_cycle_s", 120)))
        self._end_after_s = max(self._interval, float(c.get("cycle_end_after_s", 300)))
        self._high_factor = max(1.1, float(c.get("high_use_factor", 2)))
        self._high_hour = max(0, min(23, int(c.get("high_use_hour", 18))))
        self._high_power_w = max(1.0, float(c.get("high_power_w", 2500)))
        self._high_power_s = max(1.0, float(c.get("high_power_min", 10))) * 60
        self._long_cycle_s = max(0.1, float(c.get("long_cycle_h", 3))) * 3600
        self._night_from, self._night_to = _night(c.get("night", "00:00-07:00"))
        self._left_on_w = max(0.0, float(c.get("left_on_w", 20)))
        self._left_on_s = max(0.1, float(c.get("left_on_h", 4))) * 3600
        self._unreachable_s = max(1.0, float(c.get("unreachable_min", 10))) * 60
        self._raw_days = max(1.0, float(c.get("raw_days", 7)))
        self._minute_days = max(self._raw_days, float(c.get("minute_days", 60)))
        configured = c.get("alerts") if isinstance(c.get("alerts"), dict) else {}
        self._alert_defaults = {k: bool(configured.get(k, on)) for k, (_, on) in ALERTS.items()}

        self._now: Callable[[], float] = time.time
        self._lock = threading.RLock()
        self._file = Path(self.ctx.state_dir) / "state.json"
        self._st: dict | None = None
        self.store = EnergyStore(c.get("db_path") or Path(self.ctx.state_dir) / "energy.db")
        self._started = self._now()
        self._session: Session | None = self.store.running_session()
        last = self.store.last_sample()
        self._prev: tuple[float | None, float | None] = (
            (float(last["ts"]), last["total_wh"]) if last else (None, None))
        self._reading: PlugReading | None = None
        self._reading_at = 0.0
        self._last_ok: float | None = None
        self._error = ""
        self._plug: ShellyPlug | None = None
        self._plug_at = 0.0
        self._has_plug = False          # a plug was handed out at least once
        self._fails = 0
        self._plug_factory: Callable[[], ShellyPlug | None] = self._plug_from_power
        self._db_ok, self._db_at, self._db_error = True, 0.0, ""
        self._pruned_at = 0.0
        self._day_checked = 0.0
        self._high_since: float | None = None
        self._night_since: float | None = None
        self._usual: tuple[int, int, float | None] = (-1, -1, None)
        self._refs: dict[str, str] = {}
        self._typing: dict[Any, tuple[str, float]] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if self.ctx.events:
            self.ctx.events.subscribe("telegram.text", self._on_text)
        if self.ctx.scheduler is not None:        # a running service, not a test
            self._thread = _start_thread(self._loop)

    def on_unload(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        try:
            self.store.close()
        except Exception:
            self.log.debug("energy: closing the database failed", exc_info=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                self.sample_once()
            except Exception:
                self.log.exception("energy: sampling failed")
            self._stop.wait(max(1.0, self._interval - (time.monotonic() - started)))

    # ─── state (price, switches, alert episodes) ─────────────────

    def _load(self) -> dict:
        """The state, read from disk once and then kept in memory (this plugin
        is its only writer)."""
        if self._st is None:
            data = read_json(self._file, {})
            self._st = data if isinstance(data, dict) else {}
        return self._st

    def _save(self, data: dict) -> None:
        self._st = data
        try:
            write_json(self._file, data, mode=0o600)
        except OSError:
            self.log.exception("energy: could not save the state")

    @property
    def price(self) -> float:
        value = self._load().get("price_per_kwh")
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) \
            else self._default_price

    def set_price(self, value: float) -> bool:
        try:
            value = round(float(value), 4)
        except (TypeError, ValueError):
            return False
        if not 0.0 <= value <= PRICE_MAX:
            return False
        with self._lock:
            st = self._load()
            st["price_per_kwh"] = value
            self._save(st)
        return True

    def reset_price(self) -> None:
        with self._lock:
            st = self._load()
            st.pop("price_per_kwh", None)
            self._save(st)

    def alert_on(self, key: str) -> bool:
        value = (self._load().get("alerts") or {}).get(key)
        return self._alert_defaults.get(key, False) if value is None else bool(value)

    def set_alert(self, key: str, on: bool) -> bool:
        if key not in ALERTS:
            return False
        with self._lock:
            st = self._load()
            st.setdefault("alerts", {})[key] = bool(on)
            self._save(st)
        return True

    def _episode(self, key: str) -> Any:
        return (self._load().get("episodes") or {}).get(key)

    def _set_episode(self, key: str, value: Any) -> None:
        with self._lock:
            st = self._load()
            episodes = st.setdefault("episodes", {})
            if value is None:
                episodes.pop(key, None)
            else:
                episodes[key] = value
            self._save(st)

    def cost(self, wh: float) -> float:
        return wh / 1000.0 * self.price

    def money(self, amount: float) -> str:
        return f"{self.currency}{amount:,.2f}"

    # ─── reading the plug ────────────────────────────────────────

    def _plug_from_power(self) -> ShellyPlug | None:
        power = ui.plugin_named(self.ctx, "power")
        if power is None or not hasattr(power, "plug_client"):
            return None
        return power.plug_client()

    def _client(self, now: float) -> ShellyPlug | None:
        if self._plug is not None:
            return self._plug
        if self._plug_at and now - self._plug_at < PLUG_RETRY_S:
            return None
        self._plug_at = now
        try:
            self._plug = self._plug_factory()
        except PlugError as e:
            self._error = str(e)
            return None
        if self._plug is None:
            # Not a router failure: at start-up the power plugin may not be
            # reachable yet (plugins are linked after all have loaded), so look
            # again on the next tick instead of waiting PLUG_RETRY_S.
            self._plug_at = 0.0
            self._error = "no smart plug is configured (power → isp_plug)"
        else:
            self._has_plug = True
        return self._plug

    def configured(self) -> bool:
        power = ui.plugin_named(self.ctx, "power")
        has = getattr(power, "has_isp_plug", None)
        return self._has_plug or bool(has and has())

    def sample_once(self, now: float | None = None) -> bool:
        """Read the plug once, store it, check the alerts. False when no reading."""
        now = self._now() if now is None else now
        plug = self._client(now)
        reading = None
        if plug is not None:
            try:
                reading = plug.reading()
            except PlugError as e:
                self._error = str(e)
                self._fails += 1
                if self._fails >= FAILS_BEFORE_RETRY:
                    self._plug = None           # the path may need setting up again
        if reading is None:
            self._unreachable(now)
            return False
        self._fails, self._error = 0, ""
        self._last_ok = now
        with self._lock:
            self._reading, self._reading_at = reading, now
            cycle = self._record(now, reading)
        self._evaluate(now, reading, cycle)
        if now - self._pruned_at >= PRUNE_EVERY_S:
            self._prune(now)
        return True

    def _record(self, now: float, r: PlugReading) -> Cycle | None:
        prev_ts, prev_total = self._prev
        wh, reset = energy_delta(prev_total, r.total_wh)
        if reset:
            self.log.warning("energy: the plug's counter started again (%.1f → %.1f Wh) — "
                             "it restarted", prev_total, r.total_wh)
        session, cycle = self._session, None
        if session is not None:
            cycle = session.step(now, r.watts, wh, 3 * self._interval)
        try:
            self.store.add_sample(now, watts=r.watts, volts=r.volts, amps=r.amps,
                                  temp_c=r.temp_c, output=r.on, total_wh=r.total_wh, wh=wh,
                                  prev_ts=prev_ts, session=session, cycle=cycle)
            self._db_ok, self._db_at, self._db_error = True, now, ""
        except sqlite3.Error as e:
            self.log.exception("energy: could not store a reading")
            self._db_ok, self._db_error = False, str(e)
        self._prev = (now, r.total_wh if r.total_wh is not None else prev_total)
        return cycle

    def _prune(self, now: float) -> None:
        self._pruned_at = now
        try:
            self.store.prune(now, self._raw_days, self._minute_days)
        except sqlite3.Error:
            self.log.exception("energy: pruning old readings failed")

    # ─── alerts ──────────────────────────────────────────────────

    def _evaluate(self, now: float, r: PlugReading, ended: Cycle | None) -> None:
        for step in (self._back_online, self._high_power, self._high_day, self._left_on):
            try:
                step(now, r)
            except Exception:
                self.log.exception("energy: %s failed", step.__name__)
        try:
            self._long_cycle(now, ended)
        except Exception:
            self.log.exception("energy: _long_cycle failed")

    def _alert(self, kind: str, level: str, title: str, detail: str, *,
               notify_kind: str = notify.ATTENTION, buttons: list | None = None,
               icon: str = ui.ATTENTION) -> None:
        try:
            self.store.add_alert(self._now(), kind, level, title, detail)
        except sqlite3.Error:
            self.log.exception("energy: could not record the alert")
        try:
            self.notifier.notify(notify_kind, f"{icon} {title}\n{detail}", buttons=buttons)
        except Exception:
            self.log.exception("energy: could not send the alert")

    def _unreachable(self, now: float) -> None:
        silent_for = now - (self._last_ok or self._started)
        if silent_for < self._unreachable_s or self._episode("unreachable"):
            return
        if not self.configured():
            return                          # nothing to reach: /health says so
        self._set_episode("unreachable", self._last_ok or self._started)
        if not self.alert_on("unreachable"):
            return
        self._alert("unreachable", "crit", "Smart plug — not answering",
                    f"No reading for {ui.duration(silent_for)}"
                    + (f" ({self._error})." if self._error else ".")
                    + " Energy is not being recorded meanwhile; the plug keeps counting.")
        notify.report_problem(self.ctx, CHECK_READING)

    def _back_online(self, now: float, r: PlugReading) -> None:
        since = self._episode("unreachable")
        if not since:
            return
        self._set_episode("unreachable", None)
        if not self.alert_on("unreachable"):
            return
        took = ui.duration(now - float(since))
        self.store.add_alert(now, "unreachable", "ok", "Plug reachable again",
                             f"after about {took}")
        if not notify.watchdog_loaded(self.ctx):   # else the watchdog says it
            self.notifier.notify(notify.RECOVERY,
                                 f"{ui.OK} Smart plug — answering again\nAfter about {took}.")

    def _high_power(self, now: float, r: PlugReading) -> None:
        above = (r.watts or 0.0) > self._high_power_w
        if not above:
            self._high_since = None
            if self._episode("high_power"):
                self._set_episode("high_power", None)
                if self.alert_on("high_use"):
                    self.store.add_alert(now, "high_use", "ok", "Power back to normal",
                                         f"now {watts(r.watts)}")
                    self.notifier.notify(notify.RECOVERY, f"{ui.OK} Power back to normal\n"
                                         f"Now {watts(r.watts)}.")
            return
        self._high_since = self._high_since or now
        if now - self._high_since < self._high_power_s or self._episode("high_power"):
            return
        self._set_episode("high_power", now)
        if self.alert_on("high_use"):
            self._alert("high_use", "warn", "Unusually high power",
                        f"{watts(r.watts)} now — above {watts(self._high_power_w)} for "
                        f"{ui.duration(now - self._high_since)}.")

    def _high_day(self, now: float, r: PlugReading) -> None:
        if now - self._day_checked < DAY_CHECK_S:
            return
        self._day_checked = now
        when = datetime.fromtimestamp(now)
        today = when.date().isoformat()
        if when.hour < self._high_hour or self._episode("high_day") == today:
            return
        midnight = local_midnight(now)
        days = [wh for d, wh in self.store.daily_wh(midnight - 30 * 86400) if d != today]
        if len(days) < MIN_DAYS_FOR_MEDIAN:
            return
        usual, used = median(days), self.store.wh_since(midnight)
        if usual <= 0 or used <= self._high_factor * usual:
            return
        self._set_episode("high_day", today)
        if self.alert_on("high_use"):
            self._alert("high_use", "warn", "Unusually high use today",
                        f"{kwh(used)} so far ({self.money(self.cost(used))}) — "
                        f"{used / usual:.1f}× the 30-day median of {kwh(usual)}.")

    def _in_night(self, now: float) -> tuple[bool, str]:
        """(inside the night window, the date the window started on)."""
        when = datetime.fromtimestamp(now)
        minute = when.hour * 60 + when.minute
        a, b = self._night_from, self._night_to
        if a <= b:
            return a <= minute < b, when.date().isoformat()
        if minute >= a:
            return True, when.date().isoformat()
        return minute < b, (when.date() - timedelta(days=1)).isoformat()

    def _left_on(self, now: float, r: PlugReading) -> None:
        inside, night = self._in_night(now)
        high = r.on and (r.watts or 0.0) > self._left_on_w
        if not (inside and high):
            self._night_since = None
            if self._episode("left_on") and not high:
                self._set_episode("left_on", None)
                if self.alert_on("left_on"):
                    self.store.add_alert(now, "left_on", "ok", "No longer left on",
                                         f"now {watts(r.watts)}")
                    self.notifier.notify(notify.RECOVERY, f"{ui.OK} No longer left on\n"
                                         f"The plug's device is down to {watts(r.watts)}.")
            elif not inside and self._episode("left_on"):
                self._set_episode("left_on", None)     # the night is over; no message
            return
        self._night_since = self._night_since or now
        if now - self._night_since < self._left_on_s or self._episode("left_on_night") == night:
            return
        self._set_episode("left_on_night", night)
        self._set_episode("left_on", now)
        if self.alert_on("left_on"):
            self._alert("left_on", "crit", "Left on at night",
                        f"Above {watts(self._left_on_w)} for "
                        f"{ui.duration(now - self._night_since)} — {watts(r.watts)} now.",
                        buttons=[[ui.button("⏻ Turn off…", f"{self.ctx.name}:off")],
                                 [ui.button("⚡ Energy", f"{self.ctx.name}:m")]])

    def _long_cycle(self, now: float, ended: Cycle | None) -> None:
        marked = self._episode("long_cycle")
        if ended is not None and marked is not None and float(marked) == ended.started:
            self._set_episode("long_cycle", None)
            if self.alert_on("long_cycle"):
                name = self._session.name if self._session else "The device"
                self.store.add_alert(now, "long_cycle", "ok", "Long cycle ended",
                                     f"{name}: {ui.duration(ended.seconds)}, {kwh(ended.wh)}")
                self.notifier.notify(notify.RECOVERY, f"{ui.OK} {name} — cycle ended\n"
                                     f"{ui.duration(ended.seconds)}, {kwh(ended.wh)} "
                                     f"({self.money(self.cost(ended.wh))}).")
        s = self._session
        if s is None or not s.open_cycle:
            return
        started = float(s.open_cycle["started"])
        if marked is not None and float(marked) == started:
            return
        limit, why = self._cycle_limit(s)
        running = now - started
        if running <= limit:
            return
        self._set_episode("long_cycle", started)
        if self.alert_on("long_cycle"):
            self._alert("long_cycle", "warn", f"{s.name} — cycle running long",
                        f"Running for {ui.duration(running)} ({why}).")

    def _cycle_limit(self, s: Session) -> tuple[float, str]:
        if self._usual[:2] != (s.id, len(s.cycles)):
            self._usual = (s.id, len(s.cycles), self.store.usual_cycle_s(s.name))
        usual = self._usual[2]
        if usual and 2 * usual < self._long_cycle_s:
            return 2 * usual, f"usual {ui.duration(usual)}"
        return self._long_cycle_s, f"limit {ui.duration(self._long_cycle_s)}"

    # ─── measuring a device ──────────────────────────────────────

    def start_measuring(self, name: str) -> tuple[bool, str]:
        name = " ".join(str(name or "").split())[:NAME_MAX]
        if not name:
            return False, f"{ui.FAILED} A measurement needs a name."
        with self._lock:
            if self._session is not None:
                return False, (f"{ui.CANCELLED} {self._session.name} is being measured — "
                               "stop that first.")
            try:
                self._session = self.store.start_session(
                    name, self._now(), self._standby_w, self._min_cycle_s, self._end_after_s)
            except sqlite3.Error:
                self.log.exception("energy: could not start a measurement")
                return False, f"{ui.FAILED} The measurement could not be saved. Nothing started."
        self.log.info("energy: measuring %r", name)
        return True, f"{ui.OK} Measuring {name}."

    def stop_measuring(self) -> Session | None:
        with self._lock:
            s = self._session
            if s is None:
                return None
            cycle = s.close_cycle()
            s.ended = self._now()
            try:
                self.store.save_session(s, cycle)
            except sqlite3.Error:
                self.log.exception("energy: could not save the measurement")
            self._session = None
        self._set_episode("long_cycle", None)
        return s

    def measuring(self) -> Session | None:
        return self._session

    # ─── numbers for screens and the dashboard ───────────────────

    def totals(self, now: float | None = None) -> dict[str, float]:
        now = self._now() if now is None else now
        today = self.store.wh_since(local_midnight(now))
        start = month_start(now)
        month = self.store.wh_since(start)
        elapsed_days = max((now - start) / 86400, 1 / 24)
        year = self.store.wh_since(now - 365 * 86400)
        return {"today_wh": today, "month_wh": month, "year_wh": year,
                "month_projection_wh": month / elapsed_days * days_in_month(now)
                if now - start >= 86400 else 0.0}

    def summary_line(self) -> str:
        """Yesterday's energy for the morning briefing ('' when switched off)."""
        if not self.alert_on("daily_summary"):
            return ""
        midnight = local_midnight(self._now())
        used = self.store.wh_since(local_midnight(midnight - 3600), midnight)
        return f"⚡ Energy yesterday: {kwh(used)} · {self.money(self.cost(used))}"

    def session_numbers(self, s: Session) -> dict[str, Any]:
        data = session_dict(s, self._now())
        data["cost"] = self.cost(s.wh)
        data["avg_w"] = s.wh * 3600 / s.elapsed if s.elapsed > 0 else 0.0
        data["standby_avg_w"] = s.standby_wh * 3600 / s.standby_s if s.standby_s > 0 else None
        month = per_month(s.wh, s.elapsed)
        data["per_month_kwh"] = month
        data["per_month_cost"] = month * self.price
        for c in data["cycles"]:
            c["cost"] = self.cost(c["wh"])
        n = len(s.cycles)
        data["avg_cycle_wh"] = sum(c.wh for c in s.cycles) / n if n else None
        return data

    def rules(self) -> list[dict[str, Any]]:
        a, b = self._night_from, self._night_to
        night = f"{a // 60:02d}:{a % 60:02d}–{b // 60:02d}:{b % 60:02d}"
        detail = {
            "high_use": f"Today above {self._high_factor:g}× the 30-day median by "
                        f"{self._high_hour:02d}:00, or above {watts(self._high_power_w)} "
                        f"for {ui.duration(self._high_power_s)}",
            "long_cycle": f"A cycle longer than {ui.duration(self._long_cycle_s)} (or 2× "
                          "the device's usual cycle) while measuring",
            "left_on": f"Above {watts(self._left_on_w)} for {ui.duration(self._left_on_s)} "
                       f"at night ({night}), with a Turn off button",
            "unreachable": f"No reading for {ui.duration(self._unreachable_s)} "
                           "(shown in /health too)",
            "daily_summary": "One line in the morning briefing: yesterday's kWh and cost",
        }
        return [{"key": k, "label": label, "detail": detail[k], "on": self.alert_on(k)}
                for k, (label, _) in ALERTS.items()]

    # ─── /health ─────────────────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            return [self._reading_check(), self._db_check()]
        except Exception:
            self.log.exception("energy: health check failed")
            return [HealthCheck(CHECK_READING, False, "the check itself failed — see the log")]

    def _reading_check(self) -> HealthCheck:
        now = self._now()
        if not self.configured():
            return HealthCheck(CHECK_READING, False,
                               "no smart plug is configured (power → isp_plug)")
        if self._last_ok is None:
            waited = now - self._started
            ok = waited < self._unreachable_s
            return HealthCheck(CHECK_READING, ok,
                               "no reading yet since start" if ok
                               else f"no reading since start ({self._error or 'no answer'})",
                               notified=not ok and not self.alert_on("unreachable"))
        age = now - self._last_ok
        if age < self._unreachable_s:
            return HealthCheck(CHECK_READING, True, f"last reading {ui.ago(age)}")
        return HealthCheck(CHECK_READING, False,
                           f"no reading for {ui.duration(age)}"
                           + (f" ({self._error})" if self._error else ""),
                           notified=not self.alert_on("unreachable")
                           or bool(self._episode("unreachable")))

    def _db_check(self) -> HealthCheck:
        if not self._db_ok:
            return HealthCheck(CHECK_DB, False, (self._db_error or "a write failed")[:160])
        if self._now() - self._db_at > DB_PING_AFTER_S:
            try:
                self.store.ping()
            except sqlite3.Error as e:
                return HealthCheck(CHECK_DB, False, str(e)[:160])
        return HealthCheck(CHECK_DB, True, self.store.path.name)

    def card(self) -> Card | None:
        """The last reading and the stored totals; asks the plug nothing."""
        if not self.configured():
            return None
        now, r = self._now(), self._reading
        totals = self.totals(now)
        lines = [(label, f"{kwh(totals[key])} · {self.money(self.cost(totals[key]))}")
                 for label, key in (("Today", "today_wh"), ("This month", "month_wh"))]
        s = self._session
        if s is not None:
            lines.append(("Measuring", f"{s.name}, {kwh(s.wh)} in {ui.duration(s.elapsed)}"))
        if r is None or self._last_ok is None or now - self._last_ok > 3 * self._interval + 60:
            return Card("energy", "Energy", "unknown", "No reading from the smart plug",
                        tuple(lines), self._last_ok)
        lines.insert(0, ("Now", watts(r.watts) if r.on else "switched off"))
        why = ("High power use" if self._episode("high_power") else
               "Left on at night" if self._episode("left_on") else
               "A cycle is running long" if self._episode("long_cycle") else "")
        summary = f"{watts(r.watts)} now · {kwh(totals['today_wh'])} today"
        return Card("energy", "Energy", "attention" if why else "ok",
                    f"{why} · {summary}" if why else summary, tuple(lines), self._last_ok)

    # ─── dashboard API ───────────────────────────────────────────

    def api_summary(self) -> dict[str, Any]:
        now = self._now()
        r = self._reading
        midnight = local_midnight(now)
        totals = self.totals(now)
        days = self.store.daily_wh(midnight - 29 * 86400)
        past = [wh for d, wh in days if d != datetime.fromtimestamp(now).date().isoformat()]
        vmin, vmax = self.store.range_today(midnight)
        s = self._session
        return {
            "ts": now,
            "configured": self.configured(),
            "online": r is not None and self._last_ok is not None
                      and now - self._last_ok < 3 * self._interval + 5,
            "error": self._error,
            "interval_s": self._interval,
            "reading": None if r is None else {
                "ts": self._reading_at, "on": r.on, "watts": r.watts, "volts": r.volts,
                "amps": r.amps, "temp_c": r.temp_c},
            "volts_today": [vmin, vmax],
            "price": self.price, "currency": self.currency,
            **totals,
            "days": [{"date": d, "wh": wh} for d, wh in days],
            "median_wh": median(past) if len(past) >= MIN_DAYS_FOR_MEDIAN else None,
            "measuring": None if s is None else self.session_numbers(s),
            "standby_w": self._standby_w, "min_cycle_s": self._min_cycle_s,
            "past": [self.session_numbers(x) for x in self.store.sessions(20)],
            "alerts": self.store.alerts(now - 7 * 86400),
            "rules": self.rules(),
        }

    def api_power(self, span: str) -> dict[str, Any]:
        seconds, bucket = RANGES.get(span, RANGES["24h"])
        now = self._now()
        points = self.store.power_series(now - seconds, bucket)
        return {"range": span if span in RANGES else "24h",
                "points": [[round(ts), round(w, 1)] for ts, w in points]}

    def api_measure(self, action: str, name: str = "") -> dict[str, Any]:
        if action == "start":
            ok, message = self.start_measuring(name)
            return {"ok": ok, "message": message}
        if action == "stop":
            s = self.stop_measuring()
            return {"ok": s is not None,
                    "message": f"{ui.OK} Stopped." if s else "Nothing was being measured."}
        return {"ok": False, "message": "unknown action"}

    def days_csv(self, days: int = 400) -> str:
        """``date,kwh,cost`` per local day — what the dashboard's CSV button downloads."""
        out = io.StringIO()
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["date", "kwh", f"cost_{self.currency}"])
        for d, wh in self.store.daily_wh(local_midnight(self._now()) - days * 86400):
            w.writerow([d, f"{wh / 1000:.3f}", f"{self.cost(wh):.2f}"])
        return out.getvalue()

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        self._typing.pop(chat_id, None)
        if command == "/energy":
            self._render(chat_id, None, *self.main_screen())
        elif command == "/home":
            self._render(chat_id, None, *self.home_screen())

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # energy:<verb>[:<arg>]
        #   m main | H home | ms measure | st:<ref> start | ty type a name | sp stop
        #   h past | s:<id> one measurement | p[:<a|b|c|d|r|t>] price
        #   a[:<code>] alerts | off turn off (asks) | offgo | on switch on
        _, verb, arg = (data.split(":", 2) + ["", ""])[:3]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        self._typing.pop(chat_id, None)
        handler = {
            "H": lambda: self.home_screen(), "ms": lambda: self.measure_screen(),
            "h": lambda: self.past_screen(), "off": lambda: self.off_question(),
        }.get(verb)
        if handler is not None:
            ack()
            self._render(chat_id, message_id, *handler())
        elif verb == "st":
            name = self._refs.get(arg, "")
            ok, note = self.start_measuring(name) if name else (False, "Expired — open it again")
            ack("Started" if ok else "Not started")
            self._render(chat_id, message_id, *self.measure_screen(note))
        elif verb == "ty":
            ack("Send the name as a message")
            self._typing[chat_id] = ("name", self._now() + TEXT_WAIT_S)
            self._render(chat_id, message_id, "✏️ What is on the plug?\nSend its name as "
                         "your next message, e.g. Washing machine.",
                         [ui.nav_row(f"{self.ctx.name}:ms", home=False)])
        elif verb == "sp":
            s = self.stop_measuring()
            ack("Stopped" if s else "Nothing to stop")
            self._render(chat_id, message_id, *(self.session_screen(s, done=True) if s
                                                 else self.measure_screen()))
        elif verb == "s":
            ack()
            s = self.store.session(int(arg)) if arg.isdigit() else None
            self._render(chat_id, message_id, *(self.session_screen(s) if s
                                                 else self.past_screen()))
        elif verb == "p":
            self._price_tap(arg, chat_id, message_id, ack)
        elif verb == "a":
            key = ALERT_CODES.get(arg)
            if key:
                self.set_alert(key, not self.alert_on(key))
                ack(f"{ALERTS[key][0]}: {'on' if self.alert_on(key) else 'off'}")
            else:
                ack()
            self._render(chat_id, message_id, *self.alerts_screen())
        elif verb in ("offgo", "on"):
            ack("Switching…")
            self._render(chat_id, message_id, *self._switch(verb == "on", chat_id))
        else:
            ack()
            self._render(chat_id, message_id, *self.main_screen())

    def _price_tap(self, arg: str, chat_id: Any, message_id: int,
                   ack: Callable[[str], None]) -> None:
        note = ""
        if arg in PRICE_STEPS:
            value = max(0.0, round(self.price + PRICE_STEPS[arg], 4))
            note = f"{ui.OK} Price set." if self.set_price(value) else NOT_CHANGED
        elif arg == "r":
            self.reset_price()
            note = f"{ui.OK} Back to the configured price."
        elif arg == "t":
            ack("Send the price as a message")
            self._typing[chat_id] = ("price", self._now() + TEXT_WAIT_S)
            self._render(chat_id, message_id, f"✏️ Price per kWh?\nSend it as your next "
                         f"message, e.g. 0.21 (in {self.currency}).",
                         [ui.nav_row(f"{self.ctx.name}:p", home=False)])
            return
        ack()
        self._render(chat_id, message_id, *self.price_screen(note))

    def _on_text(self, payload: dict) -> None:
        chat_id = payload.get("chat_id")
        text = str(payload.get("text") or "").strip()
        if not chat_id or not text or text.startswith("/"):
            return
        waiting = self._typing.pop(chat_id, None)
        if waiting is None or self._now() > waiting[1]:
            return
        if waiting[0] == "name":
            ok, note = self.start_measuring(text)
            self._render(chat_id, None, *self.measure_screen(note))
            return
        try:
            value = float(text.replace(",", ".").strip(self.currency + " "))
        except ValueError:
            value = -1.0
        ok = self.set_price(value)
        self._render(chat_id, None, *self.price_screen(
            f"{ui.OK} Price set." if ok else
            f"{ui.FAILED} “{text[:20]}” isn't a price between 0 and {PRICE_MAX:g}. {NOT_CHANGED}"))

    def _switch(self, on: bool, chat_id: Any) -> tuple[str, list]:
        name = self.ctx.name
        back = [[ui.button("⚡ Energy", f"{name}:m")]]
        plug = self._client(self._now())
        if plug is None:
            return f"{ui.FAILED} The plug is not reachable right now. Nothing was switched.", back
        try:
            plug.turn_on() if on else plug.turn_off()
        except PlugError as e:
            return f"{ui.FAILED} {e}. Nothing was switched.", back
        self.log.warning("energy: plug switched %s from chat %s", "on" if on else "off", chat_id)
        if on:
            return f"{ui.OK} The plug is on again.", back
        return (f"{ui.OK} The plug is off. It stays off until it is switched on again — "
                "here, in the Shelly app, or with the plug's button.",
                [[ui.button("⚡ Switch it on again", f"{name}:on")], *back])

    # ─── screens ─────────────────────────────────────────────────

    def _now_line(self) -> str:
        r = self._reading
        if r is None or self._last_ok is None:
            return f"{ui.ATTENTION} No reading from the plug yet" + (
                f" — {self._error}" if self._error else "") + "."
        bits = [watts(r.watts)]
        if r.volts is not None:
            bits.append(f"{r.volts:.1f} V")
        if r.amps is not None:
            bits.append(f"{r.amps:.2f} A")
        if r.temp_c is not None:
            bits.append(f"{r.temp_c:.0f} °C")
        bits.append("on" if r.on else "OFF")
        age = self._now() - self._reading_at
        stale = "" if age < 3 * self._interval + 5 else f" ({ui.ago(age)})"
        return "Now: " + " · ".join(bits) + stale

    def main_screen(self, note: str = "") -> tuple[str, list]:
        name = self.ctx.name
        t = self.totals()
        r = self._reading
        verdict = watts(r.watts) + " now" if r is not None and self._last_ok else "no reading"
        out = [note, ""] if note else []
        out += [ui.title("⚡", "Energy", verdict), self._now_line(),
                f"Today: {kwh(t['today_wh'])} · {self.money(self.cost(t['today_wh']))}",
                f"This month: {kwh(t['month_wh'])} · {self.money(self.cost(t['month_wh']))}"
                + (f" (≈ {self.money(self.cost(t['month_projection_wh']))} by month end)"
                   if t["month_projection_wh"] else ""),
                f"Last 12 months: {kwh(t['year_wh'])} · {self.money(self.cost(t['year_wh']))}",
                f"Price: {self.money(self.price)} per kWh"]
        s = self._session
        if s is not None:
            out.append(f"📏 Measuring {s.name} — {ui.duration(s.elapsed)}, {kwh(s.wh)}")
        rows = [
            [ui.button("⏹ Stop measuring" if s else "📏 Measure a device", f"{name}:ms"),
             ui.button("🗂 Past measurements", f"{name}:h")],
            [ui.button("🔔 Alerts", f"{name}:a"), ui.button("💶 Price", f"{name}:p")],
            [ui.refresh_button(f"{name}:m")],
            self._nav(f"{name}:H"),
        ]
        return "\n".join(out), rows

    def home_screen(self) -> tuple[str, list]:
        name = self.ctx.name
        r = self._reading
        t = self.totals()
        out = [ui.title("🏠", "Home"),
               "⚡ Energy: " + (watts(r.watts) + " now · " if r is not None and self._last_ok
                               else "") + f"today {kwh(t['today_wh'])} "
               f"({self.money(self.cost(t['today_wh']))})"]
        rows: list = [[ui.button("⚡ Energy", f"{name}:m")]]
        modes = ui.plugin_named(self.ctx, "device_modes")
        if modes is not None and hasattr(modes, "api_devices"):
            try:
                n = sum(1 for d in modes.api_devices() if d.get("mode") != "online")
                out.append(f"🚦 Internet: {ui.plural(n, 'device')} with a mode")
            except Exception:
                self.log.exception("energy: reading the internet modes failed")
            rows.append([ui.button("🚦 Internet per device", "device_modes:l")])
        dash = ui.plugin_named(self.ctx, "lan_dashboard")
        link = dash.deep_link("/smarthome") if hasattr(dash, "deep_link") else ""
        rows.append(ui.url_row(("🖥 Open on the dashboard", link)))
        rows.append(self._nav(None))
        return "\n".join(out), rows

    def measure_screen(self, note: str = "") -> tuple[str, list]:
        name = self.ctx.name
        out = [note, ""] if note else []
        s = self._session
        rule = (f"Standby below {watts(self._standby_w)} · a cycle = above it for at least "
                f"{ui.duration(self._min_cycle_s)}")
        if s is not None:
            n = self.session_numbers(s)
            out += [ui.title("📏", s.name, f"measuring {ui.duration(s.elapsed)}"),
                    f"Since {ui.fmt_when(datetime.fromtimestamp(s.started))}",
                    f"Energy: {kwh(s.wh)} · {self.money(n['cost'])} · peak {watts(s.peak_w)}",
                    f"Running {ui.duration(s.run_s)} · standby {ui.duration(s.standby_s)}",
                    f"Cycles so far: {len(s.cycles)}"
                    + (f" (one running for {ui.duration(n['cycle_running_s'])})"
                       if s.open_cycle else ""),
                    rule]
            rows = [[ui.button("⏹ Stop and show the result", f"{name}:sp")],
                    [ui.refresh_button(f"{name}:ms")], self._nav(f"{name}:m")]
            return "\n".join(out), rows
        out += [ui.title("📏", "Measure a device"),
                "Plug the device into the smart plug, then pick or type its name. "
                "Stop when you have seen enough (a full cycle, a day, a week).", rule]
        names = list(dict.fromkeys([*self.store.names(), *PRESET_NAMES]))[:8]
        cells = [ui.button(f"▶ {n}"[:40], f"{name}:st:{self._ref(n)}") for n in names]
        rows = [cells[i:i + 2] for i in range(0, len(cells), 2)]
        rows += [[ui.button("⌨️ Type a name", f"{name}:ty")], self._nav(f"{name}:m")]
        return "\n".join(out), rows

    def session_screen(self, s: Session, *, done: bool = False) -> tuple[str, list]:
        name = self.ctx.name
        n = self.session_numbers(s)
        when = datetime.fromtimestamp(s.started)
        out = [ui.title("📏", s.name, ("measured " if done or s.ended else "measuring ")
                        + ui.duration(s.elapsed)),
               f"From {ui.fmt_when(when)}"
               + (f" to {ui.fmt_when(datetime.fromtimestamp(s.ended))}" if s.ended else ""),
               f"Energy: {kwh(s.wh)} · {self.money(n['cost'])}",
               f"Average {watts(n['avg_w'])} · peak {watts(s.peak_w)}",
               f"Running {ui.duration(s.run_s)} · {kwh(s.run_wh)}",
               f"Standby {ui.duration(s.standby_s)} · {kwh(s.standby_wh)}"
               + (f" ({watts(n['standby_avg_w'])} average)" if n["standby_avg_w"] is not None
                  else "")]
        out.append(f"Cycles: {len(s.cycles)}")
        for c in s.cycles[-8:]:
            a, b = datetime.fromtimestamp(c.started), datetime.fromtimestamp(c.ended)
            out.append(f"• {a:%H:%M}–{b:%H:%M} · {ui.duration(c.seconds)} · {kwh(c.wh)} · "
                       f"{self.money(self.cost(c.wh))}")
        if len(s.cycles) > 8:
            out.append(ui.more(8, len(s.cycles)))
        if n["per_month_kwh"]:
            out.append(f"Per month at this rate: ≈ {kwh(n['per_month_kwh'] * 1000)} · "
                       f"{self.money(n['per_month_cost'])}")
        rows = [[ui.button("🗂 Past measurements", f"{name}:h")], self._nav(f"{name}:m")]
        return "\n".join(out), rows

    def past_screen(self) -> tuple[str, list]:
        name = self.ctx.name
        sessions = self.store.sessions(10)
        out = [ui.title("🗂", "Past measurements", ui.plural(len(sessions), "measurement"))]
        if not sessions:
            out.append("None yet — tap 📏 Measure a device on /energy.")
        rows = []
        for s in sessions:
            when = ui.fmt_day(datetime.fromtimestamp(s.started))
            rows.append([ui.button(f"{s.name} — {when} · {kwh(s.wh)}"[:60], f"{name}:s:{s.id}")])
        rows.append(self._nav(f"{name}:m"))
        return "\n".join(out), rows

    def alerts_screen(self) -> tuple[str, list]:
        name = self.ctx.name
        codes = {v: k for k, v in ALERT_CODES.items()}
        out = [ui.title("🔔", "Energy alerts"), "Sent to Telegram once each; tap to switch."]
        rows = []
        for rule in self.rules():
            out.append(f"{'🟢' if rule['on'] else '⚪'} {rule['label']} — {rule['detail']}")
            rows.append([ui.button(f"{'🟢' if rule['on'] else '⚪'} {rule['label']}: "
                                   f"{'ON' if rule['on'] else 'OFF'}",
                                   f"{name}:a:{codes[rule['key']]}")])
        rows.append(self._nav(f"{name}:m"))
        return "\n".join(out), rows

    def price_screen(self, note: str = "") -> tuple[str, list]:
        name = self.ctx.name
        out = [note, ""] if note else []
        out += [ui.title("💶", "Price per kWh", self.money(self.price)),
                f"Configured: {self.money(self._default_price)}. Costs everywhere use the "
                "price set here, also for past days."]
        rows = [[ui.button(f"{'+' if step > 0 else '−'}{abs(step):.2f}", f"{name}:p:{k}")
                 for k, step in PRICE_STEPS.items()],
                [ui.button("⌨️ Type it", f"{name}:p:t"),
                 ui.button("↩ Configured price", f"{name}:p:r")],
                self._nav(f"{name}:m")]
        return "\n".join(out), rows

    def off_question(self) -> tuple[str, list]:
        name = self.ctx.name
        return (f"{ui.ATTENTION} Turn the smart plug off?\n"
                "Whatever is plugged into it loses power and stays off until it is "
                "switched on again (here, in the Shelly app, or with the plug's button). "
                "If the plug feeds the internet router, the internet goes down too.",
                ui.confirm_rows("⏻", "turn it off", f"{name}:offgo", f"{name}:m"))

    # ─── helpers ─────────────────────────────────────────────────

    def _ref(self, value: str) -> str:
        ref = next((r for r, v in self._refs.items() if v == value), None)
        if ref is None:
            ref = secrets.token_hex(4)
            self._refs[ref] = value
            for old in list(self._refs)[:-200]:
                self._refs.pop(old)
        return ref

    def _nav(self, back: str | None) -> list:
        return ui.nav_row(back, home=ui.plugin_named(self.ctx, "menu") is not None)

    def _render(self, chat_id: Any, message_id: int | None, text: str, rows: list) -> None:
        rows = [r for r in rows if r]
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=rows)
        else:
            self.notifier.send_to(chat_id, text, buttons=rows or None)

