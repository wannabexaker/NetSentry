"""Energy from a metering smart plug: the arithmetic and the SQLite store.

Nothing here talks to the plug or to Telegram; the ``energy`` plugin does.

Energy is never integrated from watts. The plug keeps its own cumulative
counter (``aenergy.total``, Wh); the energy of an interval is the difference of
two readings. The counter starts again from zero when the plug reboots, so a
reading *below* the previous one means "reset": the energy since the reset is
the new reading itself (what was used between the last reading and the reboot
is lost — a few seconds' worth). An interval's energy is spread evenly over
the minutes (and hours) it covers, so a gap of an hour while NetSentry was down
lands in that hour rather than in the first minute after it.

Tables (one file, WAL):

* ``samples``  — every reading, kept ``raw_days`` (7)
* ``minutes``  — Wh per minute, kept ``minute_days`` (60)
* ``hours``    — Wh per hour, kept for good (about 9,000 rows a year)
* ``sessions`` / ``cycles`` — device measurements and the cycles found in them
* ``alerts``   — what was sent, for the dashboard (kept 90 days)
* ``meta``     — schema version
"""

from __future__ import annotations

import json
import sqlite3
import statistics
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 1
RESET_TOLERANCE_WH = 0.5      # the counter going back by less than this is noise
MAX_SPREAD_S = 7 * 86400      # a longer gap is put in its last minute
ALERTS_KEEP_S = 90 * 86400

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS samples(
    ts REAL PRIMARY KEY, watts REAL, volts REAL, amps REAL, temp_c REAL,
    output INTEGER NOT NULL, total_wh REAL, wh REAL NOT NULL);
CREATE TABLE IF NOT EXISTS minutes(ts INTEGER PRIMARY KEY, wh REAL NOT NULL);
CREATE TABLE IF NOT EXISTS hours(ts INTEGER PRIMARY KEY, wh REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
    started REAL NOT NULL, ended REAL, last_ts REAL,
    threshold_w REAL NOT NULL, min_cycle_s REAL NOT NULL, end_after_s REAL NOT NULL,
    wh REAL NOT NULL DEFAULT 0, peak_w REAL NOT NULL DEFAULT 0,
    run_s REAL NOT NULL DEFAULT 0, run_wh REAL NOT NULL DEFAULT 0,
    standby_s REAL NOT NULL DEFAULT 0, standby_wh REAL NOT NULL DEFAULT 0,
    open_cycle TEXT);
CREATE TABLE IF NOT EXISTS cycles(
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL,
    started REAL NOT NULL, ended REAL NOT NULL, wh REAL NOT NULL, peak_w REAL NOT NULL);
CREATE INDEX IF NOT EXISTS cycles_session ON cycles(session_id);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL,
    level TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL);
"""


# ─── arithmetic ─────────────────────────────────────────────────────

def energy_delta(prev_total: float | None, total: float | None) -> tuple[float, bool]:
    """``(Wh since the previous reading, counter was reset)``.

    No previous reading (the first one ever) or no counter → 0 Wh.
    """
    if prev_total is None or total is None:
        return 0.0, False
    if total + RESET_TOLERANCE_WH < prev_total:
        return max(0.0, total), True
    return max(0.0, total - prev_total), False


def spread(start: float | None, end: float, wh: float, step: int) -> list[tuple[int, float]]:
    """``[(bucket start, Wh)]``: ``wh`` used between ``start`` and ``end``, shared
    out over ``step``-second buckets in proportion to the time in each."""
    if wh <= 0:
        return []
    if start is None or end <= start or end - start > MAX_SPREAD_S:
        return [(int(end // step * step), wh)]
    out: list[tuple[int, float]] = []
    span = end - start
    t = start
    while t < end:
        bucket = int(t // step * step)
        upto = min(end, bucket + step)
        out.append((bucket, wh * (upto - t) / span))
        t = upto
    return out


def median(values: list[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


def local_midnight(ts: float) -> float:
    day = datetime.fromtimestamp(ts).replace(hour=0, minute=0, second=0, microsecond=0)
    return day.timestamp()


def month_start(ts: float) -> float:
    return datetime.fromtimestamp(ts).replace(day=1, hour=0, minute=0, second=0,
                                              microsecond=0).timestamp()


def days_in_month(ts: float) -> int:
    first = datetime.fromtimestamp(ts).replace(day=28) + timedelta(days=4)
    return (first - timedelta(days=first.day)).day


def per_month(wh: float, seconds: float) -> float:
    """kWh a month at the rate ``wh`` per ``seconds`` (0 for under an hour of data)."""
    if seconds < 3600:
        return 0.0
    return wh / 1000.0 * (30.44 * 86400 / seconds)


# ─── device measurements ────────────────────────────────────────────

@dataclass
class Cycle:
    started: float
    ended: float
    wh: float
    peak_w: float

    @property
    def seconds(self) -> float:
        return max(0.0, self.ended - self.started)


@dataclass
class Session:
    """A device on the plug being measured, and what has been seen so far.

    A *cycle* is the device working: the power stays at or above
    ``threshold_w`` (short dips under it shorter than ``end_after_s`` do not end
    it) and the time above it adds up to at least ``min_cycle_s``. Everything
    under the threshold is standby.
    """
    id: int
    name: str
    started: float
    threshold_w: float
    min_cycle_s: float
    end_after_s: float
    ended: float | None = None
    last_ts: float | None = None
    wh: float = 0.0
    peak_w: float = 0.0
    run_s: float = 0.0
    run_wh: float = 0.0
    standby_s: float = 0.0
    standby_wh: float = 0.0
    open_cycle: dict[str, float] | None = None   # started, last_above, above_s, wh, gap_wh, peak_w
    cycles: list[Cycle] = field(default_factory=list)

    @property
    def elapsed(self) -> float:
        return max(0.0, (self.ended or self.last_ts or self.started) - self.started)

    def step(self, ts: float, watts: float | None, wh: float, max_dt: float) -> Cycle | None:
        """Account one reading; returns a cycle that has just ended, if any."""
        dt = 0.0 if self.last_ts is None else min(max(0.0, ts - self.last_ts), max_dt)
        self.last_ts = ts
        w = float(watts or 0.0)
        self.wh += wh
        self.peak_w = max(self.peak_w, w)
        running = w >= self.threshold_w
        if running:
            self.run_s += dt
            self.run_wh += wh
        else:
            self.standby_s += dt
            self.standby_wh += wh
        c = self.open_cycle
        if running:
            if c is None:
                self.open_cycle = {"started": ts, "last_above": ts, "above_s": 0.0,
                                   "wh": wh, "gap_wh": 0.0, "peak_w": w}
                return None
            c["above_s"] += dt
            c["wh"] += c["gap_wh"] + wh
            c["gap_wh"] = 0.0
            c["last_above"] = ts
            c["peak_w"] = max(c["peak_w"], w)
            return None
        if c is None:
            return None
        c["gap_wh"] += wh
        if ts - c["last_above"] >= self.end_after_s:
            return self.close_cycle()
        return None

    def close_cycle(self) -> Cycle | None:
        """End the open cycle (at its last reading above the threshold)."""
        c, self.open_cycle = self.open_cycle, None
        if not c or c["above_s"] < self.min_cycle_s:
            return None
        cycle = Cycle(started=c["started"], ended=c["last_above"], wh=c["wh"],
                      peak_w=c["peak_w"])
        self.cycles.append(cycle)
        return cycle

    def open_cycle_seconds(self, now: float) -> float:
        c = self.open_cycle
        return max(0.0, now - c["started"]) if c else 0.0


# ─── the store ──────────────────────────────────────────────────────

class EnergyStore:
    """The SQLite file. One connection, every statement under one lock.

    The energy plugin's sampler thread is the only regular writer; a session
    started or stopped from Telegram or the dashboard goes through the same
    lock, so writes never interleave.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._con = sqlite3.connect(str(self.path), timeout=10, check_same_thread=False,
                                    isolation_level=None)
        self._con.row_factory = sqlite3.Row
        with self._lock:
            self._con.execute("PRAGMA journal_mode=WAL")
            self._con.execute("PRAGMA synchronous=NORMAL")
            self._con.executescript(_SCHEMA)
            self._con.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema', ?)",
                              (str(SCHEMA_VERSION),))

    def close(self) -> None:
        with self._lock:
            self._con.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE … COMMIT under the lock; ROLLBACK on any error."""
        with self._lock:
            self._con.execute("BEGIN IMMEDIATE")
            try:
                yield self._con
            except BaseException:
                self._con.execute("ROLLBACK")
                raise
            self._con.execute("COMMIT")

    def _rows(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._con.execute(sql, args))

    def ping(self) -> None:
        """Raises when the file cannot be written."""
        with self._write() as con:
            con.execute("UPDATE meta SET value=value WHERE key='schema'")

    # ─── readings ───────────────────────────────────────────────

    def last_sample(self) -> sqlite3.Row | None:
        rows = self._rows("SELECT * FROM samples ORDER BY ts DESC LIMIT 1")
        return rows[0] if rows else None

    def add_sample(self, ts: float, *, watts: float | None, volts: float | None,
                   amps: float | None, temp_c: float | None, output: bool,
                   total_wh: float | None, wh: float, prev_ts: float | None,
                   session: Session | None = None, cycle: Cycle | None = None) -> None:
        """One reading, its share of the minute/hour totals and the running
        measurement — in one transaction."""
        minutes = spread(prev_ts, ts, wh, 60)
        hours: dict[int, float] = {}
        for bucket, share in minutes:
            hour = bucket // 3600 * 3600
            hours[hour] = hours.get(hour, 0.0) + share
        with self._write() as con:
            con.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?)",
                        (ts, watts, volts, amps, temp_c, int(bool(output)), total_wh, wh))
            con.executemany("INSERT INTO minutes(ts, wh) VALUES(?, ?) "
                            "ON CONFLICT(ts) DO UPDATE SET wh = wh + excluded.wh", minutes)
            con.executemany("INSERT INTO hours(ts, wh) VALUES(?, ?) "
                            "ON CONFLICT(ts) DO UPDATE SET wh = wh + excluded.wh",
                            list(hours.items()))
            if session is not None:
                self._save_session(con, session)
                if cycle is not None:
                    self._add_cycle(con, session.id, cycle)

    def prune(self, now: float, raw_days: float, minute_days: float) -> None:
        with self._write() as con:
            con.execute("DELETE FROM samples WHERE ts < ?", (now - raw_days * 86400,))
            con.execute("DELETE FROM minutes WHERE ts < ?", (now - minute_days * 86400,))
            con.execute("DELETE FROM alerts WHERE ts < ?", (now - ALERTS_KEEP_S,))

    # ─── totals ─────────────────────────────────────────────────

    def wh_since(self, since: float, until: float | None = None) -> float:
        """Wh of the hours starting at or after ``since`` (and before ``until``)."""
        sql, args = "SELECT COALESCE(SUM(wh), 0) FROM hours WHERE ts >= ?", [since]
        if until is not None:
            sql += " AND ts < ?"
            args.append(until)
        with self._lock:
            return float(self._con.execute(sql, tuple(args)).fetchone()[0])

    def daily_wh(self, since: float) -> list[tuple[str, float]]:
        """``[(YYYY-MM-DD local, Wh)]`` from the hour totals, oldest first."""
        rows = self._rows("SELECT date(ts, 'unixepoch', 'localtime') AS d, SUM(wh) AS wh "
                          "FROM hours WHERE ts >= ? GROUP BY d ORDER BY d", (since,))
        return [(r["d"], float(r["wh"])) for r in rows]

    def first_hour(self) -> float | None:
        with self._lock:
            row = self._con.execute("SELECT MIN(ts) FROM hours").fetchone()
        return float(row[0]) if row and row[0] is not None else None

    def power_series(self, since: float, bucket_s: int) -> list[tuple[float, float]]:
        """``[(bucket start, average W)]``: raw readings for buckets under a
        minute, else the per-minute energy turned back into watts."""
        if bucket_s < 60:
            rows = self._rows("SELECT ts, watts FROM samples WHERE ts >= ? ORDER BY ts",
                              (since,))
            return [(float(r["ts"]), float(r["watts"] or 0.0)) for r in rows]
        rows = self._rows("SELECT (ts / ?) * ? AS b, SUM(wh) AS wh FROM minutes "
                          "WHERE ts >= ? GROUP BY b ORDER BY b",
                          (bucket_s, bucket_s, int(since)))
        return [(float(r["b"]), float(r["wh"]) * 3600.0 / bucket_s) for r in rows]

    def readings_since(self, since: float) -> list[sqlite3.Row]:
        return self._rows("SELECT * FROM samples WHERE ts >= ? ORDER BY ts", (since,))

    def range_today(self, since: float) -> tuple[float | None, float | None]:
        with self._lock:
            row = self._con.execute("SELECT MIN(volts), MAX(volts) FROM samples "
                                    "WHERE ts >= ? AND volts > 0", (since,)).fetchone()
        return (row[0], row[1]) if row else (None, None)

    # ─── measurements ───────────────────────────────────────────

    def start_session(self, name: str, now: float, threshold_w: float,
                      min_cycle_s: float, end_after_s: float) -> Session:
        with self._write() as con:
            cur = con.execute("INSERT INTO sessions(name, started, last_ts, threshold_w, "
                              "min_cycle_s, end_after_s) VALUES(?,?,?,?,?,?)",
                              (name, now, None, threshold_w, min_cycle_s, end_after_s))
            sid = int(cur.lastrowid)
        return Session(id=sid, name=name, started=now, threshold_w=threshold_w,
                       min_cycle_s=min_cycle_s, end_after_s=end_after_s)

    def save_session(self, session: Session, cycle: Cycle | None = None) -> None:
        with self._write() as con:
            self._save_session(con, session)
            if cycle is not None:
                self._add_cycle(con, session.id, cycle)

    @staticmethod
    def _save_session(con: sqlite3.Connection, s: Session) -> None:
        con.execute("UPDATE sessions SET ended=?, last_ts=?, wh=?, peak_w=?, run_s=?, "
                    "run_wh=?, standby_s=?, standby_wh=?, open_cycle=? WHERE id=?",
                    (s.ended, s.last_ts, s.wh, s.peak_w, s.run_s, s.run_wh, s.standby_s,
                     s.standby_wh, json.dumps(s.open_cycle) if s.open_cycle else None, s.id))

    @staticmethod
    def _add_cycle(con: sqlite3.Connection, sid: int, c: Cycle) -> None:
        con.execute("INSERT INTO cycles(session_id, started, ended, wh, peak_w) "
                    "VALUES(?,?,?,?,?)", (sid, c.started, c.ended, c.wh, c.peak_w))

    def running_session(self) -> Session | None:
        rows = self._rows("SELECT * FROM sessions WHERE ended IS NULL ORDER BY id DESC LIMIT 1")
        return self._session(rows[0]) if rows else None

    def session(self, sid: int) -> Session | None:
        rows = self._rows("SELECT * FROM sessions WHERE id=?", (int(sid),))
        return self._session(rows[0]) if rows else None

    def sessions(self, limit: int = 20, *, finished_only: bool = True) -> list[Session]:
        where = "WHERE ended IS NOT NULL " if finished_only else ""
        rows = self._rows(f"SELECT * FROM sessions {where}ORDER BY started DESC LIMIT ?",  # nosec B608 - fixed text
                          (int(limit),))
        return [self._session(r) for r in rows]

    def names(self, limit: int = 8) -> list[str]:
        rows = self._rows("SELECT name, MAX(started) AS s FROM sessions GROUP BY lower(name) "
                          "ORDER BY s DESC LIMIT ?", (int(limit),))
        return [str(r["name"]) for r in rows]

    def usual_cycle_s(self, name: str, *, exclude_session: int | None = None) -> float | None:
        """Median length of this device's past cycles (None under two cycles)."""
        rows = self._rows("SELECT c.ended - c.started AS d FROM cycles c JOIN sessions s "
                          "ON s.id = c.session_id WHERE lower(s.name) = lower(?) AND s.id != ?",
                          (name, -1 if exclude_session is None else int(exclude_session)))
        values = [float(r["d"]) for r in rows]
        return median(values) if len(values) >= 2 else None

    def _session(self, r: sqlite3.Row) -> Session:
        s = Session(id=int(r["id"]), name=str(r["name"]), started=float(r["started"]),
                    threshold_w=float(r["threshold_w"]), min_cycle_s=float(r["min_cycle_s"]),
                    end_after_s=float(r["end_after_s"]),
                    ended=None if r["ended"] is None else float(r["ended"]),
                    last_ts=None if r["last_ts"] is None else float(r["last_ts"]),
                    wh=float(r["wh"]), peak_w=float(r["peak_w"]), run_s=float(r["run_s"]),
                    run_wh=float(r["run_wh"]), standby_s=float(r["standby_s"]),
                    standby_wh=float(r["standby_wh"]))
        try:
            s.open_cycle = json.loads(r["open_cycle"]) if r["open_cycle"] else None
        except ValueError:
            s.open_cycle = None
        s.cycles = [Cycle(float(c["started"]), float(c["ended"]), float(c["wh"]),
                          float(c["peak_w"]))
                    for c in self._rows("SELECT * FROM cycles WHERE session_id=? "
                                        "ORDER BY started", (s.id,))]
        return s

    # ─── alerts ─────────────────────────────────────────────────

    def add_alert(self, ts: float, kind: str, level: str, title: str, detail: str) -> None:
        with self._write() as con:
            con.execute("INSERT INTO alerts(ts, kind, level, title, detail) VALUES(?,?,?,?,?)",
                        (ts, kind, level, title, detail))

    def alerts(self, since: float, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._rows("SELECT ts, kind, level, title, detail FROM alerts WHERE ts >= ? "
                          "ORDER BY ts DESC LIMIT ?", (since, int(limit)))
        return [dict(r) for r in rows]


def session_dict(s: Session, now: float | None = None) -> dict[str, Any]:
    """A measurement as plain numbers (for the dashboard and tests)."""
    data = {k: v for k, v in asdict(s).items() if k not in ("cycles", "open_cycle")}
    data["elapsed_s"] = s.elapsed
    data["cycles"] = [{"started": c.started, "ended": c.ended, "seconds": c.seconds,
                       "wh": c.wh, "peak_w": c.peak_w} for c in s.cycles]
    data["cycle_running_s"] = s.open_cycle_seconds(now or time.time())
    return data
