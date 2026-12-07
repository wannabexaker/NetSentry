"""
A PC that tells NetSentry about AnyDesk itself (tools/anydesk-reporter), through the
read service and the ``connected_apps`` plugin.

NetSentry cannot ask it and cannot switch anything there. So:

  * A report counts as "now" for ``NO_NEWS_S``. After that the state is "no news
    since 18:20", never "off" or "nobody".
  * Silence is normal for a laptop. Only while Tailscale has shown the PC online
    for ``SILENT_S`` without a report is the owner told, once.
  * Everything in a report is untrusted, also its clock. Age is measured by the time
    the read service took it. When the PC's clock is wrong its session times are
    moved by the difference, and none is ever in the future.

Its state is one entry of ``reported`` in the plugin's state file, by the machine's
stable Tailscale id, so connecting the reporter again keeps it.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Iterator

from ...core import notify, ui
from ...core.app_link import Reporter
from ...core.pc_agent import (
    ANYDESK_SCHEMA,
    OK,
    AdSession,
    AgentReply,
    AnyDeskStatus,
    parse_anydesk,
    parse_utc,
)
from ...core.plugin import HealthCheck
from .watch import (
    BAD_LOOKS,
    DAY_S,
    ICON,
    KEEP_DAYS,
    TRACE_WHY,
    UNKNOWN_ICON,
    Look,
    PcWatch,
    Screen,
    State,
    find,
    new_ref,
)

if TYPE_CHECKING:
    from . import AnyDeskPlugin

NO_NEWS_S = 12 * 60.0            # reports come every 5 minutes
SILENT_S = 15 * 60.0
_JUST_REPORTED_S = 6 * 60.0      # until then a report is proof enough that it is online
_CLOCK_OFF_S = 120.0             # a smaller difference is only the way here
_SHARED = ("devices", "muted")   # the owner's, for all PCs
_MAX_COUNT = 100_000


@dataclass(frozen=True)
class ReportedSession(AdSession):
    raw: float = 0.0             # the start as the PC wrote it: what it is recognised by
    late: bool = False           # it was over long before this report


class ReportedPc(PcWatch):
    def __init__(self, plugin: "AnyDeskPlugin", reporter: Reporter) -> None:
        self._plugin = plugin
        self.ctx, self.log, self.notifier = plugin.ctx, plugin.log, plugin.notifier
        self._now = lambda: plugin._now()
        self._apply_lock = threading.Lock()
        self._look: Look | None = None
        self._taken: tuple[float, dict[str, Any]] | None = None
        self._clock_off = 0.0
        self._online_from: float | None = None  # online without a break since then
        self.reporter = reporter
        with self._changing() as state:
            self.ref = state["ref"]

    # ─── state: one part of the plugin's ─────────────────────────

    def _view(self, whole: State) -> State:
        part = whole["reported"].get(self.reporter.stable_id) or {"sessions": []}
        return {**part, "ref": getattr(self, "ref", "") or part.get("ref") or new_ref(),
                "devices": whole["devices"], "muted": whole.get("muted")}

    def _read(self) -> State:
        return self._view(self._plugin._read())

    @contextmanager
    def _changing(self) -> Iterator[State]:
        with self._plugin._changing() as whole:
            state = self._view(whole)
            yield state
            whole["reported"][self.reporter.stable_id] = {
                k: v for k, v in state.items() if k not in _SHARED}

    # ─── names and buttons ───────────────────────────────────────

    def _pc(self) -> str:
        return self.reporter.machine[:30]

    def _own(self, verb: str) -> str:
        return self._cb(f"{verb}:{self.ref}")

    def _at_the_pc(self) -> list[str]:
        return [f"If it is not you: close AnyDesk on {self._pc()}, or take that PC off the "
                "internet, then change its AnyDesk password. NetSentry cannot switch it off there."]

    def _back_rows(self, *extra: list) -> list:
        return ui.rows(
            *extra,
            [ui.refresh_button(self._own("h")),
             ui.button("🔗 Connection", f"connected_apps:a:{self.reporter.id}")],
            [ui.button("⬅ All PCs", self._cb("l"))] if self._plugin.several() else [],
            ui.integrations_row(self.ctx)) or []

    # ─── taking in a report ──────────────────────────────────────

    def refresh(self) -> None:
        """Take in the newest report, if there is a new one."""
        apps = self._plugin.connected_apps()
        found = apps.report_of(self.reporter.id) if apps is not None else None
        if found is None or self.reporter.paused:
            return
        with self._apply_lock:
            if found != self._taken:
                self._taken = found             # also when unusable: it does not get better
                self._take(*found)

    def _take(self, received: float, report: dict[str, Any]) -> None:
        last = self._read().get("received") or 0.0
        if received < last <= self._now() + 60:
            return                              # older than what is known already
        try:
            sent = parse_utc(report.get("time"))
            if report.get("schema") != ANYDESK_SCHEMA or sent is None:
                raise ValueError("not a report")
            status = parse_anydesk(report)
            self._clock_off = received - sent if abs(received - sent) > _CLOCK_OFF_S else 0.0
            status = self._plausible(status, sent, received)
        except Exception as e:                  # its text could hold part of the report
            self._failed("reading an AnyDesk report", e)
            return
        self._look = (received, AgentReply(OK), status)
        with self._changing() as state:
            if state.get("reporter") != self.reporter.id:
                self._connected_again(state, status)
            self._note_sessions(state, status, quiet_ends=False)
            self._note_settings(state, status)
            if received != last:                # after a restart the same one comes again
                self._note_rest(state, status)
            state.update(baseline=True, received=received)
        self._tell()

    def _connected_again(self, state: State, status: AnyDeskStatus) -> None:
        """After the owner's tap the fingerprint may be made with another key, so it is
        not compared once. The other settings are, and an open question stays open."""
        mark = status.settings.fingerprint if status.settings is not None else ""
        if mark:
            pending, accepted = state.get("settings_new"), state.get("settings")
            if pending:
                pending["facts"]["fingerprint"] = mark
            elif isinstance(accepted, dict):
                accepted["fingerprint"] = mark
            state["reporter"] = self.reporter.id

    def _plausible(self, status: AnyDeskStatus, sent: float, received: float) -> AnyDeskStatus:
        """The same status with times that can be true by this host's clock."""
        state = self._read()
        oldest = received - KEEP_DAYS * DAY_S

        def one(s: AdSession, late: bool = False) -> ReportedSession:
            here = ReportedSession(**vars(s), raw=s.start, late=late)
            known = find(state, here)           # once seen, its times stay as they are
            start = known["start"] if known else s.start + self._clock_off
            start = min(max(start, oldest), received)
            end = None
            if s.end is not None:
                end = known.get("end") if known else None
                end = end or min(max(s.end + self._clock_off, start), received)
            return replace(here, start=start, end=end)

        settings = status.settings
        if settings is not None and settings.acl_count is not None:
            settings = replace(settings, acl_count=min(max(settings.acl_count, 0), _MAX_COUNT))
        return replace(
            status, settings=settings,
            active=None if status.active is None else tuple(map(one, status.active)),
            recent=tuple(one(s, sent - (s.start if s.end is None else s.end) > NO_NEWS_S)
                         for s in status.recent if s.start + self._clock_off >= oldest))

    # ─── is there news? ──────────────────────────────────────────

    def _last_news(self) -> float | None:
        if self._look is not None:
            return self._look[0]
        return self._read().get("received")     # before the first look after a restart

    def fresh(self) -> bool:
        look = self._look
        return not self.reporter.paused and look is not None \
            and self._now() - look[0] <= NO_NEWS_S

    def each_minute(self) -> None:
        """Notice a PC that is online but silent, and send again what did not go out."""
        apps = self._plugin.connected_apps()
        if apps is None:
            return
        with self._apply_lock:
            self._watch_silence(apps)
            self._tell()

    def _watch_silence(self, apps: Any) -> None:
        now = self._now()
        last = max(self._last_news() or 0.0, self.reporter.created)
        if self.reporter.paused or not apps.service_answers():
            self._online_from = None            # no report can arrive now
        elif now - last < _JUST_REPORTED_S:
            self._online_from = last
        elif not apps.machine_online(self.reporter.stable_id):
            self._online_from = None            # asleep, away, or Tailscale says nothing
        elif self._online_from is None:
            self._online_from = now             # it has just woken up
        elif now - max(last, self._online_from) >= SILENT_S and not self._read().get("silent"):
            if self._send(notify.ATTENTION, *self._silent_message(last)):
                by = "watchdog" if notify.report_problem(self.ctx, self._check()) else "own"
                with self._changing() as state:
                    state["silent"] = by

    def _silent_message(self, last: float) -> Screen:
        news = (f"its last report came at {self._at(last)}" if self._last_news()
                else "no report has come yet")
        return "\n".join([
            ui.header(ui.ATTENTION, self._subject(), "online, but silent"),
            f"Tailscale shows {self._pc()} online, but {news}. AnyDesk there is not watched now.",
            "The reporter may have been stopped, or nobody is signed in to Windows there. Sign in, "
            "or run install.ps1 there again."]), [
                [ui.button(f"{ICON} Open AnyDesk", self._own("new"))]]

    def _tell(self) -> None:
        state = self._read()
        if state.get("silent") and self.fresh():
            # The watchdog announces the end of what was handed to it.
            if state["silent"] == "watchdog" or self._send(
                    notify.RECOVERY, ui.header(ui.OK, self._subject(), "reports again"), None):
                with self._changing() as fresh:
                    fresh["silent"] = None
        super()._tell()

    # ─── words and screens ───────────────────────────────────────

    def _status(self) -> AnyDeskStatus | None:
        return super()._status() if self.fresh() else None

    def _verdict(self, state: State) -> tuple[str, str, str]:
        if self.reporter.paused:
            return UNKNOWN_ICON, "not known", "you paused its reports"
        if self.fresh():
            return super()._verdict(state)
        last = self._last_news()
        if last is None:
            return UNKNOWN_ICON, "not known", "no report has come yet"
        apps = self._plugin.connected_apps()
        if apps is None or not apps.service_answers():
            why = "NetSentry's read service is not running, so no report can arrive"
        elif state.get("silent"):
            why = "the PC was online, but sent no reports"
        else:
            why = "the PC may be asleep, off or without internet"
        return UNKNOWN_ICON, f"no news since {self._at(last)}", why

    def _main_screen(self) -> Screen:
        """From the last report."""
        state = self._read()
        icon, words, why = self._verdict(state)
        lines = [ui.title(ICON, self._subject(), f"{icon} {words}")]
        if why:
            lines.append(f"{why[0].upper()}{why[1:]}.")
        st = self._status()
        rows: list = []
        if st is None:
            lines += [f"At the last report: {self._who(state, s)} since {self._at(s['start'])}."
                      for s in state["sessions"] if s.get("open")]
        else:
            lines += self._session_lines(state, st)
            if st.install == "none":
                lines.append("No AnyDesk was found for the Windows account that reports.")
            else:
                lines += self._fact_lines(state, st)
            rows.append([ui.button("⚙ Protection", self._own("p"))])
        if self._clock_off and st is not None:
            lines.append(f"{ui.ATTENTION} Its clock is wrong by {ui.duration(abs(self._clock_off))}. "
                         "Times here are corrected and may not be exact.")
        if state.get("settings_new"):
            lines.append(f"{ui.ATTENTION} The protection settings changed. See ⚙ Protection.")
            rows = rows or [[ui.button("⚙ Protection", self._own("p"))]]
        lines += ["", "This PC only sends reports and takes no commands, so there is no off "
                      "button. To end a session, close AnyDesk there."]
        return "\n".join(lines), self._back_rows(
            [ui.button("🕘 Last sessions", self._own("s")), ui.button("📱 My devices", self._cb("d"))],
            *rows, self._mute_row(state))

    # ─── health ──────────────────────────────────────────────────

    def _check(self) -> str:
        return f"AnyDesk reports from {self._pc()}"

    def health(self) -> list[HealthCheck]:
        name, state, last = self._check(), self._read(), self._last_news()
        when = self._at(last) if last else ""
        if self.reporter.paused:
            return [HealthCheck(name, True, "paused by you")]
        if state.get("silent") and not self.fresh():
            return [HealthCheck(name, False, f"online, but silent since {when}" if when
                                else "online, but has never reported", notified=True)]
        if not self.fresh():
            return [HealthCheck(name, True, f"no news since {when}, it may be asleep or away "
                                            "(that's fine)" if when else "no report yet")]
        checks = [HealthCheck(name, True, f"last report {ui.ago(self._now() - (last or 0))}")]
        st = self._status()
        if st is not None and int(state.get("bad_looks") or 0) >= BAD_LOOKS:
            checks.append(HealthCheck(f"AnyDesk log on {self._pc()}", False,
                                      f"{TRACE_WHY.get(st.trace, 'no log')}, so sessions are not "
                                      "seen"))
        return checks
