"""
connected_apps — programs on your other machines that may read NetSentry's cards.

`/integrations` lists them and connects new ones, with buttons only; `/apps` opens
the same, or this plugin's own list when the integrations plugin is off. A
connected app may look at the cards the owner ticked (health, findings, energy
…) and nothing else: there is no action it could ask for.

Three parts, so that the one that listens on the network holds nothing worth
stealing:

  * This plugin keeps the list of apps, and every ``export_seconds`` collects
    each plugin's ``card()``, cleans it (read_access's ``Redactor``) and writes it
    to ``<dir>/export/`` together with who may see what.
  * tools/read-service, its own process under its own user, answers the apps on
    this machine's Tailscale address. It can read ``export/`` and nothing of
    NetSentry's own files, and it cannot add an app.
  * The app, on another machine of the same Tailscale user.

Connecting: the owner ticks cards and gets a code for 10 minutes; the app sends
the code and the hash of a token it made itself; NetSentry asks "<App> on
<machine> wants to see … Allow?" with a number that the app shows too. The
machine's name comes from Tailscale on this host, not from the app and not from
the read service. Everything in ``<dir>/inbox/`` is treated as untrusted. The
app's name is only what it calls itself: when the owner chose AI Mission Control
and it gives another name, the question says so.

A backup brings old lists back, with apps removed since. Every change therefore
writes one fresh random revision to the list here and to the exported one; when
they differ at start-up, all apps are paused until the owner confirms the list.

Config keys:
    dir             the folder shared with the read service; without it the
                    plugin does nothing (made by deploy/install-read-service.sh)
    port            the read service's port, only shown (default 8790)
    export_seconds  how often the cards are written (default 60)
    unused_days     ask about an app nobody used for this long (default 90)

Contract, set-up and limits: docs/CONNECTED_APPS.md.
"""

from __future__ import annotations

import secrets
import threading
import time
import zlib
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from ..core import app_link, hostinfo, notify, ui
from ..core.app_link import AppUsage, PairRequest, Tailnet, Usage
from ..core.jsonstore import read_json, write_json
from ..core.plugin import Card, HealthCheck, Integration, IntegrationOffer, Plugin
from .read_access import Redactor, _home, gather_secrets

ICON = "🔗"
AMC = "AI Mission Control"      # offered by name; "" is any app
CHECK_SERVICE = "Connected apps: read service"
CHECK_EXPORT = "Connected apps: files for the read service"
DEFAULT_CARDS = ("health", "findings")
MAX_APPS = 20
CODE_S = 600
ANSWER_S = 300                  # the owner has this long for Allow, even at the code's end
LATE_S = 5                      # a request made in the code's last second still counts
LOOK_EVERY_S = 2.0
HEARTBEAT_MAX_S = 180
DAY_S = 86400
KEEP_DONE_S = 3600
SEEN_WRITE_S = 3600             # "last used" goes to disk this often, not every minute

_NOT_WRITTEN = ("The file for the read service could not be written, so everything is as it "
                "was. Details are in the log.")
_GONE = f"{ui.CANCELLED} That connection is no longer open. Nothing was connected."


@dataclass(frozen=True)
class App:
    id: str
    name: str
    machine: str
    stable_id: str
    token_hash: str = field(repr=False)
    cards: tuple[str, ...]
    created: float
    paused: bool = False


@dataclass(frozen=True)
class AppList:
    """The master list. ``unconfirmed``: every app is paused until the owner has
    looked at a list that may come from a backup; ``asked``: he has been told."""
    revision: str = ""
    apps: tuple[App, ...] = ()
    unconfirmed: bool = False
    asked: bool = False


@dataclass
class Draft:
    """The ticks before there is a code."""
    cards: set[str]
    wanted: str = ""                            # AMC, or "" for any app


@dataclass
class Pairing:
    id: str
    salt: str = field(repr=False)
    code_hash: str = field(repr=False)
    code: str = field(repr=False)               # only to draw the message again
    cards: tuple[str, ...]
    expires: float
    chat_id: int
    message_id: int
    here: str                                   # this machine's Tailscale name
    wanted: str = ""                            # what the owner chose to connect
    wrong: int = 0
    request: PairRequest | None = None
    machine: str = ""
    no_tailscale: bool = False


class ConnectedAppsPlugin(Plugin):
    COMMANDS = [
        {"command": "apps", "description": f"{ICON} Connected apps",
         "unlisted_with": "integrations"},
    ]

    # ─── lifecycle ───────────────────────────────────────────────

    def on_load(self) -> None:
        folder = str(self.cfg.get("dir") or "").strip()
        self._dir: Path | None = Path(folder).expanduser() if folder else None
        self._port = int(self.cfg.get("port", 8790))
        self._every = max(10, int(self.cfg.get("export_seconds", 60)))
        self._unused_s = max(1, int(self.cfg.get("unused_days", 90))) * DAY_S
        self._file = Path(self.ctx.state_dir) / "apps.json"
        self._seen_file = Path(self.ctx.state_dir) / "seen.json"
        self._lock = threading.RLock()
        self._tick_lock = threading.Lock()
        self._stop = threading.Event()
        self._list = AppList()
        self._seen: dict[str, dict[str, Any]] = {}
        self._seen_written = 0.0
        self._catalog: dict[str, str] = {}          # card id → title, from the last look
        self._card_faults: set[str] = set()
        self._drafts: dict[str, Draft] = {}
        self._pairing: Pairing | None = None
        self._done: list[tuple[float, PairRequest, str]] = []
        self._fault = ""
        self._usage_fault = ""
        # Injectable for tests.
        self._now: Callable[[], float] = time.time
        self._tailscale: Callable[[], Any] = hostinfo.tailscale_status
        self._spawn: Callable[..., None] = _start_thread
        if self._dir is None:
            return
        self._seen = {k: v for k, v in read_json(self._seen_file, {}).items()
                      if isinstance(v, dict)}
        self._open_list()
        if self.ctx.scheduler is not None:          # a running service, not a test
            self._spawn(self._loop)

    def on_unload(self) -> None:
        self._stop.set()
        with self._lock:
            pairing = self._pairing
        if pairing is not None:
            self._close(pairing, "expired")

    def _loop(self) -> None:
        # The other plugins are handed over once all of them have loaded.
        for _ in range(50):
            if getattr(self.ctx, "_all_plugins", None) or self._stop.wait(0.2):
                break
        while not self._stop.is_set():
            self.tick()
            self._stop.wait(self._every)

    # ─── the list of apps ────────────────────────────────────────

    def _open_list(self) -> None:
        """Load the master list and compare it with what the service was last given."""
        loaded = _list_from(read_json(self._file, {}))
        exported = self._exported_revision()
        with self._lock:
            self._list = loaded
            if exported != loaded.revision or not exported:
                if loaded.apps:
                    self.log.warning("connected_apps: the list differs from the exported one; "
                                     "all apps are paused until the owner confirms it")
                    self._list = replace(loaded, unconfirmed=True, asked=False)
                self._commit(self._list)
            self._write_pairing()

    def _exported_revision(self) -> str:
        try:
            data = app_link.read_untrusted(self._export("apps.json")) or {}
        except (OSError, ValueError):
            return ""
        revision = data.get("Revision")
        return revision if app_link.matches(app_link.HEX32, revision) else ""

    def _commit(self, new: AppList) -> bool:
        """Make ``new`` the list, under a fresh revision. The export goes first:
        it is what decides who gets an answer, so when it cannot be written
        nothing has changed. False = not changed."""
        with self._lock:
            new = replace(new, revision=secrets.token_hex(16))
            if not self._write("apps.json", {
                    "Schema": app_link.APPS_SCHEMA, "Revision": new.revision,
                    "Apps": [{"Id": a.id, "Name": a.name, "StableID": a.stable_id,
                              "TokenHash": a.token_hash, "Cards": list(a.cards),
                              "Paused": a.paused or new.unconfirmed} for a in new.apps]}):
                return False
            self._list = new
            try:
                write_json(self._file, asdict(new), mode=0o600)
            except OSError:
                # The next start finds two revisions and asks the owner: safe.
                self.log.exception("connected_apps: could not save the list of apps")
            return True

    def _app(self, app_id: str) -> App | None:
        return next((a for a in self._list.apps if a.id == app_id), None)

    def _change(self, app_id: str, **changes: Any) -> bool:
        with self._lock:
            return self._commit(replace(self._list, apps=tuple(
                replace(a, **changes) if a.id == app_id else a for a in self._list.apps)))

    def _tag(self) -> str:
        """A checksum of the list as shown, for buttons that act on all of it."""
        shown = [(a.id, a.cards) for a in self._list.apps]
        return f"{zlib.crc32(repr(shown).encode('utf-8')):08x}"

    # ─── files ───────────────────────────────────────────────────

    def _export(self, name: str) -> Path:
        assert self._dir is not None
        return self._dir / "export" / name

    def _inbox(self, name: str) -> Path:
        assert self._dir is not None
        return self._dir / "inbox" / name

    def _write(self, name: str, data: dict[str, Any]) -> bool:
        try:
            app_link.write_export(self._export(name), data)
        except (OSError, ValueError) as exc:
            why = getattr(exc, "strerror", None) or type(exc).__name__
            if self._fault != why:
                self.log.error("connected_apps: could not write %s: %s", name, why)
            self._fault = why
            return False
        return True

    def _usage(self) -> Usage | None:
        """What the read service says about itself; None when it says nothing usable."""
        try:
            data = app_link.read_untrusted(self._inbox("usage.json"))
            usage = None if data is None else app_link.parse_usage(data, self._now())
            self._usage_fault = ""
            return usage
        except (OSError, ValueError) as exc:
            if self._usage_fault != type(exc).__name__:         # once, not every look
                self._usage_fault = type(exc).__name__
                self.log.warning("connected_apps: usage.json is not usable (%s)", self._usage_fault)
            return None

    # ─── every export_seconds ────────────────────────────────────

    def tick(self) -> None:
        """Write the cards, keep the exported list right, look at the use."""
        if self._dir is None:
            return
        with self._tick_lock:
            for step in (self._export_all, self._ask_after_restore, self._look_at_usage):
                try:
                    step()
                except Exception:
                    self.log.exception("connected_apps: %s failed", step.__name__)

    def _export_all(self) -> None:
        ok = self._write("cards.json", self.build_cards())
        with self._lock:
            if self._exported_revision() != self._list.revision or not self._list.revision:
                ok = self._commit(self._list) and ok
            if self._pairing is None and not self._export("pairing.json").exists():
                ok = self._write_pairing() and ok
        if ok:
            self._fault = ""

    def build_cards(self) -> dict[str, Any]:
        red = Redactor(gather_secrets(self), home=_home())
        doc = app_link.cards_document(
            self._cards(), lambda text, limit: red.clean(text, limit),
            version=__version__, interval_s=self._every, now=self._now())
        self._catalog = {c["Id"]: c["Title"] for c in doc["Cards"]}
        return doc

    def _cards(self) -> list[Card]:
        out = []
        for p in getattr(self.ctx, "_all_plugins", None) or [self]:
            name = getattr(getattr(p, "ctx", None), "name", "?")
            try:
                card = p.card() if hasattr(p, "card") else None
                self._card_faults.discard(name)
            except Exception:
                if name not in self._card_faults:       # once, not every minute
                    self._card_faults.add(name)
                    self.log.exception("connected_apps: the card of %s failed", name)
                continue
            if isinstance(card, Card):
                out.append(card)
        return out

    def card(self) -> Card | None:
        """The recent alerts: the notifier's journal belongs to no other plugin."""
        title = "Recent alerts"
        journal = getattr(self.notifier, "journal", None)
        entries = journal.recent(app_link.MAX_LINES) if hasattr(journal, "recent") else None
        if not isinstance(entries, list):
            return Card("alerts", title, "unknown", "The alerts can't be read")
        now, lines, day, serious = self._now(), [], 0, 0
        for e in entries:
            ts, kind = e.get("ts"), str(e.get("kind") or "")
            when = ui.parse_when(ts)
            lines.append((" · ".join(x for x in (ui.fmt_when(when) if when else "", kind) if x),
                          str(e.get("text") or "")))
            if when and now - float(ts) < DAY_S:
                day += 1
                serious += kind in (notify.URGENT, notify.ATTENTION)
        more = "+" if day == app_link.MAX_LINES else ""
        summary = (f"{day}{more} in the last 24 h" + (f", {serious} serious" if serious else "")
                   if day else "None in the last 24 h")
        return Card("alerts", title, "attention" if serious else "ok", summary, tuple(lines), now)

    # ─── notices ─────────────────────────────────────────────────

    def _ask_after_restore(self) -> None:
        with self._lock:
            current = self._list
            if not current.unconfirmed or current.asked:
                return
            text = ui.lines(
                ui.b(ui.header(ui.ATTENTION, "Connected apps", "paused, please check")),
                "Looks like NetSentry was restored from a backup. An app you removed since "
                "then may be back on the list, so all of them are paused.", "",
                *self._app_lines(None), "", "Is this list right?")
            rows = self._confirm_list_rows()
        if self.notifier.notify(notify.ATTENTION, text, buttons=rows, html=True):
            with self._lock:
                if self._list.unconfirmed:
                    self._commit(replace(self._list, asked=True))

    def _confirm_list_rows(self) -> list:
        return [[ui.button("✅ Keep this list", self._cb("ok", self._tag()))],
                [ui.button("🗑 Remove all…", self._cb("z")),
                 ui.button(f"{ICON} Look at each", self._cb("L"))]]

    def _look_at_usage(self) -> None:
        usage, now = self._usage(), self._now()
        notices = []
        with self._lock:
            before = {k: dict(v) for k, v in self._seen.items()}
            known = {a.id for a in self._list.apps}
            self._seen = {k: v for k, v in self._seen.items() if k in known}
            for app in self._list.apps:
                seen = self._seen.setdefault(app.id, {})
                use = usage.apps.get(app.id, AppUsage()) if usage else AppUsage()
                if use.last_used and use.last_used > _moment(seen.get("last_used")):
                    seen.update(last_used=use.last_used)
                    if now - use.last_used < self._unused_s:
                        seen.pop("unused_told", None)
                if use.wrong_at and self._new_wrong_machine(seen, use.wrong_at):
                    notices.append((app, "wrong", use.wrong_stable_id))
                idle = now - max(_moment(seen.get("last_used")), app.created)
                if idle >= self._unused_s and not seen.get("unused_told"):
                    seen["unused_told"] = True
                    notices.append((app, "unused", ui.duration(idle)))
            if _told(self._seen) != _told(before) or (self._seen != before
                                         and now - self._seen_written >= SEEN_WRITE_S):
                write_json(self._seen_file, self._seen, mode=0o600)
                self._seen_written = now
        for app, what, detail in notices:
            self._notice(app, what, detail)

    @staticmethod
    def _new_wrong_machine(seen: dict[str, Any], at: float) -> bool:
        """True for a refusal not told yet, at most once per app and day."""
        if at <= _moment(seen.get("wrong_at")):
            return False
        day = datetime.fromtimestamp(at).date().isoformat()
        told = seen.get("wrong_day") == day
        seen.update(wrong_at=at, wrong_day=day)
        return not told

    def _notice(self, app: App, what: str, detail: str) -> None:
        if what == "wrong":
            tailnet = self._tailnet()
            other = tailnet.peers.get(detail, "") if tailnet else ""
            text = ui.lines(
                ui.b(ui.header(ui.ATTENTION, app.name, "its token was used elsewhere")),
                f"{other or 'Another of your machines'} sent the token that belongs to "
                f"{app.name} on {app.machine}. It was refused and got nothing.",
                "If you did not copy it there yourself, remove the app and connect it again.")
        else:
            text = ui.lines(
                ui.b(ui.header(ui.ATTENTION, app.name, f"not used for {detail}")),
                f"{app.name} on {app.machine} may still read your cards. Remove it if you no "
                "longer need it.")
        rows = [[ui.button(f"{ICON} Open {app.name}"[:40], self._cb("A", app.id))]]
        try:
            self.notifier.notify(notify.ATTENTION, text, buttons=rows, html=True)
        except Exception:
            self.log.exception("connected_apps: could not notify")

    # ─── /health and /access ─────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        if self._dir is None:
            return []
        export = (HealthCheck(CHECK_EXPORT, False, f"could not be written: {self._fault}")
                  if self._fault else HealthCheck(CHECK_EXPORT, True, "written"))
        usage = self._usage()
        age = None if usage is None else self._now() - usage.heartbeat
        if age is None:
            service = HealthCheck(CHECK_SERVICE, False, "no sign of life from netsentry-read")
        elif age > HEARTBEAT_MAX_S:
            service = HealthCheck(CHECK_SERVICE, False,
                                  f"no sign of life from netsentry-read for {ui.duration(age)}")
        else:
            service = HealthCheck(CHECK_SERVICE, True, "running")
        return [service, export]

    def access_line(self) -> str:
        """One line for /access ('' when not configured)."""
        if self._dir is None:
            return ""
        with self._lock:
            n, paused = len(self._list.apps), sum(self._is_paused(a) for a in self._list.apps)
        if not n:
            return f"{ICON} Connected apps: none"
        return f"{ICON} Connected apps: {n}, may only read" + (f" ({paused} paused)" if paused else "")

    # ─── /integrations ───────────────────────────────────────────

    def integrations(self) -> list[Integration]:
        """Each app; before them the list itself while it needs the owner."""
        if self._dir is None:
            return []
        usage = self._usage()
        silent = self._silent(usage)
        with self._lock:
            current = self._list
            out = []
            if current.unconfirmed or silent:
                out.append(Integration(
                    "connected_apps", "Connected apps", ICON, "attention",
                    "all paused, is the list still right?" if current.unconfirmed
                    else "the read service is not running", self._cb("l")))
            for a in current.apps:
                if self._is_paused(a):
                    state, summary = "off", "paused"
                elif silent:
                    state, summary = "attention", "gets no answers now"
                else:
                    last = self._last_used(a, usage)
                    state, summary = "ok", ("connected, not used yet" if last == "never"
                                            else f"last used {last}")
                out.append(Integration(a.id, f"{a.name} on {a.machine}", ICON, state, summary,
                                       self._cb("a", a.id)))
        return out

    def integration_offers(self) -> list[IntegrationOffer]:
        if self._dir is None:
            return []
        return [IntegrationOffer(AMC, "🤖", self._again(AMC)),
                IntegrationOffer("Another app", ICON, self._again(""))]

    def _again(self, wanted: str) -> str:
        """The button that starts connecting ``wanted``."""
        return self._cb("n", "amc") if wanted else self._cb("n")

    def _hub(self) -> Any:
        return ui.plugin_named(self.ctx, "integrations")

    def _home(self) -> str:
        """Where Back leads from a screen that /integrations opens directly."""
        return "integrations:l" if self._hub() is not None else self._cb("l")

    def _silent(self, usage: Usage | None) -> bool:
        return usage is None or self._now() - usage.heartbeat > HEARTBEAT_MAX_S

    def _is_paused(self, app: App) -> bool:
        return app.paused or self._list.unconfirmed

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command != "/apps":
            return
        hub = self._hub()
        if hub is not None:
            hub.on_command("/integrations", "", chat_id)
        else:
            self._show(chat_id, None, *self.list_screen())

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # connected_apps:<verb>[:<a>[:<b>]]
        #   l list | L list as a new message | z remove all (asks) | Z:<tag> remove all
        #   ok:<tag> the list after a restore is right
        #   n[:amc] new (AI Mission Control): pick cards | t:<draft>:<card> tick | g:<draft> get the code
        #   x:<pairing> cancel | y:<pairing> allow | r:<pairing> refuse
        #   a:<app> one app | A:<app> the same as a new message | c:<app> its cards
        #   k:<app>:<card> tick | p:<app>:<1|0> pause | d:<app> remove (asks) | D:<app> remove
        _, verb, a, b = (data.split(":", 3) + ["", "", ""])[:4]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if self._dir is None:
            ack("Not set up")
            self._show(chat_id, message_id, *self._not_set_up())
        elif verb in ("n", "t", "g"):
            self._connect_tap(verb, a, b, chat_id, message_id, ack)
        elif verb in ("x", "y", "r"):
            self._pairing_tap(verb, a, chat_id, message_id, ack)
        elif verb in ("a", "A", "c", "k", "p", "d", "D"):
            self._app_tap(verb, a, b, chat_id, message_id, ack)
        elif verb in ("z", "Z", "ok"):
            self._all_tap(verb, a, chat_id, message_id, ack)
        else:
            ack()
            self._show(chat_id, None if verb == "L" else message_id, *self.list_screen())

    def _cb(self, *parts: str) -> str:
        return ":".join((self.ctx.name, *parts))

    def _show(self, chat_id: int, message_id: int | None, text: str, rows: list) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=rows, html=True)
        else:
            self.notifier.send_to(chat_id, text, buttons=rows or None, html=True)

    def _not_set_up(self) -> tuple[str, list]:
        return ui.lines(ui.b(ui.header(ICON, "Connected apps", "not set up")),
                        "The read service has to be installed on this host first: "
                        "docs/CONNECTED_APPS.md in the NetSentry folder."), [
                            ui.integrations_row(self.ctx)]

    # ─── the list ────────────────────────────────────────────────

    def list_screen(self, note: str = "") -> tuple[str, list]:
        if self._dir is None:
            return self._not_set_up()
        usage = self._usage()
        with self._lock:
            current = self._list
            apps = self._app_lines(usage)
            confirm = self._confirm_list_rows()[:1] if current.unconfirmed else []
        parts: list[Any] = [note, ""] if note else []
        parts += [ui.b(ui.header(ICON, "Connected apps",
                                 str(len(current.apps)) if current.apps else "none yet")), ui.RULE]
        if current.unconfirmed:
            parts += [f"{ui.ATTENTION} All paused: NetSentry seems to have been restored from a "
                      "backup. Check that you still want every app below.", ""]
        parts += apps or ["Programs on your other machines can show NetSentry's cards. They "
                          "can only look, and only over Tailscale."]
        if self._silent(usage):
            parts += ["", f"{ui.ATTENTION} The read service is not running, so no app gets an "
                          "answer now."]
        rows = confirm + [[ui.button("➕ Connect an app", self._cb("n"))]]
        rows += [[ui.button(f"{self._icon(a)} {a.name} · {a.machine}"[:60], self._cb("a", a.id))]
                 for a in current.apps]
        last = [ui.refresh_button(self._cb("l"))]
        if current.apps:
            last.insert(0, ui.button("🗑 Remove all…", self._cb("z")))
        return ui.lines(*parts), [*rows, last, ui.integrations_row(self.ctx)]

    def _icon(self, app: App) -> str:
        return "⏸" if self._is_paused(app) else "🟢"

    def _app_lines(self, usage: Usage | None) -> list[Any]:
        out = []
        for a in self._list.apps:
            out.append(ui.concat(self._icon(a), " ", ui.b(a.name), f" on {a.machine}"
                                 + (" — paused" if self._is_paused(a) else "")))
            out.append(f"   Sees: {self._titles(a.cards)}")
            out.append(f"   Last used: {self._last_used(a, usage)}")
        return out

    def _last_used(self, app: App, usage: Usage | None) -> str:
        use = usage.apps.get(app.id) if usage else None
        last = max(_moment(self._seen.get(app.id, {}).get("last_used")),
                   (use.last_used if use else None) or 0.0)
        return ui.when_text(last, datetime.fromtimestamp(self._now()), default="never")

    def _titles(self, cards: Any) -> str:
        return ", ".join(self._title(c) for c in cards) or "nothing"

    def _title(self, card_id: str) -> str:
        # A card that is not there now (its plugin is off) still has a name.
        return self._catalog.get(card_id) or card_id.replace("_", " ").capitalize()

    def _all_tap(self, verb: str, tag: str, chat_id: int, message_id: int,
                 ack: Callable[..., None]) -> None:
        with self._lock:
            current, now_tag = self._list, self._tag()
            if verb == "z":
                if not current.apps:
                    ack("Nothing to remove")
                    screen = self.list_screen()
                else:
                    ack()
                    n = len(current.apps)
                    screen = (ui.esc(f"🗑 Remove {'the connected app' if n == 1 else f'all {n} connected apps'}?"
                                     "\nNone of them gets another answer. To use one again you "
                                     "connect it again."),
                              ui.confirm_rows("🗑", "remove all", self._cb("Z", now_tag),
                                              self._cb("l")))
            elif tag != now_tag:
                ack("The list changed")
                screen = self.list_screen(f"{ui.INFO} The list changed, so nothing was done. "
                                          "Look again.")
            elif verb == "Z":
                ok = self._commit(AppList())
                ack("Removed" if ok else "Not removed")
                screen = self.list_screen(f"🗑 Removed {ui.plural(len(current.apps), 'app')}." if ok
                                          else self._failed("The apps were NOT removed."))
            else:
                ok = self._commit(replace(current, unconfirmed=False, asked=False))
                ack("Confirmed" if ok else "Not changed")
                screen = self.list_screen(f"{ui.OK} List confirmed. The apps get answers again."
                                          if ok else self._failed("The apps are still paused."))
        self._show(chat_id, message_id, *screen)

    @staticmethod
    def _failed(what: str) -> str:
        return f"{ui.FAILED} {what} {_NOT_WRITTEN}"

    # ─── one app ─────────────────────────────────────────────────

    def app_screen(self, app: App, note: str = "") -> tuple[str, list]:
        usage = self._usage()
        use = (usage.apps.get(app.id) if usage else None) or AppUsage()
        parts: list[Any] = [note, ""] if note else []
        parts += [ui.b(ui.header(self._icon(app), app.name, f"on {app.machine}")), ui.RULE,
                  f"Sees: {self._titles(app.cards)}",
                  f"Last used: {self._last_used(app, usage)}",
                  f"Last 24 h: {ui.plural(use.day, 'request')}"
                  + (f" · refused so far: {use.refused}" if use.refused else ""),
                  f"Connected {ui.fmt_day(datetime.fromtimestamp(app.created))}",
                  "It can only look at these cards. It cannot change anything."]
        if self._list.unconfirmed:
            parts.append(f"{ui.ATTENTION} Paused until you confirm the list.")
        elif app.paused:
            parts.append("⏸ Paused: it gets no answers.")
        rows = [[ui.button("✏️ Change cards", self._cb("c", app.id))],
                [ui.button("▶ Resume", self._cb("p", app.id, "0")) if app.paused
                 else ui.button("⏸ Pause", self._cb("p", app.id, "1")),
                 ui.button("🗑 Remove…", self._cb("d", app.id))],
                [ui.refresh_button(self._cb("a", app.id))], ui.nav_row(self._home())]
        if self._hub() is not None:             # otherwise Back leads there
            rows[-2].append(ui.button(f"{ICON} All connected apps", self._cb("l")))
        return ui.lines(*parts), rows

    def _cards_screen(self, app: App, note: str = "") -> tuple[str, list]:
        parts: list[Any] = [note, ""] if note else []
        parts += [ui.b(ui.header("✏️", app.name, "what it may see")), ui.RULE,
                  "Tap to switch a card on or off. It counts from the app's next request."]
        return ui.lines(*parts), [*self._tick_rows(set(app.cards), "k", app.id),
                                  ui.nav_row(self._cb("a", app.id))]

    def _tick_rows(self, ticked: set[str], verb: str, owner: str) -> list:
        if not self._catalog:
            self.build_cards()
        ids = list(dict.fromkeys([*self._catalog, *sorted(ticked)]))
        return [[ui.button(f"{'☑' if c in ticked else '☐'} {self._title(c)}",
                           self._cb(verb, owner, c))] for c in ids]

    def _app_tap(self, verb: str, app_id: str, arg: str, chat_id: int, message_id: int,
                 ack: Callable[..., None]) -> None:
        with self._lock:
            app = self._app(app_id)
            if app is None:
                ack("Not on the list any more")
                screen = self.list_screen()
            elif verb == "k":
                screen = self._tick_card(app, arg, ack)
            elif verb == "p":
                paused = arg == "1"
                ok = self._change(app.id, paused=paused)
                ack(("Paused" if paused else "Resumed") if ok else "Not changed")
                screen = self.app_screen(self._app(app.id) or app, "" if ok else self._failed(
                    f"{app.name} was NOT {'paused' if paused else 'resumed'}."))
            elif verb == "d":
                ack()
                screen = (ui.esc(f"🗑 Remove {app.name} on {app.machine}?\nIt gets no more "
                                 "answers. To use it again you connect it again."),
                          ui.confirm_rows("🗑", "remove", self._cb("D", app.id),
                                          self._cb("a", app.id)))
            elif verb == "D":
                ok = self._commit(replace(self._list, apps=tuple(
                    x for x in self._list.apps if x.id != app.id)))
                ack("Removed" if ok else "Not removed")
                screen = self.list_screen(f"🗑 Removed {app.name} on {app.machine}." if ok
                                          else self._failed(f"{app.name} was NOT removed."))
            else:
                ack()
                screen = self._cards_screen(app) if verb == "c" else self.app_screen(app)
        self._show(chat_id, None if verb == "A" else message_id, *screen)

    def _tick_card(self, app: App, card_id: str, ack: Callable[..., None]) -> tuple[str, list]:
        cards = set(app.cards)
        if card_id not in cards and card_id not in self._catalog:
            ack("That card is gone")
            return self._cards_screen(app)
        cards ^= {card_id}
        ok = self._change(app.id, cards=self._ordered(cards))
        ack("Changed" if ok else "Not changed")
        return self._cards_screen(self._app(app.id) or app,
                                  "" if ok else self._failed("Nothing was changed."))

    def _ordered(self, cards: set[str]) -> tuple[str, ...]:
        known = [c for c in self._catalog if c in cards]
        return (*known, *sorted(cards - set(known)))

    # ─── connecting ──────────────────────────────────────────────

    def _connect_tap(self, verb: str, draft: str, card_id: str, chat_id: int, message_id: int,
                     ack: Callable[..., None]) -> None:
        with self._lock:
            problem = self._cannot_connect()
            if verb == "n" and not problem:
                self.build_cards()                      # what is there right now
                wanted = AMC if draft == "amc" else ""
                draft = secrets.token_hex(4)
                self._drafts[draft] = Draft(
                    {c for c in DEFAULT_CARDS if c in self._catalog}, wanted)
                for old in list(self._drafts)[:-20]:
                    self._drafts.pop(old)
            picked = self._drafts.get(draft)
            if problem:
                ack("Not now")
                screen = self.list_screen(problem)
            elif picked is None:
                ack("Expired, start again")
                screen = self.list_screen()
            elif verb == "g" and picked.cards:
                ack("Opening…")
                self._drafts.pop(draft)
                screen = self._open_pairing(picked, chat_id, message_id)
            else:
                if verb == "t" and card_id in self._catalog:
                    picked.cards ^= {card_id}
                ack("Tick at least one card" if verb == "g" else "")
                screen = self._pick_screen(draft, picked)
        self._show(chat_id, message_id, *screen)

    def _cannot_connect(self) -> str:
        if self._list.unconfirmed:
            return f"{ui.INFO} Confirm the list first, then connect another app."
        if len(self._list.apps) >= MAX_APPS:
            return f"{ui.INFO} {MAX_APPS} apps are connected already. Remove one first."
        if self._pairing is not None:
            return (f"{ui.INFO} A connection is open already, until "
                    f"{_clock(self._pairing.expires)}. Use or cancel it in its own message.")
        return ""

    def _pick_screen(self, draft: str, picked: Draft) -> tuple[str, list]:
        back = "integrations:a" if self._hub() is not None else self._cb("l")
        return (ui.lines(ui.b(ui.header("➕", _connect(picked.wanted), "what may it see?")), ui.RULE,
                         "Tick the cards, then get the code. Any program you run on that "
                         "machine could use the connection, so tick only what all of them "
                         "may see."),
                [*self._tick_rows(picked.cards, "t", draft),
                 [ui.button("🔑 Get the code", self._cb("g", draft))], ui.nav_row(back)])

    def _open_pairing(self, picked: Draft, chat_id: int, message_id: int) -> tuple[str, list]:
        tailnet = self._tailnet()
        if tailnet is None:
            return self.list_screen(f"{ui.FAILED} Tailscale does not answer on this machine, and "
                                    "apps connect only over Tailscale. Nothing was opened.")
        code, salt = app_link.new_code(), secrets.token_bytes(16)
        pairing = Pairing(
            id=secrets.token_hex(16), salt=salt.hex(), code_hash=app_link.code_hash(code, salt),
            code=code, cards=self._ordered(picked.cards), expires=self._now() + CODE_S,
            chat_id=chat_id, message_id=message_id, here=tailnet.name, wanted=picked.wanted)
        self._pairing = pairing
        if not self._write_pairing():
            self._pairing = None
            return self.list_screen(self._failed("No connection was opened."))
        self._spawn(self._watch, pairing.id)
        return self._code_screen(pairing)

    def _code_screen(self, p: Pairing) -> tuple[str, list]:
        return ui.lines(
            ui.b(ui.header("🔑", _connect(p.wanted), "waiting for it")), ui.RULE,
            ui.concat(f"In {p.wanted}, connect to NetSentry: choose the machine "
                      if p.wanted else "In the app, choose the machine ", ui.code(p.here),
                      f" (port {self._port}) and type this code:"), "",
            ui.code(app_link.shown_code(p.code)), "",
            f"Good until {_clock(p.expires)}, for one app. It will see: {self._titles(p.cards)}.",
            f"{ui.ATTENTION} Wrong codes so far: {p.wrong} of {app_link.MAX_WRONG_CODES}."
            if p.wrong else None,
            f"{ui.ATTENTION} An app gave the code, but Tailscale does not say which machine it "
            "is on. Still trying." if p.no_tailscale else None,
        ), [[ui.button(f"{ui.CANCELLED} Cancel", self._cb("x", p.id))]]

    def _question_screen(self, p: Pairing) -> tuple[str, list]:
        assert p.request is not None
        number = app_link.pairing_number(p.id, p.request.token_hash, p.request.stable_id)
        return ui.lines(
            ui.concat(ui.b(p.request.app), " on ", ui.b(p.machine), " wants to see: ",
                      self._titles(p.cards), "."), "",
            *([f"{ui.ATTENTION} You chose {p.wanted}, but this app calls itself "
               f"“{p.request.app}”. Refuse it unless you expected that.", ""]
              if p.wanted and not _same_name(p.request.app, p.wanted) else []),
            ui.concat("Number: ", ui.code(number)), "",
            "Allow it only if you started this on that machine and the app shows the same "
            "number. Allow?",
        ), [[ui.button("✅ Allow", self._cb("y", p.id)),
             ui.button("🚫 Refuse", self._cb("r", p.id))]]

    def _ended_screen(self, text: str, wanted: str = "") -> tuple[str, list]:
        return ui.esc(text), [[ui.button(f"➕ {_connect(wanted)}", self._again(wanted))],
                              ui.nav_row(self._home())]

    def _pairing_tap(self, verb: str, pairing_id: str, chat_id: int, message_id: int,
                     ack: Callable[..., None]) -> None:
        with self._lock:
            p = self._pairing
            if p is None or p.id != pairing_id or (verb != "x" and p.request is None) \
                    or self._now() >= p.expires:
                ack("No longer open")
                screen = self._ended_screen(_GONE)
                if p is not None and p.id == pairing_id:
                    self._close(p, "expired")
            elif verb == "y":
                screen = self._allow(p, ack)
            else:
                self._close(p, "refused")
                ack("Refused" if verb == "r" else "Cancelled")
                screen = self._ended_screen(
                    f"🚫 Refused {p.request.app} on {p.machine}. It sees nothing."
                    if verb == "r" and p.request else ui.NOTHING_CHANGED, p.wanted)
        self._show(chat_id, message_id, *screen)

    def _allow(self, p: Pairing, ack: Callable[..., None]) -> tuple[str, list]:
        request = p.request
        assert request is not None
        taken = {a.id for a in self._list.apps}
        app_id = next(i for i in iter(lambda: secrets.token_hex(4), "") if i not in taken)
        app = App(app_id, request.app, p.machine, request.stable_id, request.token_hash,
                  p.cards, self._now())
        if not self._commit(replace(self._list, apps=(*self._list.apps, app))):
            ack("Not connected")
            self._close(p, "refused")
            return self._ended_screen(self._failed(f"{app.name} was NOT connected."), p.wanted)
        self._close(p, "allowed")
        ack("Connected")
        self.log.info("connected_apps: an app was connected (%s)", app.id)
        return self.app_screen(app, f"{ui.OK} {app.name} on {app.machine} is connected.")

    # ─── while a pairing is open ─────────────────────────────────

    def _write_pairing(self) -> bool:
        p, now = self._pairing, self._now()
        self._done = [d for d in self._done if now - d[0] < KEEP_DONE_S][-10:]
        return self._write("pairing.json", {
            "Schema": app_link.PAIRING_SCHEMA,
            "Open": None if p is None else {"Id": p.id, "Salt": p.salt, "CodeHash": p.code_hash,
                                            "Expires": p.expires},
            "Done": [{"TokenHash": r.token_hash, "StableID": r.stable_id, "Result": result}
                     for _, r, result in self._done]})

    def _close(self, p: Pairing, result: str) -> None:
        """End the pairing; the app that asked can read ``result``. Should the file
        not be written, the code still ends by itself and nobody here listens."""
        with self._lock:
            if self._pairing is not p:
                return
            self._pairing = None
            if p.request is not None and result != "allowed":
                self._done.append((self._now(), p.request, result))
            self._write_pairing()

    def _watch(self, pairing_id: str) -> None:
        while not self._stop.wait(LOOK_EVERY_S):
            try:
                if not self.look(pairing_id):
                    return
            except Exception:
                self.log.exception("connected_apps: looking for the app's request failed")

    def look(self, pairing_id: str) -> bool:
        """One look at the inbox for this pairing; False once it has ended."""
        with self._lock:
            p = self._pairing
        if p is None or p.id != pairing_id:
            return False
        screen, knew = None, p.no_tailscale
        found = self._request_for(p) if p.request is None else None
        usage = self._usage() if p.request is None and found is None else None
        with self._lock:
            if self._pairing is not p:                  # answered or cancelled meanwhile
                return False
            now = self._now()
            if isinstance(found, str):
                self._close(p, "refused")
                screen = self._ended_screen(f"{ui.FAILED} {found} Nothing was connected.",
                                            p.wanted)
            elif found is not None:
                p.request, p.machine = found
                p.expires = max(p.expires, now + ANSWER_S)
                self._write_pairing()
                screen = self._question_screen(p)
            elif now >= p.expires + (0 if p.request else LATE_S):
                self._close(p, "expired")
                screen = self._ended_screen(f"{ui.CANCELLED} " + (
                    f"No answer in time for {p.request.app} on {p.machine}." if p.request
                    else "The code has ended.") + " Nothing was connected.", p.wanted)
            elif usage is not None and usage.pairing_id == p.id and usage.wrong_codes > p.wrong:
                p.wrong = min(usage.wrong_codes, app_link.MAX_WRONG_CODES)
                screen = self._code_screen(p)
                if p.wrong >= app_link.MAX_WRONG_CODES:
                    self._close(p, "refused")
                    screen = self._ended_screen(
                        f"{ui.ATTENTION} {p.wrong} wrong codes, so this code no longer works. "
                        "Nothing was connected.", p.wanted)
            elif p.no_tailscale and not knew:
                screen = self._code_screen(p)
            still_open = self._pairing is p
        if screen is not None:
            self._show(p.chat_id, p.message_id, *screen)
        return still_open

    def _request_for(self, p: Pairing) -> tuple[PairRequest, str] | str | None:
        """The app's request with its machine's name; a sentence when it cannot be
        accepted (the code is used up by then); None while there is none."""
        try:
            data = app_link.read_untrusted(self._inbox("request.json"))
        except (OSError, ValueError) as exc:
            self.log.warning("connected_apps: request.json is not usable (%s)", type(exc).__name__)
            return None
        try:
            request = app_link.parse_request(data, p.id) if data else None
        except ValueError:
            return "The app's request was not valid."
        if request is None:
            return None
        name = Redactor().clean(request.app, app_link.APP_NAME_MAX)
        if not name or any(a.token_hash == request.token_hash for a in self._list.apps):
            return "The app's request was not valid."
        tailnet = self._tailnet()
        if tailnet is None:
            p.no_tailscale = True                       # no fallback: keep asking
            return None
        p.no_tailscale = False
        machine = tailnet.peers.get(request.stable_id)
        if machine is None:
            return "The app is not on one of your own Tailscale machines."
        return replace(request, app=name), machine

    def _tailnet(self) -> Tailnet | None:
        try:
            return app_link.parse_tailnet(self._tailscale())
        except Exception:
            self.log.exception("connected_apps: Tailscale's answer could not be read")
            return None


def _list_from(data: dict[str, Any]) -> AppList:
    """The stored master list. An entry that is not right is left out, and the
    empty revision then makes the owner confirm the rest."""
    apps, whole = [], True
    for a in data.get("apps") or []:
        try:
            app = App(str(a["id"]), str(a["name"]), str(a["machine"]), a["stable_id"],
                      a["token_hash"], tuple(a["cards"]), float(a["created"]), a["paused"] is True)
            good = (app_link.matches(app_link.APP_ID, app.id)
                    and app_link.matches(app_link.STABLE_ID, app.stable_id)
                    and app_link.matches(app_link.HEX64, app.token_hash)
                    and all(app_link.matches(app_link.CARD_ID, c) for c in app.cards))
        except (KeyError, TypeError, ValueError):
            good = False
        if good:
            apps.append(app)
        whole = whole and good
    revision = data.get("revision")
    return AppList(revision if whole and app_link.matches(app_link.HEX32, revision) else "",
                   tuple(apps), data.get("unconfirmed") is True, data.get("asked") is True)


def _told(seen: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """``seen`` without the one value that changes all the time."""
    return {k: {n: x for n, x in v.items() if n != "last_used"} for k, v in seen.items()}


def _moment(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _connect(wanted: str) -> str:
    return f"Connect {wanted or 'an app'}"


def _same_name(name: str, wanted: str) -> bool:
    return " ".join(name.split()).casefold() == wanted.casefold()


def _clock(ts: float) -> str:
    return f"{datetime.fromtimestamp(ts):%H:%M}"


def _start_thread(func: Callable[..., None], *args: Any) -> None:
    threading.Thread(target=func, args=args, daemon=True, name="connected-apps").start()


PLUGIN = ConnectedAppsPlugin
