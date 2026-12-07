"""
hidway_ops — HIDway's connected PCs and its updates, from the phone.

HIDway (a separate project) runs a relay, ``hidwayd``, on this host that turns
packets from Windows PCs into USB keyboard/mouse input on a target PC. Its
HIDway+ file contract (``core/hidway_ops.py``, docs/HIDWAY_OPS.md) lets
NetSentry show who is connected and approve HIDway updates — by reading two
files and writing one-line files into an inbox. Nothing else: no sudo, no
edits under /etc/hidway or /opt/hidway, no relay restarts.

`/hidway` is one screen: the relay's version (or "relay down"), the target PC
(on/asleep, Pico serial), who is in control, every paired PC (🟢 online /
⚪ offline, 🎮 ARMED, address, last seen, HIDway version), unknown keys that
tried to connect (show only), and the update state. Buttons: 🔄 Refresh,
⬆️ Update to <release> / Install HIDway service files (only when nothing is open; a
second tap confirms), ✅ Update now / ⏸ Later while a request is open.

A watcher thread reads both files every ``poll_seconds`` (only when their
mtime/size changed) and sends the owner:

  * one prompt when an update request starts asking the ARMED PC, with
    ✅ Update now / ⏸ Later (also answerable while it is deferred);
  * one outcome message when the last request changes (updated / failed and
    rolled back / already up to date); the outcome present at the very first
    start is remembered, not announced;
  * one alert per unknown key fingerprint (``alert_unknown_keys``);
  * "relay stopped" when devices.json is gone for ``down_grace_s`` and "back"
    when it returns (``alert_relay_down``; only once the relay was seen up).

Only the owner can press the buttons: the bot checks every callback against
``allowed_chats`` (chat AND sender) before it reaches this plugin.

Config keys:
    devices_path        default /run/hidway/devices.json (read only)
    update_path         default /opt/hidway/update.json (read only)
    inbox_dir           default /var/lib/hidway/inbox (the only place written)
    poll_seconds        how often the files are checked (default 3, 2–30)
    who                 who NetSentry answers as (default telegram:owner; must
                        start with "telegram:" and match ^[A-Za-z0-9._:@-]{1,48}$
                        — never a Telegram username or chat id)
    alert_unknown_keys  alert once per unknown key fingerprint (default true)
    alert_relay_down    alert when the relay stops / comes back (default true)
    down_grace_s        how long devices.json may be missing before
                        "relay stopped" (default 60; an update restart takes ~10 s)
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from ..core import hidway_ops as ops
from ..core import notify, ui
from ..core.jsonstore import read_json, write_json
from ..core.plugin import HealthCheck, Integration, Plugin

STATE_FILE = "state.json"
SEEN_KEYS_MAX = 100
LOG_EVERY_S = 60.0
REQUEST_DEBOUNCE_S = 30.0
CHECK_FILES = "HIDway files readable"
CHECK_INBOX = "HIDway inbox writable"

Ack = Callable[..., None]


class HidwayOpsPlugin(Plugin):
    COMMANDS = [
        {"command": "hidway", "description": "🖱 HIDway PCs and updates"},
    ]

    # ─── lifecycle ───────────────────────────────────────────────

    def on_load(self) -> None:
        cfg = self.cfg
        self._devices_path = str(cfg.get("devices_path") or ops.DEFAULT_DEVICES_PATH)
        self._update_path = str(cfg.get("update_path") or ops.DEFAULT_UPDATE_PATH)
        self._inbox = str(cfg.get("inbox_dir") or ops.DEFAULT_INBOX_DIR)
        self._poll_s = _clamp(cfg.get("poll_seconds", 3), 2.0, 30.0, 3.0)
        who = cfg.get("who", ops.DEFAULT_WHO)
        self._who = who if ops.valid_who(who) else ""
        if not self._who:
            self.log.error("hidway_ops: 'who' is not valid (must start with telegram: and use "
                           "only letters, digits and . _ : @ -); answering HIDway is off")
        self._alert_unknown = bool(cfg.get("alert_unknown_keys", True))
        self._alert_down = bool(cfg.get("alert_relay_down", True))
        self._grace_s = _clamp(cfg.get("down_grace_s", 60), 0.0, 86400.0, 60.0)
        self._state_file = Path(self.ctx.state_dir) / STATE_FILE
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._now: Callable[[], float] = time.time
        # path → (signature, status, view); views survive a broken rewrite
        self._cache: dict[str, tuple[Any, str, Any]] = {}
        self._last_log: dict[str, float] = {}
        self._down_since: float | None = None
        self._prompts: dict[str, tuple[int, int]] = {}   # request id → (chat, message)
        self._answered: set[str] = set()
        self._updating_noted = ""
        self._requested_at = 0.0
        self._state = self._load()
        self._start_watcher()

    def on_unload(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=self._poll_s + 2)

    def _start_watcher(self) -> None:
        self._thread = threading.Thread(target=self._watch, name="hidway-ops-watch",
                                        daemon=True)
        self._thread.start()

    def _watch(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll()
            except Exception:
                self.log.exception("hidway_ops: watching HIDway's files failed")
            self._stop.wait(self._poll_s)

    def health(self) -> list[HealthCheck]:
        checks = []
        denied = [Path(p).name for p in (self._devices_path, self._update_path)
                  if ops.read_json_file(p)[0] == ops.DENIED]
        if denied:
            checks.append(HealthCheck(CHECK_FILES, False,
                                      f"{', '.join(denied)}: {ops.no_access_text()}"))
        else:
            relay = "relay down" if ops.signature(self._devices_path) == ops.MISSING \
                else "relay running"
            checks.append(HealthCheck(CHECK_FILES, True, relay))
        checks.append(self._inbox_check())
        return checks

    def _inbox_check(self) -> HealthCheck:
        inbox = Path(self._inbox)
        if not self._who:
            return HealthCheck(CHECK_INBOX, False, "the 'who' setting is not valid")
        if inbox.is_symlink() or not inbox.is_dir():
            return HealthCheck(CHECK_INBOX, False, f"{inbox} is not a directory")
        if not os.access(inbox, os.W_OK | os.X_OK):
            return HealthCheck(CHECK_INBOX, False, f"no write access. {ops.no_access_text()}. "
                                                   f"If it is in the group already: "
                                                   f"{ops.READONLY_HINT}")
        return HealthCheck(CHECK_INBOX, True, "can send requests and answers")

    def integrations(self) -> list[Integration]:
        """From the watcher's last look at the files."""
        _, status, dev = self._cache.get(self._devices_path, (None, "", None))
        _, _, upd = self._cache.get(self._update_path, (None, "", None))
        state, summary = "attention", "its files can't be read"
        if not status:
            state, summary = "unknown", "not checked yet"
        elif status == ops.MISSING:
            summary = "the relay is not running"
        elif status == ops.DENIED:
            summary = "NetSentry has no access to its files"
        elif status == ops.OK and upd is not None and upd.request is not None \
                and upd.request.answerable:
            summary = "relay running, an update waits for your answer"
        elif status == ops.OK and dev is not None:
            online = sum(d.online for d in dev.devices)
            state, summary = "ok", f"relay running, {online} of {ui.plural(len(dev.devices), 'PC')} online"
        return [Integration("hidway", "HIDway", "🖱", state, summary, f"{self.ctx.name}:s")]

    # ─── reading the files ───────────────────────────────────────

    def _read(self, path: str, parse: Callable[[Any], Any], *,
              fresh: bool = False) -> tuple[str, Any]:
        """``(status, view)``; parses only when the file changed (or ``fresh``).
        A file that changed into something unreadable keeps the last good view."""
        sig = ops.signature(path)
        cached = self._cache.get(path)
        if not fresh and cached is not None and cached[0] == sig:
            return cached[1], cached[2]
        if sig in (ops.MISSING, ops.DENIED):
            self._cache[path] = (sig, sig, None)
            return sig, None
        status, data = ops.read_json_file(path)
        view = None
        if status == ops.OK:
            try:
                view = parse(data)
            except ops.UnsupportedSchema as exc:
                # A format this NetSentry does not know: refused whole, not
                # "kept from last time" — nothing is shown, offered or alerted.
                self._log_once(path, f"hidway_ops: {exc}; ignoring the file")
                self._cache[path] = (sig, ops.UNSUPPORTED, None)
                return ops.UNSUPPORTED, None
            except ValueError as exc:
                status, data = ops.BAD, str(exc)
        if status == ops.BAD:
            self._log_once(path, f"hidway_ops: {Path(path).name} unreadable ({data}); "
                                 "keeping the last good copy")
            view = cached[2] if cached is not None else None
        elif status in (ops.MISSING, ops.DENIED):
            view = None
        self._cache[path] = (sig, status, view)
        return status, view

    def _log_once(self, key: str, message: str) -> None:
        now = self._now()
        if now - self._last_log.get(key, -LOG_EVERY_S - 1) >= LOG_EVERY_S:
            self._last_log[key] = now
            self.log.warning("%s", message)

    def _devices(self, fresh: bool = False) -> tuple[str, ops.DevicesView | None]:
        return self._read(self._devices_path, ops.parse_devices, fresh=fresh)

    def _updates(self, fresh: bool = False) -> tuple[str, ops.UpdateView | None]:
        return self._read(self._update_path, ops.parse_update, fresh=fresh)

    # ─── the watcher ─────────────────────────────────────────────

    def poll(self) -> None:
        """One look at both files; sends what changed. Idempotent."""
        with self._lock:
            now = self._now()
            dev_status, dev = self._devices()
            self._check_relay(dev_status, now)
            if dev is not None and dev_status in (ops.OK, ops.BAD):
                self._check_unknown(dev)
            upd_status, upd = self._updates()
            if upd is not None and upd_status in (ops.OK, ops.BAD):
                self._check_request(upd, now)
                self._check_outcome(upd)

    def _check_relay(self, status: str, now: float) -> None:
        st = self._state
        if status == ops.MISSING:
            if self._down_since is None:
                self._down_since = now
            if (self._alert_down and st.get("relay_seen") and not st.get("down_announced")
                    and now - self._down_since >= self._grace_s):
                st["down_announced"] = True
                self._save()
                self._notify(notify.ATTENTION, ui.lines(
                    ui.b(ui.header(ui.ATTENTION, "HIDway relay stopped")),
                    f"devices.json has been gone for {ui.duration(now - self._down_since)}: "
                    "the PCs cannot type on the target until hidwayd runs again."),
                    [self._screen_row()])
            return
        if status in (ops.DENIED, ops.UNSUPPORTED):
            return
        self._down_since = None
        changed = not st.get("relay_seen")
        st["relay_seen"] = True
        if st.get("down_announced"):
            st["down_announced"] = False
            changed = True
            if self._alert_down:
                self._notify(notify.RECOVERY, ui.lines(
                    ui.b(ui.header(ui.OK, "HIDway relay", "back")),
                    "devices.json is there again."), [self._screen_row()])
        if changed:
            self._save()

    def _check_unknown(self, dev: ops.DevicesView) -> None:
        seen: list[str] = self._state.setdefault("seen_unknown", [])
        new = [u for u in dev.unknown if u.fingerprint not in seen]
        if not new:
            return
        for u in new:
            seen.append(u.fingerprint)
            if self._alert_unknown:
                self._notify(notify.ATTENTION, ui.lines(
                    ui.b(ui.concat("🔑 Unknown HIDway key tried to connect")),
                    ui.concat(ui.code(u.fingerprint), " from ", u.address or "an unknown address",
                              f" ({ui.plural(u.attempts, 'attempt')})."),
                    "Pairing is not possible from here."), [self._screen_row()])
        del seen[:-SEEN_KEYS_MAX]
        self._save()

    def _check_request(self, upd: ops.UpdateView, now: float) -> None:
        req = upd.request
        if req is None or not req.id:
            return
        if (req.state == "asking" and req.id != self._state.get("prompted_id")
                and (req.deadline is None or req.deadline > now)):
            self._state["prompted_id"] = req.id
            self._save()
            self._notify(notify.ATTENTION, self._prompt_text(req, now),
                         self._answer_rows(req.id))
        elif req.state == "updating" and req.id != self._updating_noted:
            self._updating_noted = req.id
            where = self._prompts.get(req.id)
            if where is not None:
                self._show(where[0], where[1], ui.lines(
                    ui.b(ui.header(ui.WORKING, "HIDway", "updating")),
                    "The relay restarts for about 10 s. The result follows as a message."),
                    [self._last_row(home=False)])

    def _check_outcome(self, upd: ops.UpdateView) -> None:
        last = upd.last_request
        key = last.key if last is not None else {"id": "", "at": 0}
        if "announced" not in self._state:            # the very first start: remember only
            self._state["announced"] = key
            self._save()
            return
        if key == self._state.get("announced"):
            return
        self._state["announced"] = key
        self._save()
        if last is None:
            return
        kind = notify.ATTENTION if last.result == "failed" else notify.INFO
        self._notify(kind, ui.esc(ops.outcome_text(last, upd.running)), [self._screen_row()])

    # ─── commands and buttons ────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/hidway":
            self._show_screen(chat_id, None)

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # hidway_ops:s (redraw) | :u (ask to confirm) | :ug (request) | :x (cancel)
        # | :a:<8-hex id>:n|l (answer now / later) | :i (back to /integrations)
        parts = data.split(":")[1:] + ["", "", ""]
        verb = parts[0]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        hub = ui.plugin_named(self.ctx, "integrations")
        if verb != "a":                         # this message now shows something else:
            with self._lock:                    # "updating" must not be written over it
                self._prompts = {k: at for k, at in self._prompts.items()
                                 if at != (chat_id, message_id)}
        if verb == "i" and hub is not None:
            hub.on_callback("integrations:l", chat_id, message_id, callback_id)
        elif verb == "a":
            self._answer(parts[1], parts[2], chat_id, message_id, ack)
        elif verb == "u":
            ack()
            self._confirm_update(chat_id, message_id)
        elif verb == "ug":
            self._request_update(chat_id, message_id, ack)
        elif verb == "x":
            ack("Cancelled")
            self._show(chat_id, message_id, ui.esc(ui.NOTHING_CHANGED), [self._screen_row()])
        else:
            ack()
            self._show_screen(chat_id, message_id)

    def _show_screen(self, chat_id: int, message_id: int | None) -> None:
        with self._lock:
            dev_status, dev = self._devices(fresh=True)
            upd_status, upd = self._updates(fresh=True)
        now = self._now()
        rows: list[list[dict[str, str]]] = []
        if upd is not None and upd.request is not None and upd.request.answerable:
            rows += self._answer_rows(upd.request.id)
        elif upd is not None and upd.can_request:
            rows.append([ui.button(upd.button_label, f"{self.ctx.name}:u")])
        rows.append([ui.refresh_button(f"{self.ctx.name}:s")])
        rows.append(self._last_row(home=ui.plugin_named(self.ctx, "menu") is not None))
        self._show(chat_id, message_id, ui.lines(
            ops.screen(dev_status, dev, upd_status, upd, now),
            *ui.integration_note(self.ctx, "Here NetSentry only looks, and asks for or "
                                           "answers updates. Pairing a PC is done in HIDway.")), rows)

    def _confirm_update(self, chat_id: int, message_id: int) -> None:
        with self._lock:
            _, upd = self._updates(fresh=True)
        if upd is None or not upd.can_request:
            self._show_screen(chat_id, message_id)
            return
        question = (ui.concat("⬆️ Update HIDway to ", upd.available, "?") if upd.newer
                    else "⬆️ Install HIDway's new service files?")
        text = ui.lines(
            ui.b(question),
            "If a PC is ARMED it is asked first, on its screen, for 2 minutes.",
            "Otherwise the relay restarts now, for about 10 s: keyboard and mouse "
            "on the target pause.")
        self._show(chat_id, message_id, text, ui.confirm_rows(
            "⬆️", "update", f"{self.ctx.name}:ug", f"{self.ctx.name}:x"))

    def _request_update(self, chat_id: int, message_id: int, ack: Ack) -> None:
        with self._lock:
            _, upd = self._updates(fresh=True)
            if upd is None or not upd.can_request:
                ack("Nothing to update")
                self._show_screen(chat_id, message_id)
                return
            if self._now() - self._requested_at < REQUEST_DEBOUNCE_S:
                ack("Already asked")
                return
            if not self._write(ops.request_line, chat_id, message_id, ack):
                return
            self._requested_at = self._now()
        ack("Update requested")
        self._show(chat_id, message_id, ui.lines(
            ui.b(ui.header(ui.WORKING, "HIDway update", "requested")),
            "If a PC is ARMED it is asked first; otherwise the relay restarts now. "
            "The result arrives as its own message."), [self._screen_row()])

    def _answer(self, request_id: str, choice: str, chat_id: int, message_id: int,
                ack: Ack) -> None:
        if not ops.ID_RE.match(request_id) or choice not in ("n", "l"):
            ack("Unknown action")
            return
        now_answer = choice == "n"
        with self._lock:
            _, upd = self._updates(fresh=True)
            req = upd.request if upd is not None else None
            if req is None or req.id != request_id or not req.answerable:
                ack("No longer open")
                self._show(chat_id, message_id, ui.lines(
                    ui.b(ui.header(ui.CANCELLED, "HIDway", "no longer open")),
                    "This request is no longer open. Nothing was sent."), [self._screen_row()])
                return
            if request_id in self._answered:
                ack("Already answered")
                return
            if not self._write(lambda who: ops.answer_line(request_id, now_answer, who),
                               chat_id, message_id, ack):
                return
            self._answered.add(request_id)
            self._prompts[request_id] = (chat_id, message_id)
        word = "now" if now_answer else "later"
        ack(f"Answer sent: {word}")
        self._show(chat_id, message_id, ui.lines(
            ui.b(ui.header(ui.WORKING, f"Answer sent: {word}", "waiting for HIDway…")),
            "HIDway takes the first valid answer."), [self._last_row(home=False)])

    def _write(self, build: Callable[[str], str], chat_id: int, message_id: int,
               ack: Ack) -> bool:
        """Write one inbox line; on failure tell the owner why. True when written."""
        if not self._who:
            ack("Not set up")
            self._show(chat_id, message_id, ui.esc(
                f"{ui.FAILED} The hidway_ops 'who' setting is not valid; nothing was sent."),
                [self._screen_row()])
            return False
        try:
            name = ops.write_inbox(self._inbox, build(self._who))
        except ops.InboxError as exc:
            self.log.error("hidway_ops: inbox write refused (%s): %s", exc.kind, exc)
            ack("Not sent")
            self._show(chat_id, message_id, ui.esc(f"{ui.FAILED} Nothing was sent. {exc}"),
                       [self._screen_row()])
            return False
        self.log.info("hidway_ops: wrote %s into HIDway's inbox", name)
        return True

    # ─── text and buttons ────────────────────────────────────────

    def _prompt_text(self, req: ops.Request, now: float) -> ui.Safe:
        return ui.lines(
            ui.b(ui.concat("⬆️ HIDway ", req.release or "update", " update — ",
                           req.controller or "the ARMED PC", " is being asked")),
            f"Time left: {ops.time_left(req.deadline, now)}",
            "Answer here or on that PC; the first answer wins. Later = when it disarms.")

    def _answer_rows(self, request_id: str) -> list[list[dict[str, str]]]:
        name = self.ctx.name
        return [[ui.button("✅ Update now", f"{name}:a:{request_id}:n"),
                 ui.button("⏸ Later", f"{name}:a:{request_id}:l")]]

    def _last_row(self, *, home: bool) -> list[dict[str, str]]:
        return ui.integrations_row(self.ctx, f"{self.ctx.name}:i", home=home)

    def _screen_row(self) -> list[dict[str, str]]:
        return [ui.button("🖱 HIDway", f"{self.ctx.name}:s")]

    # ─── small helpers ───────────────────────────────────────────

    def _notify(self, kind: str, text: str, buttons: list | None = None) -> None:
        try:
            self.notifier.notify(kind, text, buttons=buttons, html=True)
        except Exception:
            self.log.exception("hidway_ops: could not notify")

    def _show(self, chat_id: int, message_id: int | None, text: str, buttons: list) -> None:
        buttons = [row for row in (buttons or []) if row]
        edit = getattr(self.notifier, "edit_message", None)
        try:
            if message_id is not None and edit:
                edit(chat_id, message_id, text, buttons=buttons, html=True)
            else:
                self.notifier.send_to(chat_id, text, buttons=buttons or None, html=True)
        except Exception:
            self.log.exception("hidway_ops: could not show the screen")

    def _load(self) -> dict[str, Any]:
        data = read_json(self._state_file, {})
        if not isinstance(data, dict):
            return {}
        if not isinstance(data.get("seen_unknown"), list):
            data["seen_unknown"] = []
        data["seen_unknown"] = [str(f)[:ops.TEXT_MAX] for f in data["seen_unknown"]][-SEEN_KEYS_MAX:]
        return data

    def _save(self) -> None:
        try:
            write_json(self._state_file, self._state)
        except OSError:
            self.log.exception("hidway_ops: could not save its state")


def _clamp(value: Any, low: float, high: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return min(high, max(low, number))


PLUGIN = HidwayOpsPlugin
