"""
power — restart the router, the Raspberry Pi, or NetSentry itself, from Telegram.

`/restart` shows three buttons; each asks "are you sure?" before anything
happens. When NetSentry comes back after a restart it requested, it says so.

  * Router — the router's own reboot command, over the usual SSH link.
  * NetSentry — the service exits cleanly and systemd starts it again
    (the unit has ``Restart=always``).
  * Raspberry Pi — NetSentry runs unprivileged and sandboxed, so it cannot
    reboot the machine itself. It drops a request file instead, and a tiny
    root-owned systemd path unit (``deploy/netsentry-power.*``) acts on it. If
    that helper isn't installed, you're told and nothing happens.
  * Internet (ISP) router — it usually has no way to be restarted remotely, so
    its power goes through a Shelly smart plug: the plug switches off and
    switches *itself* back on a few seconds later. The button only appears when
    ``isp_plug`` is configured, and it first shows what the plug reports.
    A plug without a password (anyone on its WiFi can switch it) gets a
    "🔑 Protect the plug with a password" button: NetSentry makes up a random
    password, keeps it in its encrypted vault (``SHELLY_PASSWORD``), turns on the
    plug's local authentication, checks that it took, and shows the password
    once. With the key in the vault every plug request answers the plug's digest
    challenge; without it a plug that has a password is reported as such.

A Pi restart is refused while the maintenance helper is busy (an upgrade
must not be cut off). The helper records which containers and services were
running just before it reboots; once NetSentry is back, the maintenance plugin
(when loaded) sends a health report against that list.

Config keys:
    helper_wait_s    how long to wait for the Pi helper before giving up (default 20)
    maintenance_dir  where the root helper answers (default /var/lib/netsentry-maintenance)
    isp_plug         the smart plug feeding the ISP router (Shelly Gen2/Gen3/Plus):
        host             the plug's address
        switch           which socket of the plug (default 0)
        off_seconds      how long the power stays off (default 10)
        via_router_port  set this when the NetSentry host cannot reach the plug
                         directly (it sits outside the router). NetSentry then
                         asks the router for ONE forward: from this host only,
                         this port only, to the plug only.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import threading
import time
from pathlib import Path

from ..core import maint, notify, ui
from ..core.events import RESTART_REQUESTED
from ..core.plugin import Plugin
from ..core.router import local_address_towards as _own_address_towards
from ..core.shelly import PlugError, PlugState, ShellyPlug

_TARGETS = {
    "router": ("📡 Router", "The router restarts: WiFi and internet drop for 1–2 minutes."),
    "service": ("🛡 NetSentry only", "NetSentry restarts: monitoring pauses for ~15 seconds."),
    "pi": ("🖥 Raspberry Pi", "The whole Pi reboots (Pi-hole too): DNS and monitoring "
                             "are down for 1–2 minutes."),
}

PLUG_PASSWORD_KEY = "SHELLY_PASSWORD"  # nosec B105 - vault key name; absent = no plug password


class PowerPlugin(Plugin):
    COMMANDS = [
        {"command": "restart", "description": "🔁 Restart router, Pi or NetSentry"},
    ]

    def on_load(self) -> None:
        self._request = Path(self.ctx.state_dir) / "request"
        self._pending = Path(self.ctx.state_dir) / "pending.json"
        self._helper_wait_s = float(self.cfg.get("helper_wait_s", 20))
        self._maint_dir = Path(self.cfg.get("maintenance_dir") or maint.DEFAULT_OUT_DIR)
        plug = self.cfg.get("isp_plug") or {}
        self._plug_host = str(plug.get("host") or "").strip()
        self._plug_switch = int(plug.get("switch", 0))
        self._plug_off_s = max(3, min(int(plug.get("off_seconds", 10)), 120))
        self._plug_via_port = int(plug.get("via_router_port") or 0)
        self._internet_wait_s = float(self.cfg.get("internet_wait_s", 900))
        # A request file left over from a previous run must never fire later.
        self._request.unlink(missing_ok=True)
        if self._pending.exists():
            self._after(8.0, self._announce_back)

    # ─── buttons ─────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/restart":
            self._show_menu(chat_id, None)

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # power:ask:<target> | power:do:<target> | power:menu | power:cancel
        _, verb, target = (data.split(":", 2) + ["", ""])[:3]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if verb == "isp" and self._plug_host:
            self._isp_callback(target, chat_id, message_id, ack)
        elif verb == "ask" and target in _TARGETS:
            ack()
            label, effect = _TARGETS[target]
            name = self.ctx.name
            self._show(chat_id, message_id, f"{ui.ATTENTION} Restart {label}?\n{effect}",
                       ui.confirm_rows("🔁", "restart", f"{name}:do:{target}",
                                       f"{name}:cancel"))
        elif verb == "do" and target in _TARGETS:
            ack("Restarting…")
            self._show(chat_id, message_id, self.restart(target, chat_id), [])
        elif verb == "cancel":
            ack("Cancelled")
            self._show(chat_id, message_id, "✖ Nothing was restarted.", [])
        else:
            ack()
            self._show_menu(chat_id, message_id)

    def _show_menu(self, chat_id: int, message_id: int | None) -> None:
        name = self.ctx.name
        rows = [[{"text": label, "callback_data": f"{name}:ask:{key}"}]
                for key, (label, _) in _TARGETS.items()]
        if self._plug_host:
            rows.append([{"text": "🌐 Internet router (smart plug)",
                          "callback_data": f"{name}:isp:look"}])
        rows.append(ui.nav_row())
        self._show(chat_id, message_id,
                   ui.title("🔁", "Restart") + "\n"
                   "Pick what to restart — you'll be asked to confirm.", rows)

    def _show(self, chat_id: int, message_id: int | None, text: str,
              buttons: list, *, html: bool = False) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        extra = {"html": True} if html else {}
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=buttons, **extra)
        else:
            self.notifier.send_to(chat_id, text, buttons=buttons or None, **extra)

    # ─── actions ─────────────────────────────────────────────────

    def restart(self, target: str, chat_id: int) -> str:
        """Start the restart; returns the message to show right away."""
        if target == "router":
            try:
                self.router.reboot()
            except Exception:
                self.log.exception("router reboot failed")
                return ("❌ The router was NOT restarted — it didn't take the command. "
                        "Everything keeps running as before.")
            self.log.warning("Router restart requested from chat %s", chat_id)
            self._announce_request("router")
            return (f"{ui.WORKING} The router is restarting. WiFi and internet are back "
                    "in 1–2 minutes; you'll hear once it's up.")
        if target == "pi":
            busy = self._helper_busy()
            if busy:
                return (f"{ui.CANCELLED} The Pi was NOT restarted: {busy}. "
                        "Try again when it is done.")
        self._remember(target, chat_id)
        if target == "service":
            self.log.warning("NetSentry restart requested from chat %s", chat_id)
            self._after(1.5, self._exit_for_restart)
            return f"{ui.WORKING} NetSentry is restarting — back in about 15 s."
        self.log.warning("Pi reboot requested from chat %s", chat_id)
        try:
            self._request.parent.mkdir(parents=True, exist_ok=True)
            self._request.write_text("reboot\n", encoding="utf-8")
        except OSError:
            self.log.exception("could not write the reboot request")
            self._pending.unlink(missing_ok=True)
            return ("❌ The Pi was NOT rebooted — NetSentry couldn't hand over the "
                    "request. Everything keeps running.")
        self._after(self._helper_wait_s, self._helper_did_not_act, chat_id)
        return f"{ui.WORKING} The Raspberry Pi is restarting — back in 1–2 minutes."

    # ─── the ISP router, through its smart plug ──────────────────

    def _isp_callback(self, step: str, chat_id: int, message_id: int, ack) -> None:
        # power:isp:look | go | on | fix | lock (asks) | lockgo (does) | saved
        try:
            plug = self._plug()
            if step == "go":
                ack("Switching the power off…")
                self._show(chat_id, message_id, self._isp_restart(plug, chat_id), [])
                return
            if step == "lock":
                ack()
                self._show(chat_id, message_id, *self._protect_question())
                return
            if step == "lockgo":
                ack("Setting a password…")
                text, rows = self._protect(plug, chat_id)
                self._show(chat_id, message_id, text, rows, html=True)
                return
            if step == "saved":                 # the password leaves the chat
                ack()
                self._show(chat_id, message_id,
                           f"{ui.OK} The plug has a password. NetSentry keeps it in its "
                           "encrypted vault.", [[ui.button(
                               "⬅ Back", f"{self.ctx.name}:isp:look")]])
                return
            if step == "on":
                plug.turn_on()
                ack("Plug switched on")
            elif step == "fix":
                plug.come_back_on_after_power_cut()
                ack("Done")
            else:
                ack()
            locked = self._plug_has_password(plug)
            text, rows = self._isp_screen(plug.state(), locked)
        except PlugError as e:
            ack("Plug not reachable")
            text, rows = (ui.title("🌐", "Internet router (smart plug)") + "\n"
                          f"❌ {e}. Nothing was switched."), [[
                              {"text": "🔁 Try again", "callback_data": f"{self.ctx.name}:isp:look"},
                              {"text": "⬅ Back", "callback_data": f"{self.ctx.name}:menu"}]]
        self._show(chat_id, message_id, text, rows)

    def _plug(self, password: str | None = None) -> ShellyPlug:
        """The plug, reached directly or through one forward on the router."""
        password = password or self._plug_password()
        if not self._plug_via_port:
            return ShellyPlug(f"http://{self._plug_host}", self._plug_switch,
                              password=password)
        router_host = str(getattr(self.router, "host", "") or "")
        result = self.router.port_forward_ensure(
            "isp-plug", _own_address_towards(router_host), self._plug_via_port,
            self._plug_host, 80)
        if result == "failed":
            raise PlugError("the router would not set up the path to the plug")
        if result == "added":
            self.log.warning("Added the router forward to the ISP-router plug (port %d)",
                             self._plug_via_port)
            if self.ctx.events:                 # our own change: not a tamper alarm
                self.ctx.events.publish("router.config.expected_change",
                                        {"source": self.ctx.name, "what": "plug forward"})
        return ShellyPlug(f"http://{router_host}:{self._plug_via_port}", self._plug_switch,
                          password=password)

    def _plug_password(self) -> str | None:
        try:
            value = self.vault.get(PLUG_PASSWORD_KEY)
        except Exception:
            self.log.exception("could not read the plug password from the vault")
            return None
        return value if isinstance(value, str) and value else None

    def _plug_has_password(self, plug: ShellyPlug) -> bool | None:
        """``auth_en`` from the plug's identity page; None when it doesn't say."""
        try:
            value = plug.device_info().get("auth_en")
        except PlugError:
            return None
        return value if isinstance(value, bool) else None

    def _isp_screen(self, state: PlugState, locked: bool | None = None) -> tuple[str, list]:
        name = self.ctx.name
        lines = [ui.title("🌐", "Internet router (smart plug)",
                          "power on" if state.on else "power off"),
                 "The plug answers."]
        if locked is not None:
            lines.append(f"Plug password: {'on' if locked else 'off'}")
        if state.watts is not None:
            lines.append(f"Drawing now: {state.watts:.1f} W")
            if state.on and state.watts < 1.0:
                lines.append("⚠️ Nothing seems to be drawing power — is the router "
                             "plugged into this plug?")
        rows: list = []
        if not state.comes_back_by_itself:
            lines.append("⚠️ After a power cut this plug stays OFF, which would leave "
                         "the router off. Fix that first.")
            rows.append([{"text": "🔧 Make it come back ON after a power cut",
                          "callback_data": f"{name}:isp:fix"}])
        elif not state.on:
            lines.append("The plug is off, so the router has no power.")
            rows.append([{"text": "⚡ Switch the plug on", "callback_data": f"{name}:isp:on"}])
        else:
            lines.append(f"\nRestarting cuts the power for {self._plug_off_s} seconds; the "
                         "plug then switches back on by itself. The internet is away "
                         "for 2–4 minutes and NetSentry can only report once it is back.")
            rows.append([{"text": "🔁 Restart it now", "callback_data": f"{name}:isp:go"}])
        if locked is False:
            rows.append([{"text": "🔑 Protect the plug with a password",
                          "callback_data": f"{name}:isp:lock"}])
        rows.append([{"text": "⬅ Back", "callback_data": f"{name}:menu"},
                     {"text": "✖ Cancel", "callback_data": f"{name}:cancel"}])
        return "\n".join(lines), rows

    # ─── a password for the plug ─────────────────────────────────

    def _protect_question(self) -> tuple[str, list]:
        name = self.ctx.name
        return ("🔑 Protect the plug with a password?\n"
                "Right now anyone on the plug's WiFi can switch it, and with it the "
                "internet router.\n\n"
                "• Switching it from your own network will need a password.\n"
                "• NetSentry keeps working: it makes up the password and keeps it "
                "in its encrypted vault.\n"
                "• The Shelly app through the Shelly cloud keeps working.\n"
                "• You see the password once, so you can save it for the plug's own "
                "web page.",
                ui.confirm_rows("🔑", "set a password", f"{name}:isp:lockgo",
                                f"{name}:isp:look"))

    def _protect(self, plug: ShellyPlug, chat_id: int) -> tuple[str, list]:
        """Give the plug a password; returns the (HTML) result screen.

        Order: vault first, then the plug, then proof that both sides agree. Any
        failure is undone so the plug and the vault never disagree — except when
        the plug kept a password it cannot be talked out of: then the vault keeps
        it too, and the owner sees it, so nobody is locked out.
        """
        back = [[ui.button("⬅ Back", f"{self.ctx.name}:isp:look")]]
        not_set = ui.b(f"{ui.FAILED} Plug password — not set")
        info = plug.device_info()
        if info.get("auth_en"):
            return ui.lines(ui.b(f"{ui.CANCELLED} Plug password — already on"),
                            "The plug already has a password. Nothing changed."), back
        device_id = ShellyPlug.checked_device_id(info.get("id"))
        password = secrets.token_urlsafe(18)
        locked = self._plug(password)
        try:
            self.vault.set(PLUG_PASSWORD_KEY, password)
        except Exception:
            self.log.exception("could not store the plug password in the vault")
            return ui.lines(not_set,
                            "NetSentry could not save a password in its "
                            "vault (details are in the log). The plug was not touched "
                            "and still has no password."), back
        try:
            locked.set_password(device_id, password)
        except PlugError:
            self.log.exception("Shelly.SetAuth failed")
            if self._plug_has_password(plug) is not True:
                self._forget_plug_password()
                return ui.lines(not_set,
                                "The plug did not take the password. It "
                                "still has none; nothing changed."), back
            # it went through after all (the answer was lost): check it like any other
        if not self._verified(locked):
            try:
                locked.remove_password(device_id)
            except PlugError:
                self.log.exception("could not take the plug password off again")
                self.log.error("The plug may keep the new password; it stays in the vault")
                return ui.lines(ui.b(f"{ui.ATTENTION} Plug password — check the plug"),
                                "The plug took a password but NetSentry could not "
                                "confirm it works, nor take it off again. NetSentry "
                                "keeps it in its vault; here it is in case you need it "
                                "for the plug's web page:",
                                ui.code(password)), back
            self._forget_plug_password()
            return ui.lines(not_set,
                            "The password did not check out, so it was "
                            "taken off again. The plug has no password, as before."), back
        self.log.warning("Plug password turned on from chat %s", chat_id)
        return ui.lines(ui.b(f"{ui.OK} Plug password — on"),
                        "Local control of the plug now needs this password. Save it "
                        "for the plug's own web page (user admin):",
                        ui.code(password),
                        "It is stored in NetSentry's encrypted vault; this is the only "
                        "time it is shown."), [[ui.button(
                            "🙈 Saved it — hide the password", f"{self.ctx.name}:isp:saved")]]

    @staticmethod
    def _verified(plug: ShellyPlug) -> bool:
        """A request without the password is refused, one with it goes through."""
        try:
            return not plug.answers_without_password() and plug.password_works()
        except PlugError:
            return False

    def _forget_plug_password(self) -> None:
        try:
            self.vault.delete(PLUG_PASSWORD_KEY)
        except Exception:
            self.log.exception("could not remove the plug password from the vault")

    def _isp_restart(self, plug: ShellyPlug, chat_id: int) -> str:
        state = plug.state()
        if not state.on or not state.comes_back_by_itself:
            return "✖ Not restarted — the plug changed state meanwhile. Nothing was switched."
        self._remember("isp", chat_id)
        try:
            plug.cycle(self._plug_off_s)
        except PlugError:
            self._pending.unlink(missing_ok=True)
            raise
        self.log.warning("ISP router power-cycle requested from chat %s", chat_id)
        self._announce_request("isp")
        self._after(self._plug_off_s + 20, self._wait_for_internet, chat_id, time.time())
        return (f"{ui.WORKING} Power to the internet router is off for {self._plug_off_s} s.\n"
                "You'll hear when the internet is back (usually 2–4 minutes).")

    def _wait_for_internet(self, chat_id: int, started: float) -> None:
        """Report as soon as Telegram is reachable again (it is our only way out)."""
        probe = getattr(self.notifier, "api_get", None)
        deadline = started + self._internet_wait_s
        while time.time() < deadline:
            if probe is None or probe("getMe", timeout=8, log_errors=False):
                self._pending.unlink(missing_ok=True)
                took = time.time() - started
                self._say_back(chat_id, f"{ui.OK} The internet is back — "
                                        f"{ui.duration(took)} after the power was cut.")
                return
            time.sleep(10)
        self.log.error("Internet did not come back within %d s of the ISP router "
                       "power-cycle", int(self._internet_wait_s))

    def plug_client(self) -> ShellyPlug | None:
        """The configured plug for other plugins (the energy meter), reached the
        same way as here — directly or through the one router forward — with the
        vault password. None when no plug is configured; raises PlugError when
        the router would not set up the path. Each call may ask the router for
        the forward, so callers keep the client and ask again only after failures.
        """
        return self._plug() if self._plug_host else None

    def has_isp_plug(self) -> bool:
        """True when the internet (ISP) router can be restarted through a plug."""
        return bool(self._plug_host)

    def _announce_request(self, target: str) -> None:
        """Tell the monitors this restart is the owner's own, so the reboot or
        outage that follows is not reported as a surprise."""
        if self.ctx.events:
            self.ctx.events.publish(RESTART_REQUESTED, {"target": target})

    def _exit_for_restart(self) -> None:
        os.kill(os.getpid(), signal.SIGTERM)       # clean stop; systemd restarts us

    def _helper_busy(self) -> str:
        """Why the root helper must not be interrupted now ('' when it may)."""
        plugin = ui.plugin_named(self.ctx, "maintenance")
        text = plugin.is_busy() if hasattr(plugin, "is_busy") else ""
        if text:
            return text
        running = maint.busy(self._maint_dir)
        if running:
            return f"{maint.label(running['action']).lower()} is running"
        if self._request.exists():
            return "another request is being handed over"
        return ""

    def _helper_did_not_act(self, chat_id: int) -> None:
        """Still alive and the request is still there: nobody is listening for it."""
        if not self._request.exists():
            return
        self._request.unlink(missing_ok=True)
        self._pending.unlink(missing_ok=True)
        self.notifier.send_to(
            chat_id,
            "❌ The Pi did not reboot: the restart helper isn't installed.\n"
            "NetSentry runs without root, so rebooting the Pi needs the small "
            "systemd helper from deploy/netsentry-power.* (see INSTALL).")

    def _remember(self, target: str, chat_id: int) -> None:
        try:
            self._pending.parent.mkdir(parents=True, exist_ok=True)
            self._pending.write_text(
                json.dumps({"target": target, "chat_id": chat_id, "ts": time.time()}),
                encoding="utf-8")
        except OSError:
            self.log.exception("could not record the pending restart")

    def _announce_back(self) -> None:
        try:
            info = json.loads(self._pending.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            info = {}
        self._pending.unlink(missing_ok=True)
        if not info:
            return
        took = time.time() - float(info.get("ts", time.time()))
        what = {"pi": "The Raspberry Pi",
                "isp": "The internet router"}.get(info.get("target"), "NetSentry")
        if "chat_id" in info:
            self._say_back(info["chat_id"],
                           f"{ui.OK} {what} is back — the restart took {ui.duration(took)}.")
            checker = ui.plugin_named(self.ctx, "maintenance")
            if info.get("target") == "pi" and hasattr(checker, "after_reboot"):
                try:
                    checker.after_reboot(info["chat_id"])     # the health report follows
                except Exception:
                    self.log.exception("could not ask for the health report")

    def _say_back(self, chat_id, text: str) -> None:
        """"X is back" arrives on its own a while after the tap: a recovery
        message (silent in normal mode), with the full check one tap away."""
        checker = ui.plugin_named(self.ctx, "self_check")
        buttons = ui.rows([ui.button("🩺 Full check", "self_check:full")]
                          if checker is not None else [])
        try:
            self.notifier.notify(notify.RECOVERY, text, buttons=buttons, chat_id=chat_id)
        except Exception:
            self.log.exception("could not announce the restart")

    def _after(self, seconds: float, func, *args) -> None:
        timer = threading.Timer(seconds, func, args=args)
        timer.daemon = True
        timer.start()
