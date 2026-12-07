"""
remote_keyboard — type and use the mouse on the gaming PC from the phone.

The dashboard's Remote page (``/remote``) sends keys, text and mouse moves
here; they reach the PC as real USB keyboard/mouse input through HIDway's
relay on this host (``core/hidway.py``), so they work at the Windows login
screen and in the BIOS too. The rules — disarmed by default, an idle
timeout, allow-lists, a rate limit, no stuck keys, never fighting the owner's
own HIDway client — live in ``core/remote_input.py``. Keystrokes never go
through Telegram and are never logged or stored. Set-up and the security model:
docs/WORKSTATION.md, "Remote keyboard". `/integrations` has a small screen with
its state and the way to the page.

Off unless configured: the plugin must be enabled AND ``relay_host`` set (or
``transport: local``).
Config keys:
    transport         auto (default) | local | udp. auto = the relay's local
                      socket when it has one switched on and it connects, else
                      UDP; local = the socket only, never UDP; udp = as before
    local_socket      default /run/hidway/inject.sock ("" = never the socket)
    relay_host        the address hidwayd listens on (its HIDWAY_BIND, i.e. this
                      host's Tailscale address); UDP only
    relay_port        default 47800 (HIDWAY_PORT)
    source_host       the address NetSentry sends from (default = relay_host);
                      the relay must allow it (HIDWAY_ALLOW_EXTRA)
    key               the relay's 64-hex-character key (hidwayd.key), best as
                      ${vault:HIDWAY_KEY}
    allow_plaintext   true only for a relay without encryption (default false:
                      without a key nothing is sent)
    relay_state_file  default /run/hidway/state
    idle_timeout_s    disarm after this long without input (default 180)
    rate_limit_per_s  inputs per second (default 25)
    max_text_chars    characters per send (default 128, at most 256)
    max_mouse_step    largest move per send, in mouse counts (default 400)
    key_interval_ms   pause between key states (default 10)
"""

from __future__ import annotations

from typing import Any

from ..core import ui
from ..core.hidway import DEFAULT_LOCAL_SOCKET, HidwayError, HidwayRelay, parse_key
from ..core.plugin import HealthCheck, Integration, Plugin
from ..core.remote_input import RemoteInput

HEALTH_NAME = "Remote keyboard"
ICON = "⌨️"


class RemoteKeyboardPlugin(Plugin):
    """Owns the remote-input controller; the dashboard calls ``remote``."""

    def on_load(self) -> None:
        self.remote: RemoteInput | None = None
        self.setup_error = ""
        cfg = self.cfg
        host = str(cfg.get("relay_host") or "").strip()
        mode = str(cfg.get("transport") or "auto").strip().lower()
        if not host and mode != "local":
            self.log.info("remote_keyboard: relay_host is not set; the Remote page stays off")
            return
        try:
            key = None
            if mode == "local":
                host = ""                        # socket only: UDP settings are not used
            elif str(cfg.get("key") or "").strip():
                key = parse_key(cfg.get("key"))
            elif not bool(cfg.get("allow_plaintext", False)):
                raise HidwayError("no key is set (and allow_plaintext is false)")
            local = cfg.get("local_socket", DEFAULT_LOCAL_SOCKET)
            transport = HidwayRelay(
                host, int(cfg.get("relay_port", 47800)),
                source_host=str(cfg.get("source_host") or "").strip() if host else "",
                key=key,
                state_file=str(cfg.get("relay_state_file") or "/run/hidway/state"),
                transport=mode,
                local_socket=str(local or "").strip(),
                frame_gap_s=float(cfg.get("key_interval_ms", 10)) / 1000.0,
                logger=self.log)
            self.remote = RemoteInput(
                transport,
                idle_timeout_s=float(cfg.get("idle_timeout_s", 180)),
                rate_per_s=float(cfg.get("rate_limit_per_s", 25)),
                max_text=int(cfg.get("max_text_chars", 128)),
                max_step=int(cfg.get("max_mouse_step", 400)),
                logger=self.log)
        except (HidwayError, ValueError, TypeError) as exc:
            # HidwayError never quotes the key; ValueError/TypeError come from
            # the number fields only.
            self.setup_error = str(exc) if isinstance(exc, HidwayError) else "a number setting is not a number"
            self.remote = None
            self.log.error("remote_keyboard: settings not usable: %s", self.setup_error)
            return
        if host:
            self.log.info("remote_keyboard: ready (transport %s; UDP relay %s:%s, %s)", mode,
                          host, cfg.get("relay_port", 47800),
                          "encrypted" if key is not None else "plaintext")
        else:
            self.log.info("remote_keyboard: ready (transport local, %s)", transport.local_socket)

    def on_unload(self) -> None:
        if self.remote is not None:
            self.remote.disarm("on shutdown")

    @property
    def configured(self) -> bool:
        """True when the Remote page should exist (enabled and usable)."""
        return getattr(self, "remote", None) is not None

    def api_status(self) -> dict[str, Any]:
        if self.remote is None:
            return {"configured": False}
        return {"configured": True, **self.remote.status()}

    def health(self) -> list[HealthCheck]:
        """A fault only when it is configured but cannot work: settings that do
        not load, or a relay that is not running / refuses our key mode.
        Passive — reads the relay's state file, sends nothing."""
        if getattr(self, "setup_error", ""):
            return [HealthCheck(HEALTH_NAME, False, f"settings not usable: {self.setup_error}")]
        remote = getattr(self, "remote", None)
        if remote is None:
            return []
        view = remote.transport.view()
        if view.problem:
            return [HealthCheck(HEALTH_NAME, False, view.problem.rstrip("."))]
        pico = ("Pico connected" if view.serial_open else
                "Pico not connected" if view.serial_open is False else "Pico unknown")
        via = f" ({view.transport})" if view.transport else ""
        return [HealthCheck(HEALTH_NAME, True, f"relay running{via}, {pico}")]


    def integrations(self) -> list[Integration]:
        """The same passive look as :meth:`health`."""
        return [Integration("remote_keyboard", HEALTH_NAME, ICON, "ok" if c.ok else "attention",
                            c.detail, f"{self.ctx.name}:v") for c in self.health()]

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # remote_keyboard:v (the screen, refresh)
        self.notifier.answer_callback(callback_id, "")
        check = next(iter(self.health()), HealthCheck(HEALTH_NAME, False, "not set up"))
        text = "\n".join([
            ui.title(ICON, HEALTH_NAME, f"{ui.OK} ready" if check.ok else f"{ui.ATTENTION} not ready"),
            f"{check.detail[:1].upper()}{check.detail[1:]}.",
            "Types and moves the mouse on the PC from the dashboard's Remote page, through HIDway. "
            "It is off until you switch it on there. Nothing is typed through Telegram."])
        dash = ui.plugin_named(self.ctx, "lan_dashboard")
        link = dash.deep_link("/remote") if dash is not None and self.configured else ""
        self.notifier.edit_message(chat_id, message_id, text, buttons=ui.rows(
            ui.url_row((f"{ICON} Open remote keyboard", link)),
            [ui.refresh_button(f"{self.ctx.name}:v")], ui.integrations_row(self.ctx)))


PLUGIN = RemoteKeyboardPlugin
