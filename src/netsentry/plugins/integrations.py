"""
integrations — every program and machine NetSentry is connected to, in one place.

`/integrations` is one message, edited in place: a line and a button for each
connection with its last known state, and ➕ Add for new ones.

This plugin only collects and shows. Each plugin describes its own connections
(``Plugin.integrations()``) and what can be connected with a tap
(``Plugin.integration_offers()``); the buttons lead straight to that plugin's
screens, whose way back is ``ui.integrations_row``. Nothing is asked over the
network for the list. There is no state and no secret in here.

What can only be set up in config.yaml is written on the Add screen as text,
without a button. That part is a table here, because a plugin that is not
enabled is not loaded and cannot speak for itself.

`/apps` (``connected_apps``) opens this screen too. No config keys.
"""

from __future__ import annotations

import traceback
from pathlib import Path
from typing import Any

from ..core import ui
from ..core.plugin import Integration, IntegrationOffer, Plugin

ICON = "🧩"
UNKNOWN = "❔"
_STATE = {"ok": ui.OK, "attention": ui.ATTENTION, "bad": ui.ATTACK, "off": "⏸",
          "unknown": UNKNOWN}
_SUMMARY_MAX = 120
_SHORT = 20                     # two buttons this short fit in one row on a phone

# plugin, icon, title, what to do in config.yaml, guide
_BY_HAND = (
    ("connected_apps", "🔗", "AI Mission Control or another app",
     "Install the read service, then enable connected_apps in config.yaml.",
     "docs/CONNECTED_APPS.md"),
    ("home_assistant", "🏡", "Home Assistant",
     "In config.yaml, enable home_assistant and set its url.", "docs/PLUGINS.md"),
    ("workstation", "🖥", "Gaming PC",
     "Prepare the PC, then enable workstation in config.yaml.", "docs/WORKSTATION.md"),
    ("ai_control", "🤖", "AI controls on the gaming PC",
     "Set up the gaming PC first, then enable ai_control in config.yaml.",
     "docs/WORKSTATION.md"),
    ("anydesk", "🪟", "AnyDesk on your PCs",
     "Set up the gaming PC or the read service first, then enable anydesk in config.yaml.",
     "docs/WORKSTATION.md"),
    ("hidway_ops", "🖱", "HIDway",
     "Give NetSentry access to its files, then enable hidway_ops in config.yaml.",
     "docs/HIDWAY_OPS.md"),
    ("remote_keyboard", "⌨️", "Remote keyboard",
     "Set up HIDway's relay, then enable remote_keyboard in config.yaml.",
     "docs/WORKSTATION.md"),
    ("virustotal", "🧪", "VirusTotal",
     "Enable virustotal in config.yaml, then set your key: "
     "netsentry secret set VIRUSTOTAL_API_KEY",
     "docs/VIRUSTOTAL.md"),
)

Screen = tuple[str, list]


class IntegrationsPlugin(Plugin):
    COMMANDS = [
        {"command": "integrations", "description": f"{ICON} Connected programs and machines"},
    ]

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/integrations":
            self._show(chat_id, None, *self.list_screen())

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # integrations:l (the list, refresh) | integrations:a (add)
        answer = getattr(self.notifier, "answer_callback", None)
        if answer:
            answer(callback_id, "")
        screen = self.add_screen if data.partition(":")[2] == "a" else self.list_screen
        self._show(chat_id, message_id, *screen())

    def _show(self, chat_id: int, message_id: int | None, text: str, rows: list) -> None:
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=rows, html=True)
        else:
            self.notifier.send_to(chat_id, text, buttons=rows, html=True)

    # ─── asking the plugins ──────────────────────────────────────

    def _ask(self, method: str, kind: type) -> dict[str, list[Any] | None]:
        """What each plugin answers; None for one that failed."""
        out: dict[str, list[Any] | None] = {}
        for p in getattr(self.ctx, "_all_plugins", None) or []:
            name = p.ctx.name
            try:
                items = list(getattr(p, method)()) if hasattr(p, method) else []
                for item in items:
                    if not isinstance(item, kind):
                        raise TypeError(f"not {kind.__name__}")
                    _button(item)               # one that cannot be a button fails here
                out[name] = items
            except Exception as e:              # its text could hold an address or an id
                at = traceback.extract_tb(e.__traceback__)[-1]
                self.log.error("integrations: %s of %s failed: %s at %s:%s", method, name,
                               type(e).__name__, Path(at.filename).name, at.lineno)
                out[name] = None
        return out

    # ─── screens ─────────────────────────────────────────────────

    def list_screen(self) -> Screen:
        lines: list[str] = []
        buttons = []
        for plugin, entries in self._ask("integrations", Integration).items():
            if entries is None:
                lines.append(ui.item(f"{UNKNOWN} {_title(plugin)}", "not known, see the log"))
            for e in entries or []:
                lines.append(ui.item(f"{_STATE.get(e.state, UNKNOWN)} {e.title}",
                                     _cut(e.summary)))
                buttons.append(_button(e))
        text = ui.lines(ui.b(ui.header(ICON, "Integrations")), ui.RULE,
                        *(lines or ["Nothing is connected yet."]))
        return text, [*_packed(buttons), [ui.button("➕ Add", self._cb("a"))],
                      [ui.refresh_button(self._cb("l"))], ui.nav_row()]

    def add_screen(self) -> Screen:
        offers = self._ask("integration_offers", IntegrationOffer)
        entries = self._ask("integrations", Integration)
        buttons = [_button(o) for found in offers.values() for o in found or []]
        parts: list[Any] = [ui.b(ui.header("➕", "Integrations", "add")), ui.RULE]
        if buttons:
            parts.append("Tap what you want to connect.")
        by_hand = [row for row in _BY_HAND
                   if entries.get(row[0], []) == [] and offers.get(row[0], []) == []]
        if by_hand:
            parts += ["", "Not set up yet. These need a change on NetSentry's machine:"]
        for _, icon, title, how, guide in by_hand:
            parts += ["", ui.b(f"{icon} {title}"), how, f"Then restart NetSentry. Guide: {guide}"]
        if not buttons and not by_hand:
            parts.append("Everything NetSentry can connect to is set up.")
        return ui.lines(*parts), [*([b] for b in buttons), ui.nav_row(self._cb("l"))]

    def _cb(self, verb: str) -> str:
        return f"{self.ctx.name}:{verb}"


def _button(item: Integration | IntegrationOffer) -> dict[str, str]:
    return ui.button(f"{item.icon} {item.title}"[:60], item.open)


def _packed(buttons: list[dict[str, str]]) -> list[list[dict[str, str]]]:
    """Short buttons in pairs, a long one in its own row, in their order."""
    rows: list[list[dict[str, str]]] = []
    for b in buttons:
        last = rows[-1] if rows else []
        if len(last) == 1 and max(len(b["text"]), len(last[0]["text"])) <= _SHORT:
            last.append(b)
        else:
            rows.append([b])
    return rows


def _title(plugin: str) -> str:
    return next((row[2] for row in _BY_HAND if row[0] == plugin and plugin != "connected_apps"),
                plugin.replace("_", " ").capitalize())


def _cut(text: str) -> str:
    return text if len(text) <= _SUMMARY_MAX else text[:_SUMMARY_MAX - 1] + "…"


PLUGIN = IntegrationsPlugin
