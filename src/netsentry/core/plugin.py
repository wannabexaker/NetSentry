"""
Plugin base class + context object.

Every plugin is a subclass of `Plugin`. It receives a `PluginContext` with
references to router, notifier(s), vault, scheduler, event bus, logger.

The base class declares the lifecycle:
    plugin.on_load(ctx)        — called once at startup
    plugin.on_command(cmd, …)  — when a Telegram /command is received
    plugin.on_callback(data, …) — when an inline button is pressed
    plugin.on_event(name, payload) — when another plugin publishes an event
    plugin.scheduled_tasks()   — returns list of (cron, callable) to register
    plugin.health()            — "am I actually working?" for /health + watchdog
    plugin.card()              — a short summary for connected apps (or None)
    plugin.integrations()      — the programs and machines it is connected to
    plugin.integration_offers() — what it can connect with a tap

A plugin only needs to override the methods it uses.
"""

from __future__ import annotations

import logging
from abc import ABC
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from .ai import AIClient
    from .notifier import Notifier
    from .router import Router
    from .vault import Vault


@dataclass
class PluginContext:
    """What a plugin gets when loaded."""
    name: str
    config: dict[str, Any]
    router: "Router"
    notifier: "Notifier"
    vault: "Vault"
    logger: logging.Logger
    state_dir: str            # ~/.local/share/netsentry/<plugin>/

    # Set by the runtime after plugin discovery; plugins use these to
    # interact with the rest of the system.
    scheduler: Any = None     # APScheduler instance
    events: Any = None        # EventBus instance

    # Other notifiers, addressable by id
    notifiers_by_id: dict[str, "Notifier"] = field(default_factory=dict)

    # AI client (DisabledAI if no ai: block in config).
    ai: "AIClient" = None  # type: ignore[assignment]

    # The config file NetSentry loaded ("" when unknown, e.g. in tests). Only
    # its location is meant to be shown — never its content.
    config_path: str = ""


@dataclass(frozen=True)
class ScheduledTask:
    cron: str                   # standard 5-field cron expression
    func: Callable[[], None]
    name: str                   # unique within the plugin


@dataclass(frozen=True)
class HealthCheck:
    """One answer to "is this actually working right now?".

    ``ok=False`` means the owner should know: something that is supposed to be
    running, isn't (or hasn't succeeded for too long).
    """
    name: str                   # what is being checked, in plain words
    ok: bool
    detail: str = ""            # evidence: when it last worked, or why it doesn't
    # The plugin has already told the owner about this failure itself. The
    # watchdog then sends no second "went bad" alert, but still tracks the
    # check and announces the recovery. /health shows it like any other.
    notified: bool = False


CARD_STATES = ("ok", "attention", "bad", "unknown")


@dataclass(frozen=True)
class Card:
    """What a connected app may show about one area (see ``connected_apps``).

    Plain text only; every string is cleaned and cut to the limits of
    ``netsentry.cards/1`` before it leaves NetSentry.
    """
    id: str                                  # stable: apps are allowed cards by id
    title: str
    state: str                               # one of CARD_STATES; not known = "unknown"
    summary: str
    lines: tuple[tuple[str, str], ...] = ()  # (label, value), most important first
    updated: float | None = None             # when this was last known to be true


@dataclass(frozen=True)
class Integration:
    """One connection to another program or machine, for `/integrations`."""
    id: str
    title: str
    icon: str
    state: str                               # ok | attention | bad | off | unknown
    summary: str                             # one short line; the last known state
    open: str                                # callback_data of its screen


@dataclass(frozen=True)
class IntegrationOffer:
    """Something `/integrations` → Add can really connect with a tap."""
    title: str
    icon: str
    open: str                                # callback_data that starts it


class Plugin(ABC):
    """Base class for NetSentry plugins."""

    # Override in subclass for slash-menu registration.
    # Format: [{"command": "rotate", "description": "🎲 New Guest WiFi password now"}]
    # The description is what Telegram's "/" list and the /menu buttons show:
    # what it shows or does, one emoji of its own, no argument syntax. Typed
    # forms go in an optional "usage" key, which only /help shows. A command
    # with "unlisted_with": "x" still works when /x exists, but is not listed.
    COMMANDS: list[dict[str, str]] = []

    # Commands that ask their own, clearer "are you sure?" question. The bot's
    # generic confirmation (telegram_bot `confirm_commands`) skips them so the
    # owner is never asked twice.
    CONFIRMS_ITSELF: frozenset[str] = frozenset()

    def __init__(self, ctx: PluginContext):
        self.ctx = ctx
        self.log = ctx.logger
        self.cfg = ctx.config
        self.router = ctx.router
        self.notifier = ctx.notifier
        self.vault = ctx.vault
        self.ai = ctx.ai

    # ─── lifecycle ───────────────────────────────────────────────

    def on_load(self) -> None:
        """Called once after construction. Use for setup, baselines."""
        pass

    def on_unload(self) -> None:
        """Called on shutdown / reload. Use for cleanup."""
        pass

    # ─── hooks ───────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        """Handle a Telegram /command. Override to react."""
        pass

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        """Handle an inline-keyboard button press."""
        pass

    def on_event(self, event: str, payload: dict[str, Any]) -> None:
        """React to a published event."""
        pass

    def scheduled_tasks(self) -> list[ScheduledTask]:
        """Return cron-scheduled tasks this plugin owns."""
        return []

    def health(self) -> list[HealthCheck]:
        """Report whether this plugin's work is really happening.

        Override in any plugin that can stop working without crashing — a
        background thread that gave up, a download that keeps failing, a job
        that hasn't succeeded for too long. Must be cheap and never raise.
        """
        return []

    def card(self) -> Card | None:
        """This plugin's area in short, for apps the owner connected.

        Asked about once a minute: only what is already known here, no network
        or router call, never raises. None = nothing to show (not configured).
        """
        return None

    def integrations(self) -> list[Integration]:
        """The connections this plugin has, with their last known state.

        Asked each time the list is opened: no network or router call. [] = none,
        or not configured. The screen behind ``open`` ends in
        ``ui.integrations_row``.
        """
        return []

    def integration_offers(self) -> list[IntegrationOffer]:
        """What the owner can connect from here with buttons, right now."""
        return []
