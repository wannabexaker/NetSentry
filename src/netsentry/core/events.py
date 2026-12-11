"""In-process pub/sub event bus for plugin decoupling."""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any, Callable

log = logging.getLogger(__name__)

# The owner asked for a restart (power plugin). payload: {"target": "router" |
# "isp" | "pi" | "service"}. Lets health_monitor tell an expected reboot or
# outage from a surprise one, so the owner isn't alarmed by his own request.
RESTART_REQUESTED = "power.restart.requested"

# Something security-relevant was seen. payload: {"source": plugin name,
# "title": one short line, "detail": optional, "key": dedup key, "high": bool}.
# ``high`` = serious enough to arm the alarm (see plugins/alarm.py); the rest
# are only relayed at once while the alarm is already armed.
SECURITY_EVENT = "security.event"


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[Callable]] = defaultdict(list)

    def subscribe(self, event: str, handler: Callable[[dict], None]) -> None:
        self._subs[event].append(handler)

    def publish(self, event: str, payload: dict) -> None:
        handlers = self._subs.get(event, [])
        log.debug("Event %s → %d subs", event, len(handlers))
        for h in handlers:
            try:
                h(payload)
            except Exception as e:
                log.exception("Event handler for %s crashed: %s", event, e)


def security_event(ctx: Any, title: str, *, detail: str = "", key: str = "",
                   high: bool = True) -> None:
    """Publish :data:`SECURITY_EVENT` from a plugin; never raises.

    ``title`` is what the owner reads ("Router login by admin"); ``key`` lets the
    alarm tell a repeat of the same thing from a new one (default: the title).
    """
    events = getattr(ctx, "events", None)
    if events is None:
        return
    try:
        events.publish(SECURITY_EVENT, {
            "source": str(getattr(ctx, "name", "") or ""), "title": str(title)[:120],
            "detail": str(detail or "")[:300], "key": str(key or title)[:160],
            "high": bool(high)})
    except Exception:
        log.exception("could not publish a security event")
