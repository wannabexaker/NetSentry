"""
device_modes — internet on or off, per device, from Telegram.

`/internet` lists the devices on the configured networks (DHCP leases and ARP,
named by their lan_scanner tag, else their host name, else their MAC) with
their mode. Tap one to change it:

  * 🌐 Online — full internet; NetSentry has no rule for the device (default).
  * 🏠 Home only — the house only: the addresses in ``home_addresses`` (Pi-hole,
    a home server) and the router itself. Every other new connection is refused.
  * 🎯 Filtered — the house plus the device's own allow-list (host names or
    addresses; the router resolves host names itself).
  * 🚫 Quarantine — nothing beyond the router.
  * 🌐 Online 1 h / 1 day — a break from the mode above: the device's address
    goes on the router's ``ns-free`` list with a timeout, so the router ends it
    by itself even when NetSentry is down. Then the mode applies again.

Every change also cuts the connections the device has open, so a cloud session
that is already up does not outlive the new mode.

On the router (see docs/DEVICE_MODES.md): rules in the forward chain that match
only NEW connections from the device's MAC, kept as one block at the top —
the ``ns-free`` accept rule, the device rules, and a disabled anchor rule every
device rule is placed before. Each rule, list entry and anchor carries a comment
starting with ``netsentry-mode``; nothing else is ever changed. With no device
in a mode there are no rules at all.

The state file is the source of truth: at start and every 10 minutes the router
is compared with it — missing rules are written again, rules of devices no
longer in a mode are removed, a block that is out of order is rebuilt.

Every 5 minutes: refused connections are read from the router log (the rules
log at most a few lines a minute per device) and the owner is told once per
device and destination a day; a timed online period that ended has its open
connections cut; and, when switched on, a device first seen on a configured
network with no name is put in quarantine until the owner says otherwise.

Config keys:
    networks          subnets whose devices `/internet` lists ([] = only the
                      devices that already have a mode)
    home_addresses    what "home only" may still reach (IPv4 / network / name)
    quarantine_new    quarantine unnamed new devices (default false; the switch
                      on the `/internet` screen wins over this once tapped)
    alert_cooldown_h  hours before the same device + destination is reported
                      again (default 24)

Phase 2 (house-wide modes) calls :meth:`DeviceModesPlugin.apply_modes`.
"""

from __future__ import annotations

import ipaddress
import secrets
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from ..core import notify, ui
from ..core.jsonstore import read_json, write_json
from ..core.plugin import Card, HealthCheck, Plugin, ScheduledTask
from ..core.router import (
    DEVICE_MODES,
    MAX_ALLOW_ENTRIES,
    MAX_HOME_ADDRESSES,
    MODE_RULES,
    ModeBlock,
    ModeSnapshot,
    allow_entry,
    internet_entry,
    mac_from_id,
    mac_id,
)

ONLINE = "online"
MODES = (ONLINE, *DEVICE_MODES)
ICONS = {ONLINE: "🌐", "home": "🏠", "filtered": "🎯", "quarantine": "🚫"}
TIMED_ICON = "⏱"
LABELS = {ONLINE: "Online", "home": "Home only", "filtered": "Filtered",
          "quarantine": "Quarantine"}
MEANING = {
    ONLINE: "Full internet. NetSentry has no rule for it.",
    "home": "Only the house: Pi-hole / the home server and the router. "
            "Everything else on the internet is refused.",
    "filtered": "The house, plus only what is on its allow-list.",
    "quarantine": "Nothing beyond the router. Every new connection is refused.",
}
MODE_KEYS = {"h": "home", "f": "filtered", "q": "quarantine", "o": ONLINE}
TIMED_KEYS = {"1": 3600, "D": 86400}
CHECK_ROUTER = "Internet modes: router reachable"
CHECK_RULES = "Internet modes: rules on the router match"
SEEN_KEEP_S = 90 * 86400
TRIED_KEPT = 20
ALERT_DSTS = 4
ALERTS_KEPT_S = 7 * 86400
FIRST_LOOK_BACK_S = 600
ADDRESSES_MAX_AGE_S = 60
CARD_MAX_AGE_S = 1800           # three rounds of the slowest job (reconcile)
CARD_LINES = 19                 # and one for "+N more"
TEXT_WAIT_S = 600
LIST_BUTTONS = 40
GROUP_FROM = 7                  # fewer devices than this: one flat list
# (key, label, words in the device's name or host name) — the first match wins.
# A word starting with "=" must stand alone ("ac" is also inside "space").
GROUPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("cam", "📷 Cameras", ("camera", "=cam", "doorbell", "κάμερα", "καμερα")),
    ("plug", "🔌 Plugs", ("plug", "socket", "outlet", "πρίζα", "πριζα")),
    ("hub", "📡 Hubs & alarm", ("gateway", "=hub", "alarm", "sensor", "siren", "συναγερμ")),
    ("light", "💡 Lights", ("light", "=led", "bulb", "lamp", "strip", "φως", "φώτα", "φωτα",
                            "λάμπα", "λαμπα")),
    ("air", "🌡 Heating & cooling", ("conditioner", "=ac", "heater", "=fan", "thermostat",
                                     "purifier", "humidifier", "κλιματ", "θερμ")),
    ("rest", "📦 Other", ()),
)


def group_of(*names: str) -> str:
    """The `/internet` group for a device, from what it is called."""
    text = " ".join(n for n in names if n).lower()
    words = set(re.findall(r"[^\W_]+", text))
    for key, _label, hints in GROUPS:
        if any(h[1:] in words if h.startswith("=") else h in text for h in hints):
            return key
    return "rest"
SUGGESTIONS = 8
# A name that is (or holds) a MAC or an IP address: not for a connected app.
_ADDRESS_LIKE = re.compile(r"(?i)(?:[0-9a-f]{2}[:-]?){5}[0-9a-f]{2}|\d{1,3}(?:[.-]\d{1,3}){3}"
                           r"|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}")


def _start_thread(func: Callable[..., None], *args: object) -> None:
    threading.Thread(target=func, args=args, daemon=True, name="device-modes").start()


def _networks(values: Any, log: Any) -> list[ipaddress.IPv4Network]:
    nets = []
    for value in values or []:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            log.warning("device_modes: ignoring network %r", value)
            continue
        if net.version == 4:
            nets.append(net)
    return nets


class DeviceModesPlugin(Plugin):
    COMMANDS = [
        {"command": "internet", "description": "🚦 Internet per device"},
    ]

    # ─── lifecycle ───────────────────────────────────────────────

    def on_load(self) -> None:
        self._file = Path(self.ctx.state_dir) / "state.json"
        self._lock = threading.RLock()
        self._networks = _networks(self.cfg.get("networks"), self.log)
        home = []
        for value in self.cfg.get("home_addresses") or []:
            entry = allow_entry(str(value))
            if entry is None:
                self.log.warning("device_modes: ignoring home address %r", value)
            elif entry not in home:
                home.append(entry)
        self._home = home[:MAX_HOME_ADDRESSES]
        self._quarantine_default = bool(self.cfg.get("quarantine_new", False))
        self._cooldown_s = max(1.0, float(self.cfg.get("alert_cooldown_h", 24))) * 3600
        self._now: Callable[[], float] = time.time
        self._loaded_at = self._now()
        self._home_synced = False
        self._router_ok: bool | None = None       # None: not checked since start
        self._checked_at = 0.0
        self._rules_ok = True
        self._problem = ""
        self._addr: dict[str, tuple[str, str]] = {}   # MAC → (IP, host name)
        self._addr_at = -ADDRESSES_MAX_AGE_S
        self._refs: dict[str, str] = {}               # long button arguments
        self._typing: dict[Any, tuple[str, float, str]] = {}   # chat → (MAC, deadline, what)
        if self.ctx.events:
            self.ctx.events.subscribe("telegram.text", self._on_text)
        if self.ctx.scheduler is not None:    # a running service, not a test
            _start_thread(self._reconcile_quietly)

    def scheduled_tasks(self) -> list[ScheduledTask]:
        return [ScheduledTask(cron="*/10 * * * *", func=self.reconcile, name="reconcile"),
                ScheduledTask(cron="*/5 * * * *", func=self.poll, name="poll")]

    # ─── changing modes (also the entry point for house-wide modes) ──

    def set_mode(self, mac: str, mode: str, *, by: str = "you") -> tuple[bool, str]:
        """Put one device in ``mode``; returns (worked, a sentence for the owner)."""
        m = _norm(mac)
        if m is None or mode not in MODES:
            return False, f"{ui.FAILED} That isn't a device or a mode NetSentry knows."
        with self._lock:
            st = self._load()
            devices = st.setdefault("devices", {})
            rec = dict(devices.get(m) or {})
            before = rec.get("mode", ONLINE)
            if mode != ONLINE and not self._ensure_home():
                return False, f"{ui.FAILED} The router did not take the home addresses. " \
                              "Nothing changed."
            if mode == "filtered" and not self.router.device_mode_allow(m, rec.get("allow") or []):
                return False, f"{ui.FAILED} The router did not take the allow-list. Nothing changed."
            if self.router.device_mode_apply(m, mode) == "failed":
                return False, f"{ui.FAILED} The router did not accept it. Nothing changed."
            if rec.get("free_until") and mode != ONLINE:
                self.router.device_mode_unfree(m)
            if before == "filtered" and mode in ("home", "quarantine"):
                self.router.device_mode_allow(m, [])
            for key in ("free_until", "free_ip"):
                rec.pop(key, None)
            cut = mode != ONLINE and self._cut(m)
            rec.update(mode=mode, changed=self._now(), by=by)
            if mode == ONLINE and not rec.get("allow"):
                devices.pop(m, None)
            else:
                devices[m] = rec
            self._save(st)
            if not self._active(st):
                self.router.device_mode_clear()
        self._expected_change()
        self.log.warning("device_modes: %s → %s (%s)", m, mode, by)
        name = self._name(m)
        note = " Open connections were cut." if cut else ""
        return True, f"{ui.OK} {name} is now {LABELS[mode]}.{note}"

    def apply_modes(self, changes: dict[str, str], *, by: str = "house mode") -> dict[str, bool]:
        """Many devices at once (``{MAC: mode}``) — for house-wide modes."""
        return {mac: self.set_mode(mac, mode, by=by)[0] for mac, mode in changes.items()}

    def online_for(self, mac: str, seconds: int, *, by: str = "you") -> tuple[bool, str]:
        """Full internet for ``seconds``, then the device's mode again."""
        m = _norm(mac)
        if m is None:
            return False, f"{ui.FAILED} That isn't a device NetSentry knows."
        with self._lock:
            st = self._load()
            rec = (st.get("devices") or {}).get(m)
            if not rec or rec.get("mode") not in DEVICE_MODES:
                return False, f"{ui.INFO} It is online already."
            ip = self._ip_of(m, fresh=True)
            if not ip:
                return False, (f"{ui.FAILED} {self._name(m)} has no address right now "
                               "(not connected?). Nothing changed.")
            if not self.router.device_mode_free(m, ip, int(seconds)):
                return False, f"{ui.FAILED} The router did not accept it. Nothing changed."
            until = self._now() + int(seconds)
            rec.update(free_until=until, free_ip=ip, changed=self._now(), by=by)
            self._save(st)
        self._expected_change()
        when = ui.fmt_when(datetime.fromtimestamp(until))
        return True, (f"{ui.OK} {self._name(m)} is online until {when}, then "
                      f"{LABELS[rec['mode']]} again.")

    def allow_add(self, mac: str, value: str) -> tuple[bool, str]:
        m, entry = _norm(mac), internet_entry(value)
        if m is None or entry is None:
            return False, (f"{ui.FAILED} “{str(value)[:60]}” isn't a host name or an "
                           "IPv4 address. Nothing changed.")
        with self._lock:
            st = self._load()
            rec = st.setdefault("devices", {}).setdefault(m, {"mode": ONLINE})
            allow = list(rec.get("allow") or [])
            if entry in allow:
                return True, f"{ui.INFO} {entry} is on the list already."
            if len(allow) >= MAX_ALLOW_ENTRIES:
                return False, f"{ui.FAILED} The list is full ({MAX_ALLOW_ENTRIES}). Remove one first."
            allow.append(entry)
            if rec.get("mode") == "filtered" and not self.router.device_mode_allow(m, allow):
                return False, f"{ui.FAILED} The router did not take it. Nothing changed."
            rec["allow"] = allow
            self._save(st)
        if rec.get("mode") == "filtered":
            self._expected_change()
        return True, f"{ui.OK} {entry} added."

    def allow_remove(self, mac: str, value: str) -> tuple[bool, str]:
        m = _norm(mac)
        with self._lock:
            st = self._load()
            rec = (st.get("devices") or {}).get(m or "")
            allow = list((rec or {}).get("allow") or [])
            if m is None or rec is None or value not in allow:
                return False, f"{ui.CANCELLED} It wasn't on the list."
            allow.remove(value)
            if rec.get("mode") == "filtered" and not self.router.device_mode_allow(m, allow):
                return False, f"{ui.FAILED} The router did not take it. Nothing changed."
            rec["allow"] = allow
            if rec.get("mode", ONLINE) == ONLINE and not allow:
                st["devices"].pop(m, None)
            self._save(st)
        if rec.get("mode") == "filtered":
            self._expected_change()
        return True, f"{ui.OK} {value} removed."

    def set_quarantine_new(self, on: bool) -> None:
        with self._lock:
            st = self._load()
            st["quarantine_new"] = bool(on)
            if on:                       # what is here now is not "new" later
                for mac in self._addresses(fresh=True):
                    st.setdefault("seen", {}).setdefault(mac, self._now())
                st["seen_init"] = True
            self._save(st)

    def mode_of(self, mac: str) -> str:
        m = _norm(mac)
        with self._lock:
            rec = (self._load().get("devices") or {}).get(m or "") or {}
        return str(rec.get("mode") or ONLINE)

    # ─── keeping the router in line with the state ───────────────

    def _reconcile_quietly(self) -> None:
        try:
            self.reconcile()
        except Exception:
            self.log.exception("device_modes: reconciling at start failed")

    def reconcile(self) -> None:
        """Compare the router with the state and fix the router (never the state)."""
        with self._lock:
            st = self._load()
            want = {m: rec for m, rec in (st.get("devices") or {}).items()
                    if rec.get("mode") in DEVICE_MODES and _norm(m)}
            self._checked_at = self._now()
            snap = self.router.device_mode_snapshot()
            if snap is None:
                self._router_ok = False
                return
            self._router_ok = True
            if not want:
                fixed = not snap.empty and self.router.device_mode_clear()
                self._rules_ok, self._problem = (snap.empty or fixed), \
                    ("" if snap.empty or fixed else "leftover rules could not be removed")
                if fixed:
                    self.log.warning("device_modes: removed leftover rules (no device has a mode)")
                    self._expected_change()
                return
            changed, problems = self._fix(snap, want, st)
            self._rules_ok = not problems
            self._problem = "; ".join(problems)
        if changed:
            self.log.warning("device_modes: router corrected: %s", ", ".join(changed))
            self._expected_change()
        if problems:
            self.log.error("device_modes: could not correct: %s", self._problem)

    def _fix(self, snap: ModeSnapshot, want: dict[str, dict],
             st: dict) -> tuple[list[str], list[str]]:
        changed: list[str] = []
        problems: list[str] = []
        rules = snap.rules
        if not snap.order_ok:
            changed.append("rule block rebuilt")
            if not self.router.device_mode_clear(rules_only=True):
                problems.append("the rule block is out of order and could not be rebuilt")
            rules = {}
        if snap.home != set(self._home):
            self._home_synced = False
            changed.append("home addresses")
        if not self._ensure_home():
            problems.append("home addresses not accepted")
        for m, rec in want.items():
            mid, mode = mac_id(m) or "", rec["mode"]
            allow = set(rec.get("allow") or []) if mode == "filtered" else set()
            if snap.allow.get(mid, set()) != allow:
                changed.append(f"allow-list of {m}")
                if not self.router.device_mode_allow(m, sorted(allow)):
                    problems.append(f"allow-list of {m}")
            if rules.get(mid) != {mode: MODE_RULES[mode]}:
                changed.append(f"rules of {m}")
                if self.router.device_mode_apply(m, mode) == "failed":
                    problems.append(f"rules of {m}")
        wanted_ids = {mac_id(m) for m in want}
        for mid in sorted((set(rules) | set(snap.allow)) - wanted_ids):
            mac = mac_from_id(mid)
            changed.append(f"orphan {mac}")
            if mac is None or self.router.device_mode_apply(mac, ONLINE) == "failed":
                problems.append(f"orphan rules of {mid}")
        timed = {mac_id(m) for m, rec in want.items()
                 if float(rec.get("free_until") or 0) > self._now()}
        for mid in sorted(set(snap.free) - timed):
            mac = mac_from_id(mid)
            changed.append(f"timed online of {mac}")
            if mac is None or not self.router.device_mode_unfree(mac):
                problems.append(f"timed online of {mid}")
        return changed, problems

    def _ensure_home(self) -> bool:
        if not self._home_synced:
            self._home_synced = self.router.device_mode_home(list(self._home))
        return self._home_synced

    # ─── every 5 minutes ─────────────────────────────────────────

    def poll(self) -> None:
        now = self._now()
        for step in (self._expire, self._watch_new, self._check_blocks):
            try:
                step(now)
            except Exception:
                self.log.exception("device_modes: %s failed", step.__name__)

    def _expire(self, now: float) -> None:
        ended: list[tuple[str, str]] = []
        with self._lock:
            st = self._load()
            for m, rec in (st.get("devices") or {}).items():
                until = float(rec.get("free_until") or 0)
                if not until or until > now:
                    continue
                if not self.router.device_mode_unfree(m):
                    continue                 # the router expires it anyway; try again
                ip = str(rec.get("free_ip") or "")
                if ip:
                    self.router.device_mode_drop_connections(ip)
                for key in ("free_until", "free_ip"):
                    rec.pop(key, None)
                ended.append((m, str(rec.get("mode") or ONLINE)))
            if ended:
                self._save(st)
        for m, mode in ended:
            self._notify(notify.INFO, f"{TIMED_ICON} {self._name(m)} — online time is over, "
                         f"{LABELS.get(mode, mode)} again.", [[self._device_button(m)]])

    def _watch_new(self, now: float) -> None:
        if not self._networks:
            return
        current = self._addresses(fresh=True)
        if not current:
            return
        new: list[str] = []
        with self._lock:
            st = self._load()
            seen = st.setdefault("seen", {})
            first = not st.get("seen_init")
            for mac in current:
                if mac not in seen and not first:
                    new.append(mac)
                seen[mac] = now
            for mac in [k for k, t in seen.items() if now - float(t or 0) > SEEN_KEEP_S]:
                seen.pop(mac)
            st["seen_init"] = True
            self._save(st)
            on = self._quarantine_on(st)
            devices = st.get("devices") or {}
        if not on:
            return
        for mac in new:
            if mac in devices or self._tag(mac):
                continue                     # never a device that has a name or a mode
            ok, _ = self.set_mode(mac, "quarantine", by="new-device quarantine")
            if ok:
                self._tell_quarantined(mac)

    def _tell_quarantined(self, mac: str) -> None:
        ip, host = self._addr.get(mac, ("", ""))
        mid = mac_id(mac)
        text = "\n".join([
            f"{ui.NEW} New device — kept offline (quarantine)",
            ui.item(host or mac, ip, mac if host else ""),
            "It joined a network where new devices need your OK. It can reach the "
            "router but not the internet until you allow it.",
        ])
        self._notify(notify.ATTENTION, text, [
            [ui.button("🏷 Name it & allow (home only)", f"{self.ctx.name}:n:{mid}")],
            [ui.button("🚫 Keep in quarantine", f"{self.ctx.name}:k:{mid}")],
        ])

    def _check_blocks(self, now: float) -> None:
        with self._lock:
            active = self._active(self._load())
        if not active:
            return
        blocks = self.router.device_mode_blocks()
        if blocks is None:
            return
        alerts: dict[str, list[ModeBlock]] = {}
        with self._lock:
            st = self._load()
            cursor = float(st.get("log_cursor") or now - FIRST_LOOK_BACK_S)
            fresh = [b for b in blocks if b.when.timestamp() > cursor]
            if not fresh:
                return
            st["log_cursor"] = max(b.when.timestamp() for b in fresh)
            devices = st.get("devices") or {}
            tried = st.setdefault("tried", {})
            alerted = st.setdefault("alerted", {})
            muted = set(st.get("muted") or [])
            for b in fresh:
                mac = mac_from_id(b.macid)
                if mac is None or (devices.get(mac) or {}).get("mode") not in DEVICE_MODES:
                    continue
                self._note_tried(tried.setdefault(mac, {}), b)
                key = f"{mac}|{b.dst}"
                if key in muted or now - float(alerted.get(key) or 0) < self._cooldown_s:
                    continue
                alerted[key] = now
                if all(x.dst != b.dst for x in alerts.get(mac, [])):
                    alerts.setdefault(mac, []).append(b)
            for key in [k for k, t in alerted.items() if now - float(t or 0) > self._cooldown_s]:
                alerted.pop(key)
            tokens = {mac: self._alert_token(st, mac, [b.dst for b in bs[:ALERT_DSTS]], now)
                      for mac, bs in alerts.items()}
            self._save(st)
        for mac, bs in alerts.items():
            self._tell_blocked(mac, bs, tokens[mac], str(devices[mac].get("mode")))

    @staticmethod
    def _note_tried(seen: dict, b: ModeBlock) -> None:
        entry = seen.setdefault(b.dst, {"n": 0})
        entry.update(n=int(entry.get("n", 0)) + 1, last=b.when.timestamp(),
                     port=b.dst_port, proto=b.protocol)
        if len(seen) > TRIED_KEPT:
            for dst in sorted(seen, key=lambda d: float(seen[d].get("last") or 0))[:-TRIED_KEPT]:
                seen.pop(dst)

    def _alert_token(self, st: dict, mac: str, dsts: list[str], now: float) -> str:
        pending = st.setdefault("alerts", {})
        for tok in [t for t, a in pending.items() if now - float(a.get("at") or 0) > ALERTS_KEPT_S]:
            pending.pop(tok)
        tok = secrets.token_hex(4)
        pending[tok] = {"mac": mac, "dsts": dsts, "at": now}
        return tok

    def _tell_blocked(self, mac: str, blocks: list[ModeBlock], tok: str, mode: str) -> None:
        name = self._name(mac)
        shown = blocks[:ALERT_DSTS]
        where = (_dst(shown[0]) if len(blocks) == 1
                 else ui.plural(len(blocks), "place"))
        lines = [f"{ICONS.get(mode, '🚫')} {name} tried to reach {where} — "
                 f"blocked ({LABELS.get(mode, mode)})"]
        if len(blocks) > 1:
            lines += [f"• {_dst(b)}" for b in shown]
            rest = ui.more(len(shown), len(blocks))
            if rest:
                lines.append(rest)
        lines.append("Allow adds it to the device's allow-list and switches it to Filtered.")
        vt = ui.plugin_named(self.ctx, "virustotal")
        rows = []
        for i, b in enumerate(shown):
            row = [ui.button(f"✅ Allow {b.dst}", f"{self.ctx.name}:al:{tok}:{i}")]
            try:
                check = vt.button(b.dst, label="🧪 Check") if vt is not None else None
            except Exception:
                check = None
            if check:
                row.append(check)
            rows.append(row)
        rows.append([ui.button("🔕 Ignore", f"{self.ctx.name}:ig:{tok}"),
                     self._device_button(mac)])
        self._notify(notify.INFO, "\n".join(lines), rows)

    # ─── commands and buttons ────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/internet":
            self._typing.pop(chat_id, None)
            self._render(chat_id, None, *self.list_screen())

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # device_modes:<verb>[:<a>[:<b>]]
        #   l list | g:<group> list with that group open | L list as a new message | q quarantine-new switch | d:<id> device
        #   m:<id>:<h|f|q|o|1|D> mode / timed online | a:<id> allow-list
        #   +:<id>:<entry> add | x:<id>:<entry> remove | t:<id> type an entry
        #   al:<token>:<i> allow from an alert | ig:<token> ignore an alert
        #   n:<id> name it & allow (home only) | k:<id> keep in quarantine
        parts = data.split(":", 3) + ["", "", ""]
        verb, a, b = parts[1], parts[2], self._refs.get(parts[3], parts[3])
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if verb in ("d", "m", "a", "+", "x", "t", "n", "k"):
            mac = mac_from_id(a)
            if mac is None:
                ack("?")
                return
            self._device_tap(verb, mac, b, chat_id, message_id, ack)
        elif verb == "q":
            with self._lock:
                on = not self._quarantine_on(self._load())
            self.set_quarantine_new(on)
            ack("Quarantine for new devices " + ("on" if on else "off"))
            self._render(chat_id, message_id, *self.list_screen())
        elif verb == "g":
            ack()
            self._render(chat_id, message_id, *self.list_screen(a))
        elif verb == "L":
            ack()
            self._render(chat_id, None, *self.list_screen())
        elif verb in ("al", "ig"):
            self._alert_tap(verb, a, b, chat_id, message_id, ack)
        else:
            ack()
            self._render(chat_id, message_id, *self.list_screen())

    def _device_tap(self, verb: str, mac: str, b: str, chat_id: Any, message_id: int,
                    ack: Callable[[str], None]) -> None:
        mid = mac_id(mac)
        if verb == "d":
            ack()
            self._render(chat_id, message_id, *self.device_screen(mac))
        elif verb == "m":
            self._mode_tap(mac, b, chat_id, message_id, ack)
        elif verb == "a":
            ack()
            self._render(chat_id, message_id, *self.allow_screen(mac))
        elif verb in ("+", "x"):
            if b.startswith("#"):
                ack("Expired — open it again")
                return
            change = self.allow_add if verb == "+" else self.allow_remove
            ok, note = change(mac, b)
            ack("Done" if ok else "Not changed")
            self._render(chat_id, message_id, *self.allow_screen(mac, note))
        elif verb == "t":
            ack("Send it as a message")
            self._typing[chat_id] = (mac, self._now() + TEXT_WAIT_S, "allow")
            self._render(chat_id, message_id, (
                f"✏️ What may {self._name(mac)} reach?\n"
                "Send a host name (e.g. example.com) or an IPv4 address / network "
                "(e.g. 203.0.113.7 or 203.0.113.0/24) as your next message."),
                [ui.nav_row(f"{self.ctx.name}:a:{mid}", home=False)])
        elif verb == "n":
            ok, note = self.set_mode(mac, "home")
            ack("Done" if ok else "Not changed")
            if ok:
                self._typing[chat_id] = (mac, self._now() + TEXT_WAIT_S, "name")
                note += "\nSend its name as your next message, e.g. Kitchen AC."
            self._render(chat_id, message_id, note, [[self._device_button(mac)]])
        else:                                   # "k": keep in quarantine
            ack()
            self._render(chat_id, message_id, f"🚫 {self._name(mac)} stays in quarantine.",
                         [[self._device_button(mac)]])

    def _mode_tap(self, mac: str, key: str, chat_id: Any, message_id: int,
                  ack: Callable[[str], None]) -> None:
        if key in TIMED_KEYS:
            ok, note = self.online_for(mac, TIMED_KEYS[key])
        elif key in MODE_KEYS:
            ok, note = self.set_mode(mac, MODE_KEYS[key])
        else:
            ack("?")
            return
        ack("Done" if ok else "Not changed")
        if ok and key == "f" and not self._allow_of(mac):
            note += " Its allow-list is empty, so for now it works like Home only."
            self._render(chat_id, message_id, *self.allow_screen(mac, note))
            return
        self._render(chat_id, message_id, *self.device_screen(mac, note))

    def _alert_tap(self, verb: str, tok: str, idx: str, chat_id: Any, message_id: int,
                   ack: Callable[[str], None]) -> None:
        with self._lock:
            st = self._load()
            alert = (st.get("alerts") or {}).get(tok)
            if alert is None or not _norm(str(alert.get("mac") or "")):
                ack("Expired")
                return
            mac, dsts = str(alert["mac"]), [str(d) for d in alert.get("dsts") or []]
            if verb == "ig":
                st["muted"] = sorted(set(st.get("muted") or []) | {f"{mac}|{d}" for d in dsts})
                self._save(st)
        if verb == "ig":
            ack("Ignored")
            ui.mark_tapped(self.ctx, self.notifier, chat_id, message_id,
                           f"{self.ctx.name}:ig:{tok}", "🔕 Ignored", f"{self.ctx.name}:L")
            return
        if not idx.isdigit() or int(idx) >= len(dsts):
            ack("?")
            return
        dst = dsts[int(idx)]
        ok, note = self.allow_add(mac, dst)
        if ok and self.mode_of(mac) != "filtered":
            ok, note = self.set_mode(mac, "filtered")
            note = f"{note}\n{dst} is on its allow-list."
        ack("Allowed" if ok else "Not changed")
        if ok:
            ui.mark_tapped(self.ctx, self.notifier, chat_id, message_id,
                           f"{self.ctx.name}:al:{tok}:{idx}", f"✔ Allowed {dst}",
                           f"{self.ctx.name}:a:{mac_id(mac)}")
        self._render(chat_id, None, *self.device_screen(mac, note))

    def _on_text(self, payload: dict) -> None:
        chat_id = payload.get("chat_id")
        text = str(payload.get("text") or "").strip()
        if not chat_id or not text or text.startswith("/"):
            return
        waiting = self._typing.pop(chat_id, None)
        if waiting is None:
            return
        mac, deadline, what = waiting
        if self._now() > deadline:
            return
        if what == "name":
            self._set_tag(chat_id, mac, text[:60])
            return
        ok, note = self.allow_add(mac, text)
        self._render(chat_id, None, *self.allow_screen(mac, note))

    def _set_tag(self, chat_id: Any, mac: str, name: str) -> None:
        namer = next((p for p in ui._plugins(self.ctx) if hasattr(p, "set_tag")), None)
        try:
            if namer is None:
                raise ValueError("lan_scanner is not loaded")
            namer.set_tag(mac, name)
            note = f"🏷 Named {mac} “{name}”."
        except Exception:
            self.log.exception("device_modes: could not name %s", mac)
            note = f"{ui.FAILED} {mac} was NOT named. Name it from /lan."
        self._render(chat_id, None, note, [[self._device_button(mac)]])

    # ─── screens ─────────────────────────────────────────────────

    def _listed(self, st: dict, addresses: dict[str, tuple[str, str]]) -> list[str]:
        """The devices `/internet` lists: those with a mode first, then by name."""
        devices = st.get("devices") or {}
        return sorted(set(addresses) | {m for m in devices if _norm(m)},
                      key=lambda m: (devices.get(m, {}).get("mode", ONLINE) == ONLINE,
                                     self._name(m).lower()))

    def api_devices(self) -> list[dict[str, Any]]:
        """The `/internet` list as data (the dashboard's Internet card): same
        devices, same order, same names."""
        with self._lock:
            st = self._load()
        devices = st.get("devices") or {}
        addresses = self._addresses()
        now = self._now()
        out = []
        for m in self._listed(st, addresses):
            rec = devices.get(m) or {}
            until = float(rec.get("free_until") or 0)
            out.append({"mac": m, "name": self._name(m), "ip": addresses.get(m, ("", ""))[0],
                        "mode": str(rec.get("mode") or ONLINE),
                        "online_until": until if until > now else None,
                        "allow": len(rec.get("allow") or []), "group": self._group(m)})
        return out

    def api_meta(self) -> dict[str, Any]:
        """What the dashboard shows around the list."""
        with self._lock:
            on = self._quarantine_on(self._load())
        return {"networks": [str(n) for n in self._networks], "quarantine_new": on,
                "labels": dict(LABELS), "meaning": dict(MEANING),
                "groups": [[key, label] for key, label, _ in GROUPS], "group_from": GROUP_FROM,
                "timed": {"1h": TIMED_KEYS["1"], "1d": TIMED_KEYS["D"]}}

    def _group(self, mac: str) -> str:
        return group_of(self._tag(mac) or "", self._addr.get(mac, ("", ""))[1])

    def _list_rows(self, macs: list[str], devices: dict, opened: str) -> list:
        """One button per device; with many devices, one per group that opens in
        place, with the address beside each name to tell similar ones apart."""
        def row(m: str, text: str) -> list:
            return [ui.button(f"{self._icon(devices.get(m))} {text}"[:60],
                              f"{self.ctx.name}:d:{mac_id(m)}")]

        if len(macs) < GROUP_FROM:
            return [row(m, self._name(m)) for m in macs]
        rows: list = []
        for key, label, _ in GROUPS:
            inside = [m for m in macs if self._group(m) == key]
            if not inside:
                continue
            limited = sum(1 for m in inside
                          if (devices.get(m) or {}).get("mode", ONLINE) != ONLINE)
            head = f"{label} ({len(inside)})" + (f" · {limited} limited" if limited else "")
            if key != opened:
                rows.append([ui.button(f"▸ {head}", f"{self.ctx.name}:g:{key}")])
                continue
            rows.append([ui.button(f"▾ {head}", f"{self.ctx.name}:l")])
            rows += [row(m, " · ".join(x for x in (
                self._name(m)[:38], self._addr.get(m, ("", ""))[0]) if x)) for m in inside]
        return rows

    def list_screen(self, opened: str = "") -> tuple[str, list]:
        with self._lock:
            st = self._load()
        devices = st.get("devices") or {}
        addresses = self._addresses()
        macs = self._listed(st, addresses)
        out = [ui.title("🚦", "Internet per device", ui.plural(len(macs), "device"))]
        out.append("🏠 Home only · 🎯 Filtered · 🚫 Quarantine · 🌐 Online · ⏱ online for now")
        if not self._networks:
            out.append(f"{ui.INFO} No networks set (device_modes.networks): only devices "
                       "that already have a mode are listed.")
        elif not addresses:
            out.append(f"{ui.ATTENTION} The router's device list could not be read.")
        on = self._quarantine_on(st)
        out.append("New devices: " + ("kept offline until you allow them."
                                      if on else "get full internet."))
        if len(macs) >= GROUP_FROM:
            out.append("Tap a group to open it.")
        rows = self._list_rows(macs[:LIST_BUTTONS], devices, opened)
        rest = ui.more(min(len(macs), LIST_BUTTONS), len(macs))
        if rest:
            out.append(rest)
        rows.append([ui.button(f"🆕 Quarantine new devices: {'ON' if on else 'OFF'}",
                               f"{self.ctx.name}:q")])
        rows.append([ui.refresh_button(f"{self.ctx.name}:g:{opened}" if opened
                                       else f"{self.ctx.name}:l")])
        rows.append(self._nav(None))
        return "\n".join(out), rows

    def device_screen(self, mac: str, note: str = "") -> tuple[str, list]:
        with self._lock:
            rec = (self._load().get("devices") or {}).get(mac) or {}
        mode = str(rec.get("mode") or ONLINE)
        ip, host = self._addresses().get(mac, ("", ""))
        out = [note, ""] if note else []
        out.append(ui.title(ICONS.get(mode, "❔"), self._name(mac), LABELS.get(mode, mode)))
        out.append(ui.item(mac, ip or "not connected now", host))
        out.append(MEANING.get(mode, ""))
        until = float(rec.get("free_until") or 0)
        if until > self._now():
            out.append(f"{TIMED_ICON} Online until {ui.fmt_when(datetime.fromtimestamp(until))}, "
                       f"then {LABELS.get(mode, mode)} again.")
        if rec.get("allow"):
            out.append(f"Allow-list: {ui.first_few(rec['allow'])}"
                       + ("" if mode == "filtered" else " (used in Filtered)"))
        if rec.get("changed"):
            out.append(f"Changed {ui.when_text(rec['changed'])} by {rec.get('by') or 'you'}.")
        mid = mac_id(mac)

        def opt(label: str, key: str, current: bool) -> dict[str, str]:
            return ui.button(("▸ " if current else "") + label, f"{self.ctx.name}:m:{mid}:{key}")

        rows = [
            [opt("🏠 Home only", "h", mode == "home"),
             opt("🎯 Filtered", "f", mode == "filtered")],
            [opt("🌐 Online 1h", "1", False), opt("🌐 Online 1 day", "D", False)],
            [opt("🌐 Online always", "o", mode == ONLINE),
             opt("🚫 Quarantine", "q", mode == "quarantine")],
            [ui.button("✏️ Allow-list", f"{self.ctx.name}:a:{mid}")],
            self._nav(f"{self.ctx.name}:g:{self._group(mac)}"),
        ]
        return "\n".join(out), rows

    def allow_screen(self, mac: str, note: str = "") -> tuple[str, list]:
        allow = self._allow_of(mac)
        mode = self.mode_of(mac)
        mid = mac_id(mac)
        out = [note, ""] if note else []
        out.append(ui.title("✏️", "Allow-list", self._name(mac)))
        out.append(f"Used in 🎯 Filtered mode{' (on now)' if mode == 'filtered' else ''}. "
                   f"{len(allow)}/{MAX_ALLOW_ENTRIES} entries.")
        out += [f"• {e}" for e in allow] or ["Empty."]
        rows: list = [[ui.button(f"❌ {e}"[:60], self._data("x", mid, e))] for e in allow]
        suggestions = [s for s in self.suggestions(mac) if s[0] not in allow][:SUGGESTIONS]
        if suggestions:
            out.append("\nIt used these in the last 24 h — tap ➕ to allow:")
            out += [f"• {value} ({why})" for value, why in suggestions]
            rows += [[ui.button(f"➕ {value}"[:60], self._data("+", mid, value))]
                     for value, _ in suggestions]
        rows.append([ui.button("⌨️ Type one", f"{self.ctx.name}:t:{mid}")])
        rows.append(self._nav(f"{self.ctx.name}:d:{mid}"))
        return "\n".join(out), rows

    def suggestions(self, mac: str) -> list[tuple[str, str]]:
        """``(entry, where it was seen)`` for the last 24 h: names Pi-hole saw it
        look up (privacy), resolvers it asked around Pi-hole (dns_privacy),
        addresses the mode rules refused — names first."""
        ip = self._addresses().get(mac, ("", ""))[0]
        out: dict[str, str] = {}
        privacy = ui.plugin_named(self.ctx, "privacy")
        try:
            for domain in (privacy.recent_domains(mac, ip) if privacy is not None else []):
                out.setdefault(domain, "looked up")
        except Exception:
            self.log.exception("device_modes: privacy suggestions failed")
        dns = ui.plugin_named(self.ctx, "dns_privacy")
        try:
            for dst, port in (dns.recent_destinations(mac, ip) if dns is not None else []):
                out.setdefault(dst, f"DNS port {port}")
        except Exception:
            self.log.exception("device_modes: dns_privacy suggestions failed")
        with self._lock:
            tried = (self._load().get("tried") or {}).get(mac) or {}
        cutoff = self._now() - 86400
        for dst, info in sorted(tried.items(), key=lambda kv: -float(kv[1].get("last") or 0)):
            if float(info.get("last") or 0) >= cutoff:
                port = f" port {info['port']}" if info.get("port") else ""
                out.setdefault(dst, f"blocked{port}")
        return [(value, why) for value, why in out.items() if internet_entry(value) == value]

    # ─── /health ─────────────────────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            with self._lock:
                active = self._active(self._load())
            if not active:
                return [HealthCheck(CHECK_RULES, True,
                                    "no device has a mode — no rules on the router")]
            when = ui.when_text(self._checked_at, default="not yet")
            if self._router_ok is None:
                checks = [HealthCheck(CHECK_ROUTER, True, "not checked yet since start")]
            else:
                checks = [HealthCheck(CHECK_ROUTER, bool(self._router_ok),
                                      f"last look {when}" if self._router_ok
                                      else f"the rules could not be read ({when})")]
            if active and self._router_ok:
                detail = (f"{ui.plural(active, 'device')} in a mode, rules and anchor in place"
                          if self._rules_ok else self._problem[:160])
                checks.append(HealthCheck(CHECK_RULES, self._rules_ok, detail))
            return checks
        except Exception:
            self.log.exception("device_modes: health check failed")
            return [HealthCheck(CHECK_RULES, False, "the check itself failed — see the log")]

    def card(self) -> Card | None:
        """Device names and modes as last read (never a MAC or an address, and
        no question to the router)."""
        with self._lock:
            st = self._load()
        devices = st.get("devices") or {}
        if not self._networks and not devices:
            return None
        now, title = self._now(), "Smart home"
        macs = self._listed(st, self._addr)
        lines = [(self._public_name(m), self._mode_text(devices.get(m) or {}, now))
                 for m in macs[:CARD_LINES]]
        if len(macs) > CARD_LINES:
            lines.append(("More", ui.plural(len(macs) - CARD_LINES, "device")))
        read = [self._checked_at] if not self._networks else [self._checked_at, self._addr_at]
        if not self._router_ok or (self._networks and not self._addr) \
                or now - min(read) > CARD_MAX_AGE_S:
            return Card("smarthome", title, "unknown", "The router has not been read lately",
                        tuple(lines), min(read) if min(read) > 0 else None)
        limited = self._active(st)
        summary = f"{ui.plural(len(macs), 'device')} · {limited} with limited internet"
        if not self._rules_ok:
            return Card("smarthome", title, "attention",
                        f"The router's rules do not match · {summary}", tuple(lines), min(read))
        return Card("smarthome", title, "ok", summary, tuple(lines), min(read))

    def _public_name(self, mac: str) -> str:
        return _ADDRESS_LIKE.sub("", self._name(mac)).strip(" -_.:()") or "Unnamed device"

    @staticmethod
    def _mode_text(rec: dict, now: float) -> str:
        label = LABELS.get(str(rec.get("mode") or ONLINE), "not known")
        return f"Online for now, then {label}" if float(rec.get("free_until") or 0) > now else label

    # ─── helpers ─────────────────────────────────────────────────

    def _addresses(self, fresh: bool = False) -> dict[str, tuple[str, str]]:
        """``{MAC: (IP, host name)}`` of devices on the configured networks
        (DHCP leases, then ARP); re-read at most every minute."""
        now = self._now()
        if not fresh and now - self._addr_at < ADDRESSES_MAX_AGE_S:
            return self._addr
        found: dict[str, tuple[str, str]] = {}
        try:
            for lease in self.router.dhcp_leases() or []:
                m = _norm(lease.mac)
                if m and self._on_network(lease.ip):
                    found[m] = (lease.ip, lease.hostname or "")
        except Exception:
            self.log.exception("device_modes: reading the DHCP leases failed")
        try:
            for entry in self.router.arp_table() or []:
                m = _norm(entry.mac)
                if m and m not in found and self._on_network(entry.ip):
                    found[m] = (entry.ip, "")
        except Exception:
            self.log.debug("device_modes: ARP table not readable", exc_info=True)
        self._addr, self._addr_at = found, now
        return found

    def _ip_of(self, mac: str, fresh: bool = False) -> str:
        ip = self._addresses(fresh).get(mac, ("", ""))[0]
        if ip or not fresh:
            return ip
        try:                            # a device with a mode may sit on another network
            leases = {_norm(x.mac): x.ip for x in self.router.dhcp_leases() or []}
        except Exception:
            leases = {}
        return str(leases.get(mac) or "")

    def _on_network(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._networks)

    def _cut(self, mac: str) -> bool:
        ip = self._ip_of(mac, fresh=True)
        return bool(ip) and self.router.device_mode_drop_connections(ip)

    def _tag(self, mac: str) -> str:
        namer = next((p for p in ui._plugins(self.ctx) if hasattr(p, "tag_for")), None)
        try:
            return (namer.tag_for(mac) or "") if namer is not None else ""
        except Exception:
            return ""

    def _name(self, mac: str) -> str:
        return ui.device_label(mac, name=self._tag(mac),
                               hostname=self._addr.get(mac, ("", ""))[1])

    def _icon(self, rec: dict | None) -> str:
        rec = rec or {}
        if float(rec.get("free_until") or 0) > self._now():
            return TIMED_ICON
        return ICONS.get(str(rec.get("mode") or ONLINE), "❔")

    def _allow_of(self, mac: str) -> list[str]:
        with self._lock:
            rec = (self._load().get("devices") or {}).get(mac) or {}
        return [str(e) for e in rec.get("allow") or []]

    def _quarantine_on(self, st: dict) -> bool:
        value = st.get("quarantine_new")
        return self._quarantine_default if value is None else bool(value)

    @staticmethod
    def _active(st: dict) -> int:
        return sum(1 for rec in (st.get("devices") or {}).values()
                   if rec.get("mode") in DEVICE_MODES)

    def _data(self, verb: str, mid: str | None, value: str) -> str:
        data = f"{self.ctx.name}:{verb}:{mid}:{value}"
        if len(data.encode()) <= 64:
            return data
        ref = next((r for r, v in self._refs.items() if v == value), None)
        if ref is None:
            ref = "#" + secrets.token_hex(4)
            self._refs[ref] = value
            for old in list(self._refs)[:-500]:
                self._refs.pop(old)
        return f"{self.ctx.name}:{verb}:{mid}:{ref}"

    def _device_button(self, mac: str) -> dict[str, str]:
        return ui.button("🚦 Open device", f"{self.ctx.name}:d:{mac_id(mac)}")

    def _nav(self, back: str | None) -> list:
        return ui.nav_row(back, home=ui.plugin_named(self.ctx, "menu") is not None)

    def _render(self, chat_id: Any, message_id: int | None, text: str, rows: list) -> None:
        rows = [r for r in rows if r]
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=rows)
        else:
            self.notifier.send_to(chat_id, text, buttons=rows or None)

    def _notify(self, kind: str, text: str, rows: list | None = None) -> None:
        try:
            self.notifier.notify(kind, text, buttons=rows)
        except Exception:
            self.log.exception("device_modes: could not notify")

    def _expected_change(self) -> None:
        """Our own firewall change, not tampering (threat_detector's drift check)."""
        if self.ctx.events:
            self.ctx.events.publish("router.config.expected_change",
                                    {"source": "device_modes"})

    def _load(self) -> dict:
        data = read_json(self._file, {})
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        try:
            write_json(self._file, data, mode=0o600)
        except OSError:
            self.log.exception("device_modes: could not save the state")


def _norm(mac: str) -> str | None:
    mid = mac_id(mac)
    return mac_from_id(mid) if mid else None


def _dst(b: ModeBlock) -> str:
    return f"{b.dst}:{b.dst_port}" if b.dst_port else b.dst
