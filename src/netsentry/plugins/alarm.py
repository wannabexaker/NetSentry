"""
alarm — when something serious happens, be loud and have the defenses ready.

Two states: off and armed. While armed:

  * every alert (urgent, needs-you and FYI) arrives with sound, whatever the
    notification mode in /settings says (reports and recoveries are unchanged);
  * every security event is sent at once as its own `🚨 Alarm` message — also
    the findings the threat report would otherwise only collect — with the
    defense buttons under it.

It arms by itself on a serious event — any `security.event` marked high
(core/events.py): a router login by an account that is not one of NetSentry's
own, Back to Home VPN not off and a new tailnet device (remote_watch), router
config changes outside the guest-WiFi rotation's grace window (threat_detector
NS-CFG-001), attack-severity findings, failed router logins — or by the
`🔔 Arm` button in `/alarm`. It disarms by itself after `auto_disarm_hours`
without a new serious event (a warning comes an hour before, with
`🔔 Keep armed 24h more` and `🔕 Disarm now`).

The defenses never run by themselves; each one asks first:

  ✂️ Cut a device                 block a WiFi device at the router (Undo later)
  🛡 Close access from outside    Tailscale shields-up on NetSentry's machine
                                  (root helper word `ts-shields-up`; undo
                                  `ts-shields-down`) and Back to Home revoked
                                  and disabled, if it is not off already
  🔐 Lock the router              switch off winbox, www-ssl, api-ssl, www, api,
                                  ftp and telnet; ssh stays (NetSentry needs it).
                                  The state before is recorded first, and
                                  Unlock restores exactly that.

Config keys (all optional):
    auto_disarm_hours   (default 24)
    warn_before_min     the warning before auto-disarm (default 60; 0 = none)
    service_users       router accounts that are NetSentry's own, besides the
                        one it logs in with (e.g. a guest-WiFi rotation account)
    login_check_cron    how often to read the router's login log (default "*/2 * * * *")
    relay_repeat_min    the same event is relayed again only after this (default 10)
    helper_dir / request_file / helper_wait_s   the root helper, as maintenance
"""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from typing import Any, Callable

from ..core import maint, notify, ui
from ..core.events import SECURITY_EVENT, security_event
from ..core.jsonstore import read_json, write_json
from ..core.plugin import HealthCheck, Plugin, ScheduledTask
from ..core.router import BTH_OFF, LOCKABLE_SERVICES, mac_from_id, mac_id, parse_logins

ICON = "🚓"
_KEEP = 50
_SEEN_KEEP = 500
_CUT_SHOWN = 12
CHECK = "Alarm login watch"

Ack = Callable[..., None]


def _start_thread(func: Callable[..., None], *args: object) -> None:
    threading.Thread(target=func, args=args, daemon=True, name="alarm").start()


class AlarmPlugin(Plugin):
    COMMANDS = [
        {"command": "alarm", "description": "🚓 Alarm mode, armed or off"},
    ]

    def on_load(self) -> None:
        state = Path(self.ctx.state_dir)
        self._file = state / "state.json"
        self._lock = threading.RLock()
        self._disarm_s = max(1.0, float(self.cfg.get("auto_disarm_hours", 24))) * 3600
        self._warn_s = max(0.0, float(self.cfg.get("warn_before_min", 60))) * 60
        self._repeat_s = max(0.0, float(self.cfg.get("relay_repeat_min", 10))) * 60
        self._service_users = {str(u).strip().lower()
                               for u in (self.cfg.get("service_users") or []) if str(u).strip()}
        self._out = Path(self.cfg.get("helper_dir") or maint.DEFAULT_OUT_DIR)
        self._request = Path(self.cfg.get("request_file")
                             or state.parent / "power" / "request")
        self._helper_wait_s = float(self.cfg.get("helper_wait_s", 20))
        self._result_wait_s = float(self.cfg.get("result_wait_s", 120))
        self._poll_s = float(self.cfg.get("poll_s", 2))
        self._now: Callable[[], float] = time.time
        self._background: Callable[..., None] = _start_thread
        self._login_ok_at = 0.0
        self._apply_loudness(bool(self._load().get("armed")))
        if self.ctx.events:
            self.ctx.events.subscribe(SECURITY_EVENT, self._on_security_event)

    def scheduled_tasks(self) -> list[ScheduledTask]:
        cron = str(self.cfg.get("login_check_cron") or "*/2 * * * *")
        return [ScheduledTask(cron=cron, func=self.check_logins, name="logins"),
                ScheduledTask(cron="*/5 * * * *", func=self.tick, name="auto_disarm")]

    # ─── state ───────────────────────────────────────────────────

    @property
    def armed(self) -> bool:
        return bool(self._load().get("armed"))

    def _load(self) -> dict:
        data = read_json(self._file, {})
        return data if isinstance(data, dict) else {}

    def _save(self, st: dict) -> None:
        try:
            write_json(self._file, st, mode=0o600)
        except OSError:
            self.log.exception("alarm: could not save its state")

    def _apply_loudness(self, armed: bool) -> None:
        notifiers = [self.notifier, *(getattr(self.ctx, "notifiers_by_id", {}) or {}).values()]
        for n in notifiers:
            policy = getattr(n, "policy", None)
            if policy is not None:
                try:
                    policy.armed = armed
                except Exception:
                    self.log.exception("alarm: could not change how loud alerts are")

    def _note_action(self, st: dict, action: str, detail: str, ok: bool) -> None:
        acts = st.setdefault("actions", [])
        acts.append({"ts": self._now(), "action": action, "detail": detail[:120], "ok": ok})
        del acts[:-_KEEP]

    # ─── arming ──────────────────────────────────────────────────

    def arm(self, reason: str, *, auto: bool) -> bool:
        """Arm (or, when armed, count as a new trigger). True if it was off."""
        now = self._now()
        with self._lock:
            st = self._load()
            was_off = not st.get("armed")
            if was_off:
                st.update(armed=True, since=now, how="auto" if auto else "manual",
                          reason=reason[:120])
                if auto:
                    st["auto_armed_at"] = now
            st["last_trigger"] = now
            st.pop("warned", None)
            self._save(st)
        self._apply_loudness(True)
        if was_off:
            self.log.warning("alarm: armed (%s): %s", "auto" if auto else "manual", reason)
        return was_off

    def disarm(self, reason: str) -> bool:
        with self._lock:
            st = self._load()
            if not st.get("armed"):
                return False
            st.update(armed=False, disarmed_at=self._now(), disarm_reason=reason[:80])
            st.pop("warned", None)
            self._save(st)
        self._apply_loudness(False)
        self.log.warning("alarm: disarmed (%s)", reason)
        return True

    def _on_security_event(self, payload: dict) -> None:
        # Publishers run in scheduler or worker threads: answer in our own.
        self._background(self.trigger, dict(payload or {}))

    def trigger(self, payload: dict) -> None:
        """One security event: arm on a serious one, relay it while armed."""
        title = str(payload.get("title") or "Security event")[:120]
        detail = str(payload.get("detail") or "")[:300]
        key = str(payload.get("key") or title)[:160]
        high = bool(payload.get("high", True))
        source = str(payload.get("source") or "")[:40]
        now = self._now()
        with self._lock:
            st = self._load()
            if not st.get("armed") and not high:
                return
            trig = st.setdefault("triggers", [])
            trig.append({"ts": now, "source": source, "title": title, "high": high})
            del trig[:-_KEEP]
            relayed = {k: v for k, v in (st.get("relayed") or {}).items()
                       if now - float(v) < 86400}
            repeat = now - float(relayed.get(key, 0)) < self._repeat_s
            relayed[key] = now
            st["relayed"] = relayed
            self._save(st)
        newly = self.arm(title, auto=True) if high else False
        if repeat and not newly:
            return
        head = (ui.header(ui.ATTACK, "Alarm armed", title) if newly
                else ui.header(ui.ATTACK, "Alarm", title))
        lines = [head]
        if detail:
            lines.append(detail)
        if newly:
            lines.append(f"Every alert now makes a sound. It disarms by itself after "
                         f"{ui.duration(self._disarm_s)} without a new serious event.")
        lines.append("Nothing below runs unless you tap it and confirm.")
        self._notify(notify.URGENT, "\n".join(lines), self._defense_rows(new=True))

    def tick(self) -> None:
        """Warn before the auto-disarm, then disarm."""
        now = self._now()
        with self._lock:
            st = self._load()
            if not st.get("armed"):
                return
            quiet = now - float(st.get("last_trigger") or st.get("since") or now)
            if quiet >= self._disarm_s:
                pass
            elif self._warn_s and quiet >= self._disarm_s - self._warn_s \
                    and not st.get("warned"):
                st["warned"] = now
                self._save(st)
                self._notify(notify.ATTENTION, "\n".join([
                    ui.header(ui.ATTENTION, "Alarm disarms soon",
                              f"in {ui.duration(self._disarm_s - quiet)}"),
                    f"No new serious event for {ui.duration(quiet)}.",
                ]), [[ui.button("🔔 Keep armed 24h more", self._cb("k")),
                      ui.button("🔕 Disarm now", self._cb("d"))]])
                return
            else:
                return
        if self.disarm("no new trigger"):
            self._notify(notify.INFO, "\n".join([
                ui.header(ui.OK, "Alarm disarmed", f"{ui.duration(self._disarm_s)} quiet"),
                "Alerts follow your notification mode again." + self._still_active_note(),
            ]), [[ui.button("🔔 Keep armed 24h more", self._cb("k")),
                  ui.button(f"{ICON} Alarm", self._cb("h:n"))]])

    def _still_active_note(self) -> str:
        st = self._load()
        left = []
        if st.get("locked"):
            left.append("the router is still locked")
        if st.get("shields"):
            left.append("access from outside is still closed")
        if st.get("cut"):
            left.append(ui.plural(len(st["cut"]), "device") + " still cut")
        return (" Still in place: " + ", ".join(left) + ".") if left else ""

    # ─── router logins ───────────────────────────────────────────

    def check_logins(self) -> None:
        """New successful router logins by an account that isn't NetSentry's."""
        try:
            lines = self.router.log_tail(n=300, topic_filter="account")
        except Exception:
            self.log.exception("alarm: reading the router log failed")
            return
        self._login_ok_at = self._now()
        own = {str(getattr(self.router, "user", "") or "").lower()} | self._service_users
        with self._lock:
            st = self._load()
            seen_state = st.setdefault("logins", {})
            seen = list(seen_state.get("seen") or [])
            first = not seen_state.get("baselined")
            fresh = []
            for login in parse_logins(lines):
                tag = hashlib.sha256(login.line.encode("utf-8")).hexdigest()[:16]
                if tag in seen:
                    continue
                seen.append(tag)
                if login.user.lower() not in own and not first:
                    fresh.append(login)
            seen_state.update(seen=seen[-_SEEN_KEEP:], baselined=True)
            self._save(st)
        for login in fresh:
            where = " ".join(x for x in (f"from {login.address}" if login.address else "",
                                         f"via {login.via}" if login.via else "") if x)
            security_event(self.ctx, f"Router login by {login.user}",
                           detail=f"{login.user} logged in {where}".strip(),
                           key=f"router_login:{login.line[:120]}")

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command == "/alarm":
            self._show(chat_id, None, *self.screen())

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # alarm:h[:n] screen | a arm | d disarm | k keep 24h | x cancel
        # c[:n] cut list | cm:<macid> confirm | CM:<macid> cut | u:<macid> undo
        # s[:n] close? | S close | o reopen? | O reopen
        # l[:n] lock? | L lock | ul unlock
        parts = data.split(":", 2) + ["", ""]
        verb, arg = parts[1], parts[2]
        new = arg == "n"
        mid = None if new else message_id
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if verb == "a":
            ack("Armed")
            self.arm("armed by you", auto=False)
            self._show(chat_id, mid, *self.screen())
        elif verb == "d":
            ack("Disarmed" if self.disarm("by you") else "Already off")
            self._show(chat_id, mid, *self.screen())
        elif verb == "k":
            ack("Armed for 24 h more")
            self.arm("kept armed by you", auto=False)
            self._show(chat_id, mid, *self.screen())
        elif verb == "x":
            ack()
            self._show(chat_id, message_id, ui.NOTHING_CHANGED, [ui.nav_row(self._cb("h"))])
        elif verb == "c":
            ack()
            self._show(chat_id, mid, *self.cut_screen())
        elif verb == "cm" and mac_from_id(arg):
            ack()
            self._show(chat_id, message_id, *self._confirm_cut(arg))
        elif verb == "CM" and mac_from_id(arg):
            ack("Cutting…")
            self._show(chat_id, message_id, *self._cut(arg))
        elif verb == "u" and mac_from_id(arg):
            ack("Undoing…")
            self._show(chat_id, message_id, *self._uncut(arg))
        elif verb == "s":
            ack()
            self._show(chat_id, mid, *self._confirm_close())
        elif verb == "S":
            ack("Closing…")
            self._show(chat_id, message_id, f"{ui.WORKING} Closing access from outside…", [])
            self._background(self._close_access, chat_id, message_id)
        elif verb == "o":
            ack()
            self._show(chat_id, mid, *self._confirm_reopen())
        elif verb == "O":
            ack("Reopening…")
            self._show(chat_id, message_id, f"{ui.WORKING} Reopening access from outside…", [])
            self._background(self._reopen_access, chat_id, message_id)
        elif verb == "l":
            ack()
            self._show(chat_id, mid, *self._confirm_lock())
        elif verb == "L":
            ack("Locking…")
            self._show(chat_id, message_id, *self._lock_router())
        elif verb == "ul":
            ack("Unlocking…")
            self._show(chat_id, message_id, *self._unlock_router())
        else:
            ack()
            self._show(chat_id, mid, *self.screen())

    # ─── screens ─────────────────────────────────────────────────

    def screen(self) -> tuple[str, list]:
        st = self._load()
        now = self._now()
        if st.get("armed"):
            how = "by itself" if st.get("how") == "auto" else "by you"
            quiet = now - float(st.get("last_trigger") or st.get("since") or now)
            out = [ui.title(ui.ATTACK, "Alarm", "armed"),
                   f"Armed {how} {ui.when_text(st.get('since'))}: {st.get('reason', '')}",
                   f"Disarms by itself in {ui.duration(max(0, self._disarm_s - quiet))} "
                   "unless a new serious event comes.",
                   "Every alert makes a sound until then."]
        else:
            out = [ui.title(ICON, "Alarm", "off"),
                   "Alerts follow your notification mode.",
                   "It arms by itself on a serious event: a router login by another "
                   "account, Back to Home on, a new tailnet device, a router change "
                   "nobody planned, an attack."]
            if st.get("disarmed_at"):
                out.append(f"Last disarmed {ui.when_text(st['disarmed_at'])} "
                           f"({st.get('disarm_reason', '')}).")
        trig = list(reversed(st.get("triggers") or []))[:5]
        if trig:
            out.append("\nLatest events:")
            out += [f"• {ui.when_text(t.get('ts'))} — {t.get('title', '')}" for t in trig]
        measures = self._measures(st)
        if measures:
            out.append("\nIn place now:")
            out += [f"• {m}" for m in measures]
        acts = list(reversed(st.get("actions") or []))[:5]
        if acts:
            out.append("\nDone:")
            out += [f"• {ui.when_text(a.get('ts'))} — {a.get('detail', '')}"
                    + ("" if a.get("ok") else " (failed)") for a in acts]
        rows: list = []
        if st.get("armed"):
            rows += self._defense_rows(new=False, include_disarm=True)
        else:
            rows.append([ui.button("🔔 Arm now", self._cb("a"))])
        rows += self._undo_rows(st)
        rows.append([ui.refresh_button(self._cb("h"))])
        rows.append(ui.nav_row())
        return "\n".join(out), rows

    def _measures(self, st: dict) -> list[str]:
        out = []
        if st.get("locked"):
            out.append("🔐 Router locked: " + ", ".join(sorted(
                k for k, v in st["locked"].items() if not v)) + " off (ssh on)")
        if st.get("shields"):
            out.append("🛡 Access from outside closed (Tailscale shields up)")
        for macid, label in (st.get("cut") or {}).items():
            out.append(f"✂️ {label} cut from the WiFi")
        return out

    def _undo_rows(self, st: dict) -> list:
        rows = []
        if st.get("locked"):
            rows.append([ui.button("🔓 Unlock the router", self._cb("ul"))])
        if st.get("shields"):
            rows.append([ui.button("🌐 Reopen access from outside", self._cb("o"))])
        for macid, label in list((st.get("cut") or {}).items())[:6]:
            rows.append([ui.button(f"↩️ Undo cut {label}"[:60], f"{self.ctx.name}:u:{macid}")])
        return rows

    def _defense_rows(self, *, new: bool, include_disarm: bool = True) -> list:
        n = ":n" if new else ""
        rows = [[ui.button("✂️ Cut a device", self._cb("c" + n)),
                 ui.button("🛡 Close access from outside", self._cb("s" + n))],
                [ui.button("🔐 Lock the router", self._cb("l" + n))]]
        if include_disarm:
            rows[1].append(ui.button("🔕 Disarm", self._cb("d" + n)))
        if new:
            rows.append([ui.button(f"{ICON} Alarm", self._cb("h:n"))])
        return rows

    # ─── ✂️ cut a device ─────────────────────────────────────────

    def cut_screen(self) -> tuple[str, list]:
        try:
            clients = self.router.wifi_clients()
        except Exception:
            self.log.exception("alarm: reading WiFi clients failed")
            clients = []
        macs = [c.mac.upper() for c in clients if mac_id(c.mac)][:_CUT_SHOWN]
        names = ui.device_names(self.ctx, self.router, macs)
        out = [ui.title("✂️", "Cut a device", ui.plural(len(macs), "WiFi device")),
               "Tap the one to cut. It is blocked from every WiFi of the router until "
               "you undo it. You are asked once more first."]
        if not macs:
            out.append(f"\n{ui.INFO} The router lists no WiFi device right now (or "
                       "didn't answer). Wired devices can't be cut from here.")
        rows = [[ui.button(f"✂️ {names.get(m, m)}"[:60], f"{self.ctx.name}:cm:{mac_id(m)}")]
                for m in macs]
        rows.append(ui.nav_row(self._cb("h")))
        return "\n".join(out), rows

    def _confirm_cut(self, macid: str) -> tuple[str, list]:
        mac = mac_from_id(macid) or ""
        name = ui.device_names(self.ctx, self.router, [mac]).get(mac, mac)
        return (f"✂️ Cut {name}? It is disconnected now and can't join any WiFi of the "
                "router until you tap Undo.",
                ui.confirm_rows("✂️", "cut it", f"{self.ctx.name}:CM:{macid}", self._cb("x")))

    def _cut(self, macid: str) -> tuple[str, list]:
        mac = mac_from_id(macid) or ""
        name = ui.device_names(self.ctx, self.router, [mac]).get(mac, mac)
        self._expect_router_change("alarm cut")
        try:
            ok = self.router.block_mac(mac, comment="netsentry alarm")
        except Exception:
            self.log.exception("alarm: block_mac failed")
            ok = False
        with self._lock:
            st = self._load()
            if ok:
                st.setdefault("cut", {})[macid] = name[:40]
            self._note_action(st, "cut", f"cut {name}", ok)
            self._save(st)
        if not ok:
            return (f"{ui.FAILED} {name} was NOT cut — the router didn't accept it. "
                    "Nothing changed.", [ui.nav_row(self._cb("h"))])
        return (f"✂️ Cut {name}. It can't join the WiFi until you undo it.",
                [[ui.button("↩️ Undo", f"{self.ctx.name}:u:{macid}")],
                 ui.nav_row(self._cb("h"))])

    def _uncut(self, macid: str) -> tuple[str, list]:
        mac = mac_from_id(macid) or ""
        with self._lock:
            name = (self._load().get("cut") or {}).get(macid) or mac
        self._expect_router_change("alarm undo cut")
        try:
            ok = self.router.unblock_mac(mac)
        except Exception:
            self.log.exception("alarm: unblock_mac failed")
            ok = False
        with self._lock:
            st = self._load()
            if ok:
                (st.get("cut") or {}).pop(macid, None)
            self._note_action(st, "uncut", f"undid the cut of {name}", ok)
            self._save(st)
        if not ok:
            return (f"{ui.FAILED} {name} is still cut — the router didn't accept the undo.",
                    [[ui.button("🔁 Try again", f"{self.ctx.name}:u:{macid}")],
                     ui.nav_row(self._cb("h"))])
        return f"{ui.OK} {name} can join the WiFi again.", [ui.nav_row(self._cb("h"))]

    # ─── 🛡 close access from outside ────────────────────────────

    def _confirm_close(self) -> tuple[str, list]:
        return ("\n".join([
            "🛡 Close access from outside?",
            "• Tailscale shields up on NetSentry's machine: no device in your tailnet "
            "can open a connection to it — your own ssh, the dashboard and Home "
            "Assistant over Tailscale stop working too, until you reopen it.",
            "• Back to Home VPN revoked and disabled on the router, if it is not off.",
            "Telegram keeps working.",
        ]), ui.confirm_rows("🛡", "close it", self._cb("S"), self._cb("x")))

    def _confirm_reopen(self) -> tuple[str, list]:
        return ("🌐 Reopen access from outside? Devices in your tailnet can connect to "
                "NetSentry's machine again. Back to Home stays off.",
                ui.confirm_rows("🌐", "reopen", self._cb("O"), self._cb("x")))

    def _close_access(self, chat_id: Any, message_id: int | None) -> None:
        lines = []
        bth_ok = True
        cloud = None
        try:
            cloud = self.router.cloud_settings()
        except Exception:
            self.log.exception("alarm: reading /ip cloud failed")
        value = (cloud or {}).get("back-to-home-vpn", "")
        if cloud is None:
            bth_ok = False
            lines.append(f"{ui.FAILED} Back to Home: the router didn't answer, so it was "
                         "not checked.")
        elif value and value not in BTH_OFF:
            self._expect_router_change("alarm back to home off")
            try:
                bth_ok = bool(self.router.bth_disable())
            except Exception:
                self.log.exception("alarm: bth_disable failed")
                bth_ok = False
            lines.append(f"{ui.OK} Back to Home VPN revoked and disabled." if bth_ok
                         else f"{ui.FAILED} Back to Home VPN was NOT turned off — the "
                              "router didn't accept it.")
        else:
            lines.append(f"{ui.OK} Back to Home VPN was already off.")
        ok, text = self._helper("ts-shields-up")
        lines.insert(0, f"{ui.OK} Tailscale shields are up: nothing in your tailnet can "
                        "connect to NetSentry's machine." if ok else text)
        with self._lock:
            st = self._load()
            if ok:
                st["shields"] = True
            self._note_action(st, "close", "closed access from outside", ok and bth_ok)
            self._save(st)
        rows = [[ui.button("🌐 Reopen access from outside", self._cb("o"))]] if ok else []
        self._show(chat_id, message_id, "\n".join(lines), rows + [ui.nav_row(self._cb("h"))])

    def _reopen_access(self, chat_id: Any, message_id: int | None) -> None:
        ok, text = self._helper("ts-shields-down")
        with self._lock:
            st = self._load()
            if ok:
                st.pop("shields", None)
            self._note_action(st, "reopen", "reopened access from outside", ok)
            self._save(st)
        msg = (f"{ui.OK} Tailscale shields are down: your devices can connect again. "
               "Back to Home stays off." if ok else text)
        self._show(chat_id, message_id, msg, [ui.nav_row(self._cb("h"))])

    def _helper(self, word: str) -> tuple[bool, str]:
        """Hand ``word`` to the root helper and wait for its answer."""
        if word not in maint.WORDS:
            return False, f"{ui.FAILED} Unknown request. Nothing changed."
        if not self._out.is_dir():
            return False, (f"{ui.FAILED} Tailscale was NOT changed: the root helper isn't "
                           "installed (see INSTALL).")
        running = maint.busy(self._out)
        if running or self._request.exists():
            what = maint.label(running["action"]) if running else "Another request"
            return False, (f"{ui.FAILED} Tailscale was NOT changed: {what} is running "
                           "right now. Try again in a moment.")
        requested = self._now()
        try:
            self._request.parent.mkdir(parents=True, exist_ok=True)
            self._request.write_bytes(f"{word}\n".encode("ascii"))
        except OSError:
            self.log.exception("alarm: could not write the helper request")
            return False, f"{ui.FAILED} NetSentry couldn't hand the request over. Nothing changed."
        self.log.warning("alarm: helper %s requested", word)
        while True:
            data = maint.read(self._out, "result.json")
            if data and data.get("action") == word and data.get("finished") \
                    and _num(data.get("started")) >= requested - 2:
                if data.get("exit") == 0:
                    return True, ""
                self.log.error("alarm: %s failed: exit %s", word, data.get("exit"))
                return False, (f"{ui.FAILED} Tailscale was NOT changed — the tailscale "
                               "command refused it. Details are in the helper log.")
            ignored = maint.read(self._out, "ignored.json")
            if ignored and ignored.get("action") == word \
                    and _num(ignored.get("started")) >= requested - 2:
                return False, (f"{ui.FAILED} Tailscale was NOT changed: a maintenance "
                               "action was running. Try again.")
            waited = self._now() - requested
            if self._request.exists() and waited > self._helper_wait_s \
                    and not maint.busy(self._out):
                self._request.unlink(missing_ok=True)
                return False, (f"{ui.FAILED} Tailscale was NOT changed: the root helper "
                               "didn't pick the request up (see INSTALL).")
            if waited > self._result_wait_s:
                return False, (f"{ui.FAILED} No answer from the helper within "
                               f"{ui.duration(waited)}. Check /alarm for what is set.")
            time.sleep(self._poll_s)

    # ─── 🔐 lock the router ──────────────────────────────────────

    def _confirm_lock(self) -> tuple[str, list]:
        return ("\n".join([
            "🔐 Lock the router?",
            "Switches off " + ", ".join(LOCKABLE_SERVICES) + ".",
            "Winbox and the router's web page stop working for you too, until you tap "
            "Unlock. ssh stays on: NetSentry needs it. What is on now is recorded "
            "first, and Unlock puts back exactly that.",
        ]), ui.confirm_rows("🔐", "lock it", self._cb("L"), self._cb("x")))

    def _lock_router(self) -> tuple[str, list]:
        try:
            now = self.router.ip_services()
        except Exception:
            self.log.exception("alarm: reading /ip service failed")
            now = None
        if not now:
            return (f"{ui.FAILED} The router was NOT locked — its service list couldn't be "
                    "read. Nothing changed.", [ui.nav_row(self._cb("h"))])
        with self._lock:
            st = self._load()
            prior = dict(st.get("locked") or {})
            for name in LOCKABLE_SERVICES:
                if name in now and name not in prior:
                    prior[name] = bool(now[name])
            st["locked"] = prior                  # recorded before anything changes
            self._save(st)
        targets = {name: True for name in prior}
        self._expect_router_change("alarm lock")
        try:
            ok = bool(targets) and self.router.set_ip_services(targets)
        except Exception:
            self.log.exception("alarm: set_ip_services failed")
            ok = False
        with self._lock:
            st = self._load()
            self._note_action(st, "lock", "locked the router", ok)
            self._save(st)
        if not ok:
            return (f"{ui.FAILED} The router may NOT be fully locked — it didn't confirm "
                    "every change. 🔓 Unlock puts back what was there.",
                    [[ui.button("🔁 Try again", self._cb("L")),
                      ui.button("🔓 Unlock", self._cb("ul"))], ui.nav_row(self._cb("h"))])
        return (f"🔐 Router locked: {', '.join(sorted(targets))} off. ssh stays on.",
                [[ui.button("🔓 Unlock the router", self._cb("ul"))],
                 ui.nav_row(self._cb("h"))])

    def _unlock_router(self) -> tuple[str, list]:
        with self._lock:
            prior = dict(self._load().get("locked") or {})
        if not prior:
            return f"{ui.INFO} The router isn't locked by the alarm.", [ui.nav_row(self._cb("h"))]
        self._expect_router_change("alarm unlock")
        try:
            ok = self.router.set_ip_services(prior)
        except Exception:
            self.log.exception("alarm: set_ip_services failed")
            ok = False
        with self._lock:
            st = self._load()
            if ok:
                st.pop("locked", None)
            self._note_action(st, "unlock", "unlocked the router", ok)
            self._save(st)
        if not ok:
            return (f"{ui.FAILED} The router was NOT unlocked — it didn't confirm the "
                    "changes. The record is kept; try again.",
                    [[ui.button("🔁 Try again", self._cb("ul"))], ui.nav_row(self._cb("h"))])
        back_on = sorted(k for k, v in prior.items() if not v)
        return (f"{ui.OK} Router unlocked: back as before"
                + (f" ({', '.join(back_on)} on)." if back_on else "."),
                [ui.nav_row(self._cb("h"))])

    # ─── for other plugins ───────────────────────────────────────

    def summary_line(self) -> str:
        """One line for the morning briefing ('' when there is nothing to say)."""
        st = self._load()
        now = self._now()
        if st.get("armed"):
            n = len([t for t in st.get("triggers") or []
                     if float(t.get("ts", 0)) >= float(st.get("since") or 0)])
            return (f"{ui.ATTACK} Alarm armed since {ui.when_text(st.get('since'))}: "
                    f"{ui.plural(n, 'event')} — open /alarm")
        auto = float(st.get("auto_armed_at") or 0)
        if auto and now - auto < 86400:
            return (f"{ICON} The alarm armed itself {ui.when_text(auto)} "
                    f"({st.get('reason', '')}); it is off now.")
        return ""

    def health(self) -> list[HealthCheck]:
        try:
            if not self._login_ok_at:
                return []
            age = self._now() - self._login_ok_at
            ok = age < 30 * 60
            return [HealthCheck(CHECK, ok, f"router log read {ui.when_text(self._login_ok_at)}")]
        except Exception:
            return []

    # ─── helpers ─────────────────────────────────────────────────

    def _expect_router_change(self, source: str) -> None:
        if self.ctx.events:
            try:
                self.ctx.events.publish("router.config.expected_change", {"source": source})
            except Exception:
                self.log.exception("alarm: could not announce the router change")

    def _cb(self, verb: str) -> str:
        return f"{self.ctx.name}:{verb}"

    def _notify(self, kind: str, text: str, buttons: list | None = None) -> None:
        try:
            self.notifier.notify(kind, text, buttons=buttons)
        except Exception:
            self.log.exception("alarm: could not notify")

    def _show(self, chat_id: Any, message_id: int | None, text: str, buttons: list) -> None:
        buttons = [row for row in (buttons or []) if row]
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=buttons)
        else:
            self.notifier.send_to(chat_id, text, buttons=buttons or None)


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


PLUGIN = AlarmPlugin
