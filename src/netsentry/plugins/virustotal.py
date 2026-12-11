"""
virustotal — "what does VirusTotal say about this outside address or domain?"

Only when the owner taps. Other plugins put a `🧪 VirusTotal` button next to
the outside names and addresses they show (flagged domains in /threats and the
daily report, /who answers, the privacy map, blocked-connection alerts of
/internet, failed router logins from outside) by asking this plugin for one:
``ui.plugin_named(ctx, "virustotal").button(target)``. Inside addresses never
get a button.

A tap sends ONE read-only GET for the IP address or, by default, the main
(registrable) domain — ``cdn.a.example.com`` is looked up as ``example.com``.
The answer offers `🔍 Check full name` to look up the exact name instead.
Nothing is uploaded and nothing is submitted for scanning, ever.

VirusTotal keeps what it is asked about in its dataset, which its community
can see: a lookup makes that name or address part of VirusTotal's data. That is
why private, Tailscale, local and the owner's own names are refused before a
button is drawn (``core/virustotal.py : check_target``).

`/vt` shows how many checks are left today, recently flagged names as buttons
and the recent answers (free: they come from the cache). `/vt <name>` checks
one typed name.

The key is the owner's free VirusTotal API key in NetSentry's vault, key
``VIRUSTOTAL_API_KEY``. He sets it himself on NetSentry's machine with
``netsentry secret set VIRUSTOTAL_API_KEY`` (asks for it without showing it);
it is never asked for, shown or accepted in Telegram, never logged, and sent
only in the request header. A key set while NetSentry runs works at once.

Config keys (all optional):
    daily_budget  checks per UTC day, of the free 500 (default 100, 1-500)
    per_minute    the free API's limit (default 4, 1-4)
    cache_hours   an answer is reused for this long (default 24, 1-168)
    timeout_s     how long to wait for VirusTotal (default 10, 3-20)
    scope         registrable (default) | full — what a first tap looks up
    never_check   addresses, networks and names never sent (your public IP,
                  your own domains); the router, your web sites and the
                  dashboard's public address are added by themselves
"""

from __future__ import annotations

import ipaddress
import re
import secrets
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from ..core import ui
from ..core import virustotal as vt
from ..core.jsonstore import read_json, write_json
from ..core.plugin import HealthCheck, Integration, Plugin
from ..core.vault import Vault

ICON = "🧪"
TITLE = "VirusTotal"
_REFS_KEEP_S = 7 * 86400
_REFS_MAX = 500
_FLAGGED_SHOWN = 6
_RECENT_SHOWN = 6
_TOKEN_RE = re.compile(r"[A-Za-z0-9.:_\[\]-]{2,253}")


def _start_thread(func: Callable[..., None], *args: object) -> None:
    threading.Thread(target=func, args=args, daemon=True, name="virustotal").start()


class VirusTotalPlugin(Plugin):
    COMMANDS = [
        {"command": "vt", "description": "🧪 Check an address on VirusTotal",
         "usage": "/vt <domain or IP>"},
    ]

    def on_load(self) -> None:
        cfg = self.cfg
        self._scope = "full" if str(cfg.get("scope", "registrable")).lower() == "full" \
            else "registrable"
        self._never_cfg = [str(x) for x in (cfg.get("never_check") or []) if str(x).strip()]
        self._refs_file = Path(self.ctx.state_dir) / "vt_refs.json"
        self._refs_lock = threading.Lock()
        self.client = vt.VirusTotalClient(
            self._read_key, self.ctx.state_dir,
            daily_budget=_num(cfg.get("daily_budget"), 100),
            per_minute=_num(cfg.get("per_minute"), 4),
            cache_hours=_num(cfg.get("cache_hours"), 24),
            timeout_s=_num(cfg.get("timeout_s"), 10))
        self._background: Callable[..., None] = _start_thread

    # ─── the key ─────────────────────────────────────────────────

    def _read_key(self) -> str | None:
        """The key from the vault. The vault caches its content for the life of
        the process, so a missing key is looked for again in a fresh read."""
        try:
            value = self.vault.get(vt.KEY_NAME)
        except Exception:
            value = None
        if value:
            return str(value)
        key_path = getattr(self.vault, "key_path", None)
        vault_path = getattr(self.vault, "vault_path", None)
        if not isinstance(key_path, Path) or not isinstance(vault_path, Path):
            return None
        try:
            return Vault(key_path, vault_path).get(vt.KEY_NAME)
        except Exception:
            return None

    def has_key(self) -> bool:
        return self.client.current_key() is not None

    # ─── for other plugins ───────────────────────────────────────

    def button(self, target: str, *, label: str = f"{ICON} VirusTotal",
               back: str | None = None) -> dict[str, str] | None:
        """A button that checks ``target``; None when it is not an outside
        address or public name (those are never sent)."""
        checked = vt.check_target(target, self._never())
        if isinstance(checked, vt.Refusal):
            return None
        return ui.button(label[:60], self._data("c", checked, back))

    # ─── Telegram ────────────────────────────────────────────────

    def on_command(self, command: str, args: str, chat_id: int) -> None:
        if command != "/vt":
            return
        word = next(iter(_TOKEN_RE.findall(args or "")), "")
        if not word:
            self._show(chat_id, None, *self.home_screen())
            return
        checked = vt.check_target(word, self._never())
        if isinstance(checked, vt.Refusal):
            self._show(chat_id, None, ui.esc(f"{ui.INFO} {checked.reason}"),
                       [ui.nav_row(self._cb("h"))])
            return
        self._start_lookup(chat_id, checked, back="", full=self._scope == "full")

    def on_callback(self, data: str, chat_id: int, message_id: int,
                    callback_id: str) -> None:
        # virustotal:h home | :k key help | :c:<d|i><target> or :c:#<ref> check
        # | :f:<d|i><target> or :f:#<ref> check the full name | :r:… check again
        _, verb, arg = (data.split(":", 2) + ["", ""])[:3]
        answer = getattr(self.notifier, "answer_callback", None)

        def ack(text: str = "") -> None:
            if answer:
                answer(callback_id, text)

        if verb in ("c", "f", "r"):
            resolved = self._resolve(arg)
            if resolved is None:
                ack("Too old")
                self.notifier.send_to(chat_id, f"{ui.INFO} This button is too old. "
                                      "Open /vt.", buttons=[ui.nav_row(self._cb("h"))])
                return
            target, back = resolved
            ack("Checking…")
            self._start_lookup(chat_id, target, back=back, full=verb == "f"
                               or self._scope == "full", fresh=verb == "r")
        elif verb == "k":
            ack()
            self._show(chat_id, message_id, *self.key_screen())
        else:
            ack()
            self._show(chat_id, message_id, *self.home_screen())

    # ─── screens ─────────────────────────────────────────────────

    def home_screen(self) -> tuple[str, list]:
        if not self.has_key():
            return self.key_screen()
        left = self.client.left_today()
        parts: list[Any] = [
            ui.b(ui.header(ICON, TITLE, f"{left} of {self.client.daily_budget} checks "
                                        "left today")),
            ui.RULE, "Only outside addresses. Nothing is checked by itself."]
        rows: list = []
        flagged = self._flagged()
        if flagged:
            parts += ["", "Recently flagged:"]
            cells = [b for b in (self.button(d, label=f"{ICON} {d}") for d in flagged) if b]
            rows += [cells[i:i + 2] for i in range(0, len(cells), 2)]
        recent = self.client.recent(_RECENT_SHOWN)
        if recent:
            parts += ["", "Recent checks (tap to see again, free):"]
            for r in recent:
                parts.append(f"{_verdict_icon(r)} {r.target} — {ui.ago(time.time() - r.checked_at)}")
                b = self.button(r.target, label=f"🕘 {r.target}")
                if b:
                    rows.append([b])
        refused = self.client.key_refused_at()
        if refused:
            parts += ["", f"{ui.ATTACK} VirusTotal refused the key "
                          f"{ui.when_text(refused)}. Set a new one (see 🔑 Key)."]
        parts += ["", "Tip: /vt example.com checks one name."]
        rows.append([ui.refresh_button(self._cb("h")), ui.button("🔑 Key", self._cb("k"))])
        rows.append(ui.integrations_row(self.ctx))
        return ui.lines(*parts), rows

    def key_screen(self) -> tuple[str, list]:
        has = self.has_key()
        head = (ui.header(ICON, TITLE, "key set") if has
                else ui.header("⏸", "VirusTotal key not set"))
        parts: list[Any] = [
            ui.b(head), ui.RULE,
            "The key is your free VirusTotal API key (virustotal.com → your profile → "
            "API key). NetSentry keeps it in its encrypted vault and never shows it.",
            "", ui.b("To set or change it, on NetSentry's machine:"),
            ui.code(f"netsentry secret set {vt.KEY_NAME}"),
            "It asks for the key without showing it. Run it as the account that runs "
            "NetSentry. Then tap 🔄 Refresh: no restart needed.",
            "", "To remove it: " + f"netsentry secret delete {vt.KEY_NAME}",
            "", "Never paste the key into Telegram: it would stay in the chat.",
            "", f"{ui.INFO} Every name you check becomes part of VirusTotal's data, "
                "which its community can see. Only outside names are ever sent."]
        rows = [[ui.refresh_button(self._cb("h"))], ui.integrations_row(self.ctx)]
        return ui.lines(*parts), rows

    # ─── a lookup ────────────────────────────────────────────────

    def _start_lookup(self, chat_id: int, target: vt.Target, *, back: str,
                      full: bool, fresh: bool = False) -> None:
        if not self.has_key():
            self._show(chat_id, None, *self.key_screen())
            return
        self._background(self._lookup_and_send, chat_id, target, back, full, fresh)

    def _lookup_and_send(self, chat_id: int, target: vt.Target, back: str,
                         full: bool, fresh: bool) -> None:
        try:
            asked = target if full else vt.main_domain(target)
            report = self.client.lookup(asked, fresh=fresh)
            text, rows = self.answer(report, original=target, back=back)
        except Exception:
            self.log.exception("virustotal: lookup failed")
            text, rows = (ui.esc(f"{ui.FAILED} {target.value} — not checked. Details are "
                                 "in the log."), [ui.nav_row(self._cb("h"))])
        self._show(chat_id, None, text, rows)

    def answer(self, report: vt.Report, *, original: vt.Target,
               back: str = "") -> tuple[str, list]:
        """The answer screen for one report (HTML) and its buttons."""
        t = vt.Target(report.kind, report.target)
        parts: list[Any] = []
        rows: list = []
        if report.status == vt.ERROR:
            parts += [ui.b(ui.header(ui.FAILED, t.value, "not checked")),
                      _error_text(report, self.client.daily_budget)]
            if report.error in ("minute", "busy", "no_answer", "bad_answer"):
                rows.append([ui.button("🔁 Try again", self._data("c", t, back))])
            if report.error in ("no_key", "bad_key", "refused"):
                rows.append([ui.button("🔑 Key", self._cb("k"))])
        else:
            parts += self._report_lines(report)
            if original.kind == "domain" and original.value != t.value:
                parts.append(f"Looked up: the main domain {t.value}, not the full name "
                             f"{original.value}.")
            if report.cached:
                parts.append(f"From the last check, {ui.ago(time.time() - report.checked_at)}.")
            rows.append([ui.url_button("🌐 Open on VirusTotal", t.gui_url)])
            if original.kind == "domain" and original.value != t.value:
                rows.append([ui.button("🔍 Check full name",
                                       self._data("f", original, back))])
            if report.cached:
                rows.append([ui.button("🔁 Check again", self._data("r", t, back))])
            rows += self._follow_ups(t)
        if original.kind == "domain" and original.value != t.value and report.status != vt.ERROR:
            parts.append("🔍 Check full name sends the whole name to VirusTotal, "
                         "where others can see it.")
        rows.append(ui.nav_row(back or self._cb("h")))
        return ui.lines(*parts), rows

    def _report_lines(self, r: vt.Report) -> list[Any]:
        bad = r.malicious + r.suspicious
        if r.status == vt.NONE:
            out: list[Any] = [ui.b(ui.header(ui.INFO, r.target,
                                              "VirusTotal has no analysis yet"))]
        elif r.malicious >= 3 or bad >= 3:
            out = [ui.b(ui.header(ui.ATTENTION, r.target,
                                  f"{bad} of {r.engines} engines flag it"))]
        elif bad:
            out = [ui.b(ui.header(ui.ATTENTION, r.target,
                                  f"{ui.plural(bad, 'engine')} flag{'s' if bad == 1 else ''} it")),
                   "One or two detections are often false alarms."]
        else:
            out = [ui.b(ui.header(ui.OK, r.target, "no engine flags it")),
                   "That is not a promise it is safe."]
        out.insert(1, ui.RULE)
        if r.status == vt.NONE:
            return out
        if r.flagged_by:
            out.append("Flagged by: " + ui.first_few(r.flagged_by, 3))
        out.append(f"Detections: {r.malicious} malicious · {r.suspicious} suspicious · "
                   f"{r.harmless} harmless · {r.undetected} undetected")
        out.append(f"Community: reputation {r.reputation} · votes {r.votes_harmless} good / "
                   f"{r.votes_malicious} bad")
        if r.kind == "ip":
            net = " ".join(x for x in (f"AS{r.asn}" if r.asn else "", r.as_owner) if x)
            if net or r.country:
                out.append("Network: " + " · ".join(x for x in (net, r.country) if x))
        else:
            reg = []
            if r.created:
                created = datetime.fromtimestamp(r.created)
                reg.append(f"{created:%b} {created.year}")
            if r.registrar:
                reg.append(r.registrar)
            if reg:
                out.append("Registered: " + " · ".join(reg))
        if r.categories:
            out.append("Categories: " + ", ".join(r.categories[:3]))
        if r.last_analysis:
            out.append("Last analysed: " + ui.when_text(r.last_analysis))
        return out

    def _follow_ups(self, t: vt.Target) -> list:
        """What the owner can do next, from the plugins that are loaded."""
        if t.kind != "domain":
            return []
        row: list = []
        who = ui.plugin_named(self.ctx, "who_asked")
        threats = ui.plugin_named(self.ctx, "threat_detector")
        for plugin, method in ((who, "block_button"), (threats, "trust_button")):
            fn = getattr(plugin, method, None) if plugin is not None else None
            try:
                b = fn(t.value) if fn else None
            except Exception:
                self.log.exception("virustotal: %s failed", method)
                b = None
            if b:
                row.append(b)
        rows = [row] if row else []
        ask = getattr(who, "ask_button", None) if who is not None else None
        try:
            b = ask(t.value) if ask else None
        except Exception:
            b = None
        if b:
            rows.append([b])
        return rows

    # ─── health / integrations ───────────────────────────────────

    def health(self) -> list[HealthCheck]:
        try:
            if not self.has_key():
                return []
            refused = self.client.key_refused_at()
            if refused:
                return [HealthCheck("VirusTotal key", False,
                                    f"refused {ui.when_text(refused)}")]
            left = self.client.left_today()
            detail = (f"{left} checks left today" if left
                      else "today's checks are used up until 00:00 UTC")
            return [HealthCheck("VirusTotal key", True, detail)]
        except Exception:
            return []

    def integrations(self) -> list[Integration]:
        try:
            if not self.has_key():
                return [Integration("virustotal", TITLE, ICON, "off", "no key yet",
                                    self._cb("h"))]
            if self.client.key_refused_at():
                return [Integration("virustotal", TITLE, ICON, "bad", "key refused",
                                    self._cb("h"))]
            left = self.client.left_today()
            if not left:
                return [Integration("virustotal", TITLE, ICON, "attention",
                                    "today's checks used up", self._cb("h"))]
            return [Integration("virustotal", TITLE, ICON, "ok",
                                f"key set · {left} of {self.client.daily_budget} left today",
                                self._cb("h"))]
        except Exception:
            return []

    # ─── helpers ─────────────────────────────────────────────────

    def _never(self) -> list[str]:
        """What must never be sent: config + the router + the owner's own hosts."""
        out = list(self._never_cfg)
        host = str(getattr(self.router, "host", "") or "")
        if host:
            out.append(host)
        sites = ui.plugin_named(self.ctx, "site_watch")
        for site in (getattr(sites, "cfg", {}) or {}).get("sites") or []:
            if isinstance(site, dict):
                for key in ("url", "fallback_url"):
                    h = _host(site.get(key))
                    if h:
                        out.append(h)
        dash = ui.plugin_named(self.ctx, "lan_dashboard")
        h = _host((getattr(dash, "cfg", {}) or {}).get("public_base_url"))
        if h:
            out.append(h)
        return out

    def _flagged(self) -> list[str]:
        threats = ui.plugin_named(self.ctx, "threat_detector")
        fn = getattr(threats, "api_recent_findings", None)
        if fn is None:
            return []
        try:
            findings = fn()
        except Exception:
            self.log.exception("virustotal: reading recent findings failed")
            return []
        out: list[str] = []
        for f in findings:
            subject = str(f.get("subject") or "").lower().strip(".")
            if subject and subject not in out and isinstance(
                    vt.check_target(subject, self._never()), vt.Target):
                out.append(subject)
            if len(out) >= _FLAGGED_SHOWN:
                break
        return out

    def _cb(self, verb: str) -> str:
        return f"{self.ctx.name}:{verb}"

    def _data(self, verb: str, target: vt.Target, back: str | None) -> str:
        inline = f"{self.ctx.name}:{verb}:{target.kind[0]}{target.value}"
        if not back and len(inline.encode()) <= 64:
            return inline
        return f"{self.ctx.name}:{verb}:{self._ref(target, back or '')}"

    def _ref(self, target: vt.Target, back: str) -> str:
        now = time.time()
        with self._refs_lock:
            refs = read_json(self._refs_file, {})
            for ref, entry in refs.items():
                if isinstance(entry, dict) and entry.get("t") == target.value \
                        and entry.get("b", "") == back:
                    entry["ts"] = now
                    break
            else:
                ref = "#" + secrets.token_hex(4)
                refs[ref] = {"t": target.value, "b": back, "ts": now}
            kept = {k: v for k, v in refs.items() if isinstance(v, dict)
                    and now - float(v.get("ts", 0)) < _REFS_KEEP_S}
            if len(kept) > _REFS_MAX:
                newest = sorted(kept, key=lambda k: -float(kept[k].get("ts", 0)))
                kept = {k: kept[k] for k in newest[:_REFS_MAX]}
            try:
                write_json(self._refs_file, kept, mode=0o600)
            except OSError:
                self.log.exception("virustotal: could not save a button reference")
        return ref

    def _resolve(self, arg: str) -> tuple[vt.Target, str] | None:
        if arg.startswith("#"):
            entry = read_json(self._refs_file, {}).get(arg)
            if not isinstance(entry, dict):
                return None
            text, back = str(entry.get("t") or ""), str(entry.get("b") or "")
        elif arg[:1] in ("d", "i"):
            text, back = arg[1:], ""
        else:
            return None
        checked = vt.check_target(text, self._never())
        if isinstance(checked, vt.Refusal):
            return None
        return checked, back

    def _show(self, chat_id: Any, message_id: int | None, text: str, buttons: list) -> None:
        buttons = [row for row in (buttons or []) if row]
        edit = getattr(self.notifier, "edit_message", None)
        if message_id is not None and edit:
            edit(chat_id, message_id, text, buttons=buttons, html=True)
        else:
            self.notifier.send_to(chat_id, text, buttons=buttons or None, html=True)


def _error_text(r: vt.Report, budget: int) -> str:
    base = vt.ERRORS.get(r.error, vt.ERRORS["no_answer"])
    if r.error == "minute":
        return f"{base} Try again in {ui.duration(max(1, r.retry_in_s))}."
    if r.error == "daily":
        back = datetime.fromtimestamp(time.time() + max(1, r.retry_in_s))
        return (f"{base} ({budget} a day.) They come back at {back:%H:%M}. "
                "Answers checked before still work.")
    if r.error == "refused":
        return f"{base} Set a new key (🔑 Key); nothing more is sent until then."
    if r.error in ("no_key", "bad_key"):
        return f"{base} Tap 🔑 Key to see how to set it."
    if r.error == "bad_request":
        return base
    return f"{base} Nothing was retried."


def _verdict_icon(r: vt.Report) -> str:
    if r.status == vt.NONE:
        return ui.INFO
    return ui.ATTENTION if (r.malicious + r.suspicious) else ui.OK


def _host(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        host = urlsplit(text if "//" in text else f"//{text}").hostname or ""
    except ValueError:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return host.lower()


def _num(value: Any, default: float) -> Any:
    try:
        return float(value) if value is not None else default
    except (TypeError, ValueError):
        return default


PLUGIN = VirusTotalPlugin
