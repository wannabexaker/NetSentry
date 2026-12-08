"""An encrypted copy of NetSentry's newest backup on the PC (``self_backup``, ``away:``).

The copy is encrypted by the ``age`` program for one public key. The private key is in
the owner's password manager: neither this host nor the PC can open the copy. The
archive is streamed into ``age``; only the encrypted file is written here, and it is
deleted after the try.

The PC is the ``workstation`` plugin's. Nothing is sent before that plugin knows the PC
to be on, and nothing here wakes it. A copy counts as stored when the PC's answer has the
right hash *and* the PC, asked again, finds that hash on its disk. A hash is noted before
it is sent: when the connection ends before the answer, the next look still finds it.

A try that fails because the PC went away, or is busy, is made again after a growing
pause. A reason that stays (no ``age``, an old agent, a full disk ...) is told after two
tries, and so is a newest copy that is too old. Once, and once when it is fine again.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv (no shell), see encrypt
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Callable

from . import notify, ui
from .jsonstore import read_json, write_json
from .pc_agent import OFF, AgentReply, BackupCopies, PcAgent
from .plugin import HealthCheck

if TYPE_CHECKING:
    from .plugin import Plugin

CHECK = "Encrypted backup copy"
ICON = "🔐"
AGE_HEAD = b"age-encryption.org/v1\n"
DAY_S = 86400.0
LATE_DAYS = 14
_EARLY_S = DAY_S / 2             # a weekly backup is due after 6.5 days, not after 7 and a bit
_PAUSE_FIRST_S = 600.0
_PAUSE_MAX_S = 6 * 3600.0
_STUCK_TRIES = 2
_AGE_TIMEOUT_S = 1800

_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_RECIPIENT_RE = re.compile(rf"age1[{_BECH32}]{{58}}")
_HOW = "Make the key with tools/backup-key/new-key.ps1 and put the public one there"

# Why a try ended without a stored copy.
WAITS, STUCK, GONE, TODAY = "waits", "stuck", "gone", "today"

# The agent's own reasons: (kind, in plain words after "The copy was NOT stored: ").
_REFUSALS = {
    "today": (TODAY, "the PC takes one copy a day and already has today's"),
    "busy": (WAITS, "another copy was just arriving on the PC"),
    "cut_off": (WAITS, "the connection ended in the middle"),
    "too_slow": (WAITS, "the connection was too slow"),
    "clock": (STUCK, "the PC has a copy with a date in the future. Check the PC's clock"),
    "too_large": (STUCK, "it is larger than the PC's agent allows ($BackupMaxMB)"),
    "disk_full": (STUCK, "the PC's disk is too full"),
    "folder": (STUCK, "the PC could not make its backup folder safe"),
    "hash": (STUCK, "it arrived damaged"),
    "not_age": (STUCK, "the PC did not recognise it as an encrypted file"),
    "not_written": (STUCK, "the PC could not write it"),
}


class NotStored(Exception):
    def __init__(self, kind: str, why: str) -> None:
        super().__init__(why)
        self.kind, self.why = kind, why


@dataclass(frozen=True)
class Archive:
    path: Path
    made: float


def _bech32_ok(text: str) -> bool:
    """The checksum of a Bech32 text (BIP 173): finds a typing mistake."""
    prefix, _, data = text.rpartition("1")
    values = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] \
        + [_BECH32.index(c) for c in data]
    check = 1
    for v in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ v
        for i, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if top >> i & 1:
                check ^= part
    return check == 1


def recipient_problem(value: Any) -> str:
    """Why ``value`` cannot be used as the public key; "" when it can. Never quotes it."""
    text = value if isinstance(value, str) else ""
    if "AGE-SECRET-KEY" in text.upper():
        return ("the recipient in config.yaml is a PRIVATE key. Take it out and do not use it any "
                f"more. {_HOW}")
    if text.startswith("age1pq1"):
        return ("the recipient in config.yaml is a post-quantum key (age1pq1...), which the age "
                f"program of Debian cannot use. {_HOW}: it makes the classic kind")
    if not _RECIPIENT_RE.fullmatch(text):
        return ("the recipient in config.yaml is not a public key (age1 and 58 more letters and "
                f"digits). {_HOW}")
    if not _bech32_ok(text):
        return "the recipient in config.yaml has a typing mistake. Copy the public key again"
    return ""


def encrypt(age: str, recipient: str, source: IO[bytes], target: Path) -> tuple[int, str]:
    """Stream the open file ``source`` through ``age`` into ``target``; returns size and
    SHA-256 of the result. Raises OSError, SubprocessError or ValueError."""
    if recipient_problem(recipient):
        raise ValueError("not a recipient")
    plain = os.fstat(source.fileno()).st_size
    target.unlink(missing_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        subprocess.run([age, "--encrypt", "--recipient", recipient],  # nosec B603 - fixed argv, recipient fully matches a pattern
                       stdin=source, stdout=out, stderr=subprocess.PIPE, check=True,
                       timeout=_AGE_TIMEOUT_S)
    sha = hashlib.sha256()
    with target.open("rb") as f:
        head = f.read(len(AGE_HEAD))
        sha.update(head)
        for block in iter(lambda: f.read(1 << 20), b""):
            sha.update(block)
        size = f.tell()
    if head != AGE_HEAD or size <= plain:
        raise ValueError("age did not give a whole encrypted file")
    return size, sha.hexdigest()


class AwayCopy:
    """``archives`` lists the backups on this machine, newest first; ``read_back`` reads
    one whole and raises when it is damaged."""

    def __init__(self, plugin: "Plugin", raw: Any, *, partial: Path,
                 archives: Callable[[], list[Archive]],
                 read_back: Callable[[IO[bytes]], Any]) -> None:
        self.ctx, self.log, self.notifier = plugin.ctx, plugin.log, plugin.notifier
        self._archives, self._read_back, self._partial = archives, read_back, partial
        cfg = raw if isinstance(raw, dict) else {}
        self._recipient = cfg.get("recipient")
        if isinstance(self._recipient, str):
            self._recipient = self._recipient.strip()
        self._bad_config = recipient_problem(self._recipient)
        if self._bad_config:
            self._recipient = None
            self.log.warning("self_backup: no encrypted copy: %s", self._bad_config)
        try:
            self._every_s = min(90.0, max(1.0, float(cfg.get("every_days", 7)))) * DAY_S
        except (TypeError, ValueError):
            self.log.error("self_backup: every_days is not a number, using 7")
            self._every_s = 7 * DAY_S
        self._late_s = max(LATE_DAYS * DAY_S, 2 * self._every_s)
        self._file = Path(self.ctx.state_dir) / "away.json"
        self._state_lock = threading.Lock()
        self._busy = threading.Lock()           # one copy at a time
        self._tell_lock = threading.Lock()
        self._tries, self._not_before = 0, 0.0  # a restart tries again at once
        self._now = time.time                   # tests set their own
        self._find_age: Callable[[], str | None] = lambda: shutil.which("age")
        self._spawn: Callable[..., None] = self._thread
        if "since" not in self._read():
            self._change(since=self._now())

    @staticmethod
    def _thread(func: Callable[..., None], *args: Any) -> None:
        threading.Thread(target=func, args=args, daemon=True, name="backup-copy").start()

    # ─── state ───────────────────────────────────────────────────
    #
    # since: switched on · stored / sent: {made, size, sha} of the newest copy the PC has /
    # of one sent whose end is not known · stuck: tries that failed for a reason that stays ·
    # problem: the last one · told: watchdog | own · wanted: the owner asked for a copy

    def _read(self) -> dict[str, Any]:
        with self._state_lock:
            return dict(read_json(self._file, {}))

    def _change(self, **fields: Any) -> None:
        with self._state_lock:
            state = dict(read_json(self._file, {}))
            state.update(fields)
            write_json(self._file, state, mode=0o600)

    @staticmethod
    def _copy(state: dict[str, Any], key: str) -> dict[str, Any] | None:
        value = state.get(key)
        good = isinstance(value, dict) and isinstance(value.get("made"), (int, float)) \
            and isinstance(value.get("size"), int) and isinstance(value.get("sha"), str)
        return value if good else None

    def _made(self, state: dict[str, Any]) -> float:
        stored = self._copy(state, "stored")
        return float(stored["made"]) if stored else 0.0

    # ─── the PC ──────────────────────────────────────────────────

    def _station(self) -> Any:
        return ui.plugin_named(self.ctx, "workstation")

    def _agent(self) -> PcAgent | None:
        getter = getattr(self._station(), "pc_agent", None)
        return getter() if callable(getter) else None

    def pc(self) -> str:
        label = getattr(self._station(), "label", None)
        return label if isinstance(label, str) and label else "the PC"

    def _pc_is_on(self) -> bool:
        """What the workstation plugin saw last. Never asks the PC."""
        recent = getattr(self._station(), "recent_state", None)
        return callable(recent) and recent()[0] == "on"

    # ─── when ────────────────────────────────────────────────────

    def tick(self) -> None:
        """Every few minutes, and after the weekly backup."""
        try:
            self._tell()
            now = self._now()
            if self._due(self._read()) and (now >= self._not_before
                                            or self._not_before - now > _PAUSE_MAX_S) \
                    and (self._pc_is_on() or self._here_problem()):
                self._start(None)
        except Exception:                       # must not spoil the weekly backup before it
            self.log.exception("the look after the encrypted copy failed")

    def _due(self, state: dict[str, Any]) -> bool:
        made = self._made(state)
        if not made or self._bad_config or state.get("problem"):
            return True                         # a problem ends when a try succeeds
        archives = self._archives()
        if not archives or archives[0].made <= made:
            return False                        # the PC has the newest one
        return bool(state.get("wanted")) or self._now() - made >= self._every_s - _EARLY_S

    def _here_problem(self) -> str:
        """What is wrong on this machine, whether or not the PC is on."""
        if self._bad_config:
            return self._bad_config
        if self._find_age() is None:
            return "the age program is not installed on this machine (sudo apt install age)"
        if self._agent() is None:
            return "no PC is set up (the workstation plugin)"
        return "" if self._archives() else "there is no backup on this machine yet"

    def _start(self, chat_id: int | None) -> bool:
        if not self._busy.acquire(blocking=False):
            return False
        try:
            self._spawn(self._run, chat_id)
        except BaseException:
            self._busy.release()
            raise
        return True

    def send_now(self, chat_id: int) -> bool:
        """The owner's tap. False: one is being sent already."""
        return self._start(chat_id)

    # ─── one try ─────────────────────────────────────────────────

    def _run(self, chat_id: int | None) -> None:
        text = ""
        try:
            try:
                self._attempt()
                self._tries, self._not_before = 0, 0.0
                text = f"{ui.OK} {self.line()[0]}\nThe PC checked it. Only your key opens it."
            except NotStored as e:
                text = self._failed(e, by_hand=chat_id is not None)
            except Exception:
                self.log.exception("the encrypted copy failed")
                text = self._failed(NotStored(STUCK, "something went wrong inside NetSentry, "
                                                     "details are in the log"),
                                    by_hand=chat_id is not None)
        finally:
            with contextlib.suppress(OSError):
                self._partial.unlink(missing_ok=True)
            self._busy.release()
        if chat_id is not None:
            self.notifier.send_to(chat_id, text, buttons=[ui.nav_row()])
        self._tell()

    def _failed(self, e: NotStored, *, by_hand: bool) -> str:
        self.log.warning("encrypted copy not stored (%s): %s", e.kind, e.why)
        if not by_hand:
            self._tries += 1
            pause = min(_PAUSE_MAX_S, _PAUSE_FIRST_S * 2 ** min(self._tries - 1, 10))
            self._not_before = self._now() + (_PAUSE_MAX_S if e.kind == TODAY else pause)
        state = self._read()
        if e.kind == STUCK:
            self._change(problem=e.why, stuck=int(state.get("stuck") or 0) + (not by_hand))
            return (f"{ui.FAILED} The copy was NOT stored on {self.pc()}: {e.why}. "
                    "The backups on this machine are untouched.")
        if by_hand:
            self._change(wanted=True)
        if e.kind == GONE:
            return (f"{ui.WORKING} {self.pc()} does not answer: it is off or asleep. The copy goes "
                    "by itself when the PC is on.")
        return (f"{ui.WORKING} Not stored on {self.pc()} yet: {e.why}. NetSentry tries again by "
                "itself.")

    def _attempt(self) -> None:
        problem = self._here_problem()
        if problem:
            raise NotStored(STUCK, problem)
        agent, age = self._agent(), self._find_age()
        assert agent is not None and age is not None
        there = self._ask(agent)
        state = self._read()
        sent = self._copy(state, "sent")
        if sent and there.sha256 == sent["sha"]:        # it did arrive, only the answer did not
            self._stored(sent)
            return
        stored = self._copy(state, "stored")
        has = float(stored["made"]) if stored and there.sha256 == stored["sha"] else 0.0
        if stored and self._archives()[0].made <= has:
            self._stored(stored)                # the newest backup is there already
            return
        source, made = self._open_newest(has)
        with source:
            try:
                size, sha = encrypt(age, str(self._recipient), source, self._partial)
            except (OSError, subprocess.SubprocessError, ValueError) as e:
                self.log.warning("age failed: %s %s", type(e).__name__,
                                 (getattr(e, "stderr", None) or b"")[:200])
                raise NotStored(STUCK, "the age program on this machine failed, details are in "
                                       "the log") from None
        copy = {"made": made, "size": size, "sha": sha}
        self._change(sent=copy)
        with self._partial.open("rb") as f:
            reply = agent.backup_put(f, size, sha)
        self._check_reply(reply)
        if reply.data.get("ok") is not True:
            reason = reply.data.get("reason")
            raise NotStored(*_REFUSALS.get(reason if isinstance(reason, str) else "",
                                           (STUCK, "the PC did not say why")))
        if reply.data.get("sha256") != sha or reply.data.get("size") != size:
            raise NotStored(STUCK, "the PC's answer does not fit the copy that was sent")
        there = self._ask(agent)
        if there.sha256 != sha or there.size != size:
            raise NotStored(STUCK, "the PC said yes, but the copy on its disk is another one")
        self._stored(copy)

    def _open_newest(self, newer_than: float) -> tuple[IO[bytes], float]:
        """The newest archive that can be read to its end, opened."""
        for archive in self._archives():
            if archive.made <= newer_than:
                break
            f = None
            try:
                f = archive.path.open("rb", buffering=0)
                self._read_back(f)
                f.seek(0)
                return f, archive.made
            except Exception as e:              # whatever a damaged archive makes tarfile raise
                if f is not None:
                    f.close()
                self.log.warning("the backup %s is damaged: %s", archive.path.name, e)
        raise NotStored(STUCK, "the newest backup on this machine is damaged. Make a new one with "
                               "/snapshot")

    def _ask(self, agent: PcAgent) -> BackupCopies:
        reply, there = agent.backups()
        self._check_reply(reply)
        if there is None:
            raise NotStored(STUCK, "the PC's answer could not be read")
        return there

    @staticmethod
    def _check_reply(reply: AgentReply) -> None:
        if reply.refused:
            raise NotStored(STUCK, "the agent on the PC needs an update (pc-agent.ps1 of NetSentry "
                                   "0.50.0)")
        if reply.outcome == OFF:
            raise NotStored(GONE, "the PC stopped answering")
        if not reply.ok:
            raise NotStored(STUCK, reply.detail or "the PC gave no usable answer")

    def _stored(self, copy: dict[str, Any]) -> None:
        self._change(stored=copy, sent=None, stuck=0, problem="", wanted=False)
        self.log.info("encrypted copy stored on the PC (%d bytes)", copy["size"])

    # ─── telling the owner ───────────────────────────────────────

    def _trouble(self, state: dict[str, Any]) -> str:
        """late | stuck | "" """
        if int(state.get("stuck") or 0) >= _STUCK_TRIES:
            return "stuck"
        since = self._made(state) or float(state.get("since") or self._now())
        return "late" if self._now() - since > self._late_s else ""

    def _tell(self) -> None:
        """One message when it needs the owner, one line when it is fine again."""
        with self._tell_lock:
            state = self._read()
            trouble, told = self._trouble(state), state.get("told")
            if trouble and not told:
                if self._notify(notify.ATTENTION, self._alert(state, trouble), [self.button_row()]):
                    self._change(told="watchdog" if notify.report_problem(self.ctx, CHECK) else "own")
            elif told and not trouble:
                # The watchdog announces the end of what was handed to it.
                if told == "watchdog" or self._notify(
                        notify.RECOVERY, ui.header(ui.OK, CHECK, f"stored on {self.pc()} again"), None):
                    self._change(told="")

    def _notify(self, kind: str, text: str, buttons: list | None) -> bool:
        try:
            return self.notifier.notify(kind, text, buttons=buttons) is not False
        except Exception:
            self.log.exception("could not send a message about the encrypted copy")
            return False

    def _alert(self, state: dict[str, Any], trouble: str) -> str:
        problem = state.get("problem") or ""
        have = f"{self._have(state)}. The backups on this machine are untouched."
        if trouble == "stuck":
            return (f"{ui.header(ui.ATTENTION, CHECK, 'NOT sent')}\n"
                    f"{problem[:1].upper()}{problem[1:]}.\n{have}")
        why = f"The last try failed: {problem}." if problem else \
            "It is sent when the PC is on and there is a newer backup."
        return f"{ui.header(ui.ATTENTION, CHECK, 'too old' if self._made(state) else 'none yet')}" \
               f"\n{have}\n{why}"

    def _have(self, state: dict[str, Any]) -> str:
        stored = self._copy(state, "stored")
        if stored is None:
            return f"There is no copy on {self.pc()} yet"
        return f"The newest copy on {self.pc()} is from {self._day(stored)}"

    def _day(self, copy: dict[str, Any]) -> str:
        return ui.fmt_day(datetime.fromtimestamp(copy["made"]), datetime.fromtimestamp(self._now()))

    def line(self) -> list[str]:
        """For /snapshot: what the PC has and, when there is one, the problem."""
        state = self._read()
        stored = self._copy(state, "stored")
        lines = [f"{ICON} Copy on {self.pc()}: "
                 + (f"{self._day(stored)}, {ui.size(stored['size'])}" if stored else "none yet")]
        problem = self._bad_config or state.get("problem")
        if problem:
            lines.append(f"{ui.ATTENTION} Not sent: {problem}.")
        return lines

    def button_row(self) -> list:
        return [ui.button(f"{ICON} Send a copy now", f"{self.ctx.name}:away")]

    def health(self) -> HealthCheck:
        state = self._read()
        trouble, stored = self._trouble(state), self._copy(state, "stored")
        have = f"{self.pc()}: {self._day(stored)}, {ui.size(stored['size'])}" if stored \
            else f"{self.pc()}: none yet"
        if not trouble:
            return HealthCheck(CHECK, True, have)
        problem = state.get("problem") or "the newest copy is too old"
        return HealthCheck(CHECK, False, f"{have}; {problem}", notified=bool(state.get("told")))
