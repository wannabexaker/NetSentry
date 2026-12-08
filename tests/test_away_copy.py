"""The encrypted copy of NetSentry's backup on the PC: when it is sent, what counts as
stored, what the owner is told. ``age`` is a stand-in except where a test says so."""

from __future__ import annotations

import hashlib
import io
import logging
import os
import subprocess
import sys
import tarfile
import time
import types
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from age_kit import AGE, KEYGEN, new_pair, real_age
from netsentry.core import away_copy, notify
from netsentry.core.away_copy import CHECK, DAY_S, recipient_problem
from netsentry.core.pc_agent import FAULT, OFF, OK, AgentReply, BackupCopies, PcAgent, parse_backups
from test_pc_agent_anydesk import windows
from test_pc_agent_backup import BackupPc
from test_settings_power_backup import _backup

SECRET, PUBLIC = new_pair()
NOW = 1_796_000_000.0
STAND_IN = ("import sys; d = sys.stdin.buffer.read(); o = sys.stdout.buffer; "
            "o.write(b'age-encryption.org/v1\\n' + bytes(b ^ 90 for b in d) + b'0123456789abcdef')")


class FakePc:
    def __init__(self) -> None:
        self.kept: list[bytes] = []
        self.calls: list[str] = []
        self.on = True
        self.old = False
        self.refuse = ""
        self.lose_answer = self.off_after_put = False

    def _reply(self) -> AgentReply | None:
        if not self.on:
            return AgentReply(OFF)
        return AgentReply(FAULT, refused=True, detail="refused") if self.old else None

    def backups(self) -> tuple[AgentReply, BackupCopies | None]:
        self.calls.append("list")
        bad = self._reply()
        if bad:
            return bad, None
        last = self.kept[-1] if self.kept else b""
        return AgentReply(OK), BackupCopies(len(self.kept), NOW, len(last),
                                            hashlib.sha256(last).hexdigest() if last else "")

    def backup_put(self, source: Any, size: int, sha256: str) -> AgentReply:
        self.calls.append("put")
        bad = self._reply()
        if bad:
            return bad
        data = source.read()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (size, sha256)
        if self.refuse:
            return AgentReply(OK, {"ok": False, "reason": self.refuse})
        self.kept.append(data)
        self.on = not self.off_after_put
        if self.lose_answer:
            return AgentReply(OFF)
        return AgentReply(OK, {"ok": True, "reason": None, "size": size, "sha256": sha256})


class Home:
    """self_backup with ``away``, a clock, and a PC that may be on."""

    def __init__(self, tmp_path: Path, pc: Any = None, **away: Any) -> None:
        self.pc = pc or FakePc()
        self.plugin = _backup(tmp_path, away={"recipient": PUBLIC, **away})
        self.state = "on"
        station = types.SimpleNamespace(
            ctx=types.SimpleNamespace(name="workstation"), label="Gaming PC",
            pc_agent=lambda: self.pc, recent_state=lambda: (self.state, "now"))
        self.plugin.ctx._all_plugins = [station]       # type: ignore[attr-defined]
        self.notifier = self.plugin.notifier
        assert self.plugin._away is not None
        self.away = self.plugin._away
        self.now = NOW
        self.away._now = lambda: self.now
        self.away._spawn = lambda func, *args: func(*args)
        self.away._find_age = lambda: "age"
        self.away._change(since=NOW)

    def make(self, at: float | None = None) -> Path:
        path, _, _ = self.plugin.backup()
        os.utime(path, (self.now if at is None else at,) * 2)
        return path

    def tick(self, later: float = 0.0) -> None:
        self.now += later
        self.away.tick()

    def told(self) -> list[tuple[str, str]]:
        return [c.args[:2] for c in self.notifier.notify.call_args_list]

    def line(self) -> str:
        return "\n".join(self.away.line())


@pytest.fixture
def argvs(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    seen: list[list[str]] = []
    real = subprocess.run

    def run(argv: list[str], **kw: Any) -> Any:
        seen.append(argv)
        assert "shell" not in kw
        return real([sys.executable, "-c", STAND_IN], **kw)

    monkeypatch.setattr(away_copy, "subprocess", types.SimpleNamespace(
        run=run, PIPE=subprocess.PIPE, SubprocessError=subprocess.SubprocessError))
    return seen


@pytest.fixture
def home(tmp_path: Path, argvs: list[list[str]]) -> Home:
    return Home(tmp_path)


def opened(data: bytes) -> bytes:
    return bytes(b ^ 90 for b in data[22:-16])


# ─── off, and the public key ────────────────────────────────────

def test_without_the_setting_everything_is_as_before(tmp_path: Path) -> None:
    p = _backup(tmp_path)
    assert p._away is None and [t.name for t in p.scheduled_tasks()] == ["weekly"]
    p.scheduled_backup()
    p.on_callback("self_backup:away", 1, 2, "cb")
    p.on_command("/snapshot", "", 1)
    assert "🔐" not in p.notifier.send_to.call_args.args[1]
    assert CHECK not in [h.name for h in p.health()]
    assert not (tmp_path / "state" / "self_backup" / "away.json").exists()


def test_the_public_key() -> None:
    assert recipient_problem(PUBLIC) == ""
    swapped = PUBLIC[:-1] + ("q" if PUBLIC[-1] != "q" else "p")
    assert "typing mistake" in recipient_problem(swapped)
    assert "post-quantum" in recipient_problem("age1pq1" + "q" * 1952)
    private = recipient_problem(SECRET)
    assert "PRIVATE" in private and SECRET not in private
    for wrong in (None, "", 7, [PUBLIC], "ssh-ed25519 AAAA", PUBLIC + "\n", PUBLIC.upper(),
                  "github:someone", "-" + PUBLIC, PUBLIC + " -o /tmp/x", "age1yubikey1" + "q" * 50):
        assert "not a public key" in recipient_problem(wrong), wrong


@pytest.mark.parametrize("value", [SECRET, "age1pq1" + "q" * 1952, "nonsense", None],
                         ids=["private", "post-quantum", "nonsense", "none"])
def test_a_wrong_public_key_sends_nothing_and_is_told(
        tmp_path: Path, argvs: list, caplog: pytest.LogCaptureFixture, value: Any) -> None:
    caplog.set_level(logging.DEBUG)
    home = Home(tmp_path, recipient=value)
    home.state = "off"                                  # it has nothing to do with the PC
    home.make()
    home.tick()
    assert home.told() == []
    home.tick(700)
    ((kind, text),) = home.told()
    assert kind == notify.ATTENTION and "recipient in config.yaml" in text
    assert home.pc.calls == [] and argvs == []
    assert SECRET not in caplog.text + text + home.line() + str(home.plugin.health())
    assert home.away.health().ok is False


# ─── sending ────────────────────────────────────────────────────

def test_the_whole_backup_is_encrypted_stored_and_asked_for(home: Home, argvs: list) -> None:
    path = home.make()
    home.tick()
    assert home.pc.calls == ["list", "put", "list"]
    assert argvs == [["age", "--encrypt", "--recipient", PUBLIC]]
    plain = opened(home.pc.kept[0])
    assert plain == path.read_bytes()
    with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
        assert "config/secrets.key" in tar.getnames()
    assert home.line().startswith("🔐 Copy on Gaming PC: ") and home.line().endswith(" B")
    assert [p.name for p in path.parent.iterdir()] == [path.name]        # nothing left here
    check = home.away.health()
    assert check.ok and "Gaming PC" in check.detail
    home.tick(3600)
    assert home.pc.calls == ["list", "put", "list"] and home.told() == []


def test_once_a_week_and_only_when_the_pc_is_known_to_be_on(home: Home) -> None:
    home.make()
    home.state = "off"
    home.tick()
    home.state = "unknown"
    home.tick(DAY_S)
    assert home.pc.calls == []                          # not even asked
    home.state = "on"
    home.tick(3600)
    assert len(home.pc.kept) == 1
    home.make()                                         # an extra one by hand: not due yet
    home.tick(DAY_S)
    assert len(home.pc.kept) == 1
    home.now = NOW + 7 * DAY_S
    home.make()
    home.tick()
    assert len(home.pc.kept) == 2
    home.tick(8 * DAY_S)                                # due, but there is no newer backup
    assert len(home.pc.kept) == 2


def test_the_weekly_backup_sends_it_at_once(home: Home) -> None:
    home.now = time.time()
    home.plugin.scheduled_backup()
    assert len(home.pc.kept) == 1


def test_the_pc_falls_asleep_in_the_middle(home: Home) -> None:
    home.make()
    home.pc.lose_answer = home.pc.off_after_put = True
    home.tick()
    assert "none yet" in home.line()                    # no answer, so it does not count
    home.tick(60)
    assert home.pc.calls == ["list", "put"]             # waits
    home.pc.on, home.pc.lose_answer = True, False
    home.tick(600)
    assert home.pc.calls == ["list", "put", "list"]     # it had arrived: not sent twice
    assert len(home.pc.kept) == 1 and "none yet" not in home.line()


def test_the_pause_grows_and_a_pc_that_went_away_is_no_alarm(home: Home) -> None:
    home.make()
    home.pc.on = False                                  # the last reading still says "on"
    waits = []
    for _ in range(9):
        home.tick()
        waits.append(round(home.away._not_before - home.now))
        home.now = home.away._not_before
    assert waits == [600, 1200, 2400, 4800, 9600, 19200, 21600, 21600, 21600]
    assert home.told() == []
    home.pc.on = True
    home.tick()
    assert len(home.pc.kept) == 1 and home.away._tries == 0


def test_never_two_at_once(home: Home) -> None:
    home.make()
    waiting: list = []
    home.away._spawn = lambda func, *args: waiting.append((func, args))
    home.tick()
    home.tick()
    answer = home.notifier.answer_callback
    home.plugin.on_callback("self_backup:away", 1, 2, "cb")
    assert len(waiting) == 1 and "already" in answer.call_args.args[1]
    func, args = waiting.pop()
    func(*args)
    home.plugin.on_callback("self_backup:away", 1, 2, "cb")
    assert len(waiting) == 1 and len(home.pc.kept) == 1


@pytest.mark.parametrize("change", [{"sha256": "0" * 64}, {"size": 1}])
def test_another_hash_is_not_stored(home: Home, change: dict) -> None:
    home.make()
    real = home.pc.backup_put
    home.pc.backup_put = lambda *a: AgentReply(OK, {**real(*a).data, **change})
    home.tick()
    assert home.away._read().get("stored") is None and home.away._read()["stuck"] == 1


def test_a_yes_without_the_file_on_the_disk_is_not_stored(home: Home) -> None:
    home.make()
    real = home.pc.backup_put

    def put(*a: Any) -> AgentReply:
        reply = real(*a)
        home.pc.kept[-1] += b"x"
        return reply

    home.pc.backup_put = put
    home.tick()
    assert home.away._read().get("stored") is None and "another one" in home.line()


def test_a_copy_the_pc_lost_is_sent_again(home: Home) -> None:
    home.make()
    home.tick()
    home.pc.kept.clear()
    home.plugin.on_callback("self_backup:away", 1, 2, "cb")
    assert len(home.pc.kept) == 1


# ─── what goes wrong here ───────────────────────────────────────

def test_a_damaged_backup_is_passed_over(home: Home) -> None:
    good = home.make(NOW - 1000)
    newest = home.make()
    raw = bytearray(newest.read_bytes())
    raw[-6] ^= 1                                        # only gzip's own checksum notices
    newest.write_bytes(raw)
    os.utime(newest, (NOW, NOW))
    home.tick()
    assert opened(home.pc.kept[0]) == good.read_bytes()
    good.unlink()
    home.away._change(stored=None)
    home.tick(DAY_S)
    assert "damaged" in home.line() and len(home.pc.kept) == 1


def test_age_missing_or_failing(home: Home, monkeypatch: pytest.MonkeyPatch) -> None:
    home.make()
    home.away._find_age = lambda: None
    home.tick()
    home.tick(700)
    assert "apt install age" in home.told()[0][1] and home.pc.calls == []
    home.away._find_age = lambda: "age"
    for code in ("import sys; sys.exit(1)", "print('age-encryption.org/v1')", "print('plain')"):
        monkeypatch.setattr(sys.modules[__name__], "STAND_IN", code)
        home.tick(7 * 3600)
        assert "age program on this machine failed" in home.line()
    assert "put" not in home.pc.calls and len(home.told()) == 1
    assert not home.away._partial.exists()


# ─── what the owner is told ─────────────────────────────────────

@pytest.mark.parametrize("reason, words", [
    ("disk_full", "disk is too full"), ("clock", "clock"), ("folder", "folder"),
    ("too_large", "larger"), ("", "did not say why")])
def test_a_reason_that_stays_is_told_once_and_so_is_its_end(
        home: Home, reason: str, words: str) -> None:
    home.make()
    home.pc.refuse = reason or "something new"
    home.tick()
    assert home.told() == [] and home.away.health().ok
    for _ in range(4):
        home.tick(7 * 3600)
    ((kind, text),) = home.told()
    assert kind == notify.ATTENTION and words in text and "NOT sent" in text.splitlines()[0]
    check = home.away.health()
    assert not check.ok and check.notified
    home.pc.refuse = ""
    home.tick(7 * 3600)
    assert [k for k, _ in home.told()] == [notify.ATTENTION, notify.RECOVERY]
    assert home.away.health().ok


def test_with_the_watchdog_it_announces_the_end(home: Home) -> None:
    home.plugin.ctx._all_plugins.append(                # type: ignore[attr-defined]
        types.SimpleNamespace(ctx=types.SimpleNamespace(name="self_check")))
    home.plugin.ctx.events = Mock()
    home.make()
    home.pc.old = True
    home.tick()
    home.tick(700)
    home.plugin.ctx.events.publish.assert_called_once_with(notify.HEALTH_ALERTED, {"check": CHECK})
    home.pc.old = False
    home.tick(7 * 3600)
    assert len(home.told()) == 1 and home.away._read()["told"] == ""


def test_an_older_agent_needs_an_update(home: Home) -> None:
    home.make()
    home.pc.old = True
    home.tick()
    home.tick(700)
    assert "needs an update" in home.told()[0][1] and home.pc.calls == ["list", "list"]


def test_a_copy_older_than_two_weeks_is_told_once(home: Home) -> None:
    home.make()
    home.tick()
    home.state = "off"
    home.tick(13.9 * DAY_S)
    assert home.told() == []
    home.make()
    home.tick(0.2 * DAY_S)
    home.tick(DAY_S)
    ((kind, text),) = home.told()
    assert kind == notify.ATTENTION and "too old" in text.splitlines()[0]
    home.state = "on"
    home.tick()
    assert home.told()[-1][0] == notify.RECOVERY and len(home.told()) == 2


def test_never_one_at_all_is_late_too(home: Home) -> None:
    home.make()
    home.state = "off"
    home.tick(15 * DAY_S)
    assert "none yet" in home.told()[0][1].splitlines()[0]


def test_a_message_that_does_not_go_out_is_sent_again(home: Home) -> None:
    home.make()
    home.state = "off"
    home.notifier.notify.return_value = False
    home.tick(15 * DAY_S)
    home.notifier.notify.return_value = True
    home.tick(300)
    home.tick(300)
    assert len(home.told()) == 2


def test_snapshot_and_its_button(home: Home) -> None:
    send_to = home.notifier.send_to
    home.plugin.on_command("/snapshot", "", 42)
    text = send_to.call_args.args[1]
    assert "🔐 Copy on Gaming PC: none yet" in text
    button = send_to.call_args.kwargs["buttons"][0][0]
    assert button == {"text": "🔐 Send a copy now", "callback_data": "self_backup:away"}

    home.pc.on = False
    home.plugin.on_callback("self_backup:away", 42, 2, "cb")
    assert "off or asleep" in send_to.call_args.args[1]
    assert home.away._read()["wanted"] is True
    home.pc.on, home.pc.refuse = True, "disk_full"
    home.plugin.on_callback("self_backup:away", 42, 2, "cb")
    assert "NOT stored" in send_to.call_args.args[1] and home.told() == []
    home.pc.refuse = ""
    home.plugin.on_callback("self_backup:away", 42, 2, "cb")
    assert send_to.call_args.args[1].startswith("✅ 🔐 Copy on Gaming PC: ")
    home.pc.refuse = "today"
    home.make(home.now + 10**8)
    home.plugin.on_callback("self_backup:away", 42, 2, "cb")
    assert "one copy a day" in send_to.call_args.args[1]
    home.pc.refuse = ""
    home.tick()                                         # wanted: goes by itself
    assert len(home.pc.kept) == 2 and not home.away._read()["wanted"]


# ─── the client ─────────────────────────────────────────────────

def test_the_client_sends_only_a_size_and_a_hash(tmp_path: Path) -> None:
    ran: list = []

    def runner(argv: list[str], **kw: Any) -> Any:
        ran.append((argv[-1], None if isinstance(kw["stdin"], int) else kw["stdin"].read(), kw["timeout"]))
        return subprocess.CompletedProcess(argv, *answer)

    answer: list = [64, "", "netsentry-pc-agent: that action is not on the list"]
    agent = PcAgent("pc.example", "user", "/key", runner=runner)
    source, sha = io.BytesIO(b"\x00\xff\n"), "a" * 64
    assert agent.backup_put(source, 10, sha).refused
    assert ran == [(f"backup put 10 {sha}", b"AP8K\n", 128)]
    for size, text in ((0, sha), (-1, sha), (10, "A" * 64), (10, sha + " x"), (10, f"{sha}\n")):
        assert agent.backup_put(source, size, text).outcome == FAULT
    assert agent.run(f"backup put 10 {sha}").outcome == FAULT       # only with its file
    assert agent.run("backup get").outcome == FAULT and len(ran) == 1
    for answer[0] in (64, 1):                           # 1: PowerShell is the PC's shell for SSH
        reply, found = agent.backups()
        assert reply.refused and found is None
    answer[2] = "something else"
    assert not agent.backups()[0].refused


def test_an_odd_list_is_not_believed() -> None:
    newest = {"time": "2026-12-07T09:00:00Z", "size": 5, "sha256": "a" * 64}
    assert parse_backups({"ok": True, "count": 0, "newest": None}) == BackupCopies(0, None, 0, "")
    assert parse_backups({"ok": True, "count": 2, "newest": newest}) is not None
    for data in (None, {}, {"ok": True, "count": 1, "newest": None},
                 {"ok": True, "count": 0, "newest": newest}, {"ok": True, "count": True, "newest": newest},
                 {"ok": True, "count": 1, "newest": {**newest, "size": "5"}},
                 {"ok": True, "count": 1, "newest": {**newest, "sha256": "x"}},
                 {"ok": True, "count": 1, "newest": {**newest, "time": "now"}}):
        assert parse_backups(data) is None, data


# ─── the real age ───────────────────────────────────────────────

@real_age
def test_the_real_age_opens_it_again(tmp_path: Path) -> None:
    home = Home(tmp_path)
    home.away._find_age = lambda: AGE
    path = home.make()
    home.tick()
    (tmp_path / "copy.age").write_bytes(home.pc.kept[0])
    out = subprocess.run([str(AGE), "-d", "-i", "-", str(tmp_path / "copy.age")],
                         input=SECRET.encode() + b"\n", capture_output=True)
    assert out.returncode == 0 and out.stdout == path.read_bytes()
    public = subprocess.run([str(KEYGEN), "-y"], input=SECRET.encode() + b"\n", capture_output=True)
    assert public.stdout.decode().strip() == PUBLIC


@windows
@real_age
def test_from_the_backup_to_the_pcs_disk(tmp_path: Path) -> None:
    """The real age, the real agent in Windows PowerShell, the real client. Only ssh is not."""
    (tmp_path / "pc").mkdir()
    pc = BackupPc(tmp_path / "pc")
    home = Home(tmp_path, pc=pc.agent())
    home.away._find_age = lambda: AGE
    path = home.make()
    home.tick()
    assert "none yet" not in home.line(), home.line()
    (name,) = pc.files()
    out = subprocess.run([str(AGE), "-d", "-i", "-", str(pc.folder / name)],
                         input=SECRET.encode() + b"\n", capture_output=True)
    assert out.stdout == path.read_bytes()
    home.make(NOW + 10)
    home.away._change(wanted=True)
    home.tick(60)
    assert len(pc.files()) == 1 and home.away._read()["wanted"] is True      # one a day
    pc.at("2026-12-08T09:00:00")
    home.tick(7 * 3600)
    assert len(pc.files()) == 2 and not home.away._read()["wanted"]
