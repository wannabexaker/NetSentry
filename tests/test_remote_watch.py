"""Remote-access watch: tailscale status parsing, new tailnet devices, session
start/end, Back to Home on the router, and graceful degradation. Plus the
router-side parsers it and the alarm rely on (/ip service, /ip cloud, logins)."""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from netsentry.core import router as rt
from netsentry.core import tailscale as ts
from netsentry.core.plugin import PluginContext
from netsentry.plugins.remote_watch import RemoteWatchPlugin

# ─── fixtures from the router (pretty-print, RouterOS v7) ──────────

SERVICE_DETAIL = """\
Flags: X - DISABLED, I - INVALID; D - DYNAMIC
 0 X  name="telnet" port=23 address="" vrf=main max-sessions=20

 1 X  name="ftp" port=21 address="" vrf=main max-sessions=20

 2    name="www" port=80 address=192.0.2.0/24 vrf=main
      max-sessions=20

 3    name="ssh" port=22 address=192.0.2.0/24 vrf=main max-sessions=20

 4 X  name="www-ssl" port=443 address="" certificate=none tls-version=any
      vrf=main max-sessions=20

 5    name="api" port=8728 address="" vrf=main max-sessions=20

 6    name="winbox" port=8291 address=192.0.2.0/24 vrf=main max-sessions=20

 7    name="api-ssl" port=8729 address=192.0.2.0/24 certificate=none
      tls-version=any vrf=main max-sessions=20
"""

SERVICE_TERSE = """\
 0 X name=telnet port=23 address= vrf=main max-sessions=20
 1   name=ssh port=22 address=192.0.2.0/24 vrf=main max-sessions=20
"""

CLOUD = """\
          ddns-enabled: no
  ddns-update-interval: none
           update-time: no
      back-to-home-vpn: revoked-and-disabled
                status: unknown
"""


def test_ip_services_parse_flags_and_wrapped_entries() -> None:
    assert rt.parse_ip_services(SERVICE_DETAIL) == {
        "telnet": True, "ftp": True, "www": False, "ssh": False, "www-ssl": True,
        "api": False, "winbox": False, "api-ssl": False}
    assert rt.parse_ip_services(SERVICE_TERSE) == {"telnet": True, "ssh": False}
    assert rt.parse_ip_services("") == {}


def test_cloud_and_logins_parse() -> None:
    assert rt.parse_cloud(CLOUD)["back-to-home-vpn"] == "revoked-and-disabled"
    lines = ["2026-12-11 03:12:44 system,info,account user admin logged in from "
             "192.0.2.10 via winbox",
             "03:13:00 system,info,account user admin logged out from 192.0.2.10 via winbox",
             "03:14:00 system,error,critical login failure for user x from 192.0.2.9 via ssh",
             "03:15:00 system,info,account user svc logged in from 192.0.2.5 via ssh"]
    logins = rt.parse_logins(lines)
    assert [(x.user, x.address, x.via) for x in logins] == [
        ("admin", "192.0.2.10", "winbox"), ("svc", "192.0.2.5", "ssh")]


class _Ssh(rt.MikroTikRouter):
    def __init__(self, answers: list[str]) -> None:
        super().__init__("192.0.2.1", "svc", "/dev/null")
        self.answers = answers
        self.commands: list[str] = []

    def _ssh_with_stderr(self, command: str, timeout: int = 10):
        self.commands.append(command)
        return 0, self.answers.pop(0) if self.answers else "", ""


def test_set_ip_services_writes_then_reads_back_and_never_touches_ssh() -> None:
    after = SERVICE_DETAIL.replace(' 5    name="api"', ' 5 X  name="api"')
    r = _Ssh(["", after])
    assert r.set_ip_services({"api": True})
    assert r.commands[0] == '/ip service set [find name="api"] disabled=yes'
    r = _Ssh(["", SERVICE_DETAIL])
    assert not r.set_ip_services({"api": True})           # did not take
    r = _Ssh([])
    assert not r.set_ip_services({"ssh": True, "api": True}) and r.commands == []
    assert not r.set_ip_services({"api;/system reboot": True}) and r.commands == []


def test_bth_disable_reads_back() -> None:
    r = _Ssh(["", CLOUD])
    assert r.bth_disable()
    assert r.commands[0] == "/ip cloud set back-to-home-vpn=revoked-and-disabled"
    r = _Ssh(["", CLOUD.replace("revoked-and-disabled", "enabled")])
    assert not r.bth_disable()


# ─── tailscale status ──────────────────────────────────────────────

def _status(*peers: dict, state: str = "Running") -> dict:
    return {"BackendState": state, "Self": {"HostName": "pi"},
            "Peer": {f"nodekey:{p['ID']}": p for p in peers}}


def _peer(node: str, name: str, *, active=False, rx=0, tx=0, online=True,
          os_="android", ip="100.64.0.5") -> dict:
    return {"ID": node, "HostName": name, "DNSName": f"{name}.tailnet.example.", "OS": os_,
            "TailscaleIPs": [ip, "fd7a:115c:a1e0::5"], "Online": online, "Active": active,
            "RxBytes": rx, "TxBytes": tx, "LastSeen": "2026-12-11T01:00:00Z"}


def test_peers_are_parsed_and_cleaned() -> None:
    nameless = dict(_peer("n2", "", os_="windows"), DNSName="desk.tailnet.example.")
    data = _status(_peer("n1", "phone‮<b>"), nameless)
    peers = ts.parse_peers(data)
    names = {p.id: p for p in peers}
    assert names["n1"].name == "phone <b>" and names["n1"].ip == "100.64.0.5"
    assert names["n2"].name == "desk" and names["n2"].os == "windows"   # from DNSName
    assert ts.parse_peers({"Peer": "x"}) == [] and ts.parse_peers(None) == []


@pytest.mark.parametrize("behaviour,problem", [
    (FileNotFoundError(), ts.MISSING),
    (PermissionError(), ts.DENIED),
    (subprocess.TimeoutExpired("tailscale", 5), ts.FAILED),
    (SimpleNamespace(returncode=1, stdout=b"", stderr=b"permission denied"), ts.DENIED),
    (SimpleNamespace(returncode=1, stdout=b"", stderr=b"Tailscale is stopped."), ts.STOPPED),
    (SimpleNamespace(returncode=0, stdout=json.dumps({"BackendState": "NeedsLogin"}).encode(),
                     stderr=b""), ts.STOPPED),
    (SimpleNamespace(returncode=0, stdout=b"garbage", stderr=b""), ts.FAILED),
], ids=["missing", "oserror", "timeout", "denied", "stopped", "needs_login", "garbage"])
def test_read_status_says_why(behaviour, problem) -> None:
    def runner(argv, **kw):
        assert argv == ["tailscale", "status", "--json"] and kw.get("timeout")
        if isinstance(behaviour, Exception):
            raise behaviour
        return behaviour

    assert ts.read_status(runner=runner) == (None, problem)


# ─── the plugin ────────────────────────────────────────────────────

class Notifier:
    def __init__(self) -> None:
        self.notes: list[tuple[str, str]] = []
        self.sent: list = []

    def notify(self, kind, text, *, buttons=None, **_):
        self.notes.append((kind, text))
        return True

    def send_to(self, chat_id, text, *, buttons=None, **_):
        self.sent.append(text)
        return True


class Router:
    def __init__(self) -> None:
        self.cloud: dict | None = {"back-to-home-vpn": "revoked-and-disabled"}

    def cloud_settings(self):
        return self.cloud


class Bus:
    def __init__(self) -> None:
        self.events: list = []

    def publish(self, name, payload):
        self.events.append((name, payload))

    def subscribe(self, *a):
        pass


def _watch(tmp_path: Path) -> tuple[RemoteWatchPlugin, dict]:
    ctx = PluginContext(name="remote_watch", config={}, router=Router(), notifier=Notifier(),
                        vault=None, logger=logging.getLogger("test.rw"),
                        state_dir=str(tmp_path), events=Bus())
    p = RemoteWatchPlugin(ctx)
    p.on_load()
    feed = {"status": _status(), "problem": "", "now": 1000.0}
    p._read = lambda: (None, feed["problem"]) if feed["problem"] else (feed["status"], "")
    p._now = lambda: feed["now"]
    ctx._all_plugins = [p]  # type: ignore[attr-defined]
    return p, feed


def test_the_first_read_learns_then_a_new_device_is_urgent(tmp_path: Path) -> None:
    p, feed = _watch(tmp_path)
    feed["status"] = _status(_peer("n1", "laptop"))
    p.poll()
    assert p.notifier.notes == []
    feed["status"] = _status(_peer("n1", "laptop"), _peer("n2", "stranger", os_="linux"))
    feed["now"] += 60
    p.poll()
    kind, text = p.notifier.notes[-1]
    assert kind == "urgent" and text.startswith("🚨 New device in your tailnet — stranger")
    assert "linux" in text and "100.64.0.5" in text
    events = p.ctx.events.events
    assert events[-1][0] == "security.event" and events[-1][1]["high"] is True
    p.poll()                                                   # told once
    assert len(p.notifier.notes) == 1


def test_a_session_starts_once_and_ends_with_a_summary(tmp_path: Path) -> None:
    p, feed = _watch(tmp_path)
    feed["status"] = _status(_peer("n1", "phone", rx=100))
    p.poll()
    feed["now"] += 60
    feed["status"] = _status(_peer("n1", "phone", active=True, rx=50_000, tx=20_000))
    p.poll()
    kind, text = p.notifier.notes[-1]
    assert kind == "attention" and text.startswith("🔌 phone connected — over Tailscale")
    assert "android" in text and "100.64.0.5" in text
    for _ in range(3):                                         # still talking: no repeat
        feed["now"] += 60
        p.poll()
    assert len(p.notifier.notes) == 1
    assert "phone" in p.screen()[0] and "connected now" in p.screen()[0]
    feed["status"] = _status(_peer("n1", "phone", active=False, rx=50_000, tx=20_000))
    for _ in range(6):
        feed["now"] += 60
        p.poll()
    kind, text = p.notifier.notes[-1]
    assert kind == "info" and "phone went quiet" in text and "→" in text
    assert len(p.notifier.notes) == 2
    feed["now"] += 60                                          # traffic after idle = new session
    feed["status"] = _status(_peer("n1", "phone", rx=90_000, tx=20_000))
    p.poll()
    assert p.notifier.notes[-1][1].startswith("🔌 phone connected")


def test_back_to_home_on_alerts_once_and_recovers(tmp_path: Path) -> None:
    p, feed = _watch(tmp_path)
    p.check_bth()
    assert p.notifier.notes == []
    p.router.cloud = {"back-to-home-vpn": "enabled"}
    p.check_bth()
    p.check_bth()
    assert [k for k, _ in p.notifier.notes] == ["urgent"]
    assert "Back to Home VPN is on — enabled" in p.notifier.notes[0][1]
    assert p.ctx.events.events[-1][1]["title"] == "Back to Home VPN is enabled"
    assert not p.health()[-1].ok
    p.router.cloud = None                                      # router silent: no change
    p.check_bth()
    p.router.cloud = {"back-to-home-vpn": "revoked-and-disabled"}
    p.check_bth()
    assert p.notifier.notes[-1][0] == "recovery"
    assert "off (revoked-and-disabled)" in p.screen()[0]


def test_missing_tailscale_is_reported_by_health_not_guessed(tmp_path: Path) -> None:
    p, feed = _watch(tmp_path)
    feed["problem"] = ts.MISSING
    p.poll()
    checks = p.health()
    assert checks[0].name == "Tailscale watch" and not checks[0].ok
    assert "not installed" in checks[0].detail
    assert "can't be read" in p.screen()[0]
    assert p.notifier.notes == []
