"""Per-device internet modes (/internet) — router commands, reconciliation, buttons."""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netsentry.core.events import EventBus
from netsentry.core.plugin import PluginContext
from netsentry.core.router import (
    MODE_RULES,
    DhcpLease,
    MikroTikRouter,
    ModeBlock,
    ModeSnapshot,
    allow_entry,
    mac_from_id,
    mac_id,
    mode_apply_script,
    mode_order_ok,
    mode_rule_specs,
    parse_mode_blocks,
    parse_mode_snapshot,
)
from netsentry.plugins.device_modes import DeviceModesPlugin

AC = "AA:BB:CC:00:00:01"           # an IoT device on the configured network
PLUG = "AA:BB:CC:00:00:02"
NEWBIE = "AA:BB:CC:00:00:03"
OTHER = "DE:AD:BE:00:00:04"         # on a network that is not listed
CHAT = 42
T0 = datetime(2026, 12, 6, 12, 0).timestamp()


# ─── the router commands ─────────────────────────────────────────

def _router(*answers: str, rc: int = 0) -> tuple[MikroTikRouter, list[str]]:
    router = MikroTikRouter("192.0.2.1", "netsentry", "key")
    commands: list[str] = []
    replies = list(answers)

    def fake_ssh(command: str, timeout: int = 10) -> tuple[int, str]:
        commands.append(command)
        return rc, replies.pop(0) if replies else ""

    router._ssh = fake_ssh  # type: ignore[method-assign]
    return router, commands


def test_mac_ids_round_trip_and_refuse_anything_else() -> None:
    assert mac_id("aa:bb:cc:00:00:01") == "aabbcc000001"
    assert mac_from_id("aabbcc000001") == AC
    assert mac_id("not-a-mac") is None
    assert mac_from_id("AABBCC000001") is None and mac_from_id("aabbcc00000") is None


def test_home_rules_drop_new_connections_that_do_not_go_home() -> None:
    specs = mode_rule_specs(AC.lower(), "home")
    base = f"chain=forward connection-state=new src-mac-address={AC}"
    assert specs == [
        f'{base} dst-address-list=!ns-home action=log limit=6/1m,3:packet '
        f'log-prefix="NS-MODE-aabbcc000001"',
        f"{base} dst-address-list=!ns-home action=drop",
    ]


def test_filtered_accepts_its_allow_list_first() -> None:
    specs = mode_rule_specs(AC, "filtered")
    assert specs[0].endswith("dst-address-list=ns-allow-aabbcc000001 action=accept")
    assert specs[1:] == mode_rule_specs(AC, "home")


def test_quarantine_drops_everything_new_and_logs_under_its_own_prefix() -> None:
    specs = mode_rule_specs(AC, "quarantine")
    assert len(specs) == 2 and all("dst-address-list" not in s for s in specs)
    assert 'log-prefix="NS-QUAR-aabbcc000001"' in specs[0] and specs[1].endswith("action=drop")


@pytest.mark.parametrize("mode", ["home", "filtered", "quarantine"])
def test_apply_script_keeps_the_block_in_order(mode: str) -> None:
    script = mode_apply_script(AC, mode)
    # the fixed rules: anchor at the top first, then free above it
    anchor = script.index('comment="netsentry-mode anchor" place-before=($top->0)')
    free = script.index('comment="netsentry-mode free" place-before=($top->0)')
    assert anchor < free
    assert "find dynamic=no" in script                    # never placed against a dynamic rule
    # every device rule goes right above the anchor, in order
    adds = script.count(f'comment="netsentry-mode aabbcc000001 {mode}" place-before=($a->0)')
    assert adds == MODE_RULES[mode]
    assert 'remove [find comment~"^netsentry-mode aabbcc000001 "]' in script
    assert f"$had != {MODE_RULES[mode]} || $tot != {MODE_RULES[mode]}" in script
    assert script.endswith('[:len [/ip firewall filter find comment~"^netsentry-mode aabbcc000001 "]])')


@pytest.mark.parametrize("answer, rc, result", [
    ("MODE 0 2 2\n", 0, "added"),
    ("MODE 2 2 2\n", 0, "exists"),
    ("MODE 1 2 2\n", 0, "added"),           # half there: rewritten
    ("MODE 0 1 1\n", 0, "failed"),          # one rule missing after the write
    ("MODE 0 2 3\n", 0, "failed"),          # a leftover rule of another mode
    ("MODE 0 2 2\n", 1, "failed"),
    ("bad command name filter\n", 0, "failed"),
    ("", 0, "failed"),
])
def test_apply_result_is_what_the_router_reads_back(answer: str, rc: int, result: str) -> None:
    router, _ = _router(answer, rc=rc)
    assert router.device_mode_apply(AC, "home") == result


def test_online_removes_only_this_devices_rules_and_lists() -> None:
    router, commands = _router("MODE-OFF 0 0\n")
    assert router.device_mode_apply(AC, "online") == "removed"
    (cmd,) = commands
    assert cmd.startswith('/ip firewall filter remove [find comment~"^netsentry-mode aabbcc000001 "]')
    assert 'list="ns-allow-aabbcc000001" comment~"^netsentry-mode aabbcc000001 " dynamic=no' in cmd
    assert 'remove [find list=ns-free comment="netsentry-mode aabbcc000001 free"]' in cmd
    still, _ = _router("MODE-OFF 1 0\n")
    assert still.device_mode_apply(AC, "online") == "failed"


@pytest.mark.parametrize("call", [
    lambda r: r.device_mode_apply("not-a-mac", "home"),
    lambda r: r.device_mode_apply(AC + "; /system reset", "home"),
    lambda r: r.device_mode_apply(AC, "everything"),
    lambda r: r.device_mode_allow(AC, ["example.com", 'x"; /system reset']),
    lambda r: r.device_mode_allow(AC, ["0.0.0.0/0"]),
    lambda r: r.device_mode_allow(AC, ["2001:db8::1"]),
    lambda r: r.device_mode_allow(AC, [f"h{i}.example.com" for i in range(33)]),
    lambda r: r.device_mode_allow("nope", ["example.com"]),
    lambda r: r.device_mode_home(["192.0.2.10", "$(evil)"]),
    lambda r: r.device_mode_free(AC, "10.0.0.300", 3600),
    lambda r: r.device_mode_free(AC, "10.0.0.5", 10),
    lambda r: r.device_mode_free(AC, "10.0.0.5", 8 * 86400),
    lambda r: r.device_mode_free("nope", "10.0.0.5", 3600),
    lambda r: r.device_mode_unfree("nope"),
    lambda r: r.device_mode_drop_connections("10.0.0.5:80"),
])
def test_bad_input_never_reaches_the_router(call) -> None:
    router, commands = _router("MODE 0 2 2\n")
    assert call(router) in (False, "failed")
    assert commands == []


@pytest.mark.parametrize("value, entry", [
    ("Example.COM.", "example.com"),
    ("api.cloud.example.net", "api.cloud.example.net"),
    ("203.0.113.7", "203.0.113.7"),
    ("203.0.113.7/32", "203.0.113.7"),
    ("203.0.113.9/24", "203.0.113.0/24"),
    ("10.0.0.0/7", None),
    ("1.2.3", None),
    ("localhost", None),
    ("-bad.example.com", None),
    ("exa mple.com", None),
    ("", None),
])
def test_allow_entries_are_normalised_or_refused(value: str, entry: str | None) -> None:
    assert allow_entry(value) == entry


def test_allow_list_sync_adds_what_is_missing_and_removes_what_is_extra() -> None:
    router, commands = _router("ADDR old.example.com\nADDR 203.0.113.7\nADDR-END\n", "ADDR 2\n")
    assert router.device_mode_allow(AC, ["203.0.113.7", "Example.com"]) is True
    listing, write = commands
    sel = ('list="ns-allow-aabbcc000001" comment="netsentry-mode aabbcc000001 allow" '
           'dynamic=no')
    assert f"find {sel}" in listing
    assert f'/ip firewall address-list remove [find {sel} address="old.example.com"]' in write
    assert ('/ip firewall address-list add list="ns-allow-aabbcc000001" address="example.com" '
            'comment="netsentry-mode aabbcc000001 allow"') in write
    assert "203.0.113.7" not in write                    # already there: untouched

    short, _ = _router("ADDR-END\n", "ADDR 1\n")
    assert short.device_mode_allow(AC, ["a.example.com", "b.example.com"]) is False
    unread, commands = _router("ADDR a.example.com\n")
    assert unread.device_mode_allow(AC, ["a.example.com"]) is False and len(commands) == 1


def test_home_list_uses_its_own_comment() -> None:
    router, commands = _router("ADDR-END\n", "ADDR 1\n")
    assert router.device_mode_home(["192.0.2.10"]) is True
    assert 'add list="ns-home" address="192.0.2.10" comment="netsentry-mode home"' in commands[1]


def test_timed_online_list_entry_expires_on_the_router() -> None:
    router, commands = _router("FREE 1\n")
    assert router.device_mode_free(AC, "10.0.0.5", 3600) is True
    assert ('/ip firewall address-list add list=ns-free address=10.0.0.5 timeout=3600s '
            'comment="netsentry-mode aabbcc000001 free"') in commands[0]
    assert 'comment="netsentry-mode free"' in commands[0]        # the accept rule exists
    gone, commands = _router("FREE 0\n")
    assert gone.device_mode_unfree(AC) is True
    assert commands[0].startswith(
        '/ip firewall address-list remove [find list=ns-free comment="netsentry-mode aabbcc000001 free"]')


def test_cutting_open_connections_matches_the_address_with_or_without_port() -> None:
    router, commands = _router("DROPPED\n")
    assert router.device_mode_drop_connections("10.0.0.5") is True
    assert commands == [':do { /ip firewall connection remove '
                        '[find src-address~"^10[.]0[.]0[.]5(:|\\$)"] } on-error={}; '
                        ':put "DROPPED"']


def test_clear_touches_only_netsentry_mode_entries() -> None:
    router, commands = _router("CLEAR 0\n")
    assert router.device_mode_clear() is True
    assert commands[0].count('comment~"^netsentry-mode"') == 4
    rules_only, commands = _router("CLEAR 0\n")
    assert rules_only.device_mode_clear(rules_only=True)
    assert "address-list" not in commands[0]


SNAPSHOT = "\n".join([
    "R|true|special dummy rule to show fasttrack counters",
    "R|false|netsentry-mode free",
    "R|false|netsentry-mode aabbcc000001 home",
    "R|false|netsentry-mode aabbcc000001 home",
    "R|false|netsentry-mode aabbcc000002 filtered",
    "R|false|netsentry-mode aabbcc000002 filtered",
    "R|false|netsentry-mode aabbcc000002 filtered",
    "R|false|netsentry-mode anchor",
    "R|false|defconf: accept established,related, untracked",
    "R|false|",
    "A|false|ns-home|192.0.2.10|netsentry-mode home",
    "A|false|ns-allow-aabbcc000002|example.com|netsentry-mode aabbcc000002 allow",
    "A|true|ns-allow-aabbcc000002|203.0.113.80|netsentry-mode aabbcc000002 allow",
    "A|true|ns-free|10.0.0.5|netsentry-mode aabbcc000001 free",
    "A|false|ns-allow-aabbcc000009|evil.example|netsentry-mode aabbcc000002 allow",
    "MODES-END",
])


def test_snapshot_reads_rules_lists_and_order() -> None:
    snap = parse_mode_snapshot(SNAPSHOT)
    assert snap is not None
    assert snap.rules == {"aabbcc000001": {"home": 2}, "aabbcc000002": {"filtered": 3}}
    assert (snap.anchors, snap.free_rules, snap.order_ok) == (1, 1, True)
    assert snap.home == {"192.0.2.10"}
    # the router's own resolved entries of a host name are not ours to compare
    assert snap.allow == {"aabbcc000002": {"example.com"}}
    assert snap.free == {"aabbcc000001": "10.0.0.5"}
    assert parse_mode_snapshot(SNAPSHOT.replace("MODES-END", "")) is None


@pytest.mark.parametrize("order, ok", [
    ([], True),
    (["netsentry-mode free", "netsentry-mode aabbcc000001 home", "netsentry-mode anchor",
      "other"], True),
    (["other", "netsentry-mode free", "netsentry-mode anchor"], False),       # above us
    (["netsentry-mode free", "other", "netsentry-mode anchor"], False),       # inside the block
    (["netsentry-mode free", "netsentry-mode anchor",
      "netsentry-mode aabbcc000001 home"], False),                            # below the anchor
    (["netsentry-mode aabbcc000001 home", "netsentry-mode free",
      "netsentry-mode anchor"], False),                                       # above free
    (["netsentry-mode aabbcc000001 home"], False),                            # no anchor
    (["netsentry-mode free", "netsentry-mode anchor", "netsentry-mode anchor"], False),
])
def test_order_check(order: list[str], ok: bool) -> None:
    assert mode_order_ok([(False, c) for c in order]) is ok
    # dynamic rules above the block do not count
    assert mode_order_ok([(True, "dyn")] + [(False, c) for c in order]) is ok


def test_refused_connections_are_read_from_the_log() -> None:
    log = "\n".join([
        "2026-12-06 11:58:01 firewall,info NS-MODE-aabbcc000001 forward: in:bridge "
        "out:ether1, connection-state:new src-mac aa:bb:cc:00:00:01, proto TCP (SYN), "
        "10.0.0.5:51234->203.0.113.7:8883, len 60",
        "2026-12-06 11:58:09 firewall,info NS-QUAR-aabbcc000002 forward: in:bridge "
        "out:ether1, connection-state:new src-mac aa:bb:cc:00:00:02, proto ICMP (type 8, "
        "code 0), 10.0.0.6->198.51.100.1, len 84",
        "2026-12-06 11:58:10 system,info something else NS-MODE- mentioned",
    ])
    first, second = parse_mode_blocks(log)
    assert first == ModeBlock(datetime(2026, 12, 6, 11, 58, 1), "aabbcc000001", False, "tcp",
                              "10.0.0.5", "203.0.113.7", 8883)
    assert (second.quarantine, second.protocol, second.dst, second.dst_port) == \
        (True, "icmp", "198.51.100.1", None)
    router, commands = _router(log)
    assert len(router.device_mode_blocks() or []) == 2
    assert commands == ['/log print without-paging where message~"NS-(MODE|QUAR)-"']


# ─── the plugin ──────────────────────────────────────────────────

class FakeRouter:
    """Holds the mode rules the way the router would; records every write."""

    def __init__(self) -> None:
        self.rules: dict[str, dict[str, int]] = {}
        self.allow: dict[str, set[str]] = {}
        self.home: set[str] = set()
        self.free: dict[str, str] = {}
        self.structure = False
        self.order_ok = True
        self.reachable = True
        self.writes: list[tuple] = []
        self.dropped: list[str] = []
        self.blocks: list[ModeBlock] = []
        self.leases = [DhcpLease(AC, "10.0.0.5", "tcl-ac"),
                       DhcpLease(PLUG, "10.0.0.6", "plug-1"),
                       DhcpLease(OTHER, "10.9.9.9", "laptop")]

    def dhcp_leases(self) -> list[DhcpLease]:
        return list(self.leases)

    def arp_table(self) -> list:
        return []

    def device_mode_apply(self, mac: str, mode: str) -> str:
        self.writes.append(("apply", mac, mode))
        if not self.reachable:
            return "failed"
        mid = mac_id(mac) or ""
        if mode == "online":
            self.rules.pop(mid, None)
            self.allow.pop(mid, None)
            self.free.pop(mid, None)
            return "removed"
        want = {mode: MODE_RULES[mode]}
        had = self.rules.get(mid) == want and self.structure
        self.rules[mid] = want
        self.structure = True
        return "exists" if had else "added"

    def device_mode_allow(self, mac: str, entries: list[str]) -> bool:
        self.writes.append(("allow", mac, tuple(entries)))
        if not self.reachable:
            return False
        if entries:
            self.allow[mac_id(mac) or ""] = set(entries)
        else:
            self.allow.pop(mac_id(mac) or "", None)
        return True

    def device_mode_home(self, addresses: list[str]) -> bool:
        self.writes.append(("home", tuple(addresses)))
        self.home = set(addresses)
        return self.reachable

    def device_mode_free(self, mac: str, ip: str, seconds: int) -> bool:
        self.writes.append(("free", mac, ip, seconds))
        self.free[mac_id(mac) or ""] = ip
        return self.reachable

    def device_mode_unfree(self, mac: str) -> bool:
        self.writes.append(("unfree", mac))
        self.free.pop(mac_id(mac) or "", None)
        return self.reachable

    def device_mode_drop_connections(self, ip: str) -> bool:
        self.dropped.append(ip)
        return True

    def device_mode_clear(self, rules_only: bool = False) -> bool:
        self.writes.append(("clear", rules_only))
        self.rules, self.structure, self.order_ok = {}, False, True
        if not rules_only:
            self.allow, self.home, self.free = {}, set(), {}
        return True

    def device_mode_snapshot(self) -> ModeSnapshot | None:
        if not self.reachable:
            return None
        n = 1 if self.structure else 0
        return ModeSnapshot(rules={k: dict(v) for k, v in self.rules.items()}, anchors=n,
                            free_rules=n, order_ok=self.order_ok, home=set(self.home),
                            allow={k: set(v) for k, v in self.allow.items()},
                            free=dict(self.free))

    def device_mode_blocks(self) -> list[ModeBlock] | None:
        return list(self.blocks) if self.reachable else None


class Namer:
    """Stands in for lan_scanner: names (tags) by MAC."""

    def __init__(self, tags: dict[str, str]) -> None:
        self.tags = dict(tags)
        self.ctx = SimpleNamespace(name="lan_scanner")

    def tag_for(self, mac: str) -> str | None:
        return self.tags.get(mac)

    def set_tag(self, mac: str, name: str) -> None:
        self.tags[mac] = name


class Env:
    def __init__(self, tmp_path: Path, config: dict | None = None,
                 tags: dict[str, str] | None = None) -> None:
        self.router = FakeRouter()
        self.events = EventBus()
        self.changes: list[dict] = []
        self.events.subscribe("router.config.expected_change", self.changes.append)
        ctx = PluginContext(
            name="device_modes",
            config=config if config is not None else
            {"networks": ["10.0.0.0/24"], "home_addresses": ["192.0.2.10"]},
            router=self.router, notifier=Mock(), vault=Mock(),  # type: ignore[arg-type]
            logger=logging.getLogger("test.device_modes"), state_dir=str(tmp_path),
            events=self.events)
        self.plugin = DeviceModesPlugin(ctx)
        self.plugin.on_load()
        self.clock = [T0]
        self.plugin._now = lambda: self.clock[0]  # type: ignore[method-assign]
        self.namer = Namer(tags or {AC: "Kitchen AC"})
        ctx._all_plugins = [self.plugin, self.namer]  # type: ignore[attr-defined]
        self.notifier = self.plugin.notifier

    def state(self) -> dict:
        return self.plugin._load()

    def press(self, data: str) -> tuple[str, list[dict]]:
        self.notifier.edit_message.reset_mock()
        self.notifier.send_to.reset_mock()
        self.plugin.on_callback(f"device_modes:{data}", CHAT, 7, "cb1")
        call = self.notifier.edit_message.call_args or self.notifier.send_to.call_args
        return call.args[2] if call.args[2:] else call.args[1], \
            [b for row in (call.kwargs.get("buttons") or []) for b in row]


@pytest.fixture()
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def _texts(buttons: list[dict]) -> list[str]:
    return [b["text"] for b in buttons]


def test_nothing_is_written_at_start(env: Env) -> None:
    assert env.router.writes == []
    env.plugin.reconcile()                   # empty state, empty router: still nothing
    assert env.router.writes == [] and env.changes == []
    assert env.plugin.health()[0].ok


def test_home_only_writes_rules_cuts_connections_and_remembers(env: Env) -> None:
    ok, note = env.plugin.set_mode(AC.lower(), "home")

    assert ok and note == "✅ Kitchen AC is now Home only. Open connections were cut."
    assert env.router.writes == [("home", ("192.0.2.10",)), ("apply", AC, "home")]
    assert env.router.dropped == ["10.0.0.5"]
    rec = env.state()["devices"][AC]
    assert (rec["mode"], rec["by"], rec["changed"]) == ("home", "you", T0)
    assert env.changes == [{"source": "device_modes"}]


def test_a_refused_write_changes_nothing(env: Env) -> None:
    env.router.reachable = False
    ok, note = env.plugin.set_mode(AC, "quarantine")
    assert not ok and "Nothing changed" in note
    assert env.state() == {} and env.router.dropped == [] and env.changes == []


def test_filtered_writes_the_allow_list_before_the_rules(env: Env) -> None:
    env.plugin.allow_add(AC, "Example.com")
    env.router.writes.clear()

    ok, _ = env.plugin.set_mode(AC, "filtered")

    assert ok
    assert env.router.writes[1:] == [("allow", AC, ("example.com",)), ("apply", AC, "filtered")]
    assert env.router.allow == {"aabbcc000001": {"example.com"}}


def test_leaving_filtered_removes_the_routers_list_but_keeps_ours(env: Env) -> None:
    env.plugin.allow_add(AC, "example.com")
    env.plugin.set_mode(AC, "filtered")
    env.plugin.set_mode(AC, "home")
    assert env.router.allow == {}
    assert env.state()["devices"][AC]["allow"] == ["example.com"]


def test_the_last_device_back_online_leaves_zero_rules(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.plugin.set_mode(PLUG, "quarantine")
    env.plugin.set_mode(AC, "online")
    assert ("clear", False) not in env.router.writes
    env.plugin.set_mode(PLUG, "online")
    assert env.router.writes[-1] == ("clear", False)
    assert env.state()["devices"] == {}


def test_timed_online_then_back_to_the_mode(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    ok, note = env.plugin.online_for(AC, 3600)
    assert ok and note == "✅ Kitchen AC is online until Sun 6 Dec 13:00, then Home only again."
    assert env.router.free == {"aabbcc000001": "10.0.0.5"}
    assert env.state()["devices"][AC]["free_until"] == T0 + 3600

    env.clock[0] = T0 + 1800
    env.plugin.poll()
    assert "free_until" in env.state()["devices"][AC]           # not yet

    env.router.dropped.clear()
    env.clock[0] = T0 + 3601
    env.plugin.poll()
    rec = env.state()["devices"][AC]
    assert "free_until" not in rec and rec["mode"] == "home"
    assert env.router.free == {} and env.router.dropped == ["10.0.0.5"]
    text = env.notifier.notify.call_args.args[1]
    assert text == "⏱ Kitchen AC — online time is over, Home only again."


def test_timed_online_needs_a_mode_and_an_address(env: Env) -> None:
    ok, note = env.plugin.online_for(AC, 3600)
    assert not ok and "online already" in note
    env.plugin.set_mode(AC, "quarantine")
    env.router.leases = []
    ok, note = env.plugin.online_for(AC, 3600)
    assert not ok and "has no address right now" in note and env.router.free == {}


def test_a_mode_change_ends_a_timed_online(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.plugin.online_for(AC, 86400)
    env.plugin.set_mode(AC, "quarantine")
    assert env.router.free == {} and "free_until" not in env.state()["devices"][AC]


# ─── reconciliation ──────────────────────────────────────────────

def test_reconcile_writes_back_what_is_missing(env: Env) -> None:
    env.plugin.allow_add(PLUG, "example.com")
    env.plugin.set_mode(AC, "home")
    env.plugin.set_mode(PLUG, "filtered")
    env.router.rules.pop("aabbcc000001")              # someone deleted them by hand
    env.router.allow = {}
    env.router.writes.clear()
    env.changes.clear()

    env.plugin.reconcile()

    assert ("apply", AC, "home") in env.router.writes
    assert ("allow", PLUG, ("example.com",)) in env.router.writes
    assert ("apply", PLUG, "filtered") not in env.router.writes      # those were fine
    assert env.changes and env.plugin.health()[1].ok


def test_reconcile_removes_rules_of_devices_not_in_the_state(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.router.rules["aabbcc000009"] = {"quarantine": 2}
    env.router.allow["aabbcc000009"] = {"example.com"}
    env.router.free["aabbcc000002"] = "10.0.0.6"      # a timed online nobody asked for

    env.plugin.reconcile()

    assert ("apply", "AA:BB:CC:00:00:09", "online") in env.router.writes
    assert ("unfree", PLUG) in env.router.writes
    assert set(env.router.rules) == {"aabbcc000001"} and env.router.free == {}


def test_reconcile_clears_leftovers_when_no_device_has_a_mode(env: Env) -> None:
    env.router.rules["aabbcc000001"] = {"home": 2}
    env.router.structure = True
    env.plugin.reconcile()
    assert env.router.writes == [("clear", False)] and env.router.rules == {}


def test_reconcile_rebuilds_a_block_that_is_out_of_order(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.plugin.set_mode(PLUG, "quarantine")
    env.router.order_ok = False
    env.router.writes.clear()

    env.plugin.reconcile()

    assert env.router.writes[0] == ("clear", True)
    assert ("apply", AC, "home") in env.router.writes
    assert ("apply", PLUG, "quarantine") in env.router.writes


def test_reconcile_cleans_up_an_expired_timed_online(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.plugin.online_for(AC, 3600)
    env.clock[0] = T0 + 7200          # NetSentry was down; the router expired the entry…
    env.router.writes.clear()
    env.plugin.reconcile()            # …but if it is still there, it goes
    assert ("unfree", AC) in env.router.writes


def test_health_tells_when_the_router_cannot_be_read(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.router.reachable = False
    env.plugin.reconcile()
    (check,) = env.plugin.health()
    assert not check.ok and check.name == "Internet modes: router reachable"

    env.router.reachable = True
    env.plugin.reconcile()
    router_check, rules_check = env.plugin.health()
    assert router_check.ok and rules_check.ok
    assert rules_check.detail == "1 device in a mode, rules and anchor in place"


# ─── screens and buttons ─────────────────────────────────────────

def _all_data(env: Env, mac: str) -> list[str]:
    out = []
    for text_rows in (env.plugin.list_screen(), env.plugin.device_screen(mac),
                      env.plugin.allow_screen(mac)):
        out += [b["callback_data"] for row in text_rows[1] for b in row]
    return out


def test_list_shows_only_the_configured_networks_with_their_mode(env: Env) -> None:
    env.plugin.set_mode(PLUG, "quarantine")
    env.plugin.on_command("/internet", "", CHAT)

    text = env.notifier.send_to.call_args.args[1]
    buttons = [b for row in env.notifier.send_to.call_args.kwargs["buttons"] for b in row]
    assert text.startswith("🚦 Internet per device — 2 devices")
    assert "New devices: get full internet." in text
    assert _texts(buttons) == ["🚫 plug-1", "🌐 Kitchen AC",
                               "🆕 Quarantine new devices: OFF", "🔄 Refresh"]
    assert buttons[0]["callback_data"] == "device_modes:d:aabbcc000002"


def test_device_screen_offers_every_mode_and_marks_the_current_one(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    text, buttons = env.press("d:aabbcc000001")
    assert text.startswith("🏠 Kitchen AC — Home only")
    assert _texts(buttons) == ["▸ 🏠 Home only", "🎯 Filtered", "🌐 Online 1h",
                               "🌐 Online 1 day", "🌐 Online always", "🚫 Quarantine",
                               "✏️ Allow-list", "⬅ Back"]

    text, _ = env.press("m:aabbcc000001:q")
    assert text.startswith("✅ Kitchen AC is now Quarantine.")
    assert env.plugin.mode_of(AC) == "quarantine"

    text, _ = env.press("m:aabbcc000001:1")
    assert "online until" in text and env.router.free


def test_choosing_filtered_with_an_empty_list_opens_the_list(env: Env) -> None:
    text, buttons = env.press("m:aabbcc000001:f")
    assert "for now it works like Home only" in text and "Allow-list — Kitchen AC" in text
    assert "⌨️ Type one" in _texts(buttons)


def test_every_button_fits_telegram_even_with_a_long_name(env: Env) -> None:
    long = "a" * 40 + ".very-long-subdomain.example.com"
    env.plugin.allow_add(AC, long)
    env.plugin.set_mode(AC, "filtered")
    data = _all_data(env, AC)
    assert data and all(len(d.encode()) <= 64 for d in data)
    remove = next(d for d in data if d.startswith("device_modes:x:"))
    assert remove.endswith(next(iter(env.plugin._refs)))      # travels as a reference
    env.press(remove.split(":", 1)[1])
    assert env.state()["devices"][AC]["allow"] == []
    assert env.router.allow == {}


def test_allow_list_suggests_what_the_device_used(env: Env) -> None:
    privacy = SimpleNamespace(ctx=SimpleNamespace(name="privacy"),
                              recent_domains=lambda mac, ip: ["cloud.example.com", "bad name"])
    dns = SimpleNamespace(ctx=SimpleNamespace(name="dns_privacy"),
                          recent_destinations=lambda mac, ip: [("198.51.100.53", 853)])
    env.plugin.ctx._all_plugins += [privacy, dns]  # type: ignore[attr-defined]
    env.plugin.set_mode(AC, "home")
    env.router.blocks = [ModeBlock(datetime.fromtimestamp(T0 + 60), "aabbcc000001", False,
                                   "tcp", "10.0.0.5", "203.0.113.7", 8883)]
    env.clock[0] = T0 + 120
    env.plugin.poll()

    text, buttons = env.press("a:aabbcc000001")

    assert "• cloud.example.com (looked up)" in text
    assert "• 198.51.100.53 (DNS port 853)" in text
    assert "• 203.0.113.7 (blocked port 8883)" in text
    assert "bad name" not in text
    env.press("+:aabbcc000001:cloud.example.com")
    assert env.state()["devices"][AC]["allow"] == ["cloud.example.com"]


def test_a_typed_entry_is_validated(env: Env) -> None:
    env.press("t:aabbcc000001")
    env.events.publish("telegram.text", {"chat_id": CHAT, "text": "not valid; at all"})
    assert "isn't a host name" in env.notifier.send_to.call_args.args[1]
    env.press("t:aabbcc000001")
    env.events.publish("telegram.text", {"chat_id": CHAT, "text": "203.0.113.0/24"})
    assert env.state()["devices"][AC]["allow"] == ["203.0.113.0/24"]


@pytest.mark.parametrize("data", ["d:nope", "m:aabbcc000001:z", "m:AABBCC000001:h",
                                  "x:aabbcc000001:#stale", "al:nosuch:0", "+:", "k:"])
def test_malformed_or_stale_buttons_change_nothing(env: Env, data: str) -> None:
    env.plugin.on_callback(f"device_modes:{data}", CHAT, 7, "cb1")
    assert env.router.writes == []
    assert env.state().get("devices", {}) == {}


# ─── alerts ──────────────────────────────────────────────────────

def _block(seconds: int, dst: str = "203.0.113.7", port: int | None = 8883,
           mid: str = "aabbcc000001") -> ModeBlock:
    return ModeBlock(datetime.fromtimestamp(T0 + seconds), mid, False, "tcp",
                     "10.0.0.5", dst, port)


def test_blocked_attempts_are_reported_once_per_device_and_destination(env: Env) -> None:
    env.plugin.set_mode(AC, "home")
    env.router.blocks = [_block(10), _block(20), _block(30, "198.51.100.9", 443),
                         _block(40, mid="aabbcc000099")]          # not ours: skipped
    env.clock[0] = T0 + 60
    env.plugin.poll()

    assert env.notifier.notify.call_count == 1
    kind, text = env.notifier.notify.call_args.args
    buttons = [b for row in env.notifier.notify.call_args.kwargs["buttons"] for b in row]
    assert kind == "info"
    assert text.splitlines()[0] == "🏠 Kitchen AC tried to reach 2 places — blocked (Home only)"
    assert "• 203.0.113.7:8883" in text and "• 198.51.100.9:443" in text
    assert _texts(buttons) == ["✅ Allow 203.0.113.7", "✅ Allow 198.51.100.9", "🔕 Ignore",
                               "🚦 Open device"]
    assert all(len(b["callback_data"].encode()) <= 64 for b in buttons)

    env.plugin.poll()                                        # same log lines again
    env.router.blocks.append(_block(100))                    # same place, same day
    env.clock[0] = T0 + 200
    env.plugin.poll()
    assert env.notifier.notify.call_count == 1

    env.router.blocks.append(_block(86400 + 300))            # a day later: told again
    env.clock[0] = T0 + 86400 + 400
    env.plugin.poll()
    assert env.notifier.notify.call_count == 2
    assert env.notifier.notify.call_args.args[1].startswith(
        "🏠 Kitchen AC tried to reach 203.0.113.7:8883 — blocked (Home only)")


def test_ignore_mutes_and_allow_switches_to_filtered(env: Env) -> None:
    env.plugin.set_mode(AC, "quarantine")
    env.router.blocks = [_block(10), _block(20, "198.51.100.9", 443)]
    env.clock[0] = T0 + 60
    env.plugin.poll()
    buttons = [b for row in env.notifier.notify.call_args.kwargs["buttons"] for b in row]
    allow_first, ignore = buttons[0]["callback_data"], buttons[2]["callback_data"]

    env.plugin.on_callback(ignore, CHAT, 9, "cb")
    assert sorted(env.state()["muted"]) == [f"{AC}|198.51.100.9", f"{AC}|203.0.113.7"]

    env.plugin.on_callback(allow_first, CHAT, 9, "cb")
    rec = env.state()["devices"][AC]
    assert rec["mode"] == "filtered" and rec["allow"] == ["203.0.113.7"]
    assert env.router.allow == {"aabbcc000001": {"203.0.113.7"}}

    env.router.blocks.append(_block(86400 * 2, "198.51.100.9", 443))
    env.clock[0] = T0 + 86400 * 2 + 60
    calls = env.notifier.notify.call_count
    env.plugin.poll()
    assert env.notifier.notify.call_count == calls          # muted for good


def test_no_log_is_read_while_no_device_has_a_mode(env: Env) -> None:
    env.router.device_mode_blocks = Mock(return_value=[])  # type: ignore[method-assign]
    env.plugin.poll()
    env.router.device_mode_blocks.assert_not_called()


# ─── quarantine of new devices ───────────────────────────────────

def test_new_devices_are_left_alone_by_default(env: Env) -> None:
    env.plugin.poll()                                       # first look: the baseline
    env.router.leases.append(DhcpLease(NEWBIE, "10.0.0.7", "esp-abc"))
    env.plugin.poll()
    assert env.state().get("devices", {}) == {} and env.router.writes == []


def test_switched_on_an_unnamed_new_device_is_quarantined(env: Env) -> None:
    env.press("q")
    assert env.state()["quarantine_new"] is True
    env.plugin.poll()
    assert env.state().get("devices", {}) == {}              # what was there stays online

    env.router.leases += [DhcpLease(NEWBIE, "10.0.0.7", "esp-abc"),
                          DhcpLease("AA:BB:CC:00:00:05", "10.0.0.8", "named-one"),
                          DhcpLease("DE:AD:BE:00:00:06", "10.9.9.8", "elsewhere")]
    env.namer.tags["AA:BB:CC:00:00:05"] = "Hall light"
    env.plugin.poll()

    assert env.state()["devices"] == {NEWBIE: env.state()["devices"][NEWBIE]}
    assert env.state()["devices"][NEWBIE]["by"] == "new-device quarantine"
    kind, text = env.notifier.notify.call_args.args
    buttons = [b for row in env.notifier.notify.call_args.kwargs["buttons"] for b in row]
    assert kind == "attention" and text.startswith("🆕 New device — kept offline (quarantine)")
    assert _texts(buttons) == ["🏷 Name it & allow (home only)", "🚫 Keep in quarantine"]

    env.plugin.on_callback(buttons[0]["callback_data"], CHAT, 9, "cb")
    assert env.plugin.mode_of(NEWBIE) == "home"
    env.events.publish("telegram.text", {"chat_id": CHAT, "text": "Garden sensor"})
    assert env.namer.tags[NEWBIE] == "Garden sensor"


def test_a_device_with_a_mode_is_never_quarantined_again(env: Env) -> None:
    env.plugin.set_quarantine_new(True)
    env.plugin.allow_add(NEWBIE, "example.com")              # known: has a record
    env.router.leases.append(DhcpLease(NEWBIE, "10.0.0.7", "esp-abc"))
    env.plugin.poll()
    assert env.plugin.mode_of(NEWBIE) == "online"


def test_the_switch_in_config_is_the_default(tmp_path: Path) -> None:
    e = Env(tmp_path, config={"networks": ["10.0.0.0/24"], "quarantine_new": True})
    text, _ = e.plugin.list_screen()
    assert "New devices: kept offline until you allow them." in text


def test_house_modes_can_set_many_devices_at_once(env: Env) -> None:
    result = env.plugin.apply_modes({AC: "home", PLUG: "quarantine", "bad": "home"},
                                    by="Away")
    assert result == {AC: True, PLUG: True, "bad": False}
    assert env.state()["devices"][PLUG]["by"] == "Away"


# ─── hooks in other plugins ──────────────────────────────────────

def _ctx(name: str, tmp_path: Path) -> PluginContext:
    (tmp_path / name).mkdir(parents=True, exist_ok=True)
    return PluginContext(name=name, config={}, router=Mock(), notifier=Mock(), vault=Mock(),
                         logger=logging.getLogger(f"test.{name}"),
                         state_dir=str(tmp_path / name))


def test_privacy_gives_the_names_a_device_looked_up_lately(tmp_path: Path) -> None:
    from netsentry.core import telemetry as tm
    from netsentry.plugins.privacy import PrivacyPlugin

    p = PrivacyPlugin(_ctx("privacy", tmp_path))
    p.on_load()
    p._now = lambda: T0  # type: ignore[method-assign]
    days: dict = {}
    cloud, ads = tm.Match("Cloud Co", tm.DEVICE_CLOUD), tm.Match("Ads Co", tm.ADS)
    for _ in range(3):
        tm.add(days, AC, cloud, "mqtt.cloud.example.com", False, T0 - 600)
    tm.add(days, AC, ads, "ads.example.net", True, T0 - 3 * 86400)          # too old
    tm.add(days, PLUG, cloud, "other.example.com", False, T0 - 600)          # another device
    p._save({"days": days})

    assert p.recent_domains(AC.lower(), "10.0.0.5") == ["mqtt.cloud.example.com"]
    assert p.recent_domains("", "") == []


def test_dns_privacy_gives_the_resolvers_a_device_asked_lately(tmp_path: Path) -> None:
    from netsentry.plugins.dns_privacy import DnsPrivacyPlugin

    p = DnsPrivacyPlugin(_ctx("dns_privacy", tmp_path))
    p.on_load()
    p._now = lambda: T0  # type: ignore[method-assign]
    p._save_bypass({"days": {"2026-12-06": {
        f"10.0.0.5|{AC}": {"ip": "10.0.0.5", "mac": AC, "host": "",
                           "c": {"dot": {"198.51.100.53": {"n": 2, "last": T0 - 60}},
                                 "plain": {"198.51.100.1": {"n": 1, "last": T0 - 2 * 86400}},
                                 "tailscale-off": {"100.100.100.100": {"n": 1, "last": T0}}}},
        "10.0.0.6": {"ip": "10.0.0.6", "mac": "", "c": {"plain": {"192.0.2.53": {"last": T0}}}},
    }}})

    assert p.recent_destinations(AC.lower()) == [("198.51.100.53", 853)]
    assert p.recent_destinations("", "10.0.0.6") == [("192.0.2.53", 53)]


def test_lan_list_links_here_only_when_this_plugin_is_loaded(tmp_path: Path) -> None:
    from netsentry.plugins.lan_scanner import LanScannerPlugin

    lan = LanScannerPlugin(_ctx("lan_scanner", tmp_path))
    lan.ctx._all_plugins = [lan]  # type: ignore[attr-defined]
    assert "🚦 Internet" not in [b["text"] for row in lan._view_buttons("all") for b in row]
    lan.ctx._all_plugins = [lan, SimpleNamespace(ctx=SimpleNamespace(name="device_modes"))]  # type: ignore[attr-defined]
    rows = lan._view_buttons("all")
    assert {"text": "🚦 Internet", "callback_data": "device_modes:L"} in rows[-2]


def test_log_lines_match_with_or_without_a_space_after_the_prefix() -> None:
    line = ("12:00:01 firewall,info NS-MODE-aabbcc000001{sep}forward: in:bridge out:ether1, "
            "connection-state:new src-mac aa:bb:cc:00:00:01, proto UDP, "
            "10.0.0.5:123->203.0.113.7:123, len 76")
    for sep in ("", " "):
        (block,) = parse_mode_blocks(line.format(sep=sep))
        assert (block.macid, block.protocol, block.dst, block.dst_port) == \
            ("aabbcc000001", "udp", "203.0.113.7", 123)


def test_filtered_allow_list_refuses_home_addresses():
    from netsentry.core.router import internet_entry
    assert internet_entry("example.com") == "example.com"
    assert internet_entry("8.8.8.8") == "8.8.8.8"
    for private in ("192.168.0.20", "10.0.0.0/8", "172.16.5.4", "127.0.0.1", "169.254.1.1"):
        assert internet_entry(private) is None


def test_the_dashboard_gets_the_same_list_as_data(env: Env) -> None:
    env.plugin.set_mode(PLUG, "quarantine")
    devices = env.plugin.api_devices()
    text, _ = env.plugin.list_screen()

    assert [d["mac"] for d in devices] == [PLUG, AC]          # a mode first, then by name
    assert devices[0] == {"mac": PLUG, "name": "plug-1", "ip": "10.0.0.6",
                          "mode": "quarantine", "online_until": None, "allow": 0,
                          "group": "plug"}
    assert devices[1]["name"] == "Kitchen AC" and devices[1]["mode"] == "online"
    assert "2 devices" in text
    meta = env.plugin.api_meta()
    assert meta["timed"] == {"1h": 3600, "1d": 86400} and meta["quarantine_new"] is False


def test_devices_are_grouped_by_what_they_are_called() -> None:
    from netsentry.plugins.device_modes import group_of
    for name, group in (("ShellyPlug", "plug"), ("Wifi Plug Solar", "plug"),
                        ("Kitchen Camera", "cam"), ("Led Top", "light"),
                        ("TCL air conditioner", "air"), ("maker-heater-mc2a", "air"),
                        ("Smart Hub (alarm)", "hub"), ("Gateway 3", "hub"),
                        ("Pet Fountain", "rest"), ("Space", "rest"), ("", "rest")):
        assert group_of(name) == group, name


def test_a_long_list_opens_group_by_group(env: Env) -> None:
    env.router.leases += [DhcpLease(f"AA:BB:CC:00:01:0{i}", f"10.0.0.2{i}", name)
                          for i, name in enumerate(("plug-2", "plug-3", "cam-1", "led-1", "x"))]
    env.plugin.set_mode(PLUG, "home")

    _, buttons = env.press("l")
    assert _texts(buttons)[:5] == ["▸ 📷 Cameras (1)", "▸ 🔌 Plugs (3) · 1 limited",
                                   "▸ 💡 Lights (1)", "▸ 🌡 Heating & cooling (1)",
                                   "▸ 📦 Other (1)"]

    text, buttons = env.press("g:plug")
    assert "7 devices" in text and "Tap a group" in text
    assert _texts(buttons)[1:6] == ["▾ 🔌 Plugs (3) · 1 limited", "🏠 plug-1 · 10.0.0.6",
                                    "🌐 plug-2 · 10.0.0.20", "🌐 plug-3 · 10.0.0.21",
                                    "▸ 💡 Lights (1)"]
    assert buttons[1]["callback_data"] == "device_modes:l"          # tap again: closed
    assert buttons[2]["callback_data"] == "device_modes:d:aabbcc000002"

    _, buttons = env.press("d:aabbcc000002")                        # back to the same group
    assert "device_modes:g:plug" in [b["callback_data"] for b in buttons]
    env.press("g:nonsense")                                         # unknown: all closed
