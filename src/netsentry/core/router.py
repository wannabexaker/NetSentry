"""
Router abstraction layer.

Plugins call methods on an abstract Router; the actual implementation is
swappable. Today: MikroTik via SSH. Future: OpenWrt, pfSense, UniFi, etc.

The interface is intentionally **small** — only operations that NetSentry
plugins need. Vendor-specific commands stay in the concrete implementation.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import subprocess
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class WifiClient:
    mac: str
    ssid: str
    interface: str
    signal_dbm: int
    band: str
    auth_type: str
    last_activity_ms: int = 0      # ms since last frame from this client


@dataclass(frozen=True)
class WifiTraffic:
    mac: str
    tx_bytes: int
    rx_bytes: int
    last_activity_ms: int


def _parse_routeros_duration(s: str) -> int:
    """Convert RouterOS time strings ("36s10ms", "1m20s", "1d4h5m") to ms.
    Returns 0 if it can't parse."""
    if not s:
        return 0
    s = s.strip().lower()
    # Already a plain integer (ms)
    if s.isdigit():
        return int(s)
    total = 0
    units = {"w": 604800_000, "d": 86400_000, "h": 3600_000,
             "m": 60_000, "s": 1000, "ms": 1}
    # Walk through pairs of digits + unit suffix; do longest-suffix first
    # so "ms" beats "s".
    cur = ""
    i = 0
    while i < len(s):
        ch = s[i]
        if ch.isdigit():
            cur += ch
            i += 1
            continue
        # Match unit
        if s[i:i + 2] == "ms":
            unit = "ms"
            i += 2
        else:
            unit = ch
            i += 1
        if cur and unit in units:
            total += int(cur) * units[unit]
        cur = ""
    return total


def _parse_routeros_int(s: str) -> int:
    """Parse RouterOS integer-like byte fields."""
    value = re.sub(r"\s+", "", (s or "").strip().replace(",", ""))
    if not value:
        return 0
    if value.isdigit():
        return int(value)
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([kmgt]?i?b?|b)?", value, re.IGNORECASE)
    if not m:
        return 0
    number = float(m.group(1))
    unit = (m.group(2) or "").lower()
    scale = {
        "k": 1000,
        "kb": 1000,
        "m": 1000 ** 2,
        "mb": 1000 ** 2,
        "g": 1000 ** 3,
        "gb": 1000 ** 3,
        "t": 1000 ** 4,
        "tb": 1000 ** 4,
        "ki": 1024,
        "kib": 1024,
        "mi": 1024 ** 2,
        "mib": 1024 ** 2,
        "gi": 1024 ** 3,
        "gib": 1024 ** 3,
        "ti": 1024 ** 4,
        "tib": 1024 ** 4,
        "b": 1,
    }.get(unit, 1)
    return int(number * scale)


def _parse_routeros_int_pair(value: str) -> tuple[int, int] | None:
    """Parse RouterOS list-like integer pairs such as bytes=123,456."""
    text = (value or "").strip().strip('"')
    parts = [part.strip() for part in text.split(",")]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    return _parse_routeros_int(parts[0]), _parse_routeros_int(parts[1])


@dataclass(frozen=True)
class TraceHit:
    """One DNS lookup caught by a trace rule: who sent it, and from where."""
    when: datetime
    mac: str
    ip: str
    interface: str


@dataclass(frozen=True)
class JoinEvent:
    """A device joining the network, as the router logged it."""
    when: datetime
    mac: str
    name: str = ""             # DHCP hostname, when the event carried one
    network: str = ""          # SSID, when the event carried one


_TRACE_ID_RE = re.compile(r"^[a-z0-9]{4,12}$")
_FORWARD_NAME_RE = re.compile(r"^[a-z0-9-]{3,24}$")
_KEEP_COMMENT = "netsentry-keep"
_FILE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,48}$")
_ANY_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
_WIFI_TABLE_RE = re.compile(
    r"^\s*\d+\s+(?:[A-Z]\s+)?"
    r"(\S+)\s+"                              # interface
    r"(\S+)\s+"                              # ssid
    r"([0-9A-F:]{17})\s+"                    # mac
    r"\S+\s+"                                # uptime
    r"(\S+)\s+"                              # last-activity
    r"(-?\d+)"                               # signal
    r"(?:\s+(\S+))?",                        # auth-type, when it fits the line
    re.IGNORECASE,
)
_TRACE_NEEDLE_RE = re.compile(r"^[a-z0-9_-]{4,40}$")
_LOG_TIME_RE = re.compile(r"^\s*(?:(\d{4}-\d{2}-\d{2}) )?(\d{2}:\d{2}:\d{2}) ")
_TRACE_HIT_RE = re.compile(
    r"firewall,info .*?in:(\S+?)[ ,].*?src-mac ([0-9A-Fa-f:]{17}).*?"
    r"(\d+\.\d+\.\d+\.\d+):\d+->")
_WIFI_JOIN_RE = re.compile(
    r"wireless,info ([0-9A-Fa-f:]{17})@\S+?\(([^)]*)\) connected")
_DHCP_JOIN_RE = re.compile(
    r"dhcp,info \S+ assigned \S+ (?:for|to) ([0-9A-Fa-f:]{17})(?: (\S+))?")


def _log_time(line: str) -> datetime | None:
    """Timestamp of a RouterOS log line (today's lines may omit the date)."""
    m = _LOG_TIME_RE.match(line)
    if not m:
        return None
    day = m.group(1) or datetime.now().strftime("%Y-%m-%d")
    try:
        return datetime.strptime(f"{day} {m.group(2)}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def parse_wifi_clients(out: str) -> list[WifiClient]:
    """WiFi clients from ``registration-table print detail`` (key=value records).

    Falls back to the column table for a router that prints that instead; there
    the trailing AUTH-TYPE column is optional, because RouterOS leaves out
    whatever does not fit the line.
    """
    clients: list[WifiClient] = []
    for record in _routeros_records(out):
        fields = _routeros_fields(record)
        mac = _valid_mac(fields.get("mac-address", ""))
        signal = fields.get("signal", "")
        if not mac or not re.fullmatch(r"-?\d+", signal):
            continue
        iface = fields.get("interface", "")
        band = fields.get("band", "")
        clients.append(WifiClient(
            mac=mac, ssid=fields.get("ssid", ""), interface=iface,
            signal_dbm=int(signal),
            band="5ghz" if band.startswith("5") or (not band and iface == "wifi1") else "2.4ghz",
            auth_type=fields.get("auth-type", ""),
            last_activity_ms=_parse_routeros_duration(fields.get("last-activity", "")),
        ))
    if clients:
        return clients
    for line in out.splitlines():
        m = _WIFI_TABLE_RE.match(line)
        if not m:
            continue
        iface, ssid, mac, last_act, sig, auth = m.groups()
        clients.append(WifiClient(
            mac=mac.upper(), ssid=ssid, interface=iface, signal_dbm=int(sig),
            band="5ghz" if iface == "wifi1" else "2.4ghz", auth_type=auth or "",
            last_activity_ms=_parse_routeros_duration(last_act),
        ))
    return clients


def parse_trace_hits(log_text: str) -> list[TraceHit]:
    """Trace-rule log lines → hits. Other lines mentioning the prefix are skipped."""
    out: list[TraceHit] = []
    for line in log_text.splitlines():
        m = _TRACE_HIT_RE.search(line)
        when = _log_time(line)
        if m and when:
            out.append(TraceHit(when, m.group(2).upper(), m.group(3), m.group(1)))
    return out


def parse_join_events(log_text: str) -> list[JoinEvent]:
    """WiFi-connect and DHCP-assign log lines → join events."""
    out: list[JoinEvent] = []
    for line in log_text.splitlines():
        when = _log_time(line)
        if not when:
            continue
        m = _WIFI_JOIN_RE.search(line)
        if m:
            out.append(JoinEvent(when, m.group(1).upper(), network=m.group(2)))
            continue
        m = _DHCP_JOIN_RE.search(line)
        if m:
            out.append(JoinEvent(when, m.group(1).upper(), name=m.group(2) or ""))
    return out


@dataclass(frozen=True)
class EtherClient:
    mac: str
    port: str          # e.g. "ether4"
    bridge: str


@dataclass(frozen=True)
class DhcpLease:
    mac: str
    ip: str
    hostname: str
    comment: str = ""


@dataclass(frozen=True)
class ArpEntry:
    mac: str
    ip: str
    interface: str    # e.g. "bridge", "bridge-guest", "ether1"
    complete: bool    # true if the entry has a valid MAC; stale otherwise


@dataclass(frozen=True)
class DnsSettings:
    """The router's own resolver settings (``/ip dns``) and whether the WAN's
    DHCP client takes the ISP's DNS servers (``use-peer-dns``)."""
    servers: tuple[str, ...]          # static, set by the owner
    dynamic_servers: tuple[str, ...]  # learned (DHCP / PPP): usually the ISP's
    use_peer_dns: bool | None         # None: no DHCP client on that interface


def _routeros_list(value: str) -> tuple[str, ...]:
    """``9.9.9.9;192.0.2.53`` / ``9.9.9.9,192.0.2.53`` → a tuple, "" → ()."""
    return tuple(v.strip() for v in re.split(r"[;,]", value or "") if v.strip())


def parse_dns_settings(out: str) -> DnsSettings | None:
    """Parse the ``DNS-SERVERS= / DNS-DYNAMIC= / PEERDNS=`` lines of
    :meth:`MikroTikRouter.dns_settings`; None when they are not all there."""
    kv: dict[str, str] = {}
    for line in (out or "").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep:
            kv[key.strip()] = value.strip()
    if not {"DNS-SERVERS", "DNS-DYNAMIC", "PEERDNS"} <= kv.keys():
        return None
    peer = kv["PEERDNS"].lower()
    use_peer = True if peer in ("true", "yes") else False if peer in ("false", "no") else None
    return DnsSettings(servers=_routeros_list(kv["DNS-SERVERS"]),
                       dynamic_servers=_routeros_list(kv["DNS-DYNAMIC"]),
                       use_peer_dns=use_peer)


@dataclass(frozen=True)
class DnsFlow:
    """One DNS-looking entry of the router's connection table."""
    protocol: str         # "udp" / "tcp"
    src: str              # the asking device
    src_port: int
    dst: str              # where it went (before any dst-nat)
    dst_port: int         # 53, 853, or 443 to a public DoH address
    orig_packets: int = 0
    reply_src: str = ""   # who really answered (differs when dst-nat redirected it)


_CONN_KEY_RE = re.compile(r"(?:^|\s)([a-z][a-z0-9-]*)=")
_ADDR_PORT_RE = re.compile(r"^\[?([0-9A-Fa-f:.]+?)\]?:(\d{1,5})$")


def _split_addr(value: str) -> tuple[str, int | None]:
    """``192.0.2.1`` → (ip, None); ``192.0.2.1:53`` / ``[2001:db8::1]:53`` → (ip, 53)."""
    value = (value or "").strip().strip('"')
    try:
        ipaddress.ip_address(value)
        return value, None
    except ValueError:
        pass
    m = _ADDR_PORT_RE.match(value)
    if m:
        try:
            ipaddress.ip_address(m.group(1))
            return m.group(1), int(m.group(2))
        except ValueError:
            pass
    return "", None


def _conn_fields(line: str) -> dict[str, str]:
    """``key=value`` pairs of one terse line; a value runs up to the next key,
    so numbers printed with a thousands space (``9 069``) stay whole."""
    keys = list(_CONN_KEY_RE.finditer(line))
    fields: dict[str, str] = {}
    for i, m in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(line)
        fields[m.group(1)] = line[m.end():end].strip()
    return fields


def parse_dns_connections(out: str) -> list[DnsFlow]:
    """Parse ``/ip firewall connection print terse`` lines into :class:`DnsFlow`.

    Lines without a source, a destination or a destination port are skipped;
    a missing packet count is 0. Addresses may carry their port (``ip:port``).
    """
    flows: list[DnsFlow] = []
    for line in (out or "").splitlines():
        f = _conn_fields(line)
        src, sport = _split_addr(f.get("src-address", ""))
        dst, dport = _split_addr(f.get("dst-address", ""))
        reply_src, _ = _split_addr(f.get("reply-src-address", ""))
        try:
            dport = int(re.sub(r"\s+", "", f["dst-port"])) if f.get("dst-port") else dport
            sport = int(re.sub(r"\s+", "", f["src-port"])) if f.get("src-port") else sport
        except ValueError:
            continue
        if not src or not dst or not dport:
            continue
        flows.append(DnsFlow(protocol=(f.get("protocol") or "").lower(), src=src,
                             src_port=sport or 0, dst=dst, dst_port=dport,
                             orig_packets=_parse_routeros_int(f.get("orig-packets", "")),
                             reply_src=reply_src))
    return flows


def dns_connections_command(doh_ips: tuple[str, ...] = ()) -> str:
    """The read-only RouterOS query behind :meth:`Router.dns_connections`.

    Only validated IPv4 addresses reach the command; ``[.]`` instead of ``\\.``
    keeps RouterOS string escaping out of the regular expression. The match is
    a prefix — the caller compares the parsed address exactly.
    """
    ips = []
    for ip in doh_ips:
        try:
            if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
                ips.append(ip.replace(".", "[.]"))
        except ValueError:
            continue
    where = "dst-port=53 or dst-port=853"
    if ips:
        where += f' or (dst-port=443 and dst-address~"^({"|".join(ips)})")'
    return f"/ip firewall connection print terse without-paging where ({where})"


# ─── per-device internet modes (the pure part) ───────────────────
# Every rule and address-list entry NetSentry writes for these carries a comment
# starting with MODE_COMMENT; nothing without it is ever touched.

MODE_COMMENT = "netsentry-mode"
MODE_ANCHOR = f"{MODE_COMMENT} anchor"
MODE_FREE = f"{MODE_COMMENT} free"
MODE_HOME = f"{MODE_COMMENT} home"
HOME_LIST = "ns-home"
FREE_LIST = "ns-free"
DEVICE_MODES = ("home", "filtered", "quarantine")
MODE_RULES = {"home": 2, "filtered": 3, "quarantine": 2}   # rules per device and mode
MODE_LOG_LIMIT = "6/1m,3:packet"     # log lines per device rule, so a chatty device
                                     # cannot flush the router's in-memory log
MAX_ALLOW_ENTRIES = 32
MAX_HOME_ADDRESSES = 16
MIN_FREE_SECONDS = 60
MAX_FREE_SECONDS = 7 * 86400
_MACID_RE = re.compile(r"^[0-9a-f]{12}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_MODE_BLOCK_RE = re.compile(
    r"NS-(MODE|QUAR)-([0-9a-f]{12}).*?proto (\w+).*?"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?->(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?")


def mac_id(mac: str) -> str | None:
    """``AA:BB:CC:DD:EE:FF`` → ``aabbccddeeff`` (rule comments, list names, log
    prefixes, button data); None for a malformed MAC."""
    m = _valid_mac(mac)
    return m.replace(":", "").lower() if m else None


def mac_from_id(macid: str) -> str | None:
    """The inverse of :func:`mac_id`; None for anything that isn't one."""
    if not _MACID_RE.match(macid or ""):
        return None
    return ":".join(macid[i:i + 2] for i in range(0, 12, 2)).upper()


def allow_entry(value: str) -> str | None:
    """A destination as an address list holds it: an IPv4 address, an IPv4
    network (``/8`` or narrower) or a host name (the router resolves it itself).
    None for anything else — nothing unvalidated reaches a router command."""
    v = (value or "").strip().lower().rstrip(".")
    if not v or len(v) > 253:
        return None
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.version != 4 or net.prefixlen < 8:
            return None
        return str(net.network_address) if net.prefixlen == 32 else str(net)
    if re.fullmatch(r"[0-9./]+", v):       # looked like an address but wasn't one
        return None
    return v if _HOSTNAME_RE.match(v) else None


def internet_entry(value: str) -> str | None:
    """An allow-list entry for the filtered mode: like :func:`allow_entry`, but
    an address or network must lie on the internet. The filtered accept rule
    sits above the router's own LAN blocks, so a private address here would
    open a path from that device into the home networks."""
    v = allow_entry(value)
    if v is None or not re.fullmatch(r"[0-9./]+", v):
        return v
    net = ipaddress.ip_network(v, strict=False)
    return None if any(net.overlaps(n) for n in _HOME_RANGES) else v


# Home, carrier-grade NAT (Tailscale), loopback, link-local, multicast and
# "this network": never a filtered device's destination.
_HOME_RANGES = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8", "240.0.0.0/4"))


def allow_list_name(macid: str) -> str:
    return f"ns-allow-{macid}"


def mode_comment(macid: str, mode: str) -> str:
    return f"{MODE_COMMENT} {macid} {mode}"


def mode_rule_specs(mac: str, mode: str) -> list[str]:
    """The filter rules (top to bottom, without comment / placement) for one
    device in ``mode``. Only NEW forward connections from the MAC are matched,
    so the cost per packet stays negligible and replies to the house are never
    touched. Empty for an unknown mode or a malformed MAC."""
    m, mid = _valid_mac(mac), mac_id(mac)
    if m is None or mid is None or mode not in DEVICE_MODES:
        return []
    base = f"chain=forward connection-state=new src-mac-address={m}"
    prefix = f"NS-QUAR-{mid}" if mode == "quarantine" else f"NS-MODE-{mid}"
    where = "" if mode == "quarantine" else f" dst-address-list=!{HOME_LIST}"
    specs = []
    if mode == "filtered":
        specs.append(f"{base} dst-address-list={allow_list_name(mid)} action=accept")
    specs.append(f"{base}{where} action=log limit={MODE_LOG_LIMIT} "
                 f"log-prefix={_routeros_quote(prefix)}")
    specs.append(f"{base}{where} action=drop")
    return specs


def _anchor_spec() -> str:
    return (f"chain=forward action=passthrough disabled=yes "
            f"comment={_routeros_quote(MODE_ANCHOR)}")


def _free_spec() -> str:
    return (f"chain=forward connection-state=new src-address-list={FREE_LIST} "
            f"action=accept comment={_routeros_quote(MODE_FREE)}")


def _at_top(spec: str) -> str:
    """Add a filter rule above every static rule (dynamic ones, like RouterOS's
    fasttrack counter, cannot be placed against)."""
    f = "/ip firewall filter"
    return (f"{{ :local top [{f} find dynamic=no]; "
            f":if ([:len $top] > 0) do={{ {f} add {spec} place-before=($top->0) }} "
            f"else={{ {f} add {spec} }} }}")


def mode_structure_script() -> str:
    """Make sure the two fixed rules exist, in this order at the top of forward:
    ``free`` (accept anything from the timed-online list) above ``anchor`` (a
    disabled marker every device rule is placed before). When either is missing
    both are recreated: anchor first, then free above it."""
    f = "/ip firewall filter"
    anchor, free = _routeros_quote(MODE_ANCHOR), _routeros_quote(MODE_FREE)
    return (f":if ([:len [{f} find comment={anchor}]] != 1 || "
            f"[:len [{f} find comment={free}]] != 1) do={{ "
            f"{f} remove [find comment={anchor}]; {f} remove [find comment={free}]; "
            f"{_at_top(_anchor_spec())}; {_at_top(_free_spec())} }}")


def mode_apply_script(mac: str, mode: str) -> str:
    """One RouterOS script: fixed rules, then the device's rules replaced unless
    exactly the right ones are there already, then the read-back
    ``MODE <had> <now> <all of this device>``. Empty for invalid input."""
    specs, mid = mode_rule_specs(mac, mode), mac_id(mac)
    if not specs or mid is None:
        return ""
    f = "/ip firewall filter"
    want = len(specs)
    com = _routeros_quote(mode_comment(mid, mode))
    mine = _routeros_quote(f"^{MODE_COMMENT} {mid} ")
    adds = "; ".join(f"{f} add {s} comment={com} place-before=($a->0)" for s in specs)
    return (f"{mode_structure_script()}; "
            f":local a [{f} find comment={_routeros_quote(MODE_ANCHOR)}]; "
            f":local had [:len [{f} find comment={com}]]; "
            f":local tot [:len [{f} find comment~{mine}]]; "
            f":if ($had != {want} || $tot != {want}) do={{ "
            f"{f} remove [find comment~{mine}]; {adds} }}; "
            f':put ("MODE " . $had . " " . [:len [{f} find comment={com}]] . " " . '
            f"[:len [{f} find comment~{mine}]])")


@dataclass(frozen=True)
class ModeBlock:
    """One connection a mode rule refused, as the router logged it."""
    when: datetime
    macid: str
    quarantine: bool
    protocol: str
    src: str
    dst: str
    dst_port: int | None


def parse_mode_blocks(log_text: str) -> list[ModeBlock]:
    """``NS-MODE-`` / ``NS-QUAR-`` log lines → blocks; other lines are skipped."""
    out: list[ModeBlock] = []
    for line in (log_text or "").splitlines():
        m = _MODE_BLOCK_RE.search(line)
        when = _log_time(line)
        if not m or when is None:
            continue
        kind, mid, proto, src, dst, port = m.groups()
        out.append(ModeBlock(when, mid, kind == "QUAR", proto.lower(), src, dst,
                             int(port) if port else None))
    return out


@dataclass
class ModeSnapshot:
    """What the router holds of NetSentry's mode rules, read in one go."""
    rules: dict[str, dict[str, int]] = field(default_factory=dict)  # macid → {mode: n}
    anchors: int = 0
    free_rules: int = 0
    order_ok: bool = True        # free ▸ device rules ▸ anchor, no static rule above
    home: set[str] = field(default_factory=set)
    allow: dict[str, set[str]] = field(default_factory=dict)        # macid → entries
    free: dict[str, str] = field(default_factory=dict)              # macid → IP

    @property
    def empty(self) -> bool:
        return not (self.rules or self.anchors or self.free_rules or self.home
                    or self.allow or self.free)


MODE_SNAPSHOT_COMMAND = (
    ':foreach r in=[/ip firewall filter find chain=forward] do={ '
    ':put ("R|" . [/ip firewall filter get $r dynamic] . "|" . '
    '[/ip firewall filter get $r comment]) }; '
    f':foreach r in=[/ip firewall address-list find comment~"^{MODE_COMMENT}"] do={{ '
    ':put ("A|" . [/ip firewall address-list get $r dynamic] . "|" . '
    '[/ip firewall address-list get $r list] . "|" . '
    '[/ip firewall address-list get $r address] . "|" . '
    '[/ip firewall address-list get $r comment]) }; '
    ':put "MODES-END"')


def parse_mode_snapshot(out: str) -> ModeSnapshot | None:
    """Parse :data:`MODE_SNAPSHOT_COMMAND`; None when the end marker is missing."""
    if "MODES-END" not in (out or ""):
        return None
    snap = ModeSnapshot()
    forward: list[tuple[bool, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("R|"):
            _, dyn, comment = line.split("|", 2)
            forward.append((dyn == "true", comment.strip()))
        elif line.startswith("A|"):
            parts = line.split("|", 4)
            if len(parts) == 5:
                _add_list_entry(snap, parts[1] == "true", parts[2], parts[3], parts[4])
    for _dyn, comment in forward:
        words = comment.split()
        if comment == MODE_ANCHOR:
            snap.anchors += 1
        elif comment == MODE_FREE:
            snap.free_rules += 1
        elif len(words) == 3 and words[0] == MODE_COMMENT and _MACID_RE.match(words[1]):
            per = snap.rules.setdefault(words[1], {})
            per[words[2]] = per.get(words[2], 0) + 1
    snap.order_ok = mode_order_ok(forward)
    return snap


def _add_list_entry(snap: ModeSnapshot, dynamic: bool, lst: str, address: str,
                    comment: str) -> None:
    address, words = address.strip(), comment.split()
    if lst == HOME_LIST and comment == MODE_HOME and not dynamic:
        snap.home.add(address)
    elif lst == FREE_LIST and len(words) == 3 and words[2] == "free" \
            and _MACID_RE.match(words[1]):
        snap.free[words[1]] = address
    elif lst.startswith("ns-allow-") and not dynamic and len(words) == 3 \
            and words[2] == "allow" and lst == allow_list_name(words[1]):
        snap.allow.setdefault(words[1], set()).add(address)


def mode_order_ok(forward: list[tuple[bool, str]]) -> bool:
    """True when NetSentry's rules form one block at the top of forward: the
    ``free`` rule, then the device rules, then the anchor, with no static rule
    of anyone else above the anchor. Dynamic rules are ignored (they cannot be
    moved and RouterOS's own sit at the very top)."""
    ours = [(i, c) for i, (_d, c) in enumerate(forward)
            if c == MODE_COMMENT or c.startswith(MODE_COMMENT + " ")]
    if not ours:
        return True
    anchor = [i for i, c in ours if c == MODE_ANCHOR]
    free = [i for i, c in ours if c == MODE_FREE]
    devices = [i for i, c in ours if c not in (MODE_ANCHOR, MODE_FREE)]
    if len(anchor) != 1 or len(free) != 1:
        return False
    if any(not (free[0] < i < anchor[0]) for i in devices) or free[0] > anchor[0]:
        return False
    return not any(not dyn and not (c == MODE_COMMENT or c.startswith(MODE_COMMENT + " "))
                   for dyn, c in forward[:anchor[0]])


# ─── router services, cloud (Back to Home) and logins ──────────────

#: The management services the alarm's "Lock the router" switches off. ``ssh``
#: is never among them: NetSentry itself reaches the router over ssh.
LOCKABLE_SERVICES = ("winbox", "www-ssl", "api-ssl", "www", "api", "ftp", "telnet")
_SERVICE_NAME_RE = re.compile(r"^[a-z][a-z-]{1,19}$")
_ENTRY_START_RE = re.compile(r"(?m)^\s*(\d+)\s+([A-Z]*)\s")
_SERVICE_NAME_FIELD_RE = re.compile(r'(?<![\w-])name=(?:"([^"]*)"|(\S+))')
_SERVICE_DISABLED_FIELD_RE = re.compile(r'(?<![\w-])disabled=(yes|no|true|false)')


def parse_ip_services(out: str) -> dict[str, bool]:
    """``{service name: disabled}`` out of ``/ip service print detail`` (or
    ``terse``): the pretty-print, one entry per numbered block.

    An entry is disabled when its flags carry ``X`` (or it says
    ``disabled=yes``). Entries without a readable name are skipped; for a name
    listed twice (a dynamic copy) the first wins.
    """
    out = out or ""
    found: dict[str, bool] = {}
    starts = list(_ENTRY_START_RE.finditer(out))
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(out)
        body = out[m.end():end]
        name_m = _SERVICE_NAME_FIELD_RE.search(body)
        if not name_m:
            continue
        name = (name_m.group(1) or name_m.group(2) or "").strip().lower()
        if not _SERVICE_NAME_RE.match(name) or name in found:
            continue
        dis_m = _SERVICE_DISABLED_FIELD_RE.search(body)
        disabled = "X" in m.group(2) or bool(dis_m and dis_m.group(1) in ("yes", "true"))
        found[name] = disabled
    return found


_CLOUD_LINE_RE = re.compile(r"^\s*([a-z][a-z0-9-]*):\s*(.*?)\s*$")

#: Back to Home VPN values that mean "off".
BTH_OFF = ("disabled", "revoked-and-disabled")


def parse_cloud(out: str) -> dict[str, str]:
    """``/ip cloud print`` (``key: value`` lines) as a dict; values unquoted."""
    found: dict[str, str] = {}
    for line in (out or "").splitlines():
        m = _CLOUD_LINE_RE.match(line)
        if m:
            found[m.group(1)] = m.group(2).strip().strip('"')
    return found


@dataclass(frozen=True)
class RouterLogin:
    """One ``user X logged in from Y via Z`` line of the router's log."""
    user: str
    address: str
    via: str
    line: str


_LOGIN_RE = re.compile(r"\buser (?P<user>\S+) logged in"
                       r"(?: from (?P<ip>\S+))?(?: via (?P<via>\S+))?")


def parse_logins(lines: list[str]) -> list[RouterLogin]:
    """Successful logins in router log lines, oldest first."""
    out = []
    for line in lines or []:
        m = _LOGIN_RE.search(line)
        if m:
            out.append(RouterLogin(m.group("user"), m.group("ip") or "",
                                   m.group("via") or "", line.strip()))
    return out


@dataclass
class SystemStats:
    uptime_seconds: int
    cpu_load_pct: int
    free_memory_bytes: int
    total_memory_bytes: int
    free_disk_bytes: int
    total_disk_bytes: int
    board_name: str
    routeros_version: str


class Router(ABC):
    """Abstract router. Implementations: MikroTikRouter, OpenWrtRouter (future)."""

    # --- system ----------------------------------------------------

    @abstractmethod
    def stats(self) -> SystemStats | None: ...

    @abstractmethod
    def uptime_seconds(self) -> int: ...

    @abstractmethod
    def reboot(self) -> None: ...

    # --- network ---------------------------------------------------

    @abstractmethod
    def public_ip(self) -> str | None: ...

    @abstractmethod
    def wan_running(self) -> bool: ...

    @abstractmethod
    def wifi_clients(self) -> list[WifiClient]: ...

    @abstractmethod
    def wifi_traffic(self) -> list[WifiTraffic]:
        """Return WiFi registration-table byte counters per client."""
        ...

    @abstractmethod
    def ethernet_clients(self) -> list[EtherClient]: ...

    @abstractmethod
    def dhcp_leases(self) -> list[DhcpLease]: ...

    @abstractmethod
    def arp_table(self) -> list[ArpEntry]: ...

    @abstractmethod
    def ip_accounting_snapshot(self) -> dict[str, tuple[int, int]]:
        """Return IP accounting deltas as IP -> (tx_bytes, rx_bytes)."""
        ...

    # --- security actions ------------------------------------------

    @abstractmethod
    def disconnect_mac(self, mac: str) -> bool: ...

    @abstractmethod
    def block_mac(self, mac: str, comment: str = "") -> bool: ...

    @abstractmethod
    def unblock_mac(self, mac: str) -> bool: ...

    def blocked_macs(self) -> set[str]:
        """MACs currently blocked (reject access-list). Best-effort; default none."""
        return set()

    # --- WiFi config -----------------------------------------------

    @abstractmethod
    def set_wifi_passphrase(self, security_profile: str, passphrase: str) -> bool: ...

    @abstractmethod
    def get_wifi_passphrase(self, security_profile: str) -> str | None: ...

    # --- diagnostics -----------------------------------------------

    @abstractmethod
    def log_tail(self, n: int = 50, topic_filter: str | None = None) -> list[str]: ...

    @abstractmethod
    def export_config(self, remote_filename: str) -> bool: ...

    def export_text(self) -> str:
        """The running config as text for drift detection. Default: unavailable."""
        return ""

    # --- "who asked for this domain?" (optional capability) ---------

    def dns_trace_add(self, trace_id: str, needle: str) -> bool:
        """Start logging the sender of every DNS query containing ``needle``."""
        return False

    def dns_trace_remove(self, trace_id: str) -> bool:
        return False

    def dns_trace_hits(self, trace_id: str) -> list[TraceHit]:
        return []

    def dns_trace_ids(self) -> list[str]:
        """Ids of trace rules currently installed on the router."""
        return []

    def join_events(self) -> list[JoinEvent]:
        """Recent WiFi-connect / DHCP-assign events still in the router log."""
        return []

    def dns_settings(self, wan_interface: str = "ether1") -> DnsSettings | None:
        """The router's DNS servers and the WAN DHCP client's ``use-peer-dns``.
        Read-only. None when the backend cannot say or the router did not answer."""
        return None

    def dns_connections(self, doh_ips: tuple[str, ...] = ()) -> list[DnsFlow] | None:
        """DNS-looking flows in the router's connection table right now: port 53,
        port 853, and port 443 to one of ``doh_ips``. Read-only. None when the
        backend cannot say or the router did not answer."""
        return None

    # --- reaching one device behind the router (optional capability) ---

    def port_forward_ensure(self, name: str, src_ip: str, port: int,
                            to_ip: str, to_port: int = 80) -> str:
        """Let ``src_ip`` (and only it) reach ``to_ip:to_port`` through the router.

        For a NetSentry host that sits on the router's WAN side and so cannot
        talk to a device on the inner networks. Returns ``"added"``,
        ``"exists"`` or ``"failed"``.
        """
        return "failed"

    def port_forward_remove(self, name: str) -> bool:
        return False

    # --- one WiFi device that keeps its own password (optional capability) ---

    def keep_wifi_passphrase(self, mac: str, ssid: str, label: str = "",
                             isolate: bool = True) -> str:
        """Let one device keep the password it is connected to ``ssid`` with.

        From then on that device (and only it) joins with that password, whatever
        the network's password is changed to later. The device has to be
        connected at the time, so that "the password it has" is known. The
        password is copied on the router and never leaves it.

        Returns ``"added"``, ``"exists"``, ``"not-connected"`` or ``"failed"``.
        """
        return "failed"

    def release_wifi_passphrase(self, mac: str) -> bool:
        """Undo :meth:`keep_wifi_passphrase`: the device follows the network again."""
        return False

    def kept_wifi_passphrases(self) -> dict[str, str] | None:
        """``{MAC: label}`` of the devices keeping their password; None if unreadable."""
        return {}

    # --- per-device internet modes (optional capability) ---

    def device_mode_apply(self, mac: str, mode: str) -> str:
        """Put one device in ``mode`` (``home`` / ``filtered`` / ``quarantine``)
        or take it out (``online``). Returns ``"added"`` (rules written),
        ``"exists"`` (they were already right), ``"removed"`` or ``"failed"``."""
        return "failed"

    def device_mode_allow(self, mac: str, entries: list[str]) -> bool:
        """Make the device's allow-list hold exactly ``entries``."""
        return False

    def device_mode_home(self, addresses: list[str]) -> bool:
        """Make the ``ns-home`` list hold exactly ``addresses``."""
        return False

    def device_mode_free(self, mac: str, ip: str, seconds: int) -> bool:
        """Let ``ip`` (the device's address now) out for ``seconds``; the router
        drops the entry by itself when the time is up."""
        return False

    def device_mode_unfree(self, mac: str) -> bool:
        return False

    def device_mode_drop_connections(self, ip: str) -> bool:
        """Cut the connections ``ip`` has open now (an open cloud session would
        otherwise outlive a new mode, which only matches new connections)."""
        return False

    def device_mode_clear(self, rules_only: bool = False) -> bool:
        """Remove every rule (and, unless ``rules_only``, every list entry) that
        NetSentry wrote for device modes — nothing else."""
        return False

    def device_mode_snapshot(self) -> ModeSnapshot | None:
        """NetSentry's mode rules and list entries on the router; None if unreadable."""
        return None

    def device_mode_blocks(self) -> list[ModeBlock] | None:
        """Connections the mode rules refused, still in the router's log."""
        return None

    def table_counts(self) -> dict[str, int] | None:
        """How many entries the router itself has: ``{"wifi", "dhcp", "arp"}``.

        Counted by the router, not parsed from its listings — so it can be held
        against what the listing parsers return. ``{}`` when the backend cannot
        say, None when the router did not answer.
        """
        return {}

    def backup_save(self, name: str) -> bool:
        """Write a full backup file ``<name>.backup`` on the router.

        True only when the file is really there afterwards — a router account
        without the permission is refused, and that must not pass as success.
        """
        return False

    def files_with_prefix(self, prefix: str) -> list[str] | None:
        """Names of the router's files that start with ``prefix``; None if unreadable."""
        return None

    # --- alarm defenses (management services, Back to Home) ----------

    def ip_services(self) -> dict[str, bool] | None:
        """``{service: disabled}`` for the router's management services; None
        when unreadable or unsupported."""
        return None

    def set_ip_services(self, disabled: dict[str, bool]) -> bool:
        """Switch services on/off (``{name: disabled}``); never ``ssh``. True
        only when a read-back shows every change took."""
        return False

    def cloud_settings(self) -> dict[str, str] | None:
        """``/ip cloud`` as ``{key: value}``; None when unreadable."""
        return None

    def bth_disable(self) -> bool:
        """Revoke and disable the Back to Home VPN. True when it reads back off."""
        return False

    @abstractmethod
    def fetch_file(self, remote_path: str, local_path: str) -> bool: ...

    @abstractmethod
    def delete_file(self, remote_path: str) -> bool: ...

    @abstractmethod
    def scan_wifi(self, interface: str, duration_seconds: int, save_file: str) -> bool: ...


# ════════════════════════════════════════════════════════════════════
#  MikroTik implementation (SSH-based, RouterOS v7 wifi-qcom)
# ════════════════════════════════════════════════════════════════════

class MikroTikRouter(Router):
    """RouterOS v7+ implementation, communicates over SSH key auth."""

    def __init__(self, host: str, user: str, ssh_key: str, port: int = 22):
        self.host = host
        self.user = user
        self.ssh_key = ssh_key
        self.port = port
        # SSH connection multiplexing: one TCP+SSH session is shared
        # across all router queries via OpenSSH ControlMaster. Without
        # this, every plugin call opens a fresh session which spams
        # the router auth log (we observed ~150 logins/min). Socket
        # path is per-(user, host, port) to be safe across multi-router
        # setups. ControlPersist keeps the master alive for 5 min of
        # idle time, then a new login happens automatically.
        socket_id = f"{user}-{host}-{port}".replace("/", "_").replace(" ", "_")
        # /tmp keeps the ControlMaster path under the 108-char sun_path limit;
        # the service runs with systemd PrivateTmp=yes (private /tmp) and ssh
        # refuses a control socket it does not own with 0600 perms.
        self._ssh_socket = f"/tmp/netsentry-ssh-{socket_id}"  # nosec B108
        self._write_lock = threading.RLock()

    # ─── SSH plumbing ─────────────────────────────────────────────

    def _ssh(self, command: str, timeout: int = 10) -> tuple[int, str]:
        rc, out, _ = self._ssh_with_stderr(command, timeout)
        return rc, out

    def _ssh_with_stderr(self, command: str, timeout: int = 10) -> tuple[int, str, str]:
        try:
            r = subprocess.run(
                ["ssh",
                 "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=5",
                 "-o", "ControlMaster=auto",
                 "-o", f"ControlPath={self._ssh_socket}",
                 "-o", "ControlPersist=300",
                 "-p", str(self.port), "-i", self.ssh_key,
                 f"{self.user}@{self.host}", command],
                capture_output=True, text=True, timeout=timeout,
            )
            return r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired:
            return -1, "", ""

    def _ssh_kv(self, command: str, timeout: int = 10) -> dict[str, str]:
        """Run a command that outputs `KEY=value` lines; parse to dict."""
        rc, out = self._ssh(command, timeout)
        if rc != 0:
            return {}
        return {
            line.split("=", 1)[0].strip(): line.split("=", 1)[1].strip()
            for line in out.strip().splitlines() if "=" in line
        }

    # ─── system ───────────────────────────────────────────────────

    def stats(self) -> SystemStats | None:
        d = self._ssh_kv(
            ':put ("UPTIME=" . [/system resource get uptime]);'
            ':put ("CPU=" . [/system resource get cpu-load]);'
            ':put ("FREEMEM=" . [/system resource get free-memory]);'
            ':put ("TOTMEM=" . [/system resource get total-memory]);'
            ':put ("FREEDISK=" . [/system resource get free-hdd-space]);'
            ':put ("TOTDISK=" . [/system resource get total-hdd-space]);'
            ':put ("BOARD=" . [/system resource get board-name]);'
            ':put ("VERSION=" . [/system resource get version])'
        )
        if not d:
            log.warning("Router stats unavailable: SSH query returned no data")
            return None
        return SystemStats(
            uptime_seconds=_parse_uptime(d.get("UPTIME", "")),
            cpu_load_pct=int(d.get("CPU", "0") or 0),
            free_memory_bytes=int(d.get("FREEMEM", "0") or 0),
            total_memory_bytes=int(d.get("TOTMEM", "1") or 1),
            free_disk_bytes=int(d.get("FREEDISK", "0") or 0),
            total_disk_bytes=int(d.get("TOTDISK", "1") or 1),
            board_name=d.get("BOARD", "?"),
            routeros_version=d.get("VERSION", "?"),
        )

    def uptime_seconds(self) -> int:
        rc, out = self._ssh(":put [/system resource get uptime]")
        return _parse_uptime(out) if rc == 0 else 0

    def reboot(self) -> None:
        with self._write_lock:
            self._ssh("/system reboot", timeout=5)

    # ─── network ──────────────────────────────────────────────────

    def public_ip(self) -> str | None:
        rc, out = self._ssh(":put [/ip cloud get public-address]")
        return out.strip() or None if rc == 0 else None

    def wan_running(self) -> bool:
        rc, out = self._ssh(":put [/interface get ether1 running]")
        return rc == 0 and out.strip() == "true"

    def wifi_clients(self) -> list[WifiClient]:
        # `as-value` is unreliable on RouterOS 7.22.1 — use pretty-print, and
        # the *detail* form: the table form drops columns that do not fit the
        # (non-interactive, 80-column) width. Once a client's uptime grew to
        # "19w5d12h26m24s" the AUTH-TYPE column vanished, the table parser
        # matched nothing, and every caller silently saw zero WiFi clients.
        rc, out = self._ssh(
            "/interface wifi registration-table print detail without-paging")
        if rc != 0:
            return []
        clients = parse_wifi_clients(out)
        if not clients and _ANY_MAC_RE.search(out):
            # Never again fail silently: addresses are listed, yet none was read.
            log.error("The router lists WiFi clients but none could be read — "
                      "its output format may have changed")
        return clients

    def wifi_traffic(self) -> list[WifiTraffic]:
        """Read WiFi registration-table byte counters using pretty output."""
        rc, out = self._ssh("/interface wifi registration-table print detail")
        if rc != 0:
            return []

        result: list[WifiTraffic] = []
        seen: set[str] = set()

        # Be tolerant of detail-style pretty output if an operator aliases the
        # command; do not use RouterOS as-value because it is broken on 7.22.1.
        for record in _routeros_records(out):
            traffic = _wifi_traffic_from_fields(_routeros_fields(record))
            if traffic is None:
                continue
            result.append(traffic)
            seen.add(traffic.mac)

        header: list[str] = []
        for line in out.splitlines():
            cols = line.strip().split()
            upper = [c.upper() for c in cols]
            if (
                "MAC-ADDRESS" in upper
                and (
                    "BYTES" in upper
                    or ("TX-BYTES" in upper and "RX-BYTES" in upper)
                    or ("TX-BYTE" in upper and "RX-BYTE" in upper)
                )
            ):
                header = [c.lower() for c in cols if c != "#"]
                continue
            if not re.match(r"^\s*\d+\s+", line):
                continue
            data = cols[1:]
            if data and re.fullmatch(r"[A-Z]+", data[0]) and ":" not in data[0]:
                data = data[1:]
            mac_i = next(
                (i for i, token in enumerate(data)
                 if re.fullmatch(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}", token, re.I)),
                -1,
            )
            if mac_i < 0:
                continue
            mac = data[mac_i].upper()
            if mac in seen:
                continue

            tx_i = rx_i = bytes_i = last_i = None
            if header:
                try:
                    offset = mac_i - header.index("mac-address")
                    bytes_header_i = _index_any(header, "bytes")
                    if bytes_header_i >= 0:
                        bytes_i = bytes_header_i + offset
                    else:
                        tx_header_i = _index_any(header, "tx-bytes", "tx-byte")
                        rx_header_i = _index_any(header, "rx-bytes", "rx-byte")
                        if tx_header_i >= 0 and rx_header_i >= 0:
                            tx_i = tx_header_i + offset
                            rx_i = rx_header_i + offset
                    last_header_i = _index_any(header, "last-activity")
                    if last_header_i >= 0:
                        last_i = last_header_i + offset
                except ValueError:
                    tx_i = rx_i = bytes_i = last_i = None

            if bytes_i is not None and 0 <= bytes_i < len(data):
                pair = _parse_routeros_int_pair(data[bytes_i])
                if pair is None:
                    continue
                tx_bytes, rx_bytes = pair
            elif (
                tx_i is not None and rx_i is not None
                and 0 <= tx_i < len(data) and 0 <= rx_i < len(data)
            ):
                tx_bytes = _parse_routeros_int(data[tx_i])
                rx_bytes = _parse_routeros_int(data[rx_i])
            else:
                continue
            last_activity = (
                _parse_routeros_duration(data[last_i])
                if last_i is not None and 0 <= last_i < len(data)
                else 0
            )
            result.append(WifiTraffic(
                mac=mac,
                tx_bytes=tx_bytes,
                rx_bytes=rx_bytes,
                last_activity_ms=last_activity,
            ))
        return result

    def ethernet_clients(self) -> list[EtherClient]:
        # Columns: MAC-ADDRESS  ON-INTERFACE  BRIDGE
        rc, out = self._ssh(
            '/interface bridge host print where on-interface~"^ether" and local=no'
        )
        if rc != 0:
            return []
        host_re = re.compile(
            r"^\s*\d+\s+\S*\s*"
            r"([0-9A-F:]{17})\s+"     # mac
            r"(ether\d+)\s+"          # on-interface (port)
            r"(\S+)",                 # bridge
            re.IGNORECASE,
        )
        result = []
        for line in out.splitlines():
            m = host_re.match(line)
            if m:
                mac, port, bridge = m.groups()
                result.append(EtherClient(mac=mac.upper(), port=port, bridge=bridge))
        return result

    def ip_accounting_snapshot(self) -> dict[str, tuple[int, int]]:
        """Take and parse an IP accounting snapshot.

        Values are byte deltas since the previous RouterOS accounting snapshot,
        folded into per-IP transmit and receive totals.

        On RouterOS 7.x the legacy /ip accounting menu is often absent
        entirely. When that happens we disable further calls for the life
        of this Router instance, so we don't spam the router log with
        `bad command name accounting` once every poll cycle.

        Detection is deliberately belt-and-suspenders because RouterOS is
        awkward here: its sshd returns rc=0 even when the script fails, and
        it prints the error to the *session output* (stdout) — or only to
        its own log — rather than a real stderr channel. So we scan both
        streams for a failure signature, and, as a final safety net,
        disable after a few consecutive empty snapshots (the log-only case).
        """
        if getattr(self, "_accounting_unavailable", False):
            return {}
        rc, out, err = self._ssh_with_stderr(
            "/ip accounting snapshot take; /ip accounting snapshot print detail"
        )
        combined = f"{out}\n{err}".lower()
        if rc != 0 or any(
            sig in combined
            for sig in (
                "bad command name",
                "no such item",
                "syntax error",
                "expected end of command",
                "failure:",
            )
        ):
            self._accounting_unavailable = True
            return {}

        totals: dict[str, list[int]] = {}
        for record in _routeros_records(out):
            fields = _routeros_fields(record)
            src = fields.get("src-address") or fields.get("src")
            dst = fields.get("dst-address") or fields.get("dst")
            if not src or not dst or "bytes" not in fields:
                continue
            byte_count = _parse_routeros_int(fields["bytes"])
            src_totals = totals.setdefault(src, [0, 0])
            dst_totals = totals.setdefault(dst, [0, 0])
            src_totals[0] += byte_count
            dst_totals[1] += byte_count

        line_re = re.compile(
            r"^\s*\d+\s+(?:[A-Z]+\s+)?"
            r"(\d+\.\d+\.\d+\.\d+)\s+"
            r"(\d+\.\d+\.\d+\.\d+)\s+"
            r"\d+\s+"
            r"(\S+)\s*$"
        )
        for line in out.splitlines():
            m = line_re.match(line)
            if not m:
                continue
            src, dst, byte_s = m.groups()
            byte_count = _parse_routeros_int(byte_s)
            src_totals = totals.setdefault(src, [0, 0])
            dst_totals = totals.setdefault(dst, [0, 0])
            src_totals[0] += byte_count
            dst_totals[1] += byte_count

        if not totals:
            # No signature on the SSH channel but nothing parsed either:
            # the router may be logging the failure only to its own log.
            # Give up after a few empty polls so we stop hitting it.
            self._accounting_empty_polls = getattr(self, "_accounting_empty_polls", 0) + 1
            if self._accounting_empty_polls >= 3:
                self._accounting_unavailable = True
            return {}
        self._accounting_empty_polls = 0
        return {ip: (v[0], v[1]) for ip, v in totals.items()}

    def dhcp_leases(self) -> list[DhcpLease]:
        # `as-value` returns empty on RouterOS 7.22.1 — parse pretty-print.
        # Columns: ADDRESS  MAC-ADDRESS  HOST-NAME  SERVER
        # Note: `;;;` lines are comments; we don't fold them into entries.
        rc, out = self._ssh("/ip dhcp-server lease print")
        if rc != 0:
            return []
        line_re = re.compile(
            r"^\s*\d+\s+(?:[A-Z]+\s+)?"              # flags (none on a static lease)
            r"(\d+\.\d+\.\d+\.\d+)\s+"               # ip
            r"([0-9A-F]{2}(?::[0-9A-F]{2}){5})"       # mac
            r"(?:\s+(\S.*?))?"                        # hostname (optional)
            r"\s+(\S+)\s*$",                          # server
            re.IGNORECASE,
        )
        result = []
        for line in out.splitlines():
            m = line_re.match(line)
            if not m:
                continue
            ip, mac, hostname, _server = m.groups()
            result.append(DhcpLease(
                mac=mac.upper(),
                ip=ip,
                hostname=(hostname or "").strip(),
            ))
        return result

    def arp_table(self) -> list[ArpEntry]:
        # `as-value` returns empty on at least RouterOS 7.22.1 for /ip arp,
        # so parse the pretty-print output instead.
        rc, out = self._ssh("/ip arp print")
        if rc != 0:
            return []
        # Line shape:  N FLAGS IP MAC IFACE VRF STATUS
        line_re = re.compile(
            r"^\s*\d+\s+([A-Z]*)\s+"           # flags column (may be empty)
            r"(\d+\.\d+\.\d+\.\d+)\s+"          # IP
            r"([0-9A-F]{2}(?::[0-9A-F]{2}){5})\s+"  # MAC
            r"(\S+)",                            # interface
            re.IGNORECASE,
        )
        result: list[ArpEntry] = []
        for line in out.splitlines():
            m = line_re.match(line)
            if not m:
                continue
            flags, ip, mac, iface = m.groups()
            complete = "C" in (flags or "").upper()
            result.append(ArpEntry(
                mac=mac.upper(),
                ip=ip,
                interface=iface,
                complete=complete,
            ))
        return result

    # ─── security ─────────────────────────────────────────────────

    def disconnect_mac(self, mac: str) -> bool:
        m = _valid_mac(mac)
        if m is None:
            log.error("Refusing disconnect: invalid MAC address %r", mac)
            return False
        with self._write_lock:
            rc, _ = self._ssh(
                f'/interface wifi registration-table remove [find mac-address={m}]'
            )
        return rc == 0

    def block_mac(self, mac: str, comment: str = "") -> bool:
        m = _valid_mac(mac)
        if m is None:
            log.error("Refusing block: invalid MAC address %r", mac)
            return False
        c = f' comment={_routeros_quote(comment)}' if comment else ""
        # First matching rule wins, so the block goes to the top: appended, it
        # would sit below any rule that accepts the device's whole network.
        add = f'/interface wifi access-list add mac-address={m} action=reject{c}'
        with self._write_lock:
            rc, _ = self._ssh(
                ':local all [/interface wifi access-list find]; '
                f':if ([:len $all] > 0) do={{ {add} place-before=($all->0) }} else={{ {add} }}; '
                f'/interface wifi registration-table remove [find mac-address={m}]'
            )
        return rc == 0

    def unblock_mac(self, mac: str) -> bool:
        m = _valid_mac(mac)
        if m is None:
            log.error("Refusing unblock: invalid MAC address %r", mac)
            return False
        with self._write_lock:
            rc, _ = self._ssh(         # only the block — not other rules for this device
                f'/interface wifi access-list remove [find mac-address={m} action=reject]'
            )
        return rc == 0

    def blocked_macs(self) -> set[str]:
        """Set of upper-case MACs on a reject access-list entry (best-effort)."""
        rc, out = self._ssh(
            "/interface wifi access-list print where action=reject"
        )
        if rc != 0 or not out:
            return set()
        return {m.upper() for m in re.findall(r"mac-address=([0-9A-Fa-f:]{17})", out)}

    # ─── WiFi config ──────────────────────────────────────────────

    def set_wifi_passphrase(self, security_profile: str, passphrase: str) -> bool:
        if not security_profile:
            log.error("Cannot set WiFi passphrase: empty security profile")
            return False

        profile_q = _routeros_quote(security_profile)
        passphrase_q = _routeros_quote(passphrase)

        with self._write_lock:
            rc, out = self._ssh(
                f'/interface wifi security set [find name={profile_q}] '
                f'passphrase={passphrase_q}; :put OK'
            )
            if rc != 0 or "OK" not in out:
                log.error("Failed to set WiFi security profile %s", security_profile)
                return False

            interfaces = self._wifi_interfaces_for_security_profile(security_profile)
            if interfaces is None:
                return False
            write_ok = True
            for iface_id, iface_name in interfaces:
                rc, out = self._ssh(
                    f'/interface wifi set {iface_id} '
                    f'security.passphrase={passphrase_q}; :put OK'
                )
                if rc != 0 or "OK" not in out:
                    log.error(
                        "Failed to set inline passphrase on interface %s (%s)",
                        iface_name,
                        iface_id,
                    )
                    write_ok = False

            verify_ok = self._verify_wifi_passphrase(
                security_profile,
                passphrase,
                [name for _, name in interfaces],
            )
            return write_ok and verify_ok

    def get_wifi_passphrase(self, security_profile: str) -> str | None:
        profile_q = _routeros_quote(security_profile)
        rc, out = self._ssh(
            f':put [/interface wifi security get [find name={profile_q}] passphrase]'
        )
        return out.strip() if rc == 0 and out.strip() else None

    def _wifi_interfaces_for_security_profile(
        self,
        security_profile: str,
    ) -> list[tuple[str, str]] | None:
        profile_q = _routeros_quote(security_profile)
        rc, out = self._ssh(
            f':put [/interface wifi find where security={profile_q}]'
        )
        if rc != 0:
            log.error(
                "Failed to discover WiFi interfaces for security profile %s",
                security_profile,
            )
            return None

        interfaces: list[tuple[str, str]] = []
        for iface_id in _parse_routeros_find_ids(out):
            rc_name, name_out = self._ssh(f':put [/interface wifi get {iface_id} name]')
            iface_name = name_out.strip() if rc_name == 0 else ""
            if not iface_name:
                log.error("Failed to read WiFi interface name for RouterOS id %s", iface_id)
                return None
            interfaces.append((iface_id, iface_name))
        return interfaces

    def _verify_wifi_passphrase(
        self,
        security_profile: str,
        passphrase: str,
        interface_names: list[str],
    ) -> bool:
        ok = True
        profile_value = self.get_wifi_passphrase(security_profile)
        if profile_value != passphrase:
            log.error("WiFi passphrase verify failed for profile %s", security_profile)
            ok = False

        for iface_name in interface_names:
            iface_q = _routeros_quote(iface_name)
            rc, out = self._ssh(
                f':put [/interface wifi get [find name={iface_q}] security.passphrase]'
            )
            iface_value = out.strip() if rc == 0 else None
            if iface_value != passphrase:
                log.error("WiFi passphrase verify failed for interface %s", iface_name)
                ok = False
        return ok

    # ─── diagnostics ──────────────────────────────────────────────

    def log_tail(self, n: int = 50, topic_filter: str | None = None) -> list[str]:
        cmd = "/log print"
        if topic_filter:
            cmd += f' where topics~"{topic_filter}"'
        rc, out = self._ssh(cmd)
        if rc != 0:
            return []
        lines = out.strip().splitlines()
        return lines[-n:]

    # ─── DNS tracing ──────────────────────────────────────────────
    # A mangle rule with action=log is passive: it only writes a log line (with
    # the sender's MAC) for DNS packets whose payload contains the needle. It
    # sits in prerouting so it sees queries addressed to the router's own
    # resolver as well as ones merely passing through.

    def dns_trace_add(self, trace_id: str, needle: str) -> bool:
        if not _TRACE_ID_RE.match(trace_id) or not _TRACE_NEEDLE_RE.match(needle):
            return False
        comment = _routeros_quote(f"netsentry-trace {trace_id}")
        with self._write_lock:
            rc, out = self._ssh(
                "/ip firewall mangle add chain=prerouting protocol=udp dst-port=53 "
                f"content={_routeros_quote(needle)} action=log "
                f"log-prefix={_routeros_quote('NSTRACE-' + trace_id)} comment={comment}; "
                f":put [:len [/ip firewall mangle find comment={comment}]]"
            )
        return rc == 0 and out.strip().endswith("1")

    def dns_trace_remove(self, trace_id: str) -> bool:
        if not _TRACE_ID_RE.match(trace_id):
            return False
        comment = _routeros_quote(f"netsentry-trace {trace_id}")
        with self._write_lock:
            rc, out = self._ssh(
                f"/ip firewall mangle remove [find comment={comment}]; "
                f":put [:len [/ip firewall mangle find comment={comment}]]"
            )
        return rc == 0 and out.strip().endswith("0")

    def dns_trace_hits(self, trace_id: str) -> list[TraceHit]:
        if not _TRACE_ID_RE.match(trace_id):
            return []
        rc, out = self._ssh(
            f'/log print without-paging where message~"NSTRACE-{trace_id} "')
        return parse_trace_hits(out) if rc == 0 else []

    def dns_trace_ids(self) -> list[str]:
        rc, out = self._ssh(
            ':foreach r in=[/ip firewall mangle find comment~"^netsentry-trace "] '
            'do={:put [/ip firewall mangle get $r comment]}')
        if rc != 0:
            return []
        return [line.split()[-1] for line in out.splitlines()
                if line.startswith("netsentry-trace ")]

    def join_events(self) -> list[JoinEvent]:
        rc, out = self._ssh(
            '/log print without-paging where (topics~"wireless" or topics~"dhcp")',
            timeout=20)
        return parse_join_events(out) if rc == 0 else []

    # ─── one narrow port forward ──────────────────────────────────
    # A dst-nat rule that matches a single source address, the router's own
    # address and one port, and leads to one inner device. Nothing else on the
    # outside can use it, and it opens nothing in the other direction.

    def port_forward_ensure(self, name: str, src_ip: str, port: int,
                            to_ip: str, to_port: int = 80) -> str:
        try:
            src, dst, to = (str(ipaddress.IPv4Address(a)) for a in (src_ip, self.host, to_ip))
        except ValueError:
            return "failed"                 # also when the router is configured by name
        if not (_FORWARD_NAME_RE.match(name) and 1 <= int(port) <= 65535
                and 1 <= int(to_port) <= 65535):
            return "failed"
        comment = _routeros_quote(f"netsentry-forward {name}")
        spec = (f"chain=dstnat action=dst-nat protocol=tcp src-address={src} "
                f"dst-address={dst} dst-port={int(port)} "
                f"to-addresses={to} to-ports={int(to_port)}")
        with self._write_lock:
            rc, out = self._ssh(
                f":local had [:len [/ip firewall nat find comment={comment}]]; "
                f":if ($had = 0) do={{ /ip firewall nat add {spec} comment={comment} }} "
                f"else={{ /ip firewall nat set [find comment={comment}] {spec} disabled=no }}; "
                f':put ("FORWARD " . $had . " " . '
                f"[:len [/ip firewall nat find comment={comment}]])")
        answer = out.strip().splitlines()[-1].split() if out.strip() else []
        if rc != 0 or len(answer) != 3 or answer[0] != "FORWARD" or answer[2] != "1":
            return "failed"
        return "added" if answer[1] == "0" else "exists"

    def port_forward_remove(self, name: str) -> bool:
        if not _FORWARD_NAME_RE.match(name):
            return False
        comment = _routeros_quote(f"netsentry-forward {name}")
        with self._write_lock:
            rc, out = self._ssh(
                f"/ip firewall nat remove [find comment={comment}]; "
                f":put [:len [/ip firewall nat find comment={comment}]]")
        return rc == 0 and out.strip().endswith("0")

    # ─── a device that keeps its own WiFi password ────────────────
    # One access-list rule per device, carrying its own passphrase. RouterOS
    # applies the first rule that matches a joining station, so the rule goes
    # to the top of the list — above any rule that covers the whole network.

    def keep_wifi_passphrase(self, mac: str, ssid: str, label: str = "",
                             isolate: bool = True) -> str:
        m = _valid_mac(mac)
        if m is None or not 1 <= len(ssid) <= 32 or any(ord(ch) < 32 for ch in ssid):
            return "failed"
        acl = "/interface wifi access-list"
        mine = f'[{acl} find mac-address={m} comment~"^{_KEEP_COMMENT}"]'
        comment = _routeros_quote(f"{_KEEP_COMMENT} {_keep_label(label)}".strip())
        rule = (f"mac-address={m} ssid-regexp={_routeros_quote(_exact_regexp(ssid))} "
                f"action=accept client-isolation={'yes' if isolate else 'no'} "
                f"passphrase=$pass comment={comment}")
        with self._write_lock:
            rc, out = self._ssh(
                ':local st "failed"; '
                f':if ([:len {mine}] > 0) do={{ :set st "exists" }} else={{ '
                f":local reg [/interface wifi registration-table find mac-address={m} "
                f"ssid={_routeros_quote(ssid)}]; "
                ':if ([:len $reg] = 0) do={ :set st "not-connected" } else={ '
                ":local ifc [/interface wifi registration-table get ($reg->0) interface]; "
                ":local pass [:tostr [/interface wifi get [find name=$ifc] security.passphrase]]; "
                ":if ([:len $pass] < 8) do={ :do { :set pass [:tostr [/interface wifi security get "
                "[/interface wifi get [find name=$ifc] security] passphrase]] } on-error={} }; "
                ":if ([:len $pass] >= 8) do={ "
                f":local all [{acl} find]; "
                f":if ([:len $all] > 0) do={{ {acl} add {rule} place-before=($all->0) }} "
                f"else={{ {acl} add {rule} }}; "
                ':set st "added" } } }; '
                ":local n 0; :local p 0; "
                f":foreach r in={mine} do={{ :set n ($n + 1); "
                f":set p [:len [:tostr [{acl} get $r passphrase]]] }}; "
                ':put ("KEEP " . $st . " " . $n . " " . $p)',
                timeout=15)
        answer = out.strip().splitlines()[-1].split() if out.strip() else []
        if rc != 0 or len(answer) != 4 or answer[0] != "KEEP":
            return "failed"
        _, state, rules, passphrase_len = answer
        if state == "not-connected":
            return state
        if state not in ("added", "exists") or rules != "1" or not passphrase_len.isdigit() \
                or int(passphrase_len) < 8:
            log.error("Keeping the WiFi password of %s did not verify (%s)", m, " ".join(answer))
            return "failed"
        return state

    def release_wifi_passphrase(self, mac: str) -> bool:
        m = _valid_mac(mac)
        if m is None:
            return False
        mine = f'[/interface wifi access-list find mac-address={m} comment~"^{_KEEP_COMMENT}"]'
        with self._write_lock:
            rc, out = self._ssh(f"/interface wifi access-list remove {mine}; "
                                f':put ("KEEP " . [:len {mine}])')
        return rc == 0 and out.strip().endswith("KEEP 0")

    def kept_wifi_passphrases(self) -> dict[str, str] | None:
        acl = "/interface wifi access-list"
        rc, out = self._ssh(
            f':foreach r in=[{acl} find comment~"^{_KEEP_COMMENT}"] do={{ '
            f':put ("KEEP " . [{acl} get $r mac-address] . " " . [{acl} get $r comment]) }}; '
            ':put "KEEP-END"')
        if rc != 0 or "KEEP-END" not in out:
            return None
        kept: dict[str, str] = {}
        for line in out.splitlines():
            parts = line.strip().split(" ", 3)
            if len(parts) >= 3 and parts[0] == "KEEP" and parts[2] == _KEEP_COMMENT:
                m = _valid_mac(parts[1])
                if m:
                    kept[m] = parts[3].strip() if len(parts) == 4 else ""
        return kept

    # ─── per-device internet modes ────────────────────────────────
    # Rules in forward, matching only NEW connections from one MAC, kept as one
    # block at the top: the "free" accept rule, the device rules, then a
    # disabled anchor every device rule is placed before (see the pure helpers
    # above). Every write is read back; nothing without the comment prefix
    # "netsentry-mode" is ever touched.

    def device_mode_apply(self, mac: str, mode: str) -> str:
        mid = mac_id(mac)
        if mid is None or mode not in (*DEVICE_MODES, "online"):
            log.error("Refusing device mode %r for %r", mode, mac)
            return "failed"
        if mode == "online":
            return "removed" if self._device_mode_remove(mid) else "failed"
        with self._write_lock:
            rc, out = self._ssh(mode_apply_script(mac, mode), timeout=20)
        answer = out.strip().splitlines()[-1].split() if out.strip() else []
        want = str(MODE_RULES[mode])
        if rc != 0 or len(answer) != 4 or answer[0] != "MODE" \
                or answer[2] != want or answer[3] != want:
            log.error("Device mode %s for %s did not verify (%s)", mode, mac, " ".join(answer))
            return "failed"
        return "exists" if answer[1] == want else "added"

    def _device_mode_remove(self, mid: str) -> bool:
        f, al = "/ip firewall filter", "/ip firewall address-list"
        mine = _routeros_quote(f"^{MODE_COMMENT} {mid} ")
        allow = _routeros_quote(allow_list_name(mid))
        free = _routeros_quote(mode_comment(mid, "free"))
        with self._write_lock:
            rc, out = self._ssh(
                f"{f} remove [find comment~{mine}]; "
                f"{al} remove [find list={allow} comment~{mine} dynamic=no]; "
                f"{al} remove [find list={FREE_LIST} comment={free}]; "
                f':put ("MODE-OFF " . [:len [{f} find comment~{mine}]] . " " . '
                f"[:len [{al} find comment~{mine} dynamic=no]])", timeout=20)
        return rc == 0 and out.strip().endswith("MODE-OFF 0 0")

    def _address_list_sync(self, lst: str, comment: str, wanted: list[str]) -> bool:
        al = "/ip firewall address-list"
        sel = f"list={_routeros_quote(lst)} comment={_routeros_quote(comment)} dynamic=no"
        rc, out = self._ssh(f":foreach r in=[{al} find {sel}] do={{ "
                            f':put ("ADDR " . [{al} get $r address]) }}; :put "ADDR-END"')
        if rc != 0 or "ADDR-END" not in out:
            return False
        have = {line.strip()[5:].strip() for line in out.splitlines()
                if line.strip().startswith("ADDR ")}
        want = set(wanted)
        parts = [f"{al} remove [find {sel} address={_routeros_quote(a)}]"
                 for a in sorted(have - want)]
        parts += [f"{al} add list={_routeros_quote(lst)} address={_routeros_quote(a)} "
                  f"comment={_routeros_quote(comment)}" for a in sorted(want - have)]
        parts.append(f':put ("ADDR " . [:len [{al} find {sel}]])')
        rc, out = self._ssh("; ".join(parts), timeout=20)
        return rc == 0 and out.strip().endswith(f"ADDR {len(want)}")

    def device_mode_allow(self, mac: str, entries: list[str]) -> bool:
        mid = mac_id(mac)
        clean = [internet_entry(e) for e in entries]
        if mid is None or None in clean or len(set(clean)) > MAX_ALLOW_ENTRIES:
            log.error("Refusing allow-list for %r", mac)
            return False
        with self._write_lock:
            return self._address_list_sync(allow_list_name(mid), mode_comment(mid, "allow"),
                                           sorted(set(clean)))  # type: ignore[arg-type]

    def device_mode_home(self, addresses: list[str]) -> bool:
        clean = [allow_entry(a) for a in addresses]
        if None in clean or len(set(clean)) > MAX_HOME_ADDRESSES:
            log.error("Refusing home addresses %r", addresses)
            return False
        with self._write_lock:
            return self._address_list_sync(HOME_LIST, MODE_HOME,
                                           sorted(set(clean)))  # type: ignore[arg-type]

    def device_mode_free(self, mac: str, ip: str, seconds: int) -> bool:
        mid = mac_id(mac)
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        if mid is None or not MIN_FREE_SECONDS <= int(seconds) <= MAX_FREE_SECONDS:
            return False
        al = "/ip firewall address-list"
        com = _routeros_quote(mode_comment(mid, "free"))
        with self._write_lock:
            rc, out = self._ssh(
                f"{mode_structure_script()}; "
                f"{al} remove [find list={FREE_LIST} comment={com}]; "
                f"{al} add list={FREE_LIST} address={addr} timeout={int(seconds)}s comment={com}; "
                f':put ("FREE " . [:len [{al} find list={FREE_LIST} comment={com}]])',
                timeout=20)
        return rc == 0 and out.strip().endswith("FREE 1")

    def device_mode_unfree(self, mac: str) -> bool:
        mid = mac_id(mac)
        if mid is None:
            return False
        al = "/ip firewall address-list"
        com = _routeros_quote(mode_comment(mid, "free"))
        with self._write_lock:
            rc, out = self._ssh(
                f"{al} remove [find list={FREE_LIST} comment={com}]; "
                f':put ("FREE " . [:len [{al} find list={FREE_LIST} comment={com}]])')
        return rc == 0 and out.strip().endswith("FREE 0")

    def device_mode_drop_connections(self, ip: str) -> bool:
        try:
            addr = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return False
        # src-address carries the port ("ip:port") for TCP/UDP, not for ICMP.
        rx = _routeros_quote("^" + addr.replace(".", "[.]") + "(:|$)")
        with self._write_lock:
            rc, out = self._ssh(
                f":do {{ /ip firewall connection remove [find src-address~{rx}] }} "
                f'on-error={{}}; :put "DROPPED"', timeout=20)
        return rc == 0 and "DROPPED" in out

    def device_mode_clear(self, rules_only: bool = False) -> bool:
        f, al = "/ip firewall filter", "/ip firewall address-list"
        ours = _routeros_quote(f"^{MODE_COMMENT}")
        lists = "" if rules_only else (
            f"{al} remove [find comment~{ours} dynamic=no]; "
            f"{al} remove [find list={FREE_LIST} comment~{ours}]; ")
        with self._write_lock:
            rc, out = self._ssh(
                f"{f} remove [find comment~{ours}]; {lists}"
                f':put ("CLEAR " . [:len [{f} find comment~{ours}]])', timeout=20)
        return rc == 0 and out.strip().endswith("CLEAR 0")

    def device_mode_snapshot(self) -> ModeSnapshot | None:
        rc, out = self._ssh(MODE_SNAPSHOT_COMMAND, timeout=20)
        if rc != 0:
            log.warning("Device mode rules unreadable (ssh exit %s)", rc)
            return None
        return parse_mode_snapshot(out)

    def device_mode_blocks(self) -> list[ModeBlock] | None:
        rc, out = self._ssh(
            '/log print without-paging where message~"NS-(MODE|QUAR)-"', timeout=20)
        return parse_mode_blocks(out) if rc == 0 else None

    # ─── alarm defenses ───────────────────────────────────────────

    def ip_services(self) -> dict[str, bool] | None:
        rc, out = self._ssh("/ip service print detail without-paging")
        if rc != 0:
            return None
        found = parse_ip_services(out)
        return found or None

    def set_ip_services(self, disabled: dict[str, bool]) -> bool:
        wanted = {name: bool(off) for name, off in disabled.items()
                  if _SERVICE_NAME_RE.match(name) and name != "ssh"}
        if not wanted or len(wanted) != len(disabled):
            log.error("Refusing service change: %r", sorted(disabled))
            return False
        cmd = "; ".join(f'/ip service set [find name="{name}"] '
                        f'disabled={"yes" if off else "no"}'
                        for name, off in sorted(wanted.items()))
        with self._write_lock:
            rc, _ = self._ssh(cmd, timeout=15)
        now = self.ip_services()
        if rc != 0 or now is None:
            return False
        return all(now.get(name, off) == off for name, off in wanted.items())

    def cloud_settings(self) -> dict[str, str] | None:
        rc, out = self._ssh("/ip cloud print")
        if rc != 0:
            return None
        found = parse_cloud(out)
        return found or None

    def bth_disable(self) -> bool:
        with self._write_lock:
            self._ssh("/ip cloud set back-to-home-vpn=revoked-and-disabled", timeout=15)
        now = self.cloud_settings() or {}
        return now.get("back-to-home-vpn", "") in BTH_OFF

    def export_config(self, remote_filename: str) -> bool:
        with self._write_lock:
            rc, _ = self._ssh(f'/export file={_routeros_quote(remote_filename)}')
        return rc == 0

    def export_text(self) -> str:
        """Running config to stdout via ``/export terse`` (sensitive values are
        hidden by RouterOS unless ``show-sensitive`` is passed — we never pass
        it). Terse = one command per line, which diffs cleanly."""
        rc, out = self._ssh("/export terse")
        return out if rc == 0 else ""

    def dns_settings(self, wan_interface: str = "ether1") -> DnsSettings | None:
        # :tostr turns the address arrays into "a;b". as-value is unreliable on
        # RouterOS 7.22.1, so plain :put lines are parsed.
        iface = _routeros_quote(wan_interface)
        rc, out = self._ssh(
            ':put ("DNS-SERVERS=" . [:tostr [/ip dns get servers]]);'
            ':put ("DNS-DYNAMIC=" . [:tostr [/ip dns get dynamic-servers]]);'
            f':local c [/ip dhcp-client find interface={iface}];'
            ':if ([:len $c] > 0) do={'
            ':put ("PEERDNS=" . [/ip dhcp-client get [:pick $c 0] use-peer-dns])'
            '} else={:put "PEERDNS="}')
        if rc != 0:
            log.warning("Router DNS settings unavailable (ssh exit %s)", rc)
            return None
        return parse_dns_settings(out)

    def dns_connections(self, doh_ips: tuple[str, ...] = ()) -> list[DnsFlow] | None:
        # as-value is unreliable on RouterOS 7.22.1: terse text is parsed.
        rc, out = self._ssh(dns_connections_command(tuple(doh_ips)), timeout=20)
        if rc != 0:
            log.warning("Router connection table unavailable (ssh exit %s)", rc)
            return None
        return [f for f in parse_dns_connections(out)
                if f.dst_port != 443 or f.dst in doh_ips]

    def table_counts(self) -> dict[str, int] | None:
        rc, out = self._ssh(
            ':put ("COUNTS wifi=" . [:len [/interface wifi registration-table find]] '
            '. " dhcp=" . [:len [/ip dhcp-server lease find]] '
            '. " arp=" . [:len [/ip arp find where complete]])')
        m = re.search(r"COUNTS wifi=(\d+) dhcp=(\d+) arp=(\d+)", out or "")
        if rc != 0 or not m:
            return None
        return {"wifi": int(m.group(1)), "dhcp": int(m.group(2)), "arp": int(m.group(3))}

    def backup_save(self, name: str) -> bool:
        if not _FILE_NAME_RE.match(name):
            return False
        with self._write_lock:
            # RouterOS answers a refused command with exit status 0, so the
            # only proof is the file itself.
            self._ssh(f"/system backup save name={_routeros_quote(name)} dont-encrypt=yes",
                      timeout=30)
            rc, out = self._ssh(
                f':put ("BACKUP " . [:len [/file find name={_routeros_quote(name + ".backup")}]])')
        return rc == 0 and out.strip().endswith("BACKUP 1")

    def files_with_prefix(self, prefix: str) -> list[str] | None:
        if not _FILE_NAME_RE.match(prefix):
            return None
        rc, out = self._ssh(
            f':foreach f in=[/file find name~"^{prefix}"] do={{ '
            ':put ("FILE " . [/file get $f name]) }; :put "FILE-END"')
        if rc != 0 or "FILE-END" not in out:
            return None
        return [line.strip()[5:] for line in out.splitlines() if line.strip().startswith("FILE ")]

    def fetch_file(self, remote_path: str, local_path: str) -> bool:
        try:
            r = subprocess.run(
                ["scp", "-o", "BatchMode=yes", "-i", self.ssh_key,
                 f"{self.user}@{self.host}:{remote_path}", local_path],
                capture_output=True, text=True, timeout=60,
            )
            return r.returncode == 0
        except subprocess.TimeoutExpired:
            return False

    def delete_file(self, remote_path: str) -> bool:
        with self._write_lock:
            rc, _ = self._ssh(f'/file remove [find name={_routeros_quote(remote_path)}]')
        return rc == 0

    def scan_wifi(self, interface: str, duration_seconds: int, save_file: str) -> bool:
        rc, _ = self._ssh(
            f'/interface wifi scan {interface} duration={duration_seconds}s '
            f'save-file={save_file}',
            timeout=duration_seconds + 15,
        )
        return rc == 0


# ─── helpers ─────────────────────────────────────────────────────

_ROUTEROS_ID_RE = re.compile(r"^\*[A-Fa-f0-9]+$|^\d+$")
_UPTIME_RE = re.compile(r'(?:(\d+)w)?(?:(\d+)d)?(\d+):(\d+):(\d+)')
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")


def local_address_towards(host: str) -> str:
    """This machine's own address on the network that leads to ``host``."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((host, 9))            # a UDP connect sends no packet
            return s.getsockname()[0]
        except OSError:
            return ""


def _routeros_quote(value: str) -> str:
    """Return a RouterOS double-quoted string literal.

    ``$`` is escaped too: inside double quotes RouterOS would read ``$name`` as
    a variable and silently drop it from the value.
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def _exact_regexp(text: str) -> str:
    """A regular expression that matches exactly ``text`` and nothing else."""
    return "^" + re.sub(r"([\\.\[\]()*+?^$|{}])", r"\\\1", text) + "$"


def _keep_label(label: str) -> str:
    """A device name reduced to what is safe and readable in a rule comment."""
    return re.sub(r"\s+", " ", re.sub(r"[^A-Za-z0-9 ._-]", "", label or "")).strip()[:32]


def _valid_mac(mac: str) -> str | None:
    """Normalise a MAC to upper-case colon form, or return None if malformed.

    Defence-in-depth for the router command sinks: only `[0-9A-F:]` can reach
    the SSH command, so a value containing `;`/quotes/spaces can never inject a
    second RouterOS command even if an untrusted MAC ever reaches these methods.
    """
    if not mac:
        return None
    mac = mac.strip()
    if not _MAC_RE.match(mac):
        return None
    return mac.upper().replace("-", ":")


def _parse_routeros_find_ids(out: str) -> list[str]:
    """Parse RouterOS `find` output into validated internal ids."""
    ids: list[str] = []
    for token in re.split(r"[\s;]+", out.strip()):
        if not token:
            continue
        if _ROUTEROS_ID_RE.fullmatch(token):
            ids.append(token)
        else:
            log.warning("Ignoring unexpected RouterOS interface id token: %r", token)
    return ids


def _routeros_records(out: str) -> list[str]:
    """Group RouterOS pretty-print continuation lines into records."""
    records: list[str] = []
    current: list[str] = []
    for line in out.splitlines():
        if re.match(r"^\s*\d+\s+", line):
            if current:
                records.append(" ".join(current))
            current = [line.strip()]
        elif current and "=" in line:
            current.append(line.strip())
    if current:
        records.append(" ".join(current))
    return records


def _routeros_fields(record: str) -> dict[str, str]:
    """Parse key=value tokens from RouterOS detail-style pretty output."""
    return {
        key.lower(): value.strip('"')
        for key, value in re.findall(r'(\S+)=("[^"]*"|\S+)', record)
    }


def _wifi_traffic_from_fields(fields: dict[str, str]) -> WifiTraffic | None:
    """Build a WiFi traffic row from RouterOS registration-table fields."""
    mac = fields.get("mac-address") or fields.get("mac")
    if not mac:
        return None

    pair = None
    if "bytes" in fields:
        pair = _parse_routeros_int_pair(fields["bytes"])
    if pair is not None:
        tx_bytes, rx_bytes = pair
    elif "tx-bytes" in fields and "rx-bytes" in fields:
        tx_bytes = _parse_routeros_int(fields["tx-bytes"])
        rx_bytes = _parse_routeros_int(fields["rx-bytes"])
    elif "tx-byte" in fields and "rx-byte" in fields:
        tx_bytes = _parse_routeros_int(fields["tx-byte"])
        rx_bytes = _parse_routeros_int(fields["rx-byte"])
    else:
        return None

    return WifiTraffic(
        mac=mac.upper(),
        tx_bytes=tx_bytes,
        rx_bytes=rx_bytes,
        last_activity_ms=_parse_routeros_duration(fields.get("last-activity", "0")),
    )


def _index_any(items: list[str], *names: str) -> int:
    """Return the first matching index from a list, or -1."""
    for name in names:
        try:
            return items.index(name)
        except ValueError:
            continue
    return -1


def _parse_uptime(s: str) -> int:
    s = s.strip()
    m = _UPTIME_RE.fullmatch(s)
    if not m:
        return 0
    w, d, h, mn, sc = (int(x or 0) for x in m.groups())
    return w * 604800 + d * 86400 + h * 3600 + mn * 60 + sc


# ─── factory ─────────────────────────────────────────────────────

def build_router(cfg: dict) -> Router:
    """Construct the right Router subclass based on `cfg['type']`."""
    t = cfg.get("type", "mikrotik")
    if t == "mikrotik":
        return MikroTikRouter(
            host=cfg["host"], user=cfg["user"],
            ssh_key=cfg["ssh_key"], port=cfg.get("ssh_port", 22),
        )
    raise ValueError(f"Unknown router type: {t}")
