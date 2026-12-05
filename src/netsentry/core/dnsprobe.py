"""
A raw DNS query over UDP, stdlib only — "does this resolver answer, and how?".

Used by the ``dns_privacy`` plugin to probe the local encrypted resolver and
Pi-hole without a resolver library. Only the header of the reply is read:
the response code (``rcode``), the AD flag (the resolver validated the answer
with DNSSEC) and how many answers came back. Nothing in the answer section is
trusted or parsed.

Also: counting established TCP connections to a remote port from
``/proc/net/tcp`` (encrypted DNS uses port 853), no root needed.
"""

from __future__ import annotations

import secrets
import socket
import struct
import time
from dataclasses import dataclass
from pathlib import Path

NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5
RCODE_NAMES = {NOERROR: "NOERROR", FORMERR: "FORMERR", SERVFAIL: "SERVFAIL",
               NXDOMAIN: "NXDOMAIN", NOTIMP: "NOTIMP", REFUSED: "REFUSED"}

_FLAG_QR = 0x8000
_FLAG_TC = 0x0200
_FLAG_RD = 0x0100
_FLAG_AD = 0x0020
_QTYPE_A = 1
_QCLASS_IN = 1
_TCP_ESTABLISHED = "01"


@dataclass(frozen=True)
class Reply:
    """The header of a DNS reply."""
    rcode: int
    ad: bool            # authenticated data: validated with DNSSEC
    answers: int
    truncated: bool = False

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, f"code {self.rcode}")


@dataclass(frozen=True)
class Probe:
    """One query's outcome. ``reply`` is None when no valid reply arrived."""
    server: str
    port: int
    name: str
    reply: Reply | None
    latency_ms: float = 0.0
    error: str = ""

    @property
    def answered(self) -> bool:
        """The server replied at all (any response code)."""
        return self.reply is not None

    @property
    def ok(self) -> bool:
        """The server resolved the name: NOERROR with at least one answer."""
        return self.reply is not None and self.reply.rcode == NOERROR \
            and self.reply.answers > 0

    def describe(self) -> str:
        if self.reply is None:
            return self.error or "no answer"
        if self.ok:
            return f"answers in {self.latency_ms:.0f} ms"
        return f"{self.reply.rcode_name} in {self.latency_ms:.0f} ms"


def encode_name(name: str) -> bytes:
    """``example.org`` → the DNS wire form. Raises ValueError on a bad name."""
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise ValueError(f"not a valid DNS name: {name!r}")
        out += bytes([len(raw)]) + raw
    if len(out) + 1 > 255:
        raise ValueError(f"DNS name too long: {name!r}")
    return out + b"\0"


def build_query(name: str, qid: int, qtype: int = _QTYPE_A) -> bytes:
    """A recursive query for ``name``. The AD bit is set, which asks a
    validating resolver to say whether it validated the answer (RFC 6840)."""
    header = struct.pack(">HHHHHH", qid & 0xFFFF, _FLAG_RD | _FLAG_AD, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack(">HH", qtype, _QCLASS_IN)


def parse_reply(data: bytes, qid: int) -> Reply:
    """Read the header of a reply to query ``qid``. Raises ValueError when it
    is not one (too short, another id, not a response)."""
    if len(data) < 12:
        raise ValueError("reply shorter than a DNS header")
    rid, flags, _qd, ancount = struct.unpack(">HHHH", data[:8])
    if rid != (qid & 0xFFFF):
        raise ValueError("reply to another query")
    if not flags & _FLAG_QR:
        raise ValueError("not a DNS response")
    return Reply(rcode=flags & 0x000F, ad=bool(flags & _FLAG_AD), answers=ancount,
                 truncated=bool(flags & _FLAG_TC))


def query(server: str, port: int, name: str, timeout: float = 2.0,
          qtype: int = _QTYPE_A) -> Probe:
    """Ask ``server:port`` for ``name`` once. Never raises."""
    qid = secrets.randbelow(65536)
    try:
        packet = build_query(name, qid, qtype)
    except ValueError as e:
        return Probe(server, port, name, None, error=str(e))
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    started = time.monotonic()
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((server, port))
            s.send(packet)
            deadline = started + timeout
            while True:
                data = s.recv(4096)
                try:
                    reply = parse_reply(data, qid)
                    break
                except ValueError:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise socket.timeout() from None
                    s.settimeout(left)
    except socket.timeout:
        return Probe(server, port, name, None, error="no answer (timed out)")
    except ConnectionRefusedError:
        return Probe(server, port, name, None, error="nothing listens there")
    except OSError as e:
        return Probe(server, port, name, None, error=f"not reachable ({e.strerror or e})")
    latency = (time.monotonic() - started) * 1000.0
    return Probe(server, port, name, reply, latency_ms=latency)


# ─── /proc/net/tcp ───────────────────────────────────────────────

def parse_proc_tcp(text: str, remote_port: int) -> int:
    """Established connections to ``remote_port`` in a /proc/net/tcp(6) listing."""
    count = 0
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue
        _addr, _, port_hex = fields[2].rpartition(":")
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if port == remote_port and fields[3].upper() == _TCP_ESTABLISHED:
            count += 1
    return count


def established_to_port(remote_port: int,
                        files: tuple[str, ...] = ("/proc/net/tcp", "/proc/net/tcp6")
                        ) -> int | None:
    """Established TCP connections to ``remote_port``; None when nothing is readable."""
    total, read_any = 0, False
    for path in files:
        try:
            text = Path(path).read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        read_any = True
        total += parse_proc_tcp(text, remote_port)
    return total if read_any else None
