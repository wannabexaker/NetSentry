"""
Reading ``tailscale status --json``: the devices in the tailnet and whether
they are talking to this machine right now.

Runs a fixed argv (no shell) with a timeout and says *why* it could not read
the status (not installed, not permitted, not running), so the plugin can
report it in ``health()`` instead of failing silently. Pure parsing otherwise.
"""

from __future__ import annotations

import json
import re
import subprocess  # nosec B404 - fixed argv, no shell
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable

MISSING, DENIED, STOPPED, FAILED = "missing", "denied", "stopped", "failed"

#: What each problem is called on screen.
PROBLEMS = {
    MISSING: "the tailscale command is not installed",
    DENIED: "the service account may not ask tailscale (permission denied)",
    STOPPED: "Tailscale is not running or not logged in",
    FAILED: "tailscale did not answer",
}

_BAD = re.compile("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


@dataclass(frozen=True)
class Peer:
    id: str
    name: str
    os: str
    ip: str
    online: bool
    active: bool
    rx: int
    tx: int
    last_seen: float          # epoch seconds; 0 = never / unknown


Runner = Callable[..., Any]


def read_status(timeout: float = 5.0, runner: Runner = subprocess.run
                ) -> tuple[dict | None, str]:
    """``(status, "")`` or ``(None, problem)`` — problem is a key of :data:`PROBLEMS`."""
    try:
        r = runner(["tailscale", "status", "--json"], capture_output=True,  # nosec B603 B607
                   timeout=timeout, check=False)
    except FileNotFoundError:
        return None, MISSING
    except PermissionError:
        return None, DENIED
    except (subprocess.TimeoutExpired, OSError):
        return None, FAILED
    err = _decode(getattr(r, "stderr", b"")).lower()
    out = _decode(getattr(r, "stdout", b""))
    if getattr(r, "returncode", 1) != 0:
        if "permission" in err or "access denied" in err or "operation not permitted" in err:
            return None, DENIED
        if "not running" in err or "stopped" in err or "logged out" in err:
            return None, STOPPED
        return None, FAILED
    try:
        data = json.loads(out)
    except ValueError:
        return None, FAILED
    if not isinstance(data, dict):
        return None, FAILED
    state = str(data.get("BackendState") or "")
    if state and state != "Running":
        return None, STOPPED
    return data, ""


def parse_peers(data: Any) -> list[Peer]:
    """The other devices in the tailnet (this machine is ``Self``, not a peer)."""
    peers = (data or {}).get("Peer") if isinstance(data, dict) else None
    if not isinstance(peers, dict):
        return []
    out = []
    for key, p in peers.items():
        if not isinstance(p, dict):
            continue
        node_id = clean(str(p.get("ID") or key), 80)
        if not node_id:
            continue
        name = clean(p.get("HostName"), 40)
        if not name:
            name = clean(str(p.get("DNSName") or "").split(".", 1)[0], 40) or "unnamed"
        ips = p.get("TailscaleIPs") if isinstance(p.get("TailscaleIPs"), list) else []
        ip = next((clean(x, 45) for x in ips if isinstance(x, str) and "." in x), "")
        ip = ip or next((clean(x, 45) for x in ips if isinstance(x, str)), "")
        out.append(Peer(id=node_id, name=name, os=clean(p.get("OS"), 20), ip=ip,
                        online=p.get("Online") is True, active=p.get("Active") is True,
                        rx=_int(p.get("RxBytes")), tx=_int(p.get("TxBytes")),
                        last_seen=_when(p.get("LastSeen"))))
    return sorted(out, key=lambda x: x.name.lower())


def clean(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(_BAD.sub(" ", value).split())[:limit]


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return max(0, int(value))


def _when(value: Any) -> float:
    if not isinstance(value, str) or not value or value.startswith("0001-"):
        return 0.0
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _decode(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value or "")
