"""Shared by the read-service and connected-apps tests: the service loaded from
tools/, a fake tailscaled, and the real HTTP server on loopback, where each
loopback address stands for one machine."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "read-service" / "netsentry_read_service.py"
SAMPLES = Path(__file__).resolve().parent / "samples" / "read-service"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("netsentry_read_service", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module             # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


service = _load()

USER, TAILNET = 1001, "example.ts.net"
PC, LAPTOP, FRIEND = "127.0.0.1", "127.0.0.2", "127.0.0.3"
IDS = {PC: "nPcExample1CNTRL", LAPTOP: "nLaptopExample2CNTRL", FRIEND: "nFriendExample3CNTRL"}
TOKEN = "T" + "oken0-_example" * 3             # 43 characters, as 256 bits in base64url


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def sample(name: str) -> dict[str, Any]:
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeTailscaled:
    """Answers like tailscaled's local API and like ``tailscale status --json``."""

    def __init__(self) -> None:
        self.down = False
        self.asked: list[str] = []
        self.me = {"ID": "nHostExample0CNTRL", "DNSName": f"host.{TAILNET}.", "HostName": "host",
                   "UserID": USER, "TailscaleIPs": ["fd7a:115c:a1e0::1", "100.64.0.1"]}
        self.backend = "Running"
        self.nodes = {PC: self.node(PC, "pc"), LAPTOP: self.node(LAPTOP, "laptop"),
                      FRIEND: self.node(FRIEND, "friend", User=2002)}

    @staticmethod
    def node(ip: str, name: str, **changes: Any) -> dict[str, Any]:
        return {"ID": 7, "StableID": IDS[ip], "Name": f"{name}.{TAILNET}.", "User": USER,
                "Addresses": [f"{ip}/32", "fd7a:115c:a1e0::2/128"], "Hostinfo": {"OS": "windows"},
                "ComputedName": name, **changes}

    def __call__(self, path: str) -> tuple[int, Any]:
        self.asked.append(path)
        if self.down:
            raise ConnectionRefusedError
        url = urlsplit(path)
        if url.path == "/localapi/v0/status":
            return 200, {"BackendState": self.backend, "Self": self.me}
        assert url.path == "/localapi/v0/whois"
        ip, _, port = parse_qs(url.query)["addr"][0].partition(":")
        assert port.isdigit()
        node = self.nodes.get(ip)
        return (200, {"Node": node, "UserProfile": {}}) if node else (404, None)

    def status(self) -> dict[str, Any] | None:
        if self.down:
            return None
        peers = {f"nodekey:{n['StableID']}": {
            "ID": n["StableID"], "DNSName": n["Name"], "HostName": "whatever-it-says",
            "UserID": n["User"]} for n in self.nodes.values()}
        return {"BackendState": self.backend, "Self": self.me, "Peer": peers}


class Running:
    """The read service on loopback; ``ask`` is one request from one machine."""

    def __init__(self, folder: Path, clock: Clock, tailscaled: FakeTailscaled) -> None:
        self.folder, self.clock, self.tailscaled = folder, clock, tailscaled
        self.mono = Clock(1000.0)
        self.start()

    def start(self) -> None:
        tailscale = service.Tailscale(self.tailscaled, self.mono)
        self.api = service.Api(self.folder, tailscale, tailscale.me(), now=self.clock,
                               mono=self.mono)
        self.server = service.Server("127.0.0.1", 0, self.api, test_loopback=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def restart(self) -> None:
        self.api.flush()
        self.stop()
        self.start()

    def ask(self, method: str, path: str, *, ip: str = PC, token: str | None = None,
            body: Any = None, headers: dict[str, str] | None = None) -> tuple[int, dict, Any]:
        """(status, JSON, headers)"""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10,
                                          source_address=(ip, 0))
        send = dict(headers or {})
        if token is not None:
            send["Authorization"] = f"Bearer {token}"
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
            send.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=body, headers=send)
            answer = conn.getresponse()
            raw = answer.read()
            return answer.status, json.loads(raw) if raw else {}, answer.headers
        finally:
            conn.close()

    def pair(self, code: str, token: str = TOKEN, *, ip: str = PC,
             app: str = "Mission Control") -> tuple[int, dict]:
        return self.ask("POST", "/v1/pair", ip=ip, body={
            "Code": code, "App": app, "TokenHash": sha(token)})[:2]

    def usage(self) -> dict[str, Any]:
        self.api.flush()
        return json.loads((self.folder / "inbox" / "usage.json").read_text(encoding="utf-8"))
