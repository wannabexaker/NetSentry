"""tools/read-service: the process that answers connected apps. The real HTTP
server runs on loopback; tailscaled is a fake."""

from __future__ import annotations

import ast
import json
import logging
import os
import re
import socket
import stat
import time
from datetime import datetime
from itertools import count
from pathlib import Path

import pytest

from netsentry.core import app_link
from read_service_kit import (
    FRIEND,
    IDS,
    LAPTOP,
    PC,
    SCRIPT,
    TOKEN,
    Clock,
    FakeTailscaled,
    Running,
    sample,
    service,
    sha,
)

CODE, SALT, PAIRING = "ACDE3467", bytes(range(16)), "00112233445566778899aabbccddeeff"
OTHER_TOKEN = "Z" * 43
TELLER = "R" * 43                               # the reporter's, on the laptop
CARDS = sample("cards.json")
GENERATED = datetime.fromisoformat(CARDS["Generated"]).timestamp()


def _put(folder: Path, name: str, data: object) -> None:
    (folder / "export" / name).write_bytes(json.dumps(data).encode())


def _app(**changes) -> dict:
    return {"Id": "0a1b2c3d", "Name": "Mission Control", "StableID": IDS[PC],
            "TokenHash": sha(TOKEN), "Cards": ["health", "energy", "smarthome"],
            "Paused": False, **changes}


def _apps(folder: Path, *apps: dict) -> None:
    _put(folder, "apps.json", {"Schema": "netsentry.apps/1", "Revision": "ab" * 16,
                               "Apps": list(apps)})


def _reporter(**changes) -> dict:
    return {"Id": "0e1e2e3e", "StableID": IDS[LAPTOP], "TokenHash": sha(TELLER), "Paused": False,
            **changes}


def _reporters(folder: Path, *reporters: dict) -> None:
    _put(folder, "reporters.json", {"Schema": "netsentry.reporters/1", "Revision": "cd" * 16,
                                    "Reporters": list(reporters)})


def _pairing(folder: Path, expires: float | None, *, done: list | None = None,
             pairing_id: str = PAIRING, **more: str) -> None:
    _put(folder, "pairing.json", {
        "Schema": "netsentry.pairing/1", "Done": done or [],
        "Open": None if expires is None else {
            "Id": pairing_id, "Salt": SALT.hex(), "CodeHash": app_link.code_hash(CODE, SALT),
            "Expires": expires, **more}})


@pytest.fixture()
def run(tmp_path: Path):
    for name in ("export", "inbox"):
        (tmp_path / name).mkdir()
    secret = {"Id": "findings", "Title": "Open findings", "State": "bad",
              "Summary": "not for this app", "Lines": [], "Updated": None}
    export = {k: v for k, v in CARDS.items() if k != "AgeSec"}
    _put(tmp_path, "cards.json", {**export, "Cards": [secret, *CARDS["Cards"]]})
    _apps(tmp_path, _app())
    clock = Clock(GENERATED + 42.5)
    _pairing(tmp_path, None)
    running = Running(tmp_path, clock, FakeTailscaled())
    yield running
    running.stop()


def _error(answer: tuple) -> tuple[int, str]:
    status, data = answer[:2]
    assert data["Schema"] == "netsentry.error/1" and set(data) == {"Schema", "Error", "Message"}
    return status, data["Error"]


# ─── reading ─────────────────────────────────────────────────────────

def test_an_app_gets_its_cards_and_only_those(run: Running) -> None:
    status, data, headers = run.ask("GET", "/v1/cards", token=TOKEN)
    assert status == 200 and data == sample("cards.json")
    assert headers["Cache-Control"] == "no-store"
    assert headers["Content-Type"] == "application/json"
    assert not [h for h in headers if h.lower().startswith("access-control")]
    assert "Python" not in headers["Server"]
    assert run.ask("GET", "/v1/capabilities", token=TOKEN)[:2] == (200, sample("capabilities.json"))


def test_the_answer_is_plain_ascii(run: Running) -> None:
    with socket.create_connection(("127.0.0.1", run.port)) as s:
        s.sendall(f"GET /v1/cards HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode())
        raw = b"".join(iter(lambda: s.recv(65536), b""))
    assert raw.isascii() and b"\\u20ac" in raw


def test_a_change_of_cards_counts_at_once(run: Running) -> None:
    _apps(run.folder, _app(Cards=["energy", "not-there-today"]))
    assert [c["Id"] for c in run.ask("GET", "/v1/cards", token=TOKEN)[1]["Cards"]] == ["energy"]
    _apps(run.folder, _app(Cards=[]))
    assert run.ask("GET", "/v1/cards", token=TOKEN)[1]["Cards"] == []


def test_unknown_paths_and_methods(run: Running) -> None:
    for path in ("/", "/v1", "/v1/cards/", "/v1/cards?x=1", "/v2/cards", "/v1/../v1/cards"):
        assert _error(run.ask("GET", path, token=TOKEN)) == (404, "not-found"), path
    for method, path in (("POST", "/v1/cards"), ("PUT", "/v1/pair"), ("OPTIONS", "/v1/pair"),
                         ("DELETE", "/v1/capabilities")):
        answer = run.ask(method, path, token=TOKEN)
        assert _error(answer) == (405, "wrong-method"), method
        assert answer[2]["Allow"] in ("GET", "GET, POST")
    assert run.ask("HEAD", "/v1/cards", token=TOKEN)[:2] == (405, {})


# ─── the token and the machine ───────────────────────────────────────

@pytest.mark.parametrize("header", [
    None, "", "Bearer", "Bearer ", f"Basic {TOKEN}", f"Bearer {TOKEN[:42]}", f"Bearer {TOKEN} x",
    f"Bearer {TOKEN}=", "Bearer " + "a" * 129])
def test_a_missing_or_malformed_token(run: Running, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    assert _error(run.ask("GET", "/v1/cards", headers=headers)) == (401, "no-token")


def test_a_token_nobody_connected(run: Running) -> None:
    assert _error(run.ask("GET", "/v1/cards", token=OTHER_TOKEN)) == (401, "unknown-token")


def test_a_copied_token_is_refused_on_another_machine_and_noted(run: Running) -> None:
    answer = run.ask("GET", "/v1/cards", ip=LAPTOP, token=TOKEN)
    assert answer[0] == 403 and answer[1] == sample("error-wrong-machine.json")
    assert _error(run.ask("GET", "/v1/pair", ip=LAPTOP, token=TOKEN)) == (403, "wrong-machine")
    app = run.usage()["Apps"]["0a1b2c3d"]
    assert app["Refused"] == {"wrong-machine": 2} and app["LastUsed"] is None
    assert app["WrongMachine"] == {"At": round(run.clock.now), "StableID": IDS[LAPTOP],
                                   "Machine": "laptop"}


def test_paused_and_removed_while_running(run: Running) -> None:
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    _apps(run.folder, _app(Paused=True))
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (403, "paused")
    # Another machine learns nothing about the pause.
    assert _error(run.ask("GET", "/v1/cards", ip=LAPTOP, token=TOKEN)) == (403, "wrong-machine")
    _apps(run.folder)
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (401, "unknown-token")


@pytest.mark.parametrize("changes", [
    {"User": 2002},                                             # someone else's machine
    {"Sharer": 2002}, {"Hostinfo": {"ShareeNode": True}},       # shared in / shared to
    {"Name": "pc.other-tailnet.ts.net."}, {"Name": ""},
    {"Tags": ["tag:server"]},                                   # no user of its own
    {"StableID": "nHostExample0CNTRL"},                         # us: a proxy on this machine
    {"StableID": ""}, {"StableID": None}, {"User": None}, {"User": True}, {"ComputedName": ""},
    {"Addresses": ["100.64.0.9/32"]}, {"Addresses": None}])
def test_a_machine_that_is_not_the_owners_is_refused(run: Running, changes: dict) -> None:
    run.tailscaled.nodes[PC] = FakeTailscaled.node(PC, "pc", **changes)
    for method, path in (("GET", "/v1/cards"), ("GET", "/nothing"), ("POST", "/v1/pair")):
        assert _error(run.ask(method, path, token=TOKEN)) == (403, "unknown-machine")


def test_foreign_user_and_unknown_peer(run: Running) -> None:
    assert _error(run.ask("GET", "/v1/cards", ip=FRIEND, token=TOKEN)) == (403, "unknown-machine")
    del run.tailscaled.nodes[LAPTOP]
    assert _error(run.ask("GET", "/v1/cards", ip=LAPTOP, token=TOKEN)) == (403, "unknown-machine")


def test_without_an_answer_from_tailscale_nobody_gets_in(run: Running) -> None:
    run.tailscaled.down = True
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (503, "no-identity")
    run.tailscaled.down = False                                 # and that was not remembered
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200


def test_a_machine_is_looked_up_again_after_30_seconds(run: Running) -> None:
    def lookups() -> int:
        return sum("whois" in p for p in run.tailscaled.asked)

    for _ in range(3):
        assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    assert lookups() == 1
    run.tailscaled.nodes[PC]["User"] = 2002
    run.mono.now += 30
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (403, "unknown-machine")
    assert lookups() == 2


# ─── limits ──────────────────────────────────────────────────────────

def test_sixty_requests_a_minute_for_each_machine(run: Running) -> None:
    for _ in range(60):
        assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    answer = run.ask("GET", "/v1/cards", token=TOKEN)
    assert _error(answer) == (429, "rate-limited") and answer[2]["Retry-After"] == "60"
    assert _error(run.ask("GET", "/v1/cards", ip=LAPTOP, token=TOKEN)) == (403, "wrong-machine")
    run.mono.now += 60
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200


def test_ten_pairing_posts_an_hour_for_each_machine(run: Running) -> None:
    for _ in range(10):
        assert run.pair(CODE)[1]["Error"] == "no-pairing"
    assert _error(run.pair(CODE)) == (429, "rate-limited")
    assert run.pair(CODE, ip=LAPTOP)[1]["Error"] == "no-pairing"
    run.mono.now += 3600
    assert run.pair(CODE)[1]["Error"] == "no-pairing"


def test_header_and_body_limits(run: Running) -> None:
    assert _error(run.ask("GET", "/v1/cards", headers={"X-Long": "a" * 12000})) == (431, "too-large")
    assert _error(run.ask("GET", "/" + "a" * 3000)) == (431, "too-large")
    assert _error(run.ask("POST", "/v1/pair", body=b" " * 2049,
                          headers={"Content-Type": "application/json"})) == (413, "too-large")


def _raw(run: Running, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", run.port), timeout=10) as s:
        s.sendall(data)
        out = b""
        try:
            while chunk := s.recv(65536):
                out += chunk
        except ConnectionError:
            pass
        return out


@pytest.mark.parametrize("data", [
    b"GET /v1/cards\r\n\r\n", b"nonsense\r\n\r\n", b"GET /v1/cards HTTP/9.9\r\n\r\n",
    b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\r\n\r\n",
    b"POST /v1/pair HTTP/1.1\r\nContent-Type: application/json\r\n\r\n",
    b"POST /v1/pair HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: -1\r\n\r\n",
    b"POST /v1/pair HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
    b"Content-Length: 2\r\n\r\n{}",
    b"POST /v1/pair HTTP/1.1\r\nContent-Type: application/json\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"], ids=count())
def test_requests_that_are_not_proper_http(run: Running, data: bytes) -> None:
    answer = _raw(run, data)
    assert b'"bad-request"' in answer and b"nonsense" not in answer
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200


def test_a_slow_caller_is_cut_off_and_cannot_hold_every_connection(run: Running) -> None:
    run.server.connection_s = 1.0
    slow = [socket.create_connection(("127.0.0.1", run.port), source_address=(LAPTOP, 0))
            for _ in range(service.MAX_CONNECTIONS_PER_ADDRESS + 2)]
    try:
        for s in slow:
            s.settimeout(5)
            try:
                s.sendall(b"GET /v1/")
            except ConnectionError:
                pass
        assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200        # another machine
        began = time.monotonic()
        for s in slow:
            try:
                assert s.recv(100) == b""
            except ConnectionError:
                pass
        assert time.monotonic() - began < 4
    finally:
        for s in slow:
            s.close()


# ─── NetSentry's files ───────────────────────────────────────────────

@pytest.mark.parametrize("content", [
    None, b"", b"{", b"[]", b"null", b"{}", b"\xff\xfe", b"[" * 5000, b'{"Schema": NaN}',
    b'{"Schema":"netsentry.apps/2","Revision":"' + b"ab" * 16 + b'","Apps":[]}',
    b" " * (64 * 1024) + b"{}"], ids=count())
@pytest.mark.parametrize("name", ["apps.json", "cards.json"])
def test_a_missing_or_damaged_file_is_503_and_nothing_old_is_used(
        run: Running, name: str, content: bytes | None) -> None:
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    path = run.folder / "export" / name
    good = path.read_bytes()
    path.unlink()
    if content is not None:
        path.write_bytes(content)
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (503, "not-ready")
    path.write_bytes(good)
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200


@pytest.mark.parametrize("changes", [
    {"Paused": "no"}, {"Paused": None}, {"StableID": 5}, {"TokenHash": "ab"}, {"Cards": "health"},
    {"Cards": [1]}, {"Id": "../../x"}])
def test_one_wrong_field_in_the_list_refuses_everyone(run: Running, changes: dict) -> None:
    _apps(run.folder, _app(), _app(Id="11111111", TokenHash=sha(OTHER_TOKEN), **{
        k: v for k, v in changes.items() if k not in ("Id", "TokenHash")}) | {
        k: v for k, v in changes.items() if k in ("Id", "TokenHash")})
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (503, "not-ready")


# ─── pairing ─────────────────────────────────────────────────────────

def test_pairing_from_the_code_to_allowed(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    status, pending = run.pair("acde-3467")
    assert status == 202 and pending["State"] == "pending"
    assert pending["Number"] == app_link.pairing_number(PAIRING, sha(TOKEN), IDS[PC])
    request = json.loads((run.folder / "inbox" / "request.json").read_text(encoding="utf-8"))
    assert request == {
        "Schema": "netsentry.pair-request/1", "Pairing": PAIRING, "Role": "viewer",
        "App": "Mission Control",
        "TokenHash": sha(TOKEN), "StableID": IDS[PC], "Machine": "pc", "At": round(run.clock.now)}
    # Nothing is granted yet, and only the machine that asked may follow it.
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (401, "unknown-token")
    assert run.ask("GET", "/v1/pair", token=TOKEN)[:2] == (200, pending)
    assert _error(run.ask("GET", "/v1/pair", ip=LAPTOP, token=TOKEN)) == (401, "unknown-token")
    assert _error(run.ask("GET", "/v1/pair", token=OTHER_TOKEN)) == (401, "unknown-token")
    _apps(run.folder, _app())
    _pairing(run.folder, None)
    assert run.ask("GET", "/v1/pair", token=TOKEN)[:2] == (200, sample("pair-allowed.json"))


def test_the_pairing_samples(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    assert run.ask("POST", "/v1/pair", body=sample("pair-request.json"))[:2] == (
        202, sample("pair-pending.json"))


def test_refused_and_expired_are_told_to_the_one_who_asked(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    assert run.pair(CODE)[0] == 202
    _pairing(run.folder, None, done=[{"TokenHash": sha(TOKEN), "StableID": IDS[PC],
                                      "Result": "refused"}])
    assert run.ask("GET", "/v1/pair", token=TOKEN)[1]["State"] == "refused"
    assert _error(run.ask("GET", "/v1/pair", ip=LAPTOP, token=TOKEN)) == (401, "unknown-token")
    _pairing(run.folder, None)                  # NetSentry restarted and knows of nothing
    assert run.ask("GET", "/v1/pair", token=TOKEN)[1] == {
        "Schema": "netsentry.pair/1", "State": "expired"}


@pytest.mark.parametrize("typed", ["ACDE3467", "acde-3467", " acde 3467 ", "AcDe-3467"])
def test_the_code_as_people_type_it(run: Running, typed: str) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    assert run.pair(typed)[0] == 202


def test_a_code_works_once(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    assert run.pair(CODE)[0] == 202
    before = (run.folder / "inbox" / "request.json").read_bytes()
    assert _error(run.pair(CODE, OTHER_TOKEN, ip=LAPTOP)) == (409, "no-pairing")
    run.restart()
    assert _error(run.pair(CODE, OTHER_TOKEN, ip=LAPTOP)) == (409, "no-pairing")
    assert (run.folder / "inbox" / "request.json").read_bytes() == before


def test_a_code_ends(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    run.clock.now += 600
    assert _error(run.pair(CODE)) == (409, "no-pairing")
    assert not (run.folder / "inbox" / "request.json").exists()


def test_five_wrong_codes_end_it_from_whichever_machine_and_across_a_restart(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    for n in range(5):
        assert _error(run.pair("AAAA-AAAA", ip=(PC, LAPTOP)[n % 2])) == (403, "wrong-code")
        on_disk = json.loads((run.folder / "inbox" / "usage.json").read_text(encoding="utf-8"))
        assert on_disk["Pairing"] == {"Id": PAIRING, "Wrong": n + 1}
        if n == 2:
            run.restart()
    assert _error(run.pair(CODE)) == (409, "no-pairing")
    _pairing(run.folder, run.clock.now + 600, pairing_id="ff" * 16)     # a new one counts anew
    assert run.pair(CODE)[0] == 202


def test_a_wrong_code_that_cannot_be_noted_is_still_counted(run: Running, monkeypatch) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)

    def full(*_a) -> None:
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(service, "write_json_file", full)
        for _ in range(5):
            assert _error(run.pair("AAAA-AAAA")) == (503, "not-ready")
    assert _error(run.pair(CODE)) == (409, "no-pairing")


def test_a_token_that_is_connected_already_cannot_pair_again(run: Running) -> None:
    _pairing(run.folder, run.clock.now + 600)
    assert _error(run.pair(CODE)) == (409, "token-in-use")


@pytest.mark.parametrize("body", [
    b"", b"{", b"[]", b"[" * 2000, b"\xff", {}, {"Code": CODE}, {"App": "x", "TokenHash": sha("x")},
    {"Code": 5, "App": "x", "TokenHash": sha("x")}, {"Code": CODE, "App": "", "TokenHash": sha("x")},
    {"Code": CODE, "App": "​ \n", "TokenHash": sha("x")},
    {"Code": CODE, "App": "x" * 41, "TokenHash": sha("x")},
    {"Code": CODE, "App": "x", "TokenHash": "zz" * 32}, {"Code": CODE, "App": "x", "TokenHash": None},
    {"Code": "\ud800", "App": "x", "TokenHash": sha("x")}], ids=count())
def test_a_pairing_body_that_is_not_right(run: Running, body: object) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    answer = run.ask("POST", "/v1/pair", body=body, headers={"Content-Type": "application/json"})
    assert _error(answer) == (400, "bad-request")


def test_a_form_or_a_web_page_cannot_post(run: Running) -> None:
    for kind in ("text/plain", "application/x-www-form-urlencoded", "application/jsonp", ""):
        answer = run.ask("POST", "/v1/pair", body=b"{}", headers={"Content-Type": kind})
        assert _error(answer) == (415, "not-json")


def test_an_app_name_is_one_clean_line(run: Running) -> None:
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    assert run.pair(CODE, app="Mission\r\n‮Control\x1b[31m ​")[0] == 202
    request = json.loads((run.folder / "inbox" / "request.json").read_text(encoding="utf-8"))
    assert request["App"] == "Mission Control [31m"


def test_both_programs_calculate_the_same() -> None:
    assert service.code_hash("acde-3467", SALT) == app_link.code_hash(CODE, SALT)
    args = (PAIRING, sha(TOKEN), IDS[PC])
    assert service.pairing_number(*args) == app_link.pairing_number(*args)
    assert re.fullmatch(r"\d{3} \d{3}", service.pairing_number(*args))
    # Moving a character from one part to the next gives another number.
    assert len({app_link.pairing_number(*p) for p in (("ab", "c", "d"), ("a", "bc", "d"),
                                                      ("a", "b", "cd"), ("", "abcd", ""))}) == 4
    for name in ("CARDS_SCHEMA", "APPS_SCHEMA", "PAIRING_SCHEMA", "USAGE_SCHEMA",
                 "REQUEST_SCHEMA", "REPORTERS_SCHEMA", "REPORT_SCHEMA", "VIEWER", "REPORTER", "MAX_WRONG_CODES", "APP_NAME_MAX", "MAX_FILE_BYTES"):
        assert getattr(service, name) == getattr(app_link, name)


# ─── a report about AnyDesk ──────────────────────────────────────────

REPORT = sample("anydesk-report.json")
TAKEN = (200, sample("report-taken.json"))


def _send(run: Running, body: object = REPORT, *, token: str = TELLER, ip: str = LAPTOP, **kw):
    return run.ask("POST", "/v1/report/anydesk", token=token, ip=ip, body=body, **kw)


def _stored(run: Running) -> dict[str, dict]:
    return {p.name: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((run.folder / "inbox").glob("*anydesk*"))}


def test_a_report_is_stored_for_netsentry_and_the_answer_is_empty(run: Running) -> None:
    _reporters(run.folder, _reporter())
    run.clock.now += 0.25
    assert _send(run)[:2] == TAKEN == (200, {"Schema": "netsentry.taken/1"})
    assert _stored(run) == {"anydesk-0e1e2e3e.json": {
        "Schema": "netsentry.anydesk-report/1", "Received": run.clock.now, "Report": REPORT}}
    received, report = app_link.parse_report(_stored(run)["anydesk-0e1e2e3e.json"], run.clock.now)
    assert (received, report) == (run.clock.now, REPORT)
    run.clock.now += 300
    closed = {**REPORT, "running": False, "active": None, "settings": None, "recent": []}
    assert _send(run, closed)[:2] == TAKEN                      # the same answer, whatever is sent
    (only,) = _stored(run).values()
    assert only["Report"] == closed and only["Received"] == run.clock.now
    app = run.usage()["Apps"]["0e1e2e3e"]
    assert sum(app["Hours"].values()) == 2


def test_each_role_gets_nothing_on_the_others_routes(run: Running) -> None:
    _reporters(run.folder, _reporter())
    for path in ("/v1/cards", "/v1/capabilities", "/v1/pair"):
        assert _error(run.ask("GET", path, ip=LAPTOP, token=TELLER)) == (401, "unknown-token")
    assert _error(_send(run, token=TOKEN, ip=PC)) == (401, "unknown-token")
    assert _error(run.ask("GET", "/v1/report/pair", token=TOKEN)) == (401, "unknown-token")
    assert _stored(run) == {}
    assert run.ask("GET", "/v1/report/pair", ip=LAPTOP, token=TELLER)[:2] == (
        200, sample("pair-allowed.json"))
    for method, path in (("GET", "/v1/report/anydesk"), ("PUT", "/v1/report/anydesk"),
                         ("DELETE", "/v1/report/pair")):
        assert _error(run.ask(method, path, ip=LAPTOP, token=TELLER)) == (405, "wrong-method")
    for path in ("/v1/report", "/v1/report/anydesk/", "/v1/report/other", "/v1/report/anydesk?x=1"):
        assert _error(run.ask("POST", path, ip=LAPTOP, token=TELLER, body=REPORT)) == (404, "not-found")


def test_neither_list_is_searched_for_the_other_role(run: Running, monkeypatch) -> None:
    _reporters(run.folder, _reporter())

    def never(self) -> list:
        raise AssertionError("the other role's list was read")

    with monkeypatch.context() as m:
        m.setattr(service.Export, "apps", never)
        assert _send(run)[:2] == TAKEN
        assert run.ask("GET", "/v1/report/pair", ip=LAPTOP, token=TELLER)[0] == 200
    with monkeypatch.context() as m:
        m.setattr(service.Export, "reporters", never)
        assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
        assert run.ask("GET", "/v1/pair", token=TOKEN)[0] == 200


def test_the_machine_and_the_token_are_checked_as_for_apps(run: Running) -> None:
    _reporters(run.folder, _reporter())
    assert _error(_send(run, ip=PC)) == (403, "wrong-machine")
    assert _error(_send(run, ip=FRIEND)) == (403, "unknown-machine")
    assert _error(_send(run, token="short")) == (401, "no-token")
    assert _error(_send(run, token=OTHER_TOKEN)) == (401, "unknown-token")
    run.mono.now += 31
    run.tailscaled.down = True
    assert _error(_send(run)) == (503, "no-identity")
    run.tailscaled.down = False
    _reporters(run.folder, _reporter(Paused=True))
    assert _error(_send(run)) == (403, "paused")
    assert _stored(run) == {}
    app = run.usage()["Apps"]["0e1e2e3e"]
    assert app["Refused"] == {"wrong-machine": 1, "paused": 1}
    assert app["WrongMachine"]["Machine"] == "pc" and app["LastUsed"] is None


def test_an_export_from_before_there_were_reporters(run: Running) -> None:
    assert not (run.folder / "export" / "reporters.json").exists()
    assert _error(_send(run)) == (401, "unknown-token")
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    assert run.usage()["Apps"]["0a1b2c3d"]["LastUsed"]
    _pairing(run.folder, run.clock.now + 600)                   # and a pairing without a role
    body = {"Code": CODE, "App": "AnyDesk reporter", "TokenHash": sha(TELLER)}
    assert _error(run.ask("POST", "/v1/report/pair", ip=LAPTOP, body=body)) == (409, "wrong-role")
    assert run.pair(CODE, OTHER_TOKEN)[0] == 202


@pytest.mark.parametrize("content", [
    b"", b"{", b"[]", b"{}", b"\xff", b'{"Schema":"netsentry.apps/1"}', b" " * (64 * 1024) + b"{}",
    {"Id": "../../x"}, {"StableID": 5}, {"TokenHash": "ab"}, {"Paused": None}], ids=count())
def test_a_damaged_list_of_reporters_stops_only_the_reports(run: Running, content: object) -> None:
    _reporters(run.folder, _reporter())
    assert _send(run)[0] == 200
    if isinstance(content, dict):
        _reporters(run.folder, _reporter(), {**_reporter(Id="11111111", TokenHash=sha("x")), **content})
    else:
        (run.folder / "export" / "reporters.json").write_bytes(content)  # type: ignore[arg-type]
    assert _error(_send(run)) == (503, "not-ready")
    assert run.ask("GET", "/v1/cards", token=TOKEN)[0] == 200
    run.usage()
    assert list(_stored(run)) == ["anydesk-0e1e2e3e.json"]      # not known who is gone: kept


def test_a_damaged_list_of_apps_does_not_stop_the_reports(run: Running) -> None:
    _reporters(run.folder, _reporter())
    (run.folder / "export" / "apps.json").write_bytes(b"{")
    assert _send(run)[:2] == TAKEN


def test_twelve_reports_a_minute_for_each_reporter(run: Running) -> None:
    _reporters(run.folder, _reporter(), _reporter(Id="0f1f2f3f", StableID=IDS[PC],
                                                  TokenHash=sha(OTHER_TOKEN)))
    assert _error(_send(run, ip=PC)) == (403, "wrong-machine")  # someone else's tries do not count
    for _ in range(12):
        assert _send(run)[0] == 200
    answer = _send(run)
    assert _error(answer) == (429, "rate-limited") and answer[2]["Retry-After"] == "60"
    assert _send(run, token=OTHER_TOKEN, ip=PC)[0] == 200
    run.mono.now += 60
    assert _send(run)[0] == 200


def test_only_a_report_may_have_16_kb(run: Running) -> None:
    _reporters(run.folder, _reporter())
    raw = json.dumps(REPORT).encode()
    kind = {"Content-Type": "application/json"}
    assert _send(run, raw + b" " * (16 * 1024 - len(raw)), headers=kind)[0] == 200
    assert _error(_send(run, raw + b" " * (16 * 1024 + 1 - len(raw)), headers=kind)) == (413, "too-large")
    # Nobody else gets that far, and pairing keeps its 2 KB.
    assert _error(_send(run, b" " * 9000, token=TOKEN, headers=kind)) == (401, "unknown-token")
    assert _error(run.ask("POST", "/v1/report/pair", ip=LAPTOP, body=b" " * 2049,
                          headers=kind)) == (413, "too-large")
    assert _error(_send(run, raw, headers={"Content-Type": "text/plain"})) == (415, "not-json")


SESSION, PAST = REPORT["active"][0], REPORT["recent"][0]
HOSTILE: list[object] = [
    b"", b"{", b"[]", b"null", b"\xff", b"[" * 6000, b'{"schema": NaN}', {},
    {**REPORT, "extra": 1}, {k: v for k, v in REPORT.items() if k != "trace"},
    json.dumps(REPORT).replace('"trace"', '"install": "none", "trace"', 1).encode(),    # twice
    *({**REPORT, **change} for change in (
        {"schema": "netsentry.anydesk/2"}, {"schema": ["netsentry.anydesk/1"]}, {"time": None},
        {"time": "2026-12-07T12:00:00"}, {"time": "2026-13-41T12:00:00Z"}, {"time": 5},
        {"time": "2026-12-07T12:00:00Z\n"}, {"install": "other"}, {"install": None},
        {"version": "9.8; x"}, {"version": 9.8}, {"signer_ok": 1}, {"running": "yes"},
        {"online": []}, {"off_until": "soon"}, {"processes": -1}, {"processes": True},
        {"processes": 1.5}, {"processes": 10 ** 30}, {"trace": "new"}, {"trace": None},
        {"unexplained": "x"}, {"active": {}}, {"active": SESSION}, {"active": "nobody"},
        {"active": [SESSION] * 11}, {"active": [None]}, {"active": [PAST]}, {"recent": None},
        {"recent": [PAST] * 21}, {"recent": [SESSION]}, {"settings": []}, {"settings": {}})),
    *({**REPORT, "active": [{**SESSION, **change}]} for change in (
        {"dir": "up"}, {"peer": "12"}, {"peer": 100200300}, {"peer": "1" * 13},
        {"peer": "\uff11" * 9}, {"alias": None}, {"alias": "x" * 41}, {"alias": ["x"]},
        {"auth": "magic"}, {"since": "0000-01-01T00:00:00Z"}, {"more": 1})),
    *({**REPORT, "settings": {**REPORT["settings"], **change}} for change in (
        {"acl": "on"}, {"acl_count": None}, {"acl_count": 10 ** 7}, {"interactive": "x"},
        {"direct": True}, {"password_profiles": "a"}, {"password_profiles": ["a b"]},
        {"password_profiles": ["a"] * 11}, {"fingerprint": "zz" * 32}, {"pwd": "x"}))]


@pytest.mark.parametrize("body", HOSTILE, ids=count())
def test_a_report_with_anything_unexpected_is_refused_whole(run: Running, body: object) -> None:
    _reporters(run.folder, _reporter())
    assert _error(_send(run, body, headers={"Content-Type": "application/json"})) == (
        400, "bad-request")
    assert _stored(run) == {}


def test_a_visitors_name_is_cleaned_and_cannot_stop_the_report(run: Running) -> None:
    _reporters(run.folder, _reporter())
    body = {**REPORT, "active": [{**SESSION, "alias": "<b>\u202e\ud800a\n\u200b& \u0391.b@c-d_1</b>"}]}
    assert _send(run, body)[0] == 200
    (only,) = _stored(run).values()
    assert only["Report"]["active"][0]["alias"] == "b a \u0391.b@c-d_1 b"


def test_everything_unknown_is_a_good_report(run: Running) -> None:
    _reporters(run.folder, _reporter())
    body = {**REPORT, "version": None, "signer_ok": None, "running": None, "online": None,
            "processes": None, "unexplained": "other", "active": None, "recent": [],
            "settings": None, "trace": "unreadable"}
    assert _send(run, body)[0] == 200


def test_reports_of_removed_reporters_do_not_pile_up(run: Running) -> None:
    _reporters(run.folder, _reporter(), _reporter(Id="0f1f2f3f", StableID=IDS[PC],
                                                  TokenHash=sha(OTHER_TOKEN)))
    _send(run)
    _send(run, token=OTHER_TOKEN, ip=PC)
    inbox = run.folder / "inbox"
    for name in (".anydesk-0f1f2f3f.json.tmp", "anydesk-notours.txt", "request.json"):
        (inbox / name).write_bytes(b"{}")
    _reporters(run.folder, _reporter())
    assert "0f1f2f3f" not in run.usage()["Apps"]
    assert sorted(p.name for p in inbox.iterdir()) == [
        "anydesk-0e1e2e3e.json", "anydesk-notours.txt", "request.json", "usage.json"]


def test_removed_while_the_report_is_on_its_way(run: Running, monkeypatch) -> None:
    _reporters(run.folder, _reporter())
    real = service.parse_report

    def slow(raw: bytes) -> dict:
        _reporters(run.folder)                                  # the owner taps Remove now
        return real(raw)

    monkeypatch.setattr(service, "parse_report", slow)
    assert _error(_send(run)) == (401, "unknown-token") and _stored(run) == {}


def test_a_full_disk_is_not_taken(run: Running, monkeypatch) -> None:
    _reporters(run.folder, _reporter())

    def full(*_a) -> None:
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(service, "write_json_file", full)
        assert _error(_send(run)) == (503, "not-ready")


def test_pairing_a_reporter_and_the_wrong_role_both_ways(run: Running) -> None:
    body = {"Code": CODE, "App": "AnyDesk reporter", "TokenHash": sha(TELLER)}
    request = run.folder / "inbox" / "request.json"
    _pairing(run.folder, run.clock.now + 600, Role="reporter")
    assert _error(run.pair(CODE, OTHER_TOKEN)) == (409, "wrong-role")           # a viewer
    wrong = {**body, "Code": "AAAA-AAAA"}
    assert _error(run.ask("POST", "/v1/report/pair", ip=LAPTOP, body=wrong)) == (403, "wrong-code")
    assert not request.exists()
    status, pending, _ = run.ask("POST", "/v1/report/pair", ip=LAPTOP, body=body)
    assert status == 202 and pending["Number"] == app_link.pairing_number(
        PAIRING, sha(TELLER), IDS[LAPTOP])
    assert json.loads(request.read_text(encoding="utf-8"))["Role"] == "reporter"
    assert run.ask("GET", "/v1/report/pair", ip=LAPTOP, token=TELLER)[1] == pending
    assert _error(run.ask("GET", "/v1/pair", ip=LAPTOP, token=TELLER)) == (401, "unknown-token")
    assert _error(_send(run)) == (401, "unknown-token")                         # not allowed yet
    _pairing(run.folder, run.clock.now + 600, pairing_id="ff" * 16, Role="viewer")
    assert _error(run.ask("POST", "/v1/report/pair", ip=LAPTOP, body=body)) == (409, "wrong-role")
    assert run.pair(CODE, OTHER_TOKEN)[0] == 202                                # the code stayed good
    _pairing(run.folder, run.clock.now + 600, pairing_id="ee" * 16, Role="admin")
    assert _error(run.pair(CODE, OTHER_TOKEN)) == (503, "not-ready")


def test_nothing_from_a_report_is_logged(run: Running, caplog, capfd, monkeypatch) -> None:
    caplog.set_level(logging.DEBUG)
    _reporters(run.folder, _reporter())
    _send(run)
    _send(run, {**REPORT, "peer": SESSION["peer"]})
    _send(run, f'{{"peer": "{SESSION["peer"]}'.encode(), headers={"Content-Type": "application/json"})

    def broken(_raw: bytes) -> dict:
        raise KeyError(SESSION["peer"])

    monkeypatch.setattr(service, "parse_report", broken)
    assert _error(_send(run)) == (500, "error")
    run.usage()
    said = caplog.text + "".join(capfd.readouterr())
    assert "KeyError" in said
    for private in (SESSION["peer"], SESSION["alias"], TELLER, sha(TELLER),
                    REPORT["settings"]["fingerprint"], "0e1e2e3e"):
        assert private not in said
    assert SESSION["peer"] not in (run.folder / "inbox" / "usage.json").read_text(encoding="utf-8")


# ─── use ─────────────────────────────────────────────────────────────

def test_use_is_counted_by_hour_and_survives_a_restart(run: Running) -> None:
    for _ in range(3):
        run.ask("GET", "/v1/cards", token=TOKEN)
    run.restart()
    run.clock.now += 3600
    run.ask("GET", "/v1/cards", token=TOKEN)
    run.ask("GET", "/v1/cards", token=OTHER_TOKEN)
    usage = run.usage()
    app = usage["Apps"]["0a1b2c3d"]
    assert list(app["Hours"].values()) == [3, 1] and app["LastUsed"] == round(run.clock.now)
    assert usage["Refused"] == {"unknown-token": 1} and usage["Heartbeat"] == round(run.clock.now)
    parsed = app_link.parse_usage(usage, run.clock.now)
    assert parsed.apps["0a1b2c3d"].day == 4
    _apps(run.folder)
    assert run.usage()["Apps"] == {}            # forgotten with the app


def test_the_heartbeat_goes_on_without_requests(run: Running) -> None:
    first = run.usage()["Heartbeat"]
    run.clock.now += 59
    assert run.usage()["Heartbeat"] == first
    run.clock.now += 1
    assert run.usage()["Heartbeat"] == first + 60


def test_no_secret_is_ever_logged(run: Running, caplog: pytest.LogCaptureFixture, capfd) -> None:
    caplog.set_level(logging.DEBUG)
    run.ask("GET", "/v1/cards", token=TOKEN)
    run.ask("GET", "/v1/cards", ip=LAPTOP, token=TOKEN)
    run.ask("GET", f"/v1/cards?token={TOKEN}", token=OTHER_TOKEN)
    _apps(run.folder)
    _pairing(run.folder, run.clock.now + 600)
    run.pair("AAAA-AAAA")
    run.pair(CODE)
    run.ask("GET", "/v1/pair", token=TOKEN)
    (run.folder / "export" / "apps.json").write_bytes(f'{{"Apps": "{sha(TOKEN)}"'.encode())
    run.ask("GET", "/v1/cards", token=TOKEN)
    run.api.answer = lambda *a: 1 / 0  # type: ignore[assignment, method-assign]
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (500, "error")
    said = caplog.text + "".join(capfd.readouterr())
    assert "not ready: apps.json" in said and "ZeroDivisionError" in said
    for secret in (TOKEN, OTHER_TOKEN, sha(TOKEN), CODE, "AAAA", "ACDE-3467", SALT.hex(), PAIRING):
        assert secret not in said
    assert "token_hash" not in repr(service._parse_apps(
        {"Schema": "netsentry.apps/1", "Revision": "ab" * 16, "Apps": [_app()]}))


# ─── where it listens ────────────────────────────────────────────────

@pytest.mark.parametrize("address", ["0.0.0.0", "", "127.0.0.1", "192.0.2.10", "10.0.0.5",
                                     "100.128.0.1", "::", "localhost"])
def test_it_listens_on_nothing_but_a_tailscale_address(run: Running, address: str) -> None:
    with pytest.raises(ValueError):
        service.Server(address, 0, run.api)
    if address != "127.0.0.1":
        with pytest.raises(ValueError):
            service.Server(address, 0, run.api, test_loopback=True)


def test_the_command_line_cannot_choose_an_address(capsys) -> None:
    for option in ("--address", "--host", "--bind", "--test-loopback", "--test_loopback"):
        with pytest.raises(SystemExit) as exit_info:
            service.main([option, "127.0.0.1"])
        assert exit_info.value.code == 2
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    assert "loopback" not in ast.dump(main)
    capsys.readouterr()


def test_it_needs_only_the_standard_library() -> None:
    import sys
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    names = {(n.module or "") if isinstance(n, ast.ImportFrom) else a.name
             for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    assert {n.split(".")[0] for n in names} <= set(sys.stdlib_module_names)


def test_who_am_i() -> None:
    daemon = FakeTailscaled()
    tailscale = service.Tailscale(daemon)
    me = tailscale.me()
    assert (me.address, me.user, me.tailnet) == ("100.64.0.1", 1001, "example.ts.net")
    assert service.still_me(tailscale, me)
    daemon.down = True
    assert service.still_me(tailscale, me)              # not known is not changed
    daemon.down = False
    for change in ({"TailscaleIPs": ["100.64.0.2"]}, {"UserID": 5}, {"ID": "nOther"},
                   {"TailscaleIPs": None}, {"TailscaleIPs": ["192.0.2.1"]}, {"Tags": ["tag:x"]},
                   {"DNSName": ""}):
        before = dict(daemon.me)
        daemon.me.update(change)
        assert not service.still_me(tailscale, me), change
        daemon.me = before
    daemon.backend = "NeedsLogin"
    assert tailscale.me() is None


def test_it_waits_for_tailscale() -> None:
    daemon = FakeTailscaled()
    daemon.down = True
    pauses: list[float] = []

    def pause(seconds: float) -> None:
        pauses.append(seconds)
        if len(pauses) == 2:
            daemon.down, daemon.backend = False, "Starting"
        if len(pauses) == 4:
            daemon.backend = "Running"

    assert service.wait_for_me(service.Tailscale(daemon), pause).address == "100.64.0.1"
    assert len(pauses) == 4


def test_it_stops_when_the_address_changes(run: Running, monkeypatch) -> None:
    import threading
    monkeypatch.setattr(service, "WATCH_EVERY_S", 0.01)
    watcher = threading.Thread(target=service.watch, args=(
        run.server, run.api.tailscale, run.api.me, threading.Event()), daemon=True)
    watcher.start()
    time.sleep(0.1)
    assert watcher.is_alive()
    run.tailscaled.me["TailscaleIPs"] = ["100.64.0.77"]
    watcher.join(5)
    assert not watcher.is_alive()               # serve_forever has returned


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix sockets")
def test_the_local_api_over_a_unix_socket(tmp_path: Path) -> None:
    import threading
    path = str(tmp_path / "s.sock")
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    listener.listen()
    got: list[bytes] = []

    def serve() -> None:
        for answer in (b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{"a": 1}',
                       b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno", b"rubbish\r\n\r\n"):
            conn, _ = listener.accept()
            got.append(conn.recv(4096))
            conn.sendall(answer)
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    assert service.local_api("/localapi/v0/status", path) == (200, {"a": 1})
    assert b"GET /localapi/v0/status HTTP/1.1\r\nHost: local-tailscaled.sock\r\n" in got[0]
    assert service.local_api("/x", path) == (404, None)
    with pytest.raises(ValueError):
        service.local_api("/x", path)
    listener.close()
    with pytest.raises(OSError):
        service.local_api("/x", path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX rights and links")
def test_links_pipes_and_rights(run: Running) -> None:
    path = run.folder / "export" / "apps.json"
    elsewhere = run.folder / "elsewhere.json"
    path.rename(elsewhere)
    path.symlink_to(elsewhere)
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (503, "not-ready")
    path.unlink()
    os.mkfifo(path)
    assert _error(run.ask("GET", "/v1/cards", token=TOKEN)) == (503, "not-ready")
    run.usage()
    mode = stat.S_IMODE((run.folder / "inbox" / "usage.json").stat().st_mode)
    assert mode & 0o137 == 0


# ─── set-up files and the documented contract ────────────────────────

ROOT = SCRIPT.parents[2]


def test_the_unit_keeps_the_service_in_its_box() -> None:
    lines = (ROOT / "deploy" / "netsentry-read.service").read_text(encoding="utf-8").splitlines()
    for line in ("User=netsentry-read", "ProtectSystem=strict", "ProtectHome=yes",
                 "InaccessiblePaths=-/var/lib/netsentry", "NoNewPrivileges=yes",
                 "CapabilityBoundingSet=", "PrivateTmp=yes", "PrivateDevices=yes",
                 "RestrictAddressFamilies=AF_INET AF_UNIX", "IPAddressDeny=any",
                 "IPAddressAllow=100.64.0.0/10", "SystemCallFilter=@system-service",
                 "Restart=always"):
        assert line in lines
    assert [x for x in lines if x.startswith("ReadWritePaths=")] == [
        f"ReadWritePaths={service.DEFAULT_DIR}/inbox"]
    start = next(x for x in lines if x.startswith("ExecStart="))
    assert "/usr/bin/python3 -I /usr/local/lib/netsentry/netsentry_read_service.py" in start


def test_the_installer_opens_no_port() -> None:
    text = (ROOT / "deploy" / "install-read-service.sh").read_text(encoding="utf-8")
    commands = [x for x in text.splitlines() if x.strip() and not x.strip().startswith(("#", "say"))]
    assert not re.search(r"\b(ufw|iptables|nft|firewall-cmd|serve|funnel)\b", "\n".join(commands))


@pytest.mark.parametrize("name", ["capabilities.json", "pair-request.json", "pair-pending.json",
                                  "pair-allowed.json", "error-wrong-machine.json",
                                  "anydesk-report.json", "report-taken.json"])
def test_the_guide_shows_the_samples(name: str) -> None:
    guide = (ROOT / "docs" / "CONNECTED_APPS.md").read_text(encoding="utf-8")
    shown = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", guide, re.S)]
    assert sample(name) in shown


def test_the_guide_lists_every_error() -> None:
    guide = (ROOT / "docs" / "CONNECTED_APPS.md").read_text(encoding="utf-8")
    assert [code for code in service.MESSAGES if f"`{code}`" not in guide] == []
