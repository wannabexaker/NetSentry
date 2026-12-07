from __future__ import annotations

from netsentry.core.router import MikroTikRouter

TABLE = (
    "Flags: D - DYNAMIC\r\n"
    "Columns: ADDRESS, MAC-ADDRESS, HOST-NAME, SERVER\r\n"
    " #   ADDRESS         MAC-ADDRESS        HOST-NAME  SERVER  \r\n"
    ";;; a comment line\r\n"
    " 0   10.0.0.253      AA:BB:CC:00:00:01  wlan0      iot-dhcp\r\n"
    " 1   10.0.0.9        AA:BB:CC:00:00:02             iot-dhcp\r\n"
    " 2 D 10.0.0.11       AA:BB:CC:00:00:03             iot-dhcp\r\n"
    " 9   192.168.88.241  AA:BB:CC:00:00:04  Desk PC    defconf \r\n"
    "10 D 10.0.0.17       AA:BB:CC:00:00:05  heater     iot-dhcp\r\n"
)


def test_static_and_dynamic_leases_keep_their_whole_address(monkeypatch):
    router = MikroTikRouter("192.0.2.1", "user", "key")
    monkeypatch.setattr(router, "_ssh", lambda *a, **k: (0, TABLE))
    assert [(x.ip, x.mac[-2:], x.hostname) for x in router.dhcp_leases()] == [
        ("10.0.0.253", "01", "wlan0"),
        ("10.0.0.9", "02", ""),
        ("10.0.0.11", "03", ""),
        ("192.168.88.241", "04", "Desk PC"),
        ("10.0.0.17", "05", "heater"),
    ]
