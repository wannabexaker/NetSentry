"""Throw-away age keys, made while the tests run, and the real age program if there is one."""

from __future__ import annotations

import glob
import os
import shutil

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

_CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _checksum(prefix: str, data: list[int]) -> list[int]:
    values = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + data + [0] * 6
    check = 1
    for v in values:
        top, check = check >> 25, (check & 0x1FFFFFF) << 5 ^ v
        for i, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= part if top >> i & 1 else 0
    return [(check ^ 1) >> 5 * (5 - i) & 31 for i in range(6)]


def _bech32(prefix: str, raw: bytes) -> str:
    bits = "".join(f"{b:08b}" for b in raw)
    bits += "0" * (-len(bits) % 5)
    data = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    return f"{prefix}1" + "".join(_CHARS[d] for d in data + _checksum(prefix, data))


def new_pair() -> tuple[str, str]:
    """(private key, public key), both as age writes them."""
    key = X25519PrivateKey.generate()
    raw = serialization.Encoding.Raw
    secret = key.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public = key.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
    return _bech32("age-secret-" + "key-", secret).upper(), _bech32("age", public)


def find(name: str) -> str | None:
    found = shutil.which(name)
    if not found and os.name == "nt":
        packages = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Packages")
        found = next(iter(glob.glob(rf"{packages}\FiloSottile.age_*\age\{name}.exe")), None)
    return found


AGE, KEYGEN = find("age"), find("age-keygen")
real_age = pytest.mark.skipif(not AGE or not KEYGEN, reason="age is not installed")
