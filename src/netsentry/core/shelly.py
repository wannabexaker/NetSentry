"""Minimal client for a Shelly smart plug (Gen2 / Gen3 / Plus RPC over HTTP).

Used to power-cycle a device that has no API of its own — typically the ISP's
router. The one call that matters is ``cycle``: the plug switches off and
*itself* switches back on after N seconds, so the power returns even though the
network (and with it NetSentry's connection to the plug) may be gone meanwhile.
The energy plugin also reads the plug's meter (``reading``: one
``Switch.GetStatus``) and may switch it off (``turn_off``) after asking.

Only plain ``http://<address>[:port]`` targets are accepted, and only the fixed
RPC paths below (and ``/shelly``, the plug's always-open identity page) are
ever requested.

A plug with a password (firmware 2.x "local authentication") answers 401 with a
``WWW-Authenticate: Digest ... algorithm=SHA-256`` challenge. When the client
was given the password it answers the challenge (user ``admin``, realm = the
device id, qop ``auth``) and repeats the request once; without one it says
plainly that the plug has a password NetSentry does not know. The password, its
ha1 and the Authorization header never reach a log line or an error message.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

_BASE_RE = re.compile(r"^http://[A-Za-z0-9.-]{1,253}(:\d{1,5})?$")
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CHALLENGE_RE = re.compile(r'(\w+)\s*=\s*(?:"([^"]*)"|([^\s,]+))')

USER = "admin"                  # the only user a Gen2+ Shelly has


class PlugError(Exception):
    """The plug could not be reached or refused; the message is fit to show."""


class PlugAuthError(PlugError):
    """The plug wants a password NetSentry does not have (or not this one)."""


@dataclass(frozen=True)
class PlugState:
    on: bool                      # is the socket powered right now
    watts: float | None           # what the plugged-in device draws, if metered
    after_power_cut: str          # "on" | "off" | "restore_last" | "match_input" | ""

    @property
    def comes_back_by_itself(self) -> bool:
        """After a mains power cut, will the socket be powered again?"""
        return self.after_power_cut in ("on", "restore_last")


@dataclass(frozen=True)
class PlugReading:
    """One ``Switch.GetStatus`` answer, as the energy meter uses it.

    Every number is None when the plug did not report it (a plug without a
    meter, or an older firmware).
    """
    on: bool
    watts: float | None           # apower
    volts: float | None           # voltage
    amps: float | None            # current
    total_wh: float | None        # aenergy.total — the plug's own cumulative counter
    by_minute_mwh: tuple[float, ...]   # aenergy.by_minute: last complete minutes, mWh
    temp_c: float | None          # temperature.tC

    @classmethod
    def from_status(cls, status: dict) -> PlugReading:
        aenergy = status.get("aenergy") if isinstance(status.get("aenergy"), dict) else {}
        temp = status.get("temperature") if isinstance(status.get("temperature"), dict) else {}
        minutes = aenergy.get("by_minute") if isinstance(aenergy.get("by_minute"), list) else []
        return cls(
            on=bool(status.get("output")),
            watts=_num(status.get("apower")),
            volts=_num(status.get("voltage")),
            amps=_num(status.get("current")),
            total_wh=_num(aenergy.get("total")),
            by_minute_mwh=tuple(v for v in (_num(m) for m in minutes[:3]) if v is not None),
            temp_c=_num(temp.get("tC")),
        )


def _num(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def password_ha1(device_id: str, password: str) -> str:
    """What ``Shelly.SetAuth`` stores: sha256("admin:<device id>:<password>")."""
    return _sha256(f"{USER}:{device_id}:{password}")


def parse_challenge(header: str) -> dict[str, str]:
    """The fields of a ``WWW-Authenticate: Digest ...`` header ({} if not digest)."""
    scheme, _, rest = (header or "").strip().partition(" ")
    if scheme.lower() != "digest":
        return {}
    return {key.lower(): quoted if quoted else bare
            for key, quoted, bare in _CHALLENGE_RE.findall(rest)}


def digest_authorization(challenge: dict[str, str], password: str, method: str,
                         uri: str, cnonce: str, nc: int = 1) -> str:
    """The ``Authorization`` header answering a Shelly digest challenge.

    Shelly's documented scheme: ha1 = sha256(admin:realm:password),
    ha2 = sha256(METHOD:uri), response = sha256(ha1:nonce:nc:cnonce:auth:ha2).
    """
    realm, nonce = challenge.get("realm", ""), challenge.get("nonce", "")
    nc_hex = f"{nc:08x}"
    ha1 = _sha256(f"{USER}:{realm}:{password}")
    ha2 = _sha256(f"{method}:{uri}")
    response = _sha256(f"{ha1}:{nonce}:{nc_hex}:{cnonce}:auth:{ha2}")
    return (f'Digest username="{USER}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", algorithm=SHA-256, response="{response}", qop=auth, '
            f'nc={nc_hex}, cnonce="{cnonce}"')


class ShellyPlug:
    def __init__(self, base_url: str, switch: int = 0, timeout: float = 6.0,
                 password: str | None = None) -> None:
        base_url = base_url.rstrip("/")
        if not _BASE_RE.fullmatch(base_url):
            raise PlugError(f"not a plain http://address[:port] plug address: {base_url!r}")
        self._base = base_url
        self._switch = int(switch)
        self._timeout = timeout
        self._password = password or None

    def __repr__(self) -> str:                  # never the password
        return f"ShellyPlug({self._base!r}, switch={self._switch})"

    def state(self) -> PlugState:
        status = self._rpc("Switch.GetStatus")
        config = self._rpc("Switch.GetConfig")
        watts = status.get("apower")
        return PlugState(
            on=bool(status.get("output")),
            watts=float(watts) if isinstance(watts, (int, float)) else None,
            after_power_cut=str(config.get("initial_state") or ""),
        )

    def reading(self) -> PlugReading:
        """Power, voltage, current, energy counter and temperature — one request."""
        return PlugReading.from_status(self._rpc("Switch.GetStatus"))

    def cycle(self, off_seconds: int) -> None:
        """Switch off now; the plug switches itself back on after ``off_seconds``."""
        seconds = max(3, min(int(off_seconds), 120))
        self._rpc("Switch.Set", on="false", toggle_after=str(seconds))

    def turn_on(self) -> None:
        self._rpc("Switch.Set", on="true")

    def turn_off(self) -> None:
        """Switch off and stay off (unlike :meth:`cycle`)."""
        self._rpc("Switch.Set", on="false")

    def come_back_on_after_power_cut(self) -> None:
        """Make the socket power up again when mains returns (it must, for a router)."""
        self._rpc("Switch.SetConfig",
                  config=json.dumps({"initial_state": "on"}, separators=(",", ":")))

    # ─── who the plug is, and its password ──────────────────────

    def device_info(self) -> dict:
        """The plug's identity page (``/shelly``, open even with a password):
        ``id`` (the digest realm) and ``auth_en`` among others."""
        return self._get(f"{self._base}/shelly", authenticate=False)

    def set_password(self, device_id: str, password: str) -> None:
        """Turn local authentication on; only the ha1 travels, not the password."""
        device_id = self.checked_device_id(device_id)
        self._rpc("Shelly.SetAuth", with_switch=False, user=json.dumps(USER),
                  realm=json.dumps(device_id),
                  ha1=json.dumps(password_ha1(device_id, password)))

    def remove_password(self, device_id: str) -> None:
        """Turn local authentication off (sent with the current password, if any)."""
        device_id = self.checked_device_id(device_id)
        self._rpc("Shelly.SetAuth", with_switch=False, user=json.dumps(USER),
                  realm=json.dumps(device_id), ha1="null")

    def answers_without_password(self) -> bool:
        """Does the plug obey a request that carries no password?"""
        try:
            self._rpc("Sys.GetConfig", with_switch=False, authenticate=False)
        except PlugAuthError:
            return False
        return True

    def password_works(self) -> bool:
        """Does a request with the password this client holds go through?"""
        if not self._password:
            return False
        try:
            self._rpc("Sys.GetConfig", with_switch=False)
        except PlugAuthError:
            return False
        return True

    @staticmethod
    def checked_device_id(device_id) -> str:
        device_id = str(device_id or "")
        if not _DEVICE_ID_RE.fullmatch(device_id):
            raise PlugError("the plug did not say who it is (no usable device id)")
        return device_id

    # ─── HTTP ───────────────────────────────────────────────────

    def _rpc(self, method: str, *, with_switch: bool = True, authenticate: bool = True,
             **params: str) -> dict:
        # The plug does not read "+" as a space, so a query written the usual
        # form-encoded way reaches it damaged: percent-encode everything.
        fields: dict = {"id": self._switch} if with_switch else {}
        fields.update(params)
        query = urllib.parse.urlencode(fields, quote_via=urllib.parse.quote)
        url = f"{self._base}/rpc/{method}" + (f"?{query}" if query else "")
        return self._get(url, authenticate=authenticate)

    def _get(self, url: str, *, authenticate: bool = True) -> dict:
        try:
            try:
                data = self._fetch(urllib.request.Request(url))
            except urllib.error.HTTPError as e:
                if e.code != 401:
                    raise
                data = self._fetch(self._answer_challenge(url, e, authenticate))
        except PlugError:
            raise
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise PlugAuthError("the plug did not accept NetSentry's password") from None
            raise PlugError(f"the plug answered HTTP {e.code}") from e
        except (urllib.error.URLError, OSError) as e:
            raise PlugError(f"the plug did not answer ({getattr(e, 'reason', e)})") from e
        except ValueError as e:
            raise PlugError("the plug's answer was not understood — is it a Shelly "
                            "Gen2/Gen3/Plus device?") from e
        if data is None:            # Shelly.SetAuth answers a bare null
            return {}
        if not isinstance(data, dict):
            raise PlugError("the plug's answer was not understood")
        return data

    def _answer_challenge(self, url: str, refused: urllib.error.HTTPError,
                          authenticate: bool) -> urllib.request.Request:
        """The same request again, with the digest answer to the plug's 401."""
        if not authenticate:
            raise PlugAuthError("the plug asked for a password")
        if not self._password:
            raise PlugAuthError("the plug has a password; NetSentry does not know it")
        header = refused.headers.get("WWW-Authenticate", "") if refused.headers else ""
        challenge = parse_challenge(header)
        if not challenge.get("nonce"):
            raise PlugAuthError("the plug asked for a password in a way NetSentry "
                                "does not understand")
        split = urllib.parse.urlsplit(url)
        uri = split.path + (f"?{split.query}" if split.query else "")
        request = urllib.request.Request(url)
        request.add_unredirected_header("Authorization", digest_authorization(
            challenge, self._password, "GET", uri, secrets.token_hex(8)))
        return request

    def _fetch(self, request: urllib.request.Request):
        with urllib.request.urlopen(request, timeout=self._timeout) as r:  # nosec B310 - http only, see _BASE_RE
            return json.loads(r.read().decode("utf-8", "replace"))
