"""IKEv2 redirect: gateway names, notify cookie, allow list and session.

A redirect notify is a semicolon separated key value string carrying ``spi``,
``nonce``, ``gateway`` and ``cookie``.  The cookie is HMAC-SHA256 over
``spi|nonce|gateway``.  A redirect target is only followed when the gateway
is named by the local allow list, and the fallback is the first entry.

``evaluate`` walks parse, policy, cookie, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_FIELDS = 5
SPI_HEX = 16
NONCE_HEX = 32
COOKIE_HEX = 64
MIN_GATEWAY = 3
MAX_GATEWAY = 64
MIN_SECRET = 16
MAX_SECRET = 64
STATES = ("init", "redirected", "established", "failed")
EVENTS = ("redirect", "retry", "establish", "fail")
TERMINAL = ("established", "failed")
_REQUIRED = ("spi", "nonce", "gateway", "cookie")
_LABEL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("init", "redirect"): "redirected",
    ("redirected", "retry"): "init",
    ("redirected", "establish"): "established",
    ("init", "fail"): "failed",
    ("redirected", "fail"): "failed",
}
_NEED_STATE = {
    "redirect": ("init",),
    "retry": ("redirected",),
    "establish": ("redirected",),
    "fail": ("init", "redirected"),
}
_ERROR = "invalid ike redirect notify"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "spi": None,
    "gateway": None,
    "cookie_ok": False,
    "state": None,
}


def _fields(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parts = text.split(";")
    if len(parts) > MAX_FIELDS:
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in parts:
        item = part.strip()
        if not item:
            raise ValueError(_ERROR)
        key, separator, value = item.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    return fields, tuple(sorted(seen))


def normalize_gateway(value):
    """Return the canonical gateway name, or raise when unusable."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if text.endswith("."):
        raise ValueError(_ERROR)
    if not MIN_GATEWAY <= len(text) <= MAX_GATEWAY:
        raise ValueError(_ERROR)
    labels = text.split(".")
    if not 2 <= len(labels) <= 4:
        raise ValueError(_ERROR)
    for label in labels:
        if not 1 <= len(label) <= 16:
            raise ValueError(_ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(_ERROR)
        for char in label:
            if char not in _LABEL_CHARS:
                raise ValueError(_ERROR)
    last = labels[-1]
    if not 2 <= len(last) <= 8 or not all("a" <= ch <= "z" for ch in last):
        raise ValueError(_ERROR)
    return text


def parse_notify(text):
    """Return one notify with a checked SPI, nonce, gateway and cookie."""
    fields, seen = _fields(text)
    if set(fields) != set(_REQUIRED):
        raise ValueError(_ERROR)
    spi = fields["spi"].lower()
    if len(spi) != SPI_HEX or not set(spi) <= _HEX:
        raise ValueError(_ERROR)
    nonce = fields["nonce"].lower()
    if len(nonce) != NONCE_HEX or not set(nonce) <= _HEX:
        raise ValueError(_ERROR)
    cookie = fields["cookie"].lower()
    if len(cookie) != COOKIE_HEX or not set(cookie) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "spi": spi,
        "nonce": nonce,
        "gateway": normalize_gateway(fields["gateway"]),
        "cookie": cookie,
        "fields": seen,
    }


def cookie_for(spi, nonce, gateway, secret):
    """Return the HMAC-SHA256 hex over SPI, nonce and canonical gateway."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(spi, str) or len(spi) != SPI_HEX or not set(spi.lower()) <= _HEX:
        raise ValueError(_ERROR)
    if not isinstance(nonce, str) or len(nonce) != NONCE_HEX or not set(nonce.lower()) <= _HEX:
        raise ValueError(_ERROR)
    name = normalize_gateway(gateway)
    raw = "|".join((spi.lower(), nonce.lower(), name)).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_cookie(notify, secret):
    """Return True only when the whole cookie matches the notify body."""
    if not isinstance(notify, dict):
        raise ValueError(_ERROR)
    given = notify["cookie"].lower()
    if len(given) != COOKIE_HEX or not set(given) <= _HEX:
        return False
    expected = cookie_for(
        notify["spi"], notify["nonce"], notify["gateway"], secret)
    return hmac.compare_digest(given, expected)


def select_gateway(allowlist, requested):
    """Return the requested gateway when allowed, else the first allowed one.

    Declaration order is priority: a hit is returned as its canonical form and
    a miss falls back to the first entry.  The list is never sorted and
    duplicate entries are rejected.
    """
    if not isinstance(allowlist, (tuple, list)):
        raise ValueError(_ERROR)
    entries = [normalize_gateway(item) for item in allowlist]
    if len(set(entries)) != len(entries):
        raise ValueError(_ERROR)
    if not entries:
        return None
    target = normalize_gateway(requested)
    for name in entries:
        if name == target:
            return name
    return entries[0]


def redirect_step(state, event):
    """Return the successor redirect state; established and failed are final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic redirect verdict."""
    result = dict(_EMPTY)
    try:
        packet = parse_notify(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
        allowlist = ctx["allowlist"]
        requested = ctx["requested"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "policy"
    result["reason"] = "gateway_rejected"
    try:
        allowed = [normalize_gateway(item) for item in allowlist]
        target = normalize_gateway(requested)
    except (ValueError, TypeError):
        return result
    if not allowed or len(set(allowed)) != len(allowed):
        return result
    if target not in allowed or packet["gateway"] != target:
        return result
    result["gateway"] = packet["gateway"]
    result["stage"] = "cookie"
    result["reason"] = "bad_cookie"
    try:
        cookie_ok = verify_cookie(packet, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not cookie_ok:
        return result
    result["cookie_ok"] = True
    result["spi"] = packet["spi"]
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = redirect_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "SPI_HEX",
    "NONCE_HEX",
    "COOKIE_HEX",
    "MIN_GATEWAY",
    "MAX_GATEWAY",
    "STATES",
    "EVENTS",
    "normalize_gateway",
    "parse_notify",
    "cookie_for",
    "verify_cookie",
    "select_gateway",
    "redirect_step",
    "evaluate",
]