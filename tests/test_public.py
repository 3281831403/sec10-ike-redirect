"""Public smoke tests for IKEv2 redirect."""

from __future__ import annotations

import pytest

from ikeredirect import (
    cookie_for,
    evaluate,
    normalize_gateway,
    parse_notify,
    redirect_step,
    select_gateway,
    verify_cookie,
)

SECRET = "ike-redirect-secret"
SPI = "0011223344556677"
NONCE = "ab" * 16
GW = "gw1.corp.example"
ALLOW = ("gw1.corp.example", "gw2.corp.example")


def raw_text(spi=SPI, nonce=NONCE, gw=GW, cookie=None):
    cookie = "ab" * 32 if cookie is None else cookie
    return "spi=%s; nonce=%s; gateway=%s; cookie=%s" % (spi, nonce, gw, cookie)


def notify_text(gw=GW, spi=SPI, nonce=NONCE, cookie=None):
    if cookie is None:
        cookie = cookie_for(spi, nonce, gw, SECRET)
    return "spi=%s; nonce=%s; gateway=%s; cookie=%s" % (spi, nonce, gw, cookie)


CTX = {"state": "init", "event": "redirect", "secret": SECRET,
       "allowlist": ALLOW, "requested": GW}


def test_notify_surface() -> None:
    notify = parse_notify(notify_text())
    assert notify["fields"] == ("cookie", "gateway", "nonce", "spi")
    assert (notify["spi"], notify["gateway"]) == (SPI, GW)
    assert notify["cookie"] == notify["cookie"].lower()
    with pytest.raises(ValueError):
        parse_notify(raw_text(spi="00112233445566"))
    with pytest.raises(ValueError):
        parse_notify(raw_text(spi="00112233"))
    with pytest.raises(ValueError):
        parse_notify(raw_text(spi="00112233445566778"))
    with pytest.raises(ValueError):
        parse_notify(raw_text(nonce="ab" * 15))
    with pytest.raises(ValueError):
        parse_notify(raw_text(cookie="ab" * 16))
    with pytest.raises(ValueError):
        parse_notify(notify_text() + "; nonce=" + NONCE)
    with pytest.raises(ValueError):
        parse_notify(notify_text() + "; note=1")


def test_gateway_names() -> None:
    assert normalize_gateway("GW1.Corp.Example") == GW
    assert normalize_gateway("  gw1.corp.example  ") == GW
    assert normalize_gateway("a.example") == "a.example"
    for bad in ("a.b", "gw1.corp.example.", "-gw.corp.example",
                "gw-.corp.example", "gw1..example", "gw1.corp.exa mple",
                "gw1.corp.abcdefghij", "gw1.corp.1234", "a.b.c.d.e",
                "abcdefghijklmnopq.example", 5, None):
        with pytest.raises(ValueError):
            normalize_gateway(bad)


def test_cookie_covers_gateway_and_whole_value() -> None:
    notify = parse_notify(notify_text())
    assert verify_cookie(notify, SECRET) is True
    assert verify_cookie(dict(notify, cookie=notify["cookie"].upper()),
                         SECRET) is True
    assert verify_cookie(dict(notify, gateway="gw2.corp.example"),
                         SECRET) is False
    assert verify_cookie(dict(notify, nonce="cd" * 16), SECRET) is False
    assert verify_cookie(dict(notify, spi="8899aabbccddeeff"), SECRET) is False
    assert verify_cookie(dict(notify, cookie=notify["cookie"][:32] + "f" * 32),
                         SECRET) is False
    assert cookie_for(SPI, NONCE, GW, SECRET) == notify["cookie"]
    with pytest.raises(ValueError):
        cookie_for(SPI, NONCE, GW, "short")


def test_allowlist_order() -> None:
    assert select_gateway(ALLOW, GW) == GW
    assert select_gateway(ALLOW, "gw2.corp.example") == "gw2.corp.example"
    assert select_gateway(("zeta.example", "alpha.example"),
                          "other.example") == "zeta.example"
    assert select_gateway((), "gw1.corp.example") is None
    with pytest.raises(ValueError):
        select_gateway(("a.example", "a.example"), "a.example")
    with pytest.raises(ValueError):
        select_gateway(("a.b",), "a.b")
    with pytest.raises(ValueError):
        select_gateway("a.example", "a.example")


def test_ladder_and_pipeline() -> None:
    assert redirect_step("init", "redirect") == "redirected"
    assert redirect_step("redirected", "establish") == "established"
    assert redirect_step("redirected", "retry") == "init"
    assert redirect_step("redirected", "fail") == "failed"
    assert redirect_step("init", "fail") == "failed"
    for event in ("redirect", "retry", "establish", "fail"):
        with pytest.raises(ValueError):
            redirect_step("established", event)
        with pytest.raises(ValueError):
            redirect_step("failed", event)
    out = evaluate(notify_text(), dict(CTX))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "spi": SPI,
        "gateway": GW,
        "cookie_ok": True,
        "state": "redirected",
    }
    evil = notify_text(gw="evil.example")
    refused = evaluate(evil, dict(CTX, requested="evil.example"))
    assert refused["stage"] == "policy"
    assert refused["reason"] == "gateway_rejected"
    assert refused["gateway"] is None