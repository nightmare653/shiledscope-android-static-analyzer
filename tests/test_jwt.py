"""Unit tests for the JWT decoder."""

import base64
import json
import time

from analyzer import jwtscan


def _mk(header, payload):
    b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return b(header) + "." + b(payload) + ".sig"


def test_alg_none_flagged():
    d = jwtscan.decode_jwt(_mk({"alg": "none"}, {"sub": "1"}))
    assert d and d["alg"] == "none"
    assert any("alg=none" in i for i in d["issues"])


def test_hs256_and_no_exp_flagged():
    d = jwtscan.decode_jwt(_mk({"alg": "HS256", "typ": "JWT"}, {"role": "admin"}))
    assert any("Symmetric" in i for i in d["issues"])
    assert any("exp" in i for i in d["issues"])
    assert "role" in d["sensitive_claims"]


def test_expired_detected():
    d = jwtscan.decode_jwt(_mk({"alg": "HS256"}, {"exp": int(time.time()) - 10}))
    assert d["expired"] is True


def test_non_jwt_returns_none():
    assert jwtscan.decode_jwt("hello.world") is None
    assert jwtscan.decode_jwt("not-a-token") is None


def test_full_header_and_all_claims_decoded():
    header = {"alg": "RS256", "typ": "JWT", "kid": "key-7"}
    payload = {"claim_%02d" % i: i for i in range(30)}   # 30 claims (> old 20 cap)
    payload.update({"email": "a@b.com", "iat": 1700000000, "exp": 1700000000 + 3600})
    d = jwtscan.decode_jwt(_mk(header, payload))
    assert d["header"] == header                     # full header, incl. kid
    assert len(d["claims"]) == len(payload)          # EVERY claim, untruncated
    assert "claim_29" in d["claims"]
    assert "email" in d["sensitive_claims"]
    assert d["times"].get("exp") and d["times"].get("iat")


def test_long_jwt_fully_decodes():
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "user", "data": "x" * 600, "exp": 1700000000}   # ~800-char token
    token = _mk(header, payload)
    assert len(token) > 700
    d = jwtscan.decode_jwt(token)
    assert d["header"] == header and d["claims"]["data"] == "x" * 600


def test_jwt_regex_recaptures_full_token_past_window():
    # mirrors the deepscan fix: re-matching from the token start grabs it whole,
    # even when it is far longer than the scan window.
    from analyzer import secret_rules
    token = _mk({"alg": "HS256", "typ": "JWT"}, {"data": "y" * 600, "exp": 1}) + "0123456789"
    text = ("padding " * 30) + 'authToken="' + token + '"; // trailing'
    rx = secret_rules.COMPILED["jwt"]
    first = rx.search(text)
    full = rx.match(text, first.start())
    assert full and full.group(0) == token
