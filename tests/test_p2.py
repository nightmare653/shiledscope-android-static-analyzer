"""Unit tests for the P2 features: scan diff, permission mapping, threat-intel
plumbing, and surface email harvesting. All offline."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import diff, permissions, threatintel, surface


# ---- #12 scan diff ----
_OLD = {"file": {"name": "a"}, "score": 80,
        "extra": [{"id": "x", "severity": "high", "location": "A"},
                  {"id": "y", "severity": "low", "location": "B"}],
        "ssl": {"mechanisms": [{"name": "OkHttp"}]}}
_NEW = {"file": {"name": "b"}, "score": 40,
        "extra": [{"id": "y", "severity": "low", "location": "B"},
                  {"id": "z", "severity": "medium", "location": "C"}],
        "ssl": {"mechanisms": []}}


def test_diff_added_removed_and_score():
    d = diff.diff(_OLD, _NEW)
    assert d["added_count"] == 1 and d["added"][0]["id"] == "z"
    assert d["removed_count"] == 1 and d["removed"][0]["id"] == "x"
    assert d["score_delta"] == -40
    assert d["mechanisms"]["ssl"]["removed"] == ["OkHttp"]


def test_diff_ci_gate():
    d = diff.diff(_OLD, _NEW)
    assert diff.exceeds(d, "medium") is True       # z is a new medium
    assert diff.exceeds(d, "high") is False
    assert diff.max_new_severity(d) == "medium"


def test_diff_identical_no_changes():
    d = diff.diff(_OLD, _OLD)
    assert d["added_count"] == 0 and d["removed_count"] == 0 and d["score_delta"] == 0


# ---- #13 permission abuse mapping ----
def test_permissions_high_risk_finding():
    block, findings = permissions.analyze(["android.permission.READ_SMS",
                                           "android.permission.CAMERA",
                                           "android.permission.INTERNET"])
    perms = {p["permission"] for p in block["permissions"]}
    assert "READ_SMS" in perms and "CAMERA" in perms and "INTERNET" not in perms
    assert block["by_severity"]["high"] == 2
    f = [x for x in findings if x["id"] == "high-risk-permissions"]
    assert f and f[0]["masvs"] == "MASVS-PRIVACY-2"


def test_permissions_none_dangerous():
    block, findings = permissions.analyze(["android.permission.INTERNET",
                                           "android.permission.VIBRATE"])
    assert block["count"] == 0 and findings == []


def test_permissions_dedupe():
    block, _ = permissions.analyze(["a.CAMERA", "b.CAMERA"])
    assert block["count"] == 1


# ---- #9 threat intel (gating only — no network) ----
def test_vt_lookup_no_key_returns_none(monkeypatch):
    monkeypatch.delenv("SHIELDSCOPE_VT_APIKEY", raising=False)
    assert threatintel.vt_lookup("abc123") is None


def test_yara_no_rules_returns_none(monkeypatch):
    monkeypatch.delenv("SHIELDSCOPE_YARA_RULES", raising=False)
    assert threatintel.yara_scan("/nope/app.apk") is None


def test_threatintel_run_disabled_noop(monkeypatch):
    monkeypatch.delenv("SHIELDSCOPE_THREAT_INTEL", raising=False)
    r = {"file": {"sha256": "abc"}, "extra": []}
    threatintel.run(r, None, flag=False)
    assert "threat_intel" not in r


def test_threatintel_run_enabled_but_unconfigured_noop(monkeypatch):
    for v in ("SHIELDSCOPE_VT_APIKEY", "SHIELDSCOPE_YARA_RULES"):
        monkeypatch.delenv(v, raising=False)
    r = {"file": {"sha256": "abc"}, "extra": []}
    threatintel.run(r, None, flag=True)     # enabled but nothing configured
    assert "threat_intel" not in r


# ---- #10 surface email harvesting ----
def test_surface_harvests_emails():
    out = {}
    surface.scan(b"reach us at support@realapp.io or noise user@example.com", out)
    fin = surface.finalize(out)
    assert "support@realapp.io" in fin["emails"]
    assert "user@example.com" not in fin["emails"]       # example.com filtered as noise
