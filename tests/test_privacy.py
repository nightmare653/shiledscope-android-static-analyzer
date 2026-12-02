"""Unit tests for privacy analysis (trackers + permission->data map)."""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import privacy


def _mk_smali_tree(tmp_path, packages):
    smali = tmp_path / "smali"
    for pkg in packages:
        d = smali / pkg
        d.mkdir(parents=True, exist_ok=True)
        (d / "X.smali").write_text(".class L%s/X;\n" % pkg, encoding="utf-8")
    return types.SimpleNamespace(smali_dirs=[str(smali)])


def test_detect_trackers_finds_known_sdk(tmp_path):
    up = _mk_smali_tree(tmp_path, ["com/appsflyer", "com/myapp/ui"])
    names = {t["name"] for t in privacy.detect_trackers(up)}
    assert "AppsFlyer" in names


def test_detect_trackers_ignores_app_code(tmp_path):
    up = _mk_smali_tree(tmp_path, ["com/myapp/ui", "com/myapp/net"])
    assert privacy.detect_trackers(up) == []


def test_detect_trackers_prefix_not_overmatched(tmp_path):
    # "com/appsflyerX" must NOT match the "com/appsflyer" tracker prefix
    up = _mk_smali_tree(tmp_path, ["com/appsflyerextra/ui"])
    assert privacy.detect_trackers(up) == []


def test_privacy_analyze_builds_block_and_finding(tmp_path):
    up = _mk_smali_tree(tmp_path, ["com/google/firebase/analytics",
                                   "com/google/android/gms/ads"])
    block, findings = privacy.analyze(up, ["android.permission.ACCESS_FINE_LOCATION",
                                           "android.permission.CAMERA",
                                           "android.permission.INTERNET"])
    assert block["tracker_count"] == 2
    assert block["categories"].get("Advertisement") == 1
    assert "Precise location" in block["data_collected"]
    f = [x for x in findings if x["id"] == "third-party-trackers"]
    assert f and f[0]["severity"] == "low"        # an ad SDK is present
    assert f[0]["masvs"] == "MASVS-PRIVACY-1"


def test_privacy_analyze_info_severity_without_ads(tmp_path):
    up = _mk_smali_tree(tmp_path, ["io/sentry"])   # crash reporting only
    _block, findings = privacy.analyze(up, [])
    assert findings[0]["severity"] == "info"


def test_permission_data_map_ignores_non_sensitive(tmp_path):
    up = _mk_smali_tree(tmp_path, ["com/myapp"])
    block, _f = privacy.analyze(up, ["android.permission.INTERNET",
                                     "android.permission.CAMERA"])
    perms = {p["permission"] for p in block["permissions"]}
    assert perms == {"CAMERA"}


def test_no_trackers_no_finding(tmp_path):
    up = _mk_smali_tree(tmp_path, ["com/myapp"])
    _block, findings = privacy.analyze(up, [])
    assert findings == []
