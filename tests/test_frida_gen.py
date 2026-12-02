"""Unit tests for the one-click Frida bypass generator (frida_gen.generate).

Focus: every SSL pinning mechanism detect.py can emit must produce an actual
bypass block — not just the hardcoded subset that used to be covered.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import frida_gen


def _res(ssl_ids, root_ids=(), platform="android", frameworks=(), discovered=None):
    return {
        "platform": platform,
        "meta": {"package": "com.demo", "bundle_id": "com.demo"},
        "ssl": {"implemented": bool(ssl_ids),
                "mechanisms": [{"id": i, "category": "ssl", "confidence": "high"} for i in ssl_ids]},
        "root": {"implemented": bool(root_ids),
                 "mechanisms": [{"id": i, "category": "root", "confidence": "high"} for i in root_ids]},
        "frameworks": [{"id": i} for i in frameworks],
        "discovered": discovered or {},
    }


# every Java-side SSL mechanism id in detect.py (SIGS + native + synthesised)
_ALL_SSL_IDS = ["okhttp-pinner", "trustkit-android", "x509-tm-extensions",
                "httpsconn-factory", "volley-tls", "cronet-pinning",
                "rn-ssl-pinning", "conscrypt-native-ssl", "custom-trustmanager",
                "network-security-config"]


def test_every_ssl_mechanism_gets_a_bypass():
    for sid in _ALL_SSL_IDS:
        fr = frida_gen.generate(_res([sid]))
        assert fr["script"], sid
        assert "ssl-universal" in fr["hooks"], "%s produced no SSL bypass" % sid
        assert "Java.perform" in fr["script"]
        assert "com.demo" in fr["script"]


def test_webview_only_uses_its_own_block_not_universal():
    fr = frida_gen.generate(_res(["webview-sslerror"]))
    assert "webview-ssl" in fr["hooks"]
    assert "ssl-universal" not in fr["hooks"]


def test_native_only_pinning_warns():
    fr = frida_gen.generate(_res(["cronet-pinning"]))
    assert "ssl-universal" in fr["hooks"]
    assert any("native" in w.lower() for w in fr.get("warnings", []))


def test_rootbeer_and_discovered_tms_hooked():
    fr = frida_gen.generate(_res(["okhttp-pinner"], root_ids=["rootbeer"],
                                 discovered={"trust_all": ["com.demo.MyTM"]}))
    assert "rootbeer" in fr["hooks"]
    assert "app-trustmanagers" in fr["hooks"]
    assert "com.demo.MyTM" in fr["script"]


def test_no_mechanism_no_script():
    fr = frida_gen.generate(_res([]))
    assert fr["script"] is None
    assert "hooks" in fr


def test_flutter_warns_java_hooks_insufficient():
    fr = frida_gen.generate(_res(["okhttp-pinner"], frameworks=["flutter"]))
    assert any("flutter" in w.lower() for w in fr.get("warnings", []))
