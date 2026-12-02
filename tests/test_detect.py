"""Unit tests for behavioral detection (smali worker) — no APK needed."""

from analyzer import detect


def _worker(smali_text, rel="com/app/x.smali", tmp_path=None):
    p = tmp_path / "x.smali"
    p.write_text(smali_text, encoding="utf-8")
    return detect._smali_worker([(str(p), rel)])


def test_guest_access_detected(tmp_path):
    smali = ('.class public Lcom/app/LoginActivity;\n'
             '.super Landroid/app/Activity;\n'
             '    const-string v1, "continueAsGuest"\n')
    _found, _tms, auth = _worker(smali, tmp_path=tmp_path)
    assert "guest-access" in auth


def test_clientside_flag_in_app_class_detected(tmp_path):
    smali = ('.class public Lcom/app/Billing;\n'
             '    invoke-virtual {p0}, Lcom/app/Billing;->isPremium()Z\n')
    _f, _t, auth = _worker(smali, tmp_path=tmp_path)
    assert "clientside-auth" in auth


def test_clientside_flag_in_library_ignored(tmp_path):
    smali = ('.class public Landroidx/compose/Foo;\n'
             '    invoke-virtual {p0}, Landroidx/compose/Foo;->isPremium()Z\n')
    _f, _t, auth = _worker(smali, tmp_path=tmp_path)
    assert "clientside-auth" not in auth


def test_trust_all_trustmanager_flagged(tmp_path):
    smali = ('.class public Lcom/app/MyTM;\n'
             '.implements Ljavax/net/ssl/X509TrustManager;\n'
             '.method public checkServerTrusted([Ljava/security/cert/X509Certificate;'
             'Ljava/lang/String;)V\n    .locals 0\n    return-void\n.end method\n')
    _f, tms, _a = _worker(smali, tmp_path=tmp_path)
    assert any(trust_all for _cls, trust_all in tms)


def test_real_trustmanager_not_trust_all(tmp_path):
    smali = ('.class public Lcom/app/MyTM;\n'
             '.implements Ljavax/net/ssl/X509TrustManager;\n'
             '.method public checkServerTrusted([Ljava/security/cert/X509Certificate;'
             'Ljava/lang/String;)V\n    .locals 1\n'
             '    new-instance v0, Ljava/security/cert/CertificateException;\n'
             '    throw v0\n.end method\n')
    _f, tms, _a = _worker(smali, tmp_path=tmp_path)
    assert tms and not tms[0][1]


def test_su_path_detected(tmp_path):
    smali = '.class Lcom/app/Root;\n    const-string v0, "/system/xbin/su"\n'
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert "su-path-check" in found


def test_webview_deeplink_taint_detected(tmp_path):
    smali = ('.class Lcom/app/DeepLinkActivity;\n'
             '    invoke-virtual {p0}, ...->getStringExtra(...)\n'
             '    invoke-virtual {v0, v1}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert found.get("webview-taint") == "com.app.DeepLinkActivity"


def test_webview_taint_ignored_in_library(tmp_path):
    smali = ('.class Landroidx/web/Foo;\n    ->getIntent()\n'
             '    Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert "webview-taint" not in found


def test_mutable_pendingintent_detected(tmp_path):
    smali = ('.class Lcom/app/Notif;\n'
             '    invoke-static {...}, Landroid/app/PendingIntent;->getActivity(...)\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert found.get("pendingintent-mutable") == "com.app.Notif"


def test_immutable_pendingintent_not_flagged(tmp_path):
    smali = ('.class Lcom/app/Notif;\n'
             '    const/high16 v2, 0x4000000\n'
             '    invoke-static {...}, Landroid/app/PendingIntent;->getActivity(...)\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert "pendingintent-mutable" not in found


def test_pairip_detected_from_smali(tmp_path):
    smali = ('.class public Lcom/pairip/VMRunner;\n'
             '.method public static executeVM([B)Ljava/lang/Object;\n.end method\n')
    found, _t, _a = _worker(smali, rel="com/pairip/VMRunner.smali", tmp_path=tmp_path)
    assert "pairip" in found


def test_pairip_no_false_positive(tmp_path):
    found, _t, _a = _worker(".class Lcom/app/Normal;\n", tmp_path=tmp_path)
    assert "pairip" not in found


def test_hygiene_flags_collected(tmp_path):
    smali = ('.class Lcom/app/A;\n'
             '    invoke-static {}, Landroid/util/Log;->d(...)\n'
             '    invoke-virtual {}, ...->sendBroadcast(...)\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert found.get("_hyg_debuglog") and found.get("_hyg_sendbroadcast")


def test_hygiene_findings_flag_absences():
    # empty hygiene dict => FLAG_SECURE + tapjacking flagged, plus debug/broadcast when present
    F = detect._build_hygiene_findings({"debuglog": "com.app.A", "sendbroadcast": "com.app.B"}, [])
    ids = {f["id"] for f in F}
    assert {"no-flag-secure", "tapjacking", "debug-logging", "broadcast-unprotected"} <= ids
    # when FLAG_SECURE + filterTouches are present, those two are NOT flagged
    F2 = detect._build_hygiene_findings({"flagsecure": "1", "filtertouches": "1"}, [])
    assert not any(f["id"] in ("no-flag-secure", "tapjacking") for f in F2)


def test_keyboard_cache_finding_from_kbcache_list():
    F = detect._build_hygiene_findings({"flagsecure": "1", "filtertouches": "1"},
                                       ["res/layout/login.xml"])
    assert any(f["id"] == "keyboard-cache" for f in F)


def test_pendingintent_severity_handles_string_target_sdk():
    # androguard returns target_sdk as a STRING — must not raise str>=int
    F = detect._build_code_findings(None, "com.app.Notif", "33")
    pi = [f for f in F if f["id"] == "pendingintent-mutable"][0]
    assert pi["severity"] == "medium"
    F2 = detect._build_code_findings(None, "com.app.Notif", "28")
    assert [f for f in F2 if f["id"] == "pendingintent-mutable"][0]["severity"] == "low"
    # None / garbage must not crash
    detect._build_code_findings(None, "com.app.Notif", None)
    detect._build_code_findings(None, "com.app.Notif", "unknown")


# ---- widened SSL / anti-tamper signatures ----
def test_new_ssl_signals_detected(tmp_path):
    smali = ('.class Lcom/app/Net;\n'
             '    Landroid/net/http/X509TrustManagerExtensions;->checkServerTrusted\n'
             '    invoke-virtual {}, Lorg/chromium/net/CronetEngine;->addPublicKeyPins()\n'
             '    Lcom/toyberman/RNSslPinning;->getCookie\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert {"x509-tm-extensions", "cronet-pinning", "rn-ssl-pinning"} <= set(found)


def test_anti_instrumentation_signals_detected(tmp_path):
    smali = ('.class Lcom/app/Sec;\n'
             '    const-string v0, "re.frida.server"\n'
             '    const-string v1, "de.robv.android.xposed"\n'
             '    const-string v2, "TracerPid"\n')
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert {"anti-frida", "anti-xposed", "anti-debug"} <= set(found)


def test_packer_smali_signal_detected(tmp_path):
    found, _t, _a = _worker('.class Lcom/licel/dexprotector/DexGuard;\n', tmp_path=tmp_path)
    assert "app-shielding" in found


# ---- behavioural code signals (HackTricks-aligned) ----
def test_behavior_signals_app_owned(tmp_path):
    smali = ('.class public Lcom/app/Web;\n'
             '  invoke-virtual {p0}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V\n'
             '  invoke-static {v0}, Landroid/content/Intent;->parseUri(Ljava/lang/String;I)Landroid/content/Intent;\n'
             '  invoke-virtual {}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n')
    found, _t, _a = _worker(smali, rel="com/app/Web.smali", tmp_path=tmp_path)
    ids = {k[5:] for k in found if k.startswith("_beh_")}
    assert {"intent-redirect", "cmd-exec"} <= ids
    F = detect._build_behavior_findings({k[5:]: found[k] for k in found if k.startswith("_beh_")})
    assert any(f["id"] == "intent-redirect" and f["severity"] == "high" for f in F)
    assert all(f["location"] == "com.app.Web" for f in F)


def test_behavior_signal_library_ignored(tmp_path):
    smali = '.class public Landroidx/webkit/Internal;\n  ->addJavascriptInterface(\n'
    found, _t, _a = _worker(smali, rel="androidx/webkit/Internal.smali", tmp_path=tmp_path)
    assert not any(k.startswith("_beh_") for k in found)


# ---- expanded SAST ruleset (#7) ----
def test_sast_world_readable_storage(tmp_path):
    smali = '.class public Lcom/app/Store;\n  const/4 v0, MODE_WORLD_READABLE\n'
    found, _t, _a = _worker(smali, rel="com/app/Store.smali", tmp_path=tmp_path)
    assert "_beh_world-readable-storage" in found


def test_sast_insecure_deserialization(tmp_path):
    smali = '.class public Lcom/app/De;\n  invoke-virtual {}, Ljava/io/ObjectInputStream;->readObject()Ljava/lang/Object;\n'
    found, _t, _a = _worker(smali, rel="com/app/De.smali", tmp_path=tmp_path)
    assert "_beh_insecure-deserialization" in found


def test_sast_device_id_collection(tmp_path):
    smali = '.class public Lcom/app/Id;\n  invoke-virtual {}, Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;\n'
    found, _t, _a = _worker(smali, rel="com/app/Id.smali", tmp_path=tmp_path)
    assert "_beh_device-id-collection" in found


def test_sast_installed_apps_enumeration(tmp_path):
    smali = '.class public Lcom/app/Enum;\n  invoke-virtual {}, Landroid/content/pm/PackageManager;->getInstalledPackages(I)Ljava/util/List;\n'
    found, _t, _a = _worker(smali, rel="com/app/Enum.smali", tmp_path=tmp_path)
    assert "_beh_installed-apps-enumeration" in found


def test_sast_rule_library_ignored(tmp_path):
    smali = '.class public Lcom/google/firebase/X;\n  Ljava/io/ObjectInputStream;->readObject(\n'
    found, _t, _a = _worker(smali, rel="com/google/firebase/X.smali", tmp_path=tmp_path)
    assert not any(k.startswith("_beh_") for k in found)


def test_sast_findings_carry_cwe_and_masvs():
    F = detect._build_behavior_findings({"device-id-collection": "com.app.Id"})
    assert F and F[0].get("cwe") == "CWE-359" and F[0]["masvs"] == "MASVS-PRIVACY-1"


# ---- SSL evidence gate: library-class presence is not confirmed pinning ----
from analyzer import report


def test_confirm_pin_flag_set_on_pin_literal(tmp_path):
    # a sha256/ pin literal is evidence a pin is actually configured
    smali = '.class Lcom/app/Net;\n    const-string v0, "sha256/AAAABBBBCCCCDDDDEEEE="\n'
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert found.get("_cfm_pin") == "1"


def test_confirm_pin_flag_set_on_builder(tmp_path):
    smali = '.class Lcom/app/Net;\n    new-instance v0, Lokhttp3/CertificatePinner$Builder;\n'
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert found.get("_cfm_pin") == "1"


def test_confirm_pin_flag_absent_when_only_class_referenced(tmp_path):
    # merely referencing the OkHttp pinner class (OkHttp bundles it) is NOT a pin
    smali = '.class Lcom/app/Net;\n    sget-object v0, Lokhttp3/CertificatePinner;->NONE:Lokhttp3/CertificatePinner;\n'
    found, _t, _a = _worker(smali, tmp_path=tmp_path)
    assert "_cfm_pin" not in found


def test_confirm_pin_ignored_inside_library_class(tmp_path):
    # OkHttp's OWN CertificatePinner class contains the literal "sha256/"; a pin
    # token inside a library class must NOT confirm app pinning (the mCan bug).
    smali = '.class public Lokhttp3/CertificatePinner;\n    const-string v0, "sha256/"\n'
    found, _t, _a = _worker(smali, rel="okhttp3/CertificatePinner.smali", tmp_path=tmp_path)
    assert "_cfm_pin" not in found


def test_opentelemetry_trustmanager_not_counted_as_app_pinning(tmp_path):
    # io.opentelemetry ships a TrustManager; after the lib-filter fix it must not
    # be reported as the app's own custom pinning (Fix A).
    smali = ('.class public Lio/opentelemetry/exporter/internal/TlsUtil;\n'
             '.implements Ljavax/net/ssl/X509TrustManager;\n'
             '.method public checkServerTrusted([Ljava/security/cert/X509Certificate;'
             'Ljava/lang/String;)V\n    .locals 0\n    return-void\n.end method\n')
    _f, tms, _a = _worker(smali, rel="io/opentelemetry/exporter/internal/TlsUtil.smali",
                          tmp_path=tmp_path)
    assert tms == []


def test_ssl_gate_marks_unconfirmed_okhttp_presence_only():
    ssl = [{"id": "okhttp-pinner", "confidence": "high", "layer": "java", "desc": "x"}]
    detect._gate_ssl_evidence(ssl, set())            # no pin configured anywhere
    assert ssl[0]["unverified"] is True and ssl[0]["verified"] is False
    assert ssl[0]["presence_only"] is True and ssl[0]["confidence"] == "low"


def test_ssl_gate_keeps_confirmed_okhttp():
    ssl = [{"id": "okhttp-pinner", "confidence": "high", "layer": "java", "desc": "x"}]
    detect._gate_ssl_evidence(ssl, {"_cfm_pin"})     # a pin literal was found
    assert not ssl[0].get("unverified") and ssl[0]["confidence"] == "high"


def test_ssl_gate_webview_sslerror_always_unverified():
    ssl = [{"id": "webview-sslerror", "confidence": "medium", "layer": "java", "desc": "x"}]
    detect._gate_ssl_evidence(ssl, {"_cfm_pin"})     # ambiguous even with a pin elsewhere
    assert ssl[0]["unverified"] is True


def test_ssl_gate_leaves_real_nsc_pinset_and_custom_tm():
    ssl = [
        {"id": "network-security-config", "confidence": "high", "layer": "config"},
        {"id": "custom-trustmanager", "confidence": "high", "verified": True, "layer": "java"},
    ]
    detect._gate_ssl_evidence(ssl, set())
    assert not ssl[0].get("unverified") and not ssl[1].get("unverified")


def test_eff_excludes_presence_only():
    mechs = [
        {"id": "a"},                                    # verified
        {"id": "b", "unverified": True, "verified": False},   # presence-only
    ]
    assert len(detect._eff(mechs)) == 1


def test_presence_only_mechanism_does_not_inflate_score():
    # an app that merely links OkHttp (class present, no pin) must not score as
    # "Very strong" — the whole point of Fix C.
    result = {
        "root": {"mechanisms": []},
        "ssl": {"implemented": False, "mechanisms": [
            {"id": "okhttp-pinner", "confidence": "high", "layer": "java",
             "unverified": True, "verified": False, "presence_only": True},
        ]},
        "extra": [],
    }
    score, rating = report._score(result)
    assert score <= 10
    assert rating.startswith(("None detected", "Weak"))


def test_confirmed_pinning_still_scores_strong():
    result = {
        "root": {"mechanisms": []},
        "ssl": {"implemented": True, "mechanisms": [
            {"id": "okhttp-pinner", "confidence": "high", "layer": "java"},
            {"id": "network-security-config", "confidence": "high", "layer": "config"},
        ]},
        "extra": [],
    }
    score, _rating = report._score(result)
    assert score >= 40


def test_score_capped_when_no_pinning():
    # strong anti-tamper but NO SSL pinning -> must not read "Very strong"
    result = {
        "root": {"implemented": True, "mechanisms": [
            {"id": "a", "confidence": "high", "layer": "framework"},
            {"id": "b", "confidence": "high", "layer": "native"},
            {"id": "c", "confidence": "high", "layer": "java"},
        ]},
        "ssl": {"implemented": False, "mechanisms": []},
        "extra": [],
    }
    score, rating = report._score(result)
    assert score <= 54
    assert "capped" in rating and "pin" in rating.lower()


# ---- manifest config reads correctly on androguard 4.x (get_element removed) ----
import xml.etree.ElementTree as _ET
from analyzer import masvs


class _FakeApk4x:
    """Mimics androguard 4.x: has get_attribute_value, NOT get_element."""
    def __init__(self, attrs):
        self._a = dict(attrs)

    def get_attribute_value(self, tag, name):
        return self._a.get((tag, name))

    def get_android_manifest_xml(self):
        return _ET.Element("manifest")


def test_allowbackup_false_not_flagged_on_androguard4x():
    # the FALSE POSITIVE: a secure app (allowBackup="false") must NOT be flagged
    a = _FakeApk4x({("application", "allowBackup"): "false"})
    ids = {f["id"] for f in masvs.android_config(a, "com.app")}
    assert "allow-backup" not in ids


def test_allowbackup_true_flagged():
    a = _FakeApk4x({("application", "allowBackup"): "true"})
    ids = {f["id"] for f in masvs.android_config(a, "com.app")}
    assert "allow-backup" in ids


def test_allowbackup_unset_defaults_true_flagged():
    a = _FakeApk4x({})                                   # nothing set -> defaults true
    ids = {f["id"] for f in masvs.android_config(a, "com.app")}
    assert "allow-backup" in ids


def test_debuggable_true_flagged_on_androguard4x():
    # the FALSE NEGATIVE the bug caused: debuggable="true" must now be caught
    a = _FakeApk4x({("application", "debuggable"): "true",
                    ("application", "allowBackup"): "false"})
    ids = {f["id"] for f in masvs.android_config(a, "com.app")}
    assert "debuggable" in ids and "allow-backup" not in ids


# ---- NSC: custom bundled CA trust anchor is detected ----
def _self_signed_der(cn="Test Bundled CA"):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert.public_bytes(Encoding.DER)


def _mk_nsc(tmp_path, xml_body, raw_files=()):
    import types
    res = tmp_path / "res"
    (res / "xml").mkdir(parents=True)
    (res / "raw").mkdir()
    (res / "xml" / "network_security_config.xml").write_text(xml_body, encoding="utf-8")
    for fn, data in raw_files:
        (res / "raw" / fn).write_bytes(data)
    return types.SimpleNamespace(res_dir=str(res))


def test_nsc_custom_bundled_ca_detected(tmp_path):
    body = ('<network-security-config><domain-config><trust-anchors>'
            '<certificates src="@raw/my_ca"/><certificates src="system"/>'
            '</trust-anchors></domain-config></network-security-config>')
    unpacked = _mk_nsc(tmp_path, body, [("my_ca.cer", b"unparseable")])
    F = detect._nsc_trust_findings(unpacked)
    ca = [f for f in F if f["id"] == "nsc-custom-ca"]
    assert ca and "@raw/my_ca" in ca[0]["evidence"]


def test_nsc_custom_ca_reads_cert_subject(tmp_path):
    body = ('<network-security-config><domain-config><trust-anchors>'
            '<certificates src="@raw/corp_ca"/></trust-anchors></domain-config>'
            '</network-security-config>')
    unpacked = _mk_nsc(tmp_path, body, [("corp_ca.cer", _self_signed_der("ShieldScope Test CA"))])
    F = detect._nsc_trust_findings(unpacked)
    ca = [f for f in F if f["id"] == "nsc-custom-ca"]
    assert ca and "ShieldScope Test CA" in ca[0]["evidence"]


def test_nsc_system_user_only_no_custom_ca(tmp_path):
    body = ('<network-security-config><base-config><trust-anchors>'
            '<certificates src="system"/><certificates src="user"/>'
            '</trust-anchors></base-config></network-security-config>')
    unpacked = _mk_nsc(tmp_path, body)
    ids = {f["id"] for f in detect._nsc_trust_findings(unpacked)}
    assert "nsc-custom-ca" not in ids
