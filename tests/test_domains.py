"""Unit tests for domain intelligence (#5) and the Firebase probe plumbing (#6).
All offline — the opt-in network probe is tested only in its disabled state."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import domains


def test_classify_aws():
    r = domains.classify("files.s3.amazonaws.com", {"scheme": "https"})
    assert r["provider"] == "AWS"


def test_classify_firebase():
    r = domains.classify("demo.firebaseio.com", {"scheme": "https"})
    assert r["provider"] == "Firebase"


def test_classify_internal_lan():
    r = domains.classify("mprw225.prod.mobily.lan", {"scheme": "https"})
    assert r["category"] == "internal" and "internal" in r["flags"]


def test_classify_private_ip_cleartext():
    r = domains.classify("10.0.0.5", {"scheme": "http"})
    assert {"bare-ip", "internal", "cleartext"} <= set(r["flags"])


def test_classify_dynamic_dns():
    r = domains.classify("abc123.ngrok.io", {"scheme": "https"})
    assert "dynamic-dns" in r["flags"]


def test_classify_suspect_tld():
    r = domains.classify("promo.tk", {"scheme": "https"})
    assert "suspect-tld" in r["flags"]


def test_classify_nonstandard_port():
    r = domains.classify("api.example.com", {"scheme": "https", "port": 8443})
    assert "port-8443" in r["flags"]


def test_analyze_builds_block_and_findings():
    surface = {"urls": ["https://mprw225.prod.mobily.lan", "https://abc.ngrok.io",
                        "http://promo.tk", "https://api.good.com"],
               "buckets": [], "ips": ["10.1.2.3"]}
    block, findings = domains.analyze(surface, {"endpoints": []}, resolve=False)
    assert block["count"] >= 4 and block["resolved"] is False
    ids = {f["id"] for f in findings}
    assert {"internal-hosts-disclosed", "dynamic-dns-endpoint", "suspicious-tld-endpoint"} <= ids


def test_analyze_clean_app_no_findings():
    surface = {"urls": ["https://api.example.com", "https://cdn.example.com"], "buckets": [], "ips": []}
    _block, findings = domains.analyze(surface, {"endpoints": []}, resolve=False)
    assert findings == []


def test_firebase_urls_extracted():
    api = {"endpoints": [{"value": "https://demo.firebaseio.com/x?k=1"}]}
    urls = domains._firebase_urls(api, [])
    assert any("demo.firebaseio.com" in u for u in urls)


def test_probe_firebase_disabled_returns_empty():
    api = {"endpoints": [{"value": "https://demo.firebaseio.com"}]}
    assert domains.probe_firebase(api, [], enabled=False) == []


def test_apply_firebase_probe_noop_when_disabled(monkeypatch):
    monkeypatch.delenv("SHIELDSCOPE_PROBE_FIREBASE", raising=False)
    result = {"api": {"endpoints": [{"value": "https://demo.firebaseio.com"}]}, "extra": []}
    domains.apply_firebase_probe(result)        # disabled -> no network, no change
    assert "firebase_probe" not in result
