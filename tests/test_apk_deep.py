"""Resilience tests for the APK deep-analysis orchestrator.

The core result (root/SSL/secrets/meta) must survive an exception thrown by any
OPTIONAL enrichment step — that step is downgraded to a note instead of failing
the whole analysis.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import apk_deep


class _FakeA:
    def get_permissions(self):
        return ["android.permission.INTERNET"]


class _FakeUp:
    raw_dir = "."
    smali_dirs = []
    nested = []

    def summary(self):
        return {}


def _stub_core(monkeypatch):
    """Patch the heavy/core collaborators so analyze() runs without a real APK."""
    monkeypatch.setattr(apk_deep.apk_mod, "_meta",
                        lambda p: ({"package": "com.demo", "min_sdk": 21, "target_sdk": 33}, _FakeA()))
    monkeypatch.setattr(apk_deep.unpack_mod, "unpack",
                        lambda *a, **k: _FakeUp())
    monkeypatch.setattr(apk_deep, "_raw_code_scan", lambda up: ({}, {}, [], []))
    monkeypatch.setattr(apk_deep.deepscan, "scan", lambda up, workers=4: ([], 0))
    monkeypatch.setattr(apk_deep.deepscan, "build_findings", lambda hits: [])
    monkeypatch.setattr(apk_deep.detect_mod, "analyze", lambda *a, **k: {
        "frameworks": [], "language": "kotlin", "notes": [], "obfuscation": {},
        "discovered": {}, "vulns": [], "auth": [], "misc": [],
        "root": {"implemented": True, "layers": 1,
                 "mechanisms": [{"id": "rootbeer", "confidence": "high"}]},
        "ssl": {"implemented": True, "layers": 1,
                "mechanisms": [{"id": "okhttp-pinner", "confidence": "high"}]},
    })
    # keep the other enrichment steps quiet so only the one under test matters
    monkeypatch.setattr(apk_deep.signing_mod, "analyze", lambda *a, **k: ({}, []))
    monkeypatch.setattr(apk_deep.privacy_mod, "analyze", lambda *a, **k: ({}, []))
    monkeypatch.setattr(apk_deep.permissions_mod, "analyze", lambda *a, **k: ({}, []))
    monkeypatch.setattr(apk_deep.surface_mod, "finalize", lambda acc: {})
    monkeypatch.setattr(apk_deep.surface_mod, "ipc", lambda *a, **k: [])
    monkeypatch.setattr(apk_deep.domains_mod, "analyze", lambda *a, **k: ({}, []))
    monkeypatch.setattr(apk_deep.masvs, "build_crypto_findings", lambda raw: [])
    monkeypatch.setattr(apk_deep.masvs, "android_config", lambda *a, **k: [])
    monkeypatch.setattr(apk_deep.manifest_checks, "analyze", lambda *a, **k: [])
    monkeypatch.setattr(apk_deep.storage_mod, "build_code_findings", lambda pres: [])


def test_enrichment_failure_does_not_kill_core(monkeypatch):
    _stub_core(monkeypatch)

    def boom(up):
        raise RuntimeError("apiscan exploded")
    monkeypatch.setattr(apk_deep.apiscan, "harvest", boom)

    result = apk_deep.analyze("/does/not/matter.apk", "/tmp/wd")

    # core survived
    assert result["root"]["implemented"] is True
    assert result["ssl"]["implemented"] is True
    assert result["meta"]["package"] == "com.demo"
    # the failing section was downgraded to a note, not an exception
    assert any("API" in n for n in result["notes"])


def test_multiple_enrichment_failures_all_noted(monkeypatch):
    _stub_core(monkeypatch)
    monkeypatch.setattr(apk_deep.apiscan, "harvest",
                        lambda up: (_ for _ in ()).throw(ValueError("a")))
    monkeypatch.setattr(apk_deep.domains_mod, "analyze",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("d")))

    result = apk_deep.analyze("/x.apk", "/tmp/wd")
    assert result["root"]["implemented"] is True          # core still intact
    assert any("API" in n for n in result["notes"])
    assert any("Domain" in n for n in result["notes"])


def test_clean_run_adds_no_soft_notes(monkeypatch):
    _stub_core(monkeypatch)
    monkeypatch.setattr(apk_deep.apiscan, "harvest", lambda up: {"endpoints": []})
    result = apk_deep.analyze("/x.apk", "/tmp/wd")
    assert result["notes"] == []                           # nothing skipped
