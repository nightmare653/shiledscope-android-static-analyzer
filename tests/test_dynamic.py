"""Unit tests for dynamic analysis parsing + static<->dynamic correlation.
No device needed — only the pure functions are exercised."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import dynamic


_LOG = [
    "12-01 10:00:05.102  4321  4360 D OkHttp  : {\"username\":\"a@b.com\",\"password\":\"Sup3rSecret!\"}",
    "12-01 10:00:05.601  4321  4360 D OkHttp  : {\"access_token\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.abcDEF12345\"}",
    "12-01 10:00:07.000  4321  4370 W System.err: javax.net.ssl.SSLPeerUnverifiedException: Certificate pinning failure!",
    "12-01 10:00:00.410  4321  4321 D RootBeer: checkForSuBinary: /system/xbin/su found",
    "12-01 10:00:07.300  4321  4380 D Analytics: sending event to http://tracker.ads.net/collect",
    "12-01 10:00:10.000  4321  4321 E AndroidRuntime: FATAL EXCEPTION: main",
    "12-01 10:00:00.120  1500  1520 I ActivityManager: START u0 {cmp=com.demo/.LoginActivity}",
]


def test_parse_flags_sensitive_and_protection():
    out = dynamic.parse_lines(_LOG, package="com.demo")
    ids = {f["id"] for f in out["findings"]}
    assert {"rt-password", "rt-token", "rt-pinning", "rt-root", "rt-cleartext", "rt-crash"} <= ids


def test_parse_masks_secrets_by_default():
    out = dynamic.parse_lines(_LOG)
    pw = [f for f in out["findings"] if f["id"] == "rt-password"][0]
    # the raw password must not appear verbatim in the recorded values
    assert all("Sup3rSecret!" not in v for v in pw["values"])


def test_parse_collects_domains_and_activities():
    out = dynamic.parse_lines(_LOG)
    assert "tracker.ads.net" in out["domains"]
    assert any("LoginActivity" in a for a in out["activities"])


def test_parse_no_match_is_clean():
    out = dynamic.parse_lines(["12-01 10:00:00.1 1 1 I Foo: nothing interesting here"])
    assert out["findings"] == []


def test_correlate_confirms_pinning_when_runtime_fired():
    static = {"ssl": {"mechanisms": [{"id": "okhttp-pinner", "name": "OkHttp CertificatePinner",
                                       "confidence": "high"}]}}
    runtime = dynamic.parse_lines(_LOG)
    links = dynamic.correlate(static, runtime)
    assert any(l["kind"] == "confirm" and "ACTIVE" in l["text"] for l in links)


def test_correlate_contradicts_when_static_pinning_but_no_runtime():
    static = {"ssl": {"mechanisms": [{"id": "okhttp-pinner", "name": "OkHttp CertificatePinner",
                                       "confidence": "high"}]}}
    quiet = dynamic.parse_lines(["12-01 10:00:00.1 1 1 I Foo: hello world"])
    links = dynamic.correlate(static, quiet)
    assert any(l["kind"] == "contradict" for l in links)


def test_correlate_unverified_static_pinning_not_contradicted():
    # a presence-only (unverified) static mechanism shouldn't trigger a contradiction
    static = {"ssl": {"mechanisms": [{"id": "okhttp-pinner", "name": "OkHttp",
                                      "unverified": True, "verified": False}]}}
    quiet = dynamic.parse_lines(["12-01 10:00:00.1 1 1 I Foo: hi"])
    links = dynamic.correlate(static, quiet)
    assert not any(l["kind"] == "contradict" for l in links)


def test_correlate_surfaces_runtime_leaks():
    runtime = dynamic.parse_lines(_LOG)
    links = dynamic.correlate({"ssl": {}, "root": {}}, runtime)
    assert any(l["kind"] == "leak-source" for l in links)


def test_correlate_confirms_root_checks_firing():
    static = {"root": {"mechanisms": [{"id": "rootbeer", "name": "RootBeer"}]}}
    runtime = dynamic.parse_lines(_LOG)
    links = dynamic.correlate(static, runtime)
    assert any(l["kind"] == "confirm" and "integrity" in l["text"].lower() for l in links)


# ---------------------------------------------------------- data-at-rest (pure)
_LS = """\
/data/data/com.demo:
total 32
drwxrwx--x 4 u0_a1 u0_a1 4096 2024-01-01 00:00 .
drwx------ 2 u0_a1 u0_a1 4096 2024-01-01 00:00 databases
drwxrwx--x 2 u0_a1 u0_a1 4096 2024-01-01 00:00 shared_prefs
-rw-rw-rw- 1 u0_a1 u0_a1  120 2024-01-01 00:00 world.txt

/data/data/com.demo/shared_prefs:
total 8
-rw-rw---- 1 u0_a1 u0_a1  400 2024-01-01 00:00 auth.xml

/data/data/com.demo/databases:
total 16
-rw------- 1 u0_a1 u0_a1 8192 2024-01-01 00:00 app.db
"""


def test_parse_ls_laR_tree():
    tree = dynamic._parse_ls_laR(_LS, "/data/data/com.demo")
    paths = {n["path"]: n for n in tree}
    assert "/data/data/com.demo/shared_prefs/auth.xml" in paths
    assert "/data/data/com.demo/databases/app.db" in paths
    assert paths["/data/data/com.demo/shared_prefs"]["is_dir"] is True
    assert paths["/data/data/com.demo/world.txt"]["perms"] == "-rw-rw-rw-"


def test_perms_world():
    assert dynamic._perms_world("-rw-rw-rw-") == (True, True)
    assert dynamic._perms_world("-rw-rw-r--") == (True, False)
    assert dynamic._perms_world("-rw-------") == (False, False)


def test_scan_prefs_flags_credentials():
    prefs = ('<?xml version="1.0"?>\n<map>'
             '<string name="auth_token">eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sigsigsig</string>'
             '<string name="username">bob</string>'
             '<string name="password">hunter2secret</string>'
             '<boolean name="remember" value="true" /></map>')
    entries = [{"path": "/data/data/com.demo/shared_prefs/auth.xml",
                "perms": "-rw-rw----", "is_dir": False,
                "content": prefs.encode()}]
    out = dynamic.scan_stored_files(entries)
    ids = {f["id"] for f in out["findings"]}
    assert "ds-prefs-secret" in ids
    # the raw password/token must be masked, never stored verbatim
    blob = repr(out["findings"])
    assert "hunter2secret" not in blob


def test_scan_flags_world_readable_and_plain_db():
    entries = [
        {"path": "/data/data/com.demo/world.txt", "perms": "-rw-rw-rw-",
         "is_dir": False, "content": b"nothing secret"},
        {"path": "/data/data/com.demo/databases/app.db", "perms": "-rw-------",
         "is_dir": False, "content": dynamic._SQLITE_MAGIC + b"\x00" * 100},
    ]
    out = dynamic.scan_stored_files(entries)
    ids = {f["id"] for f in out["findings"]}
    assert "ds-world-write" in ids          # world.txt is -rw-rw-rw-
    assert "ds-plain-db" in ids             # unencrypted SQLite magic


def test_scan_encrypted_db_not_flagged():
    # SQLCipher DB does NOT start with the plaintext magic -> no plain-db finding
    entries = [{"path": "/data/data/com.demo/databases/enc.db", "perms": "-rw-------",
                "is_dir": False, "content": os.urandom(256)}]
    out = dynamic.scan_stored_files(entries)
    assert not any(f["id"] == "ds-plain-db" for f in out["findings"])


def test_scan_stored_jwt_in_plain_file():
    entries = [{"path": "/data/data/com.demo/files/session.txt", "perms": "-rw-------",
                "is_dir": False,
                "content": b"token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.abcDEF123456"}]
    out = dynamic.scan_stored_files(entries)
    ids = {f["id"] for f in out["findings"]}
    assert "ds-stored-jwt" in ids or "ds-config-secret" in ids


def test_safe_extract_blocks_path_traversal(tmp_path):
    import io
    import tarfile
    tar_path = tmp_path / "evil.tar"
    with tarfile.open(tar_path, "w") as tf:
        good = tarfile.TarInfo("shared_prefs/ok.xml")
        data = b"<map/>"
        good.size = len(data)
        tf.addfile(good, io.BytesIO(data))
        evil = tarfile.TarInfo("../../escape.txt")      # path traversal attempt
        evil.size = 3
        tf.addfile(evil, io.BytesIO(b"bad"))
    out_dir = tmp_path / "unpacked"
    n = dynamic._safe_extract(str(tar_path), str(out_dir))
    assert (out_dir / "shared_prefs" / "ok.xml").exists()
    assert not (tmp_path / "escape.txt").exists()       # never written outside out_dir
    assert n == 1
