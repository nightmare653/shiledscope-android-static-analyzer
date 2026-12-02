"""
Dynamic analysis — runtime behaviour from a connected device/emulator via adb.

It captures logcat for a package, flags runtime leaks & protections firing, and
then CORRELATES those against the static findings (by mechanism and by class
name). That static<->dynamic link is the thing MobSF doesn't do: the static
engine already knows the app's decompiled class names, so a runtime log line can
be tied back to the exact mechanism the static scan reported.

Design: all IO (adb) is isolated in a few thin functions; the analysis
(`parse_lines`, `correlate`) is pure and unit-tested with no device present.
"""
import os
import re
import subprocess
import threading
import time
from collections import Counter
from urllib.parse import urlparse


def _adb_bin():
    return os.environ.get("SHIELDSCOPE_ADB", "adb")


# --------------------------------------------------------------------------- IO
def adb_devices():
    """Return [{serial, state}] for attached devices, or [] if adb is missing."""
    try:
        out = subprocess.run([_adb_bin(), "devices"], capture_output=True, text=True,
                             timeout=10).stdout
    except Exception:
        return []
    devs = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line or "\t" not in line:
            continue
        serial, state = line.split("\t", 1)
        devs.append({"serial": serial.strip(), "state": state.strip()})
    return devs


def _adb(serial, args, timeout=15):
    cmd = [_adb_bin()] + (["-s", serial] if serial else []) + args
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")


def pid_of(serial, package):
    try:
        out = _adb(serial, ["shell", "pidof", package], timeout=8).stdout
        return [p for p in out.split() if p.isdigit()]
    except Exception:
        return []


def capture(serial, package=None, duration=30, clear=True, relaunch=False):
    """Capture logcat for `duration` seconds. Returns (lines, error_or_None).
    No parsing here — just the raw buffer."""
    try:
        if clear:
            _adb(serial, ["logcat", "-c"], timeout=10)
        if relaunch and package:
            _adb(serial, ["shell", "monkey", "-p", package, "-c",
                          "android.intent.category.LAUNCHER", "1"], timeout=15)
        cmd = [_adb_bin()] + (["-s", serial] if serial else []) + ["logcat", "-v", "threadtime"]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace", bufsize=1)
    except FileNotFoundError:
        return [], "adb not found on PATH (set SHIELDSCOPE_ADB)."
    except Exception as e:
        return [], "adb error: %s" % e

    lines, stop = [], threading.Event()

    def _reader():
        try:
            for ln in proc.stdout:
                if stop.is_set():
                    break
                lines.append(ln.rstrip("\r\n"))
        except Exception:
            pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    time.sleep(max(1, min(int(duration), 300)))
    stop.set()
    try:
        proc.terminate()
    except Exception:
        pass
    t.join(timeout=2)
    return lines, None


# ------------------------------------------------------------------ runtime rules
# (id, severity, category, title, compiled-regex, sensitive, why)
def _rx(p):
    return re.compile(p, re.I)


RUNTIME_RULES = [
    ("rt-password", "high", "secret", "Password / PIN in logs",
     _rx(r'\b(pass(?:word|code)?|pwd|pin)\b["\']?\s*[:=]\s*["\']?([^\s"\',;&}\]]{3,})'), True,
     "A credential is written to logcat — readable by any app with READ_LOGS or a USB/bugreport."),
    ("rt-token", "high", "secret", "Token / API key / secret in logs",
     _rx(r'\b(access[_-]?token|refresh[_-]?token|api[_-]?key|secret|session[_-]?(?:id|token)|bearer)\b["\']?\s*[:=]?\s*["\']?([A-Za-z0-9\-._~+/]{10,}=*)'), True,
     "A token/secret is logged in clear text — session hijack / API access."),
    ("rt-jwt", "high", "secret", "JWT in logs",
     _rx(r'\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}'), True,
     "A JSON Web Token appears in logcat — usually a session/access token."),
    ("rt-otp", "high", "secret", "OTP / verification code in logs",
     _rx(r'\b(otp|one[-_ ]?time|verification[-_ ]?code|2fa)\b\D{0,20}?(\d{4,8})'), True,
     "A one-time code is logged — a log reader could defeat 2FA."),
    ("rt-cleartext", "medium", "network", "Cleartext HTTP request",
     _rx(r'\bhttp://(?!localhost|127\.0\.0\.1|schemas\.android|www\.w3)[A-Za-z0-9.\-]+'), False,
     "Unencrypted HTTP traffic observed at runtime — interceptable on the network."),
    ("rt-pinning", "info", "ssl", "Certificate pinning / TLS failure fired",
     _rx(r'certificate pinning failure|SSLPeerUnverified|CertPathValidator|pinning (?:failed|error)|trust anchor .* not found'), False,
     "A pinning / TLS-trust failure occurred at runtime — pinning (or a strict trust store) is ACTIVE."),
    ("rt-root", "info", "root", "Root detection check fired",
     _rx(r'rootbeer|is\s?rooted|device is rooted|/system/xbin/su|magisk|root detected'), False,
     "A root-detection check ran at runtime."),
    ("rt-frida", "info", "root", "Anti-Frida / hook detection fired",
     _rx(r'\bfrida\b|xposed|port 27042|hook(?:ing)? detected'), False,
     "The app probed for Frida/Xposed at runtime."),
    ("rt-integrity", "info", "root", "Integrity / Play Integrity / SafetyNet check",
     _rx(r'play ?integrity|safetynet|attestation|integrity token'), False,
     "A device-integrity attestation ran at runtime."),
    ("rt-crash", "medium", "stability", "App crash (FATAL EXCEPTION)",
     _rx(r'FATAL EXCEPTION|AndroidRuntime: Process:'), False,
     "The app crashed — if reachable from input/intent it is a DoS, and the trace leaks internals."),
]

_RE_TT = re.compile(
    r"^(?:\d{4}-)?\d\d-\d\d\s+\d\d:\d\d:\d\d\.\d+\s+(?P<pid>\d+)\s+\d+\s+[VDIWEFA]\s+(?P<tag>.*?)\s*: ?(?P<msg>.*)$")
_RE_URL = re.compile(r"\bhttps?://[^\s\"'<>()\[\]{}|\\^`]+", re.I)
_RE_ACT = re.compile(r"\bcmp=([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)|Displayed ([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)")
_RE_CLASS = re.compile(r"\b([a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,}(?:\.[A-Z][A-Za-z0-9_$]+))\b")


def _mask(v):
    v = v.strip()
    if len(v) <= 6:
        return "*" * len(v)
    return v[:3] + "*" * min(len(v) - 5, 8) + v[-2:]


def parse_lines(lines, package=None, mask=True):
    """Pure: parse raw logcat lines into runtime findings + domains + activities."""
    findings = {}
    domains, activities, classes = Counter(), Counter(), Counter()
    analyzed = 0
    for i, raw in enumerate(lines, 1):
        m = _RE_TT.match(raw)
        tag = m.group("tag").strip() if m else ""
        msg = m.group("msg") if m else raw
        pid = m.group("pid") if m else ""
        text = ("%s: %s" % (tag, msg)) if tag else msg
        analyzed += 1
        for u in _RE_URL.findall(msg):
            host = urlparse(u.rstrip(".,);")).hostname
            if host:
                domains[host.lower()] += 1
        for a, b in _RE_ACT.findall(msg):
            if a or b:
                activities[(a or b)] += 1
        for cm in _RE_CLASS.findall(msg):
            classes[cm] += 1
        for rid, sev, cat, title, rx, sensitive, why in RUNTIME_RULES:
            mm = rx.search(text)
            if not mm:
                continue
            val = (mm.group(mm.lastindex) if mm.lastindex else mm.group(0)).strip()
            if sensitive and mask:
                val = _mask(val)
            f = findings.get(rid)
            if f is None:
                f = findings[rid] = {"id": rid, "severity": sev, "category": cat, "title": title,
                                     "why": why, "count": 0, "examples": [], "tags": Counter(),
                                     "values": Counter()}
            f["count"] += 1
            f["tags"][tag or "?"] += 1
            if val:
                f["values"][val[:120]] += 1
            if len(f["examples"]) < 4:
                f["examples"].append({"line": i, "pid": pid, "text": (text[:240])})
    out = sorted(findings.values(),
                 key=lambda f: ({"high": 0, "medium": 1, "low": 2, "info": 3}[f["severity"]], -f["count"]))
    for f in out:
        f["tags"] = dict(f["tags"].most_common(6))
        f["values"] = [v for v, _ in f["values"].most_common(10)]
    return {
        "findings": out,
        "domains": dict(domains.most_common(100)),
        "activities": dict(activities.most_common(50)),
        "classes": [c for c, _ in classes.most_common(400)],
        "stats": {"lines": len(lines), "analyzed": analyzed},
    }


# ------------------------------------------------------------ static<->dynamic
def correlate(static, runtime):
    """Link runtime observations to the static findings. Returns a list of
    {kind, text} where kind is confirm | contradict | leak-source | note."""
    links = []
    if not static:
        return links
    rfinds = {f["id"] for f in runtime.get("findings", [])}
    rclasses = set(runtime.get("classes", []))

    # 1. SSL pinning: what static claimed vs what actually fired
    ssl = static.get("ssl", {}) or {}
    mechs = ssl.get("mechanisms", []) or []
    confirmed_static = [m for m in mechs if not (m.get("unverified") or m.get("verified") is False)]
    pin_fired = "rt-pinning" in rfinds
    cleartext_fired = "rt-cleartext" in rfinds
    if pin_fired:
        links.append({"kind": "confirm",
                      "text": "Pinning / TLS-trust failures were observed at runtime — pinning is ACTIVE on at "
                              "least one connection (confirms the static SSL finding)."})
    elif confirmed_static and not pin_fired:
        names = ", ".join(m.get("name", "?") for m in confirmed_static[:4])
        links.append({"kind": "contradict",
                      "text": "Static reported pinning (%s) but no TLS/pinning failure fired during this capture "
                              "— it may be unused, or not applied to the endpoints you exercised. Verify with a proxy." % names})
    if cleartext_fired:
        links.append({"kind": "confirm",
                      "text": "Cleartext HTTP was seen at runtime — matches the app allowing cleartext traffic."})

    # 2. Root / integrity: static mechanisms vs runtime checks firing
    root_mechs = (static.get("root", {}) or {}).get("mechanisms", [])
    root_fired = {"rt-root", "rt-frida", "rt-integrity"} & rfinds
    if root_mechs and root_fired:
        links.append({"kind": "confirm",
                      "text": "Device-integrity checks (%s) fired at runtime, confirming the static root/anti-tamper "
                              "detection is wired up and executing." % ", ".join(sorted(root_fired))})
    elif root_mechs and not root_fired:
        links.append({"kind": "note",
                      "text": "Static found root/anti-tamper mechanisms but none fired in this capture — exercise the "
                              "app on a rooted device / with Frida to trigger them."})

    # 3. Runtime leaks whose logging class the static scan also flagged
    static_classes = set()
    for f in static.get("extra", []) or []:
        loc = str(f.get("location", ""))
        cm = re.search(r"\b([a-z][a-z0-9_.]+\.[A-Z][A-Za-z0-9_$]+)\b", loc)
        if cm:
            static_classes.add(cm.group(1))
    overlap = rclasses & static_classes
    if overlap and any(f["category"] == "secret" for f in runtime.get("findings", [])):
        links.append({"kind": "leak-source",
                      "text": "Runtime secret leaks occurred near classes the static scan also flagged (%s) — likely "
                              "the same code path." % ", ".join(sorted(overlap)[:4])})

    # 4. Secret leaks are always worth surfacing
    leaks = [f for f in runtime.get("findings", []) if f["category"] == "secret"]
    if leaks:
        links.append({"kind": "leak-source",
                      "text": "%d kind(s) of sensitive data were logged at runtime (%s) — these are confirmed, not "
                              "inferred." % (len(leaks), ", ".join(f["title"] for f in leaks))})
    return links


# =============================================================================
# Data-at-rest inspection  —  /data/data/<package>
# -----------------------------------------------------------------------------
# What an attacker who gets the device (theft, backup, shared user, malware with
# the right uid) can read out of the app's private sandbox: credentials in
# shared_prefs, tokens in files, an UNENCRYPTED SQLite DB, world-readable modes.
#
# Access without a custom build:
#   * run-as <pkg>   -> works when the app is DEBUGGABLE (no root needed)
#   * su -c / root   -> works on a rooted device / emulator (Nox, MEmu, genymotion)
# The IO helpers below try run-as first, then su, then a plain shell (already-root
# adb). `scan_stored_files` is pure and unit-tested with no device present.
# =============================================================================

_DATA_ROOT = "/data/data/%s"

# Files we will actually read & scan (everything else is listed but not opened).
_TEXT_EXT = (".xml", ".json", ".txt", ".js", ".html", ".csv", ".properties",
             ".conf", ".cfg", ".ini", ".yaml", ".yml", ".log", ".plist", ".pem",
             ".key", ".cer", ".crt", ".token", ".jwt", ".cookie", ".cookies")
_DB_EXT = (".db", ".sqlite", ".sqlite3", ".realm", ".db-wal", ".db-shm")
_MAX_FILES = 500            # how many files to read/scan at most
_MAX_FILE_BYTES = 512 * 1024  # per-file read cap

# Keys in shared_prefs / structured files whose *name* alone is a red flag.
_SENS_KEY = re.compile(
    r"(?:^|[._-])(pass(?:word|code)?|pwd|pin|secret|token|refresh[_-]?token|"
    r"access[_-]?token|api[_-]?key|apikey|auth|authorization|session|jwt|"
    r"credential|private[_-]?key|ssn|card(?:[_-]?no|[_-]?number)?|cvv|iban|"
    r"otp|mnemonic|seed[_-]?phrase|client[_-]?secret)", re.I)
# Values that look like secrets regardless of key name.
_VAL_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")
_VAL_LONGKEY = re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")
_SQLITE_MAGIC = b"SQLite format 3\x00"


def _exec_out(serial, args, timeout=30):
    """adb exec-out <args> returning raw bytes (binary-safe; no pty mangling)."""
    cmd = [_adb_bin()] + (["-s", serial] if serial else []) + ["exec-out"] + args
    return subprocess.run(cmd, capture_output=True, timeout=timeout)


def _q(path):
    """Single-quote a path for the device shell."""
    return "'" + str(path).replace("'", "'\\''") + "'"


def detect_access(serial, package):
    """Figure out how we can read the app sandbox.
    Returns (method, note) with method in {run-as, su, root, None}."""
    root = _DATA_ROOT % package
    # 1. run-as (debuggable app) — the cleanest, no root.
    try:
        r = _exec_out(serial, ["run-as", package, "ls", root], timeout=12)
        if r.returncode == 0 and b"No such file" not in r.stdout and not r.stderr.strip():
            return "run-as", "via run-as (app is debuggable)"
    except Exception:
        pass
    # 2. plain shell already root?
    try:
        r = _exec_out(serial, ["shell", "id"], timeout=8)
        if b"uid=0(root)" in r.stdout:
            return "root", "adb shell is already root"
    except Exception:
        pass
    # 3. su -c (rooted device/emulator)
    try:
        r = _exec_out(serial, ["shell", "su", "-c", "ls " + _q(root)], timeout=12)
        if r.returncode == 0 and b"No such file" not in r.stdout and b"not found" not in (r.stdout + r.stderr):
            return "su", "via su (device is rooted)"
    except Exception:
        pass
    return None, ("cannot read %s — the app is not debuggable and the device is not rooted. "
                  "Use a rooted emulator (Nox/MEmu/Genymotion) or a debuggable build." % root)


def _wrap(method, package, shell_cmd):
    """Build the argv that runs `shell_cmd` (a single shell string) under `method`."""
    if method == "run-as":
        return ["run-as", package, "sh", "-c", shell_cmd]
    if method == "su":
        return ["shell", "su", "-c", shell_cmd]
    return ["shell", shell_cmd]


def list_data_tree(serial, package, method):
    """Return [{path, perms, size, is_dir}] under /data/data/<pkg> via `ls -laR`."""
    root = _DATA_ROOT % package
    r = _exec_out(serial, _wrap(method, package, "ls -laR " + _q(root)), timeout=40)
    text = r.stdout.decode("utf-8", "replace")
    return _parse_ls_laR(text, root)


_PERMS_RE = re.compile(r"^[dlbcps\-][rwxsStT\-]{9}\+?$")


def _parse_ls_laR(text, root):
    """Pure parser for `ls -laR` output rooted at `root`.
    Columns (toybox/Android): perms links user group size  date time  name."""
    out, cur = [], root
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if not line.strip() or line.startswith("total "):
            continue
        if line.endswith(":") and ("/" in line or line[:-1] == root):
            cur = line[:-1]
            continue
        parts = line.split(None, 7)
        if len(parts) < 8 or not _PERMS_RE.match(parts[0]):
            continue
        perms = parts[0].rstrip("+")
        size = parts[4] if parts[4].isdigit() else None
        name = parts[7].strip()
        if name in (".", ".."):
            continue
        if " -> " in name:                  # symlink: keep the link name only
            name = name.split(" -> ", 1)[0].strip()
        full = name if name.startswith("/") else (cur.rstrip("/") + "/" + name)
        out.append({"path": full, "perms": perms,
                    "size": int(size) if size else None,
                    "is_dir": perms[0] == "d"})
    return out


def read_data_file(serial, package, method, path, max_bytes=_MAX_FILE_BYTES):
    """Read up to max_bytes of a sandbox file. Returns bytes (may be b'')."""
    r = _exec_out(serial, _wrap(method, package, "cat " + _q(path)), timeout=25)
    return (r.stdout or b"")[:max_bytes]


# --------------------------------------------------------------- pure analysis
def _perms_world(perms):
    """(readable, writable) by 'others' from a 10-char perms string."""
    if len(perms) < 10:
        return (False, False)
    return (perms[7] == "r", perms[8] == "w")


def _scan_prefs_xml(text):
    """Return [(key, value)] of sensitive entries in an Android shared_prefs XML."""
    hits = []
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(text)
    except Exception:
        # fall back to a loose regex if the XML is malformed/truncated
        for k, v in re.findall(r'name=["\']([^"\']+)["\'][^>]*>([^<]*)<', text):
            if _SENS_KEY.search(k) and v.strip():
                hits.append((k, v.strip()))
        return hits
    for el in root:
        k = el.get("name", "")
        v = el.get("value") if el.get("value") is not None else (el.text or "")
        v = (v or "").strip()
        if not v:
            continue
        if _SENS_KEY.search(k) or _VAL_JWT.search(v):
            hits.append((k, v))
    return hits


def _mask_val(v):
    return _mask(v)


def scan_stored_files(entries):
    """PURE: given listed sandbox files (some with content), produce findings.

    entries: [{path, perms, size, is_dir, content(bytes|None)}].
    Returns {findings, files, stats} with findings shaped like runtime findings
    so the same UI renders them.
    """
    findings = {}

    def _add(fid, sev, cat, title, why, path, detail=None, value=None):
        f = findings.get(fid)
        if f is None:
            f = findings[fid] = {"id": fid, "severity": sev, "category": cat,
                                 "title": title, "why": why, "count": 0,
                                 "examples": [], "values": Counter()}
        f["count"] += 1
        if value:
            f["values"][value[:120]] += 1
        if len(f["examples"]) < 8:
            ex = {"path": path}
            if detail:
                ex["detail"] = detail
            f["examples"].append(ex)

    listed = []
    for e in entries:
        path = e.get("path", "")
        perms = e.get("perms", "")
        is_dir = e.get("is_dir", False)
        content = e.get("content")
        low = path.lower()
        rec = {"path": path, "perms": perms, "size": e.get("size"), "is_dir": is_dir}

        # 1. world-readable / world-writable modes (MODE_WORLD_* — long deprecated)
        if not is_dir and perms:
            wr, ww = _perms_world(perms)
            if ww:
                _add("ds-world-write", "high", "storage", "World-writable private file",
                     "Any app on the device can MODIFY this file (others have 'w'). "
                     "Lets malware tamper with the app's state/config.",
                     path, detail=perms)
                rec["world"] = "w"
            elif wr and "/cache/" not in low:
                _add("ds-world-read", "medium", "storage", "World-readable private file",
                     "Any app on the device can READ this file (others have 'r'). "
                     "MODE_WORLD_READABLE was deprecated for exactly this reason.",
                     path, detail=perms)
                rec["world"] = "r"

        if content is None:
            listed.append(rec)
            continue

        rec["read"] = True
        is_sqlite = content[:16] == _SQLITE_MAGIC
        rec["sqlite"] = is_sqlite

        # 2. unencrypted SQLite database (SQLCipher would NOT start with this magic)
        if is_sqlite and low.endswith(_DB_EXT[:3]):
            _add("ds-plain-db", "medium", "storage", "Unencrypted SQLite database",
                 "The DB starts with the plaintext 'SQLite format 3' header — it is NOT "
                 "encrypted (no SQLCipher). Anything stored in it is readable at rest.",
                 path, detail="%d bytes" % len(content))

        # decode text-ish content for secret scanning
        text = None
        if is_sqlite:
            # scan the raw strings embedded in the db pages too
            text = content.decode("latin-1", "ignore")
        else:
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError:
                # binary (keystore, image, .so) — skip content scan
                listed.append(rec)
                continue

        # 3. shared_prefs: sensitive KEY names with a value
        if low.endswith(".xml") and "/shared_prefs/" in low:
            for k, v in _scan_prefs_xml(text):
                _add("ds-prefs-secret", "high", "secret",
                     "Credential / token stored in shared_prefs",
                     "A sensitive value is saved in a plaintext preferences file — readable "
                     "by backup, by root, and (if shared) by other apps. Use the Keystore / "
                     "EncryptedSharedPreferences instead.",
                     path, detail="%s = %s" % (k, _mask_val(v)), value=k)
            rec["prefs"] = True

        # 4. JWTs anywhere in a readable file
        for jm in _VAL_JWT.findall(text[:_MAX_FILE_BYTES]):
            _add("ds-stored-jwt", "high", "secret", "JWT stored on disk",
                 "A JSON Web Token (usually a session/access token) is written to the "
                 "sandbox in clear text — reusable until it expires.",
                 path, detail=_mask_val(jm), value=jm[:40])

        # 5. generic secret-looking key/value in non-prefs config/json/txt
        if not low.endswith(".xml") and any(low.endswith(x) for x in
                                            (".json", ".txt", ".properties", ".conf", ".cfg", ".ini")):
            for km, vm in re.findall(
                    r'["\']?([A-Za-z0-9_.\-]{2,40})["\']?\s*[:=]\s*["\']([^"\']{6,})["\']', text):
                if _SENS_KEY.search(km) or _VAL_JWT.search(vm):
                    _add("ds-config-secret", "high", "secret",
                         "Secret stored in a config / data file",
                         "A credential-looking value is saved in a plaintext file in the app "
                         "sandbox — exposed to backup and to anyone who can read the data dir.",
                         path, detail="%s = %s" % (km, _mask_val(vm)), value=km)

        # 6. WebView cookies db / cache with session cookies
        if ("cookies" in low or low.endswith("cookies.db")) and is_sqlite:
            _add("ds-cookie-store", "low", "storage", "WebView cookie store on disk",
                 "Session cookies persisted by a WebView — check for auth cookies that "
                 "survive logout.", path)

        listed.append(rec)

    out = sorted(findings.values(),
                 key=lambda f: ({"high": 0, "medium": 1, "low": 2, "info": 3}[f["severity"]],
                                -f["count"]))
    for f in out:
        f["values"] = [v for v, _ in f["values"].most_common(10)]
    read_n = sum(1 for r in listed if r.get("read"))
    return {
        "findings": out,
        "files": listed,
        "stats": {"listed": len(listed), "read": read_n,
                  "dirs": sum(1 for r in listed if r.get("is_dir"))},
    }


def _should_read(path, size, is_dir):
    if is_dir:
        return False
    low = path.lower()
    if low.endswith(_TEXT_EXT) or low.endswith(_DB_EXT):
        return True
    # extension-less files that commonly hold secrets
    base = low.rsplit("/", 1)[-1]
    if base in ("cookies", "webviewcookieschromium", "token", "credentials", "session"):
        return True
    return False


def _exec_out_to_file(serial, args, fh, timeout=900):
    """adb exec-out <args> streaming raw stdout into an open binary file."""
    cmd = [_adb_bin()] + (["-s", serial] if serial else []) + ["exec-out"] + args
    return subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, timeout=timeout)


def _safe_extract(tar_path, out_dir):
    """Extract a tar pulled from the device, refusing path traversal. Returns file count."""
    import tarfile
    os.makedirs(out_dir, exist_ok=True)
    with tarfile.open(tar_path) as tf:
        members = [m for m in tf.getmembers()
                   if not (m.name.startswith("/") or ".." in m.name.replace("\\", "/").split("/"))]
        try:
            tf.extractall(out_dir, members=members, filter="data")   # py3.12+
        except TypeError:
            tf.extractall(out_dir, members=members)
    return sum(1 for m in members if m.isfile())


def pull_data(serial, package, dest_dir, extract=False, method=None):
    """Download the whole /data/data/<package> sandbox to `dest_dir` as a .tar
    (optionally extracted). Streams `tar` off the device over run-as/su.
    Returns {ok, tar, bytes, dir?, files?} or {ok:False, error}."""
    devs = adb_devices()
    ready = [d["serial"] for d in devs if d.get("state") == "device"]
    if not ready:
        return {"ok": False, "error": "No ready adb device. Start an emulator or connect a device."}
    if serial and serial not in ready:
        return {"ok": False, "error": "Device '%s' not ready. Connected: %s." % (serial, ", ".join(ready))}
    if not serial and len(ready) == 1:
        serial = ready[0]

    if method is None:
        method, note = detect_access(serial, package)
        if not method:
            return {"ok": False, "error": note, "package": package, "serial": serial}
    else:
        note = method

    root = _DATA_ROOT % package
    os.makedirs(dest_dir, exist_ok=True)
    tar_path = os.path.join(dest_dir, "%s_data.tar" % package)
    # cd into the sandbox so paths in the tar are relative, then stream tar to stdout.
    shell = "cd %s && tar cf - . 2>/dev/null" % _q(root)
    try:
        with open(tar_path, "wb") as fh:
            p = _exec_out_to_file(serial, _wrap(method, package, shell), fh)
    except Exception as e:
        return {"ok": False, "error": "pull failed: %s" % e, "method": method}

    size = os.path.getsize(tar_path) if os.path.exists(tar_path) else 0
    if size == 0:
        err = (getattr(p, "stderr", b"") or b"").decode("utf-8", "replace")[:300]
        try:
            os.remove(tar_path)
        except OSError:
            pass
        return {"ok": False, "method": method, "access": note,
                "error": "nothing was pulled — the sandbox tar was empty. "
                         "Is %s installed and launched at least once? %s" % (package, err)}

    result = {"ok": True, "package": package, "serial": serial, "method": method,
              "access": note, "tar": tar_path, "bytes": size}
    if extract:
        out_dir = os.path.join(dest_dir, "%s_data" % package)
        try:
            result["files"] = _safe_extract(tar_path, out_dir)
            result["dir"] = out_dir
        except Exception as e:
            result["extract_error"] = str(e)
    return result


def inspect_data(serial, package, max_files=_MAX_FILES):
    """Orchestrate: pick an access method, list the sandbox, read the interesting
    files, and scan them. Returns a dict (ok/error + findings/files/stats)."""
    devs = adb_devices()
    ready = [d["serial"] for d in devs if d.get("state") == "device"]
    if not ready:
        return {"ok": False, "error": "No ready adb device. Start an emulator or connect a device."}
    if serial and serial not in ready:
        return {"ok": False, "error": "Device '%s' not ready. Connected: %s." % (serial, ", ".join(ready))}
    if not serial and len(ready) == 1:
        serial = ready[0]

    method, note = detect_access(serial, package)
    if not method:
        return {"ok": False, "error": note, "package": package, "serial": serial}

    try:
        tree = list_data_tree(serial, package, method)
    except Exception as e:
        return {"ok": False, "error": "listing failed: %s" % e, "access": note}
    if not tree:
        return {"ok": False, "error": "the sandbox listed empty — is %s installed and launched once?" % package,
                "access": note, "method": method}

    entries, reads = [], 0
    for node in tree:
        e = dict(node)
        e["content"] = None
        if reads < max_files and not node["is_dir"] and \
                _should_read(node["path"], node.get("size"), node["is_dir"]):
            try:
                e["content"] = read_data_file(serial, package, method, node["path"])
                reads += 1
            except Exception:
                e["content"] = None
        entries.append(e)

    result = scan_stored_files(entries)
    # drop raw bytes before returning (keep metadata only)
    for f_meta in result["files"]:
        f_meta.pop("content", None)
    result.update({"ok": True, "package": package, "serial": serial,
                   "method": method, "access": note})
    return result


def run(serial, package, duration=30, clear=True, relaunch=False, static_result=None):
    """Capture + parse + correlate. Returns the full dynamic result dict."""
    devs = adb_devices()
    ready = [d["serial"] for d in devs if d.get("state") == "device"]
    if not ready:
        return {"ok": False, "error": "No ready adb device. Start an emulator or connect a device "
                                      "(seen: %s)." % (", ".join("%s=%s" % (d["serial"], d["state"])
                                                                 for d in devs) or "none")}
    if serial and serial not in ready:
        return {"ok": False, "error": "Device '%s' not ready. Connected: %s." % (serial, ", ".join(ready))}
    if not serial and len(ready) == 1:
        serial = ready[0]
    pids = pid_of(serial, package) if package else []
    lines, err = capture(serial, package, duration=duration, clear=clear, relaunch=relaunch)
    if err:
        return {"ok": False, "error": err}
    if package and not pids:        # app may have (re)started during the capture
        pids = pid_of(serial, package)
    runtime = parse_lines(lines, package=package)
    runtime["pids"] = pids
    runtime["correlations"] = correlate(static_result, runtime) if static_result else []
    runtime["ok"] = True
    runtime["package"] = package
    runtime["serial"] = serial
    return runtime
