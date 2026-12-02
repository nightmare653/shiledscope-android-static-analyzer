"""
Threat intel (#9): VirusTotal hash lookup + optional YARA scan of the APK.

Both are OPT-IN and gated, in the spirit of secret-liveness validation:
  * VirusTotal — looks up the file's SHA-256 (NO upload, hash only). Needs an API
    key in SHIELDSCOPE_VT_APIKEY. Enable with --threat-intel / SHIELDSCOPE_THREAT_INTEL=1.
  * YARA — compiles rules from SHIELDSCOPE_YARA_RULES (a .yar file or a directory)
    and scans the APK. Needs the optional `yara-python` package; absent rules or
    package → skipped cleanly.

Nothing runs by default. A VT-flagged or YARA-matched sample is promoted to a
finding.
"""
import json
import os
import urllib.error
import urllib.request

_TIMEOUT = int(os.environ.get("SHIELDSCOPE_NET_TIMEOUT", "10"))


def _enabled(flag):
    return bool(flag) or os.environ.get("SHIELDSCOPE_THREAT_INTEL") == "1"


def vt_lookup(sha256, apikey=None):
    """VirusTotal v3 file report by hash. Returns a dict, or None if no key."""
    apikey = apikey or os.environ.get("SHIELDSCOPE_VT_APIKEY")
    if not apikey or not sha256:
        return None
    url = "https://www.virustotal.com/api/v3/files/" + sha256
    req = urllib.request.Request(url, headers={"x-apikey": apikey,
                                               "User-Agent": "ShieldScope/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"found": False}
        return {"error": "VT HTTP %d" % e.code}
    except Exception as e:
        return {"error": "VT error: %s" % e}
    attr = (data.get("data") or {}).get("attributes") or {}
    stats = attr.get("last_analysis_stats") or {}
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attr.get("reputation"),
        "names": (attr.get("names") or [])[:5],
        "permalink": "https://www.virustotal.com/gui/file/" + sha256,
    }


def yara_scan(path, rules_path=None):
    """Scan `path` with YARA rules. Returns a dict, or None if not configured."""
    rules_path = rules_path or os.environ.get("SHIELDSCOPE_YARA_RULES")
    if not rules_path or not path:
        return None
    try:
        import yara  # optional dependency
    except ImportError:
        return {"error": "yara-python not installed (pip install yara-python)"}
    try:
        if os.path.isdir(rules_path):
            srcs = {}
            for fn in os.listdir(rules_path):
                if fn.endswith((".yar", ".yara")):
                    srcs[fn] = os.path.join(rules_path, fn)
            rules = yara.compile(filepaths=srcs)
        else:
            rules = yara.compile(filepath=rules_path)
        matches = rules.match(path, timeout=60)
    except Exception as e:
        return {"error": "YARA error: %s" % e}
    return {"matches": [{"rule": m.rule, "tags": list(m.tags),
                         "meta": {k: str(v) for k, v in (m.meta or {}).items()}}
                        for m in matches]}


def run(result, path, flag=False):
    """Run the opt-in checks and attach `threat_intel` + a finding when flagged."""
    if not _enabled(flag):
        return
    sha = (result.get("file") or {}).get("sha256")
    ti = {}
    vt = vt_lookup(sha)
    if vt is not None:
        ti["virustotal"] = vt
    yr = yara_scan(path)
    if yr is not None:
        ti["yara"] = yr
    if not ti:
        return
    result["threat_intel"] = ti
    extra = result.setdefault("extra", [])

    vt = ti.get("virustotal") or {}
    flagged = vt.get("malicious", 0) + vt.get("suspicious", 0)
    if vt.get("found") and flagged:
        extra.insert(0, {
            "id": "vt-flagged", "title": "VirusTotal: %d engine(s) flag this APK" % flagged,
            "severity": "high", "category": "code",
            "location": "file SHA-256", "evidence": "%d malicious / %d suspicious" % (
                vt.get("malicious", 0), vt.get("suspicious", 0)),
            "description": "VirusTotal reports %d antivirus engine(s) detecting this exact file "
                           "(by hash) as malicious/suspicious." % flagged
                           + ((" Names: " + ", ".join(vt["names"])) if vt.get("names") else ""),
            "risk": "The sample is known-bad to the AV community — treat as malware until proven otherwise.",
            "reproduce": ["Open the VirusTotal report: " + vt.get("permalink", "")],
            "mitigation": "Do not distribute/run this build; investigate how it was produced/obtained.",
            "masvs": "MASVS-RESILIENCE-2"})

    yr = ti.get("yara") or {}
    hits = yr.get("matches") or []
    if hits:
        names = ", ".join(h["rule"] for h in hits[:8])
        extra.insert(0, {
            "id": "yara-match", "title": "YARA rule match (%d)" % len(hits),
            "severity": "high", "category": "code",
            "location": "APK bytes", "evidence": names,
            "description": "Custom YARA rules matched this APK: " + names + ".",
            "risk": "YARA rules usually encode known-malware or known-bad-pattern signatures — review each hit.",
            "reproduce": ["Re-run the matching rule and inspect the matched strings/offsets."],
            "mitigation": "Investigate the matched content; confirm whether it is malicious or a false positive.",
            "masvs": "MASVS-RESILIENCE-2"})
