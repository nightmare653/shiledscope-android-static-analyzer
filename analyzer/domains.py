"""
Domain intelligence (#5) + Firebase open-DB probe (#6).

#5 — classify every host the app talks to (from the harvested surface/API): which
     cloud/CDN it is, whether it's an internal hostname or a bare IP, a dynamic-DNS
     tunnel, a URL shortener, a suspicious TLD, or cleartext HTTP. Classification and
     flagging are OFFLINE and always run. DNS resolution and GeoIP are OPT-IN (they
     reach the network / need a local GeoIP DB) via SHIELDSCOPE_RESOLVE_HOSTS=1.

#6 — for each Firebase RTDB URL, OPT-IN, GET /.json and report whether the database
     is world-readable. Gated by SHIELDSCOPE_PROBE_FIREBASE=1 (or CLI --probe-firebase).
     Read-only, short-timeout, best-effort.

Nothing here runs by default except the offline classification.
"""
import os
import re
import socket
from urllib.parse import urlparse

_TIMEOUT = int(os.environ.get("SHIELDSCOPE_NET_TIMEOUT", "6"))

# host-suffix -> (provider, category)
_PROVIDERS = [
    ("amazonaws.com", "AWS", "cloud"), ("cloudfront.net", "AWS CloudFront", "cdn"),
    ("azure.com", "Azure", "cloud"), ("windows.net", "Azure", "cloud"),
    ("azurewebsites.net", "Azure", "cloud"), ("blob.core.windows.net", "Azure Blob", "cloud"),
    ("googleapis.com", "Google", "cloud"), ("gstatic.com", "Google", "cdn"),
    ("appspot.com", "Google App Engine", "cloud"), ("firebaseio.com", "Firebase", "cloud"),
    ("firebasedatabase.app", "Firebase", "cloud"), ("firebaseapp.com", "Firebase", "cloud"),
    ("cloudfunctions.net", "Google Cloud Functions", "cloud"),
    ("herokuapp.com", "Heroku", "cloud"), ("digitaloceanspaces.com", "DigitalOcean", "cloud"),
    ("akamai", "Akamai", "cdn"), ("akamaihd.net", "Akamai", "cdn"),
    ("fastly.net", "Fastly", "cdn"), ("cloudflare.com", "Cloudflare", "cdn"),
    ("cdn.jsdelivr.net", "jsDelivr", "cdn"), ("unpkg.com", "unpkg", "cdn"),
]
_INTERNAL_SUFFIX = (".lan", ".local", ".internal", ".corp", ".intra", ".test", ".localdomain")
_DYNDNS = ("ngrok.io", "ngrok-free.app", "ngrok.app", "duckdns.org", "no-ip.org", "no-ip.com",
           "hopto.org", "serveo.net", "trycloudflare.com", "loca.lt", "localtunnel.me",
           "pagekite.me", "portmap.io")
_SHORTENERS = ("bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "buff.ly", "rebrand.ly",
               "cutt.ly", "is.gd")
_SUSPECT_TLD = ("tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "work", "zip", "mov",
                "country", "kim", "loan", "men", "download")
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _is_private_ip(h):
    if not _IP_RE.match(h):
        return False
    o = [int(x) for x in h.split(".")]
    return (o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)
            or o[0] == 127 or (o[0] == 169 and o[1] == 254))


def _hosts_from(surface, api):
    """Collect (host, scheme, port) tuples from harvested urls / endpoints / ips."""
    seen = {}
    def add(url):
        u = url if "://" in url else "https://" + url
        try:
            p = urlparse(u)
            h = (p.hostname or "").lower()
        except ValueError:
            return
        # keep only syntactically valid hostnames / IPs (drop format-string junk
        # like "%s" or stray quotes picked up by the URL regex)
        if not h or h in seen:
            return
        if not (_IP_RE.match(h) or (re.match(r"^[a-z0-9.\-]+$", h) and "." in h and ".." not in h)):
            return
        seen[h] = {"scheme": p.scheme, "port": p.port}
    for u in (surface or {}).get("urls", []) or []:
        add(u)
    for b in (surface or {}).get("buckets", []) or []:
        add(b)
    for e in ((api or {}).get("endpoints") or []):
        v = e.get("value", "")
        if "://" in v:
            add(v)
    for ip in (surface or {}).get("ips", []) or []:
        if ip not in seen:
            seen[ip] = {"scheme": "", "port": None}
    return seen


def classify(host, meta):
    """Return {host, category, provider, flags[]} — all offline."""
    flags, provider, category = [], None, "other"
    hl = host.lower()
    for suf, prov, cat in _PROVIDERS:
        if hl.endswith(suf) or ("." + suf) in hl or suf in hl:
            provider, category = prov, cat
            break
    if _IP_RE.match(host):
        category = "ip"
        flags.append("bare-ip")
        if _is_private_ip(host):
            flags.append("internal")
    if host.endswith(_INTERNAL_SUFFIX):
        category = "internal"
        flags.append("internal")
    if any(hl == d or hl.endswith("." + d) for d in _DYNDNS):
        category = "dynamic-dns"
        flags.append("dynamic-dns")
    if any(hl == d or hl.endswith("." + d) for d in _SHORTENERS):
        flags.append("url-shortener")
    tld = hl.rsplit(".", 1)[-1]
    if tld in _SUSPECT_TLD:
        flags.append("suspect-tld")
    if (meta or {}).get("scheme") == "http":
        flags.append("cleartext")
    port = (meta or {}).get("port")
    if port and port not in (80, 443, None):
        flags.append("port-%d" % port)
    return {"host": host, "category": category, "provider": provider, "flags": flags}


def _resolve(host):
    if _IP_RE.match(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []


def _geoip(ip):
    db = os.environ.get("SHIELDSCOPE_GEOIP_DB")
    if not db or not os.path.isfile(db):
        return None
    try:
        import geoip2.database  # optional dependency
        with geoip2.database.Reader(db) as r:
            resp = r.country(ip)
            return resp.country.iso_code or resp.country.name
    except Exception:
        return None


def analyze(surface, api, resolve=None):
    """Return (domains_block, findings). Offline unless resolve is on."""
    if resolve is None:
        resolve = os.environ.get("SHIELDSCOPE_RESOLVE_HOSTS") == "1"
    hosts = _hosts_from(surface, api)
    rows, findings = [], []
    cats = {}
    internal_hosts, dyn_hosts, suspect_hosts = [], [], []
    for host, meta in sorted(hosts.items()):
        row = classify(host, meta)
        if resolve:
            ips = _resolve(host)
            if ips:
                row["ips"] = ips
                geos = sorted({g for ip in ips[:3] if (g := _geoip(ip))})
                if geos:
                    row["geo"] = geos
        cats[row["category"]] = cats.get(row["category"], 0) + 1
        if "internal" in row["flags"]:
            internal_hosts.append(host)
        if "dynamic-dns" in row["flags"]:
            dyn_hosts.append(host)
        if "suspect-tld" in row["flags"]:
            suspect_hosts.append(host)
        rows.append(row)

    if internal_hosts:
        findings.append({
            "id": "internal-hosts-disclosed",
            "title": "Internal hostnames / private IPs in the app (%d)" % len(internal_hosts),
            "severity": "low", "category": "config",
            "location": ", ".join(internal_hosts[:8]),
            "evidence": ", ".join(internal_hosts[:12]),
            "description": "The app ships references to internal hostnames or private IP addresses: "
                           + ", ".join(internal_hosts[:12]) + ".",
            "risk": "Leaks internal network topology (host naming, infrastructure, sometimes ports/services) "
                    "to anyone who unpacks the APK — useful recon for an attacker who gains a foothold.",
            "reproduce": ["Grep the decompiled app for these hosts; note any ports/paths that reveal services."],
            "mitigation": "Strip internal/staging hosts from production builds; keep them in config that is not shipped.",
            "masvs": "MASVS-STORAGE-1"})
    if dyn_hosts:
        findings.append({
            "id": "dynamic-dns-endpoint",
            "title": "Dynamic-DNS / tunnel endpoint (%d)" % len(dyn_hosts),
            "severity": "low", "category": "network",
            "location": ", ".join(dyn_hosts[:8]), "evidence": ", ".join(dyn_hosts[:12]),
            "description": "The app references a dynamic-DNS / tunneling host (" + ", ".join(dyn_hosts[:8])
                           + ") such as ngrok / duckdns / trycloudflare.",
            "risk": "These are often developer/test tunnels left in a release, or (in malware) C2 /"
                    " exfiltration endpoints. They point at an unmanaged, frequently-changing server.",
            "reproduce": ["Check whether the host is reachable and what it serves (authorized testing only)."],
            "mitigation": "Remove tunnel/dynamic-DNS endpoints from production; use managed infrastructure.",
            "masvs": "MASVS-NETWORK-1"})
    if suspect_hosts:
        findings.append({
            "id": "suspicious-tld-endpoint",
            "title": "Endpoint on a high-risk TLD (%d)" % len(suspect_hosts),
            "severity": "info", "category": "network",
            "location": ", ".join(suspect_hosts[:8]), "evidence": ", ".join(suspect_hosts[:12]),
            "description": "The app contacts hosts on TLDs frequently abused for malware/phishing: "
                           + ", ".join(suspect_hosts[:8]) + ".",
            "risk": "Not malicious by itself, but worth verifying the host is a legitimate app endpoint.",
            "reproduce": ["Confirm each host is an intended backend; check its reputation."],
            "mitigation": "Use reputable, managed domains for app backends.",
            "masvs": "MASVS-NETWORK-1"})

    block = {"hosts": rows, "count": len(rows), "categories": cats,
             "resolved": bool(resolve),
             "internal": internal_hosts, "dynamic_dns": dyn_hosts, "suspect_tld": suspect_hosts}
    return block, findings


# --------------------------------------------------------------- #6 Firebase probe
def _firebase_urls(api, extra):
    urls = set()
    for e in (api or {}).get("endpoints", []) or []:
        v = e.get("value", "")
        if "firebaseio.com" in v or "firebasedatabase.app" in v:
            urls.add(v.split("?")[0].rstrip("/"))
    for f in extra or []:
        v = str(f.get("evidence", ""))
        for m in re.finditer(r"https?://[A-Za-z0-9.\-]+\.(?:firebaseio\.com|firebasedatabase\.app)", v):
            urls.add(m.group(0).rstrip("/"))
    return sorted(urls)


def probe_firebase(api, extra, enabled=None):
    """OPT-IN: GET <db>/.json for each Firebase URL; return a list of results.
    [] if disabled or none found. Read-only."""
    if enabled is None:
        enabled = os.environ.get("SHIELDSCOPE_PROBE_FIREBASE") == "1"
    if not enabled:
        return []
    import urllib.request, urllib.error
    out = []
    for base in _firebase_urls(api, extra)[:20]:
        url = base + "/.json"
        status, readable, sample = 0, False, ""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ShieldScope/1.0"})
            with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
                status = r.getcode()
                body = r.read(2048).decode("utf-8", "replace").strip()
                readable = status == 200 and body not in ("", "null")
                sample = body[:160]
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception:
            status = 0
        out.append({"url": base, "status": status, "readable": readable, "sample": sample})
    return out


def apply_firebase_probe(result):
    """Run the probe (if enabled) and upgrade the firebase finding when a DB is open."""
    probes = probe_firebase(result.get("api"), result.get("extra"))
    if not probes:
        return
    result["firebase_probe"] = probes
    open_dbs = [p for p in probes if p["readable"]]
    for f in result.get("extra", []):
        if f.get("id") == "firebase-misconfig":
            if open_dbs:
                f["severity"] = "high"
                f["title"] = "Firebase database is PUBLICLY READABLE"
                f["evidence"] = "OPEN: " + ", ".join(p["url"] for p in open_dbs[:4])
                f["description"] = ("Confirmed: %d Firebase Realtime Database(s) return data without "
                                    "authentication (GET /.json) — the database is world-readable."
                                    % len(open_dbs)) + " " + f.get("description", "")
            else:
                f["description"] = ("Probed /.json: not publicly readable in this test (auth required or "
                                    "empty). " + f.get("description", ""))
            break
