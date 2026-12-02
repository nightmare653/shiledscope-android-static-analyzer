"""
Privacy analysis: third-party trackers (Exodus-style) + a permissions->data map.

Trackers are identified by the package namespace they ship under (slash-form smali
path prefix). This survives string obfuscation (class *bodies* may be renamed, but
SDK package paths usually are not) and is exactly how Exodus Privacy classifies
them. The permission->data map turns the declared dangerous permissions into the
categories of personal data the app can collect.

Pure-static, offline. Produces a `privacy` result block and a findings list.
"""
import os

from . import deepscan


# --- tracker signatures: (package-path prefix, display name, category) ---------
# Categories: Advertisement, Analytics, Crash reporting, Identification, Location.
# Keep prefixes specific enough to avoid flagging unrelated code.
TRACKER_SIGS = [
    ("com/google/firebase/analytics", "Firebase Analytics", "Analytics"),
    ("com/google/android/gms/analytics", "Google Analytics", "Analytics"),
    ("com/google/android/gms/measurement", "Google Analytics (measurement)", "Analytics"),
    ("com/google/android/gms/ads", "Google AdMob", "Advertisement"),
    ("com/google/firebase/crashlytics", "Firebase Crashlytics", "Crash reporting"),
    ("com/crashlytics", "Crashlytics", "Crash reporting"),
    ("com/google/firebase/messaging", "Firebase Cloud Messaging", "Analytics"),
    ("com/appsflyer", "AppsFlyer", "Analytics"),
    ("com/facebook/ads", "Facebook Ads", "Advertisement"),
    ("com/facebook/appevents", "Facebook Analytics", "Analytics"),
    ("com/facebook/login", "Facebook Login", "Identification"),
    ("com/flurry", "Flurry", "Analytics"),
    ("com/mixpanel", "Mixpanel", "Analytics"),
    ("com/amplitude", "Amplitude", "Analytics"),
    ("com/segment/analytics", "Segment", "Analytics"),
    ("io/branch", "Branch", "Analytics"),
    ("com/adjust/sdk", "Adjust", "Analytics"),
    ("com/onesignal", "OneSignal", "Advertisement"),
    ("com/clevertap", "CleverTap", "Analytics"),
    ("com/moengage", "MoEngage", "Analytics"),
    ("com/moe/pushlibrary", "MoEngage", "Analytics"),
    ("com/webengage", "WebEngage", "Analytics"),
    ("io/sentry", "Sentry", "Crash reporting"),
    ("com/bugsnag", "Bugsnag", "Crash reporting"),
    ("com/newrelic", "New Relic", "Analytics"),
    ("com/datadog", "Datadog", "Analytics"),
    ("com/datadoghq", "Datadog", "Analytics"),
    ("io/opentelemetry", "OpenTelemetry", "Analytics"),
    ("com/microsoft/appcenter", "Microsoft App Center", "Crash reporting"),
    ("com/yandex/metrica", "Yandex AppMetrica", "Analytics"),
    ("com/umeng", "Umeng", "Analytics"),
    ("com/tencent/mta", "Tencent MTA", "Analytics"),
    ("com/tencent/stat", "Tencent Stat", "Analytics"),
    ("com/kochava", "Kochava", "Analytics"),
    ("com/singular/sdk", "Singular", "Analytics"),
    ("com/leanplum", "Leanplum", "Analytics"),
    ("com/urbanairship", "Airship", "Advertisement"),
    ("com/braze", "Braze", "Advertisement"),
    ("com/appboy", "Braze (Appboy)", "Advertisement"),
    ("com/pushwoosh", "Pushwoosh", "Advertisement"),
    ("com/applovin", "AppLovin", "Advertisement"),
    ("com/unity3d/ads", "Unity Ads", "Advertisement"),
    ("com/unity3d/services", "Unity Ads", "Advertisement"),
    ("com/ironsource", "ironSource", "Advertisement"),
    ("com/mopub", "MoPub", "Advertisement"),
    ("com/chartboost", "Chartboost", "Advertisement"),
    ("com/vungle", "Vungle", "Advertisement"),
    ("com/inmobi", "InMobi", "Advertisement"),
    ("com/smartadserver", "Smart AdServer", "Advertisement"),
    ("com/criteo", "Criteo", "Advertisement"),
    ("com/taboola", "Taboola", "Advertisement"),
    ("com/comscore", "Comscore", "Analytics"),
    ("com/localytics", "Localytics", "Analytics"),
    ("com/optimizely", "Optimizely", "Analytics"),
    ("com/dynatrace", "Dynatrace", "Analytics"),
    ("com/instabug", "Instabug", "Crash reporting"),
    ("com/pinterest/sdk", "Pinterest SDK", "Advertisement"),
    ("com/snap/adkit", "Snap Ad Kit", "Advertisement"),
    ("com/bytedance/applog", "ByteDance AppLog", "Analytics"),
]


# --- permission -> (data type, sensitivity) ------------------------------------
PERMISSION_DATA = {
    "ACCESS_FINE_LOCATION": ("Precise location", "high"),
    "ACCESS_COARSE_LOCATION": ("Approximate location", "medium"),
    "ACCESS_BACKGROUND_LOCATION": ("Background location", "high"),
    "READ_CONTACTS": ("Contacts", "high"),
    "WRITE_CONTACTS": ("Contacts", "high"),
    "GET_ACCOUNTS": ("Accounts", "medium"),
    "READ_SMS": ("SMS messages", "high"),
    "SEND_SMS": ("SMS (send)", "high"),
    "RECEIVE_SMS": ("SMS (receive)", "high"),
    "READ_CALL_LOG": ("Call log", "high"),
    "WRITE_CALL_LOG": ("Call log", "high"),
    "READ_PHONE_STATE": ("Phone identifiers / state", "medium"),
    "READ_PHONE_NUMBERS": ("Phone number", "medium"),
    "CAMERA": ("Camera", "high"),
    "RECORD_AUDIO": ("Microphone", "high"),
    "READ_CALENDAR": ("Calendar", "medium"),
    "WRITE_CALENDAR": ("Calendar", "medium"),
    "BODY_SENSORS": ("Body sensors / health", "high"),
    "ACTIVITY_RECOGNITION": ("Physical activity", "medium"),
    "READ_EXTERNAL_STORAGE": ("Files & media", "medium"),
    "WRITE_EXTERNAL_STORAGE": ("Files & media", "medium"),
    "MANAGE_EXTERNAL_STORAGE": ("All files", "high"),
    "READ_MEDIA_IMAGES": ("Photos", "medium"),
    "READ_MEDIA_VIDEO": ("Videos", "medium"),
    "READ_MEDIA_AUDIO": ("Audio files", "medium"),
    "BLUETOOTH_CONNECT": ("Nearby Bluetooth devices", "medium"),
    "NEARBY_WIFI_DEVICES": ("Nearby Wi-Fi devices", "medium"),
}


def _package_dirs(unpacked):
    """Unique slash-form package paths present in the decompiled smali trees."""
    seen = set()
    for sd in getattr(unpacked, "smali_dirs", []) or []:
        base = deepscan._op(sd)
        for dp, _dn, fs in os.walk(base):
            if not any(f.endswith(".smali") for f in fs):
                continue
            rel = os.path.relpath(dp, base).replace("\\", "/")
            if rel and rel != ".":
                seen.add(rel)
    return seen


def detect_trackers(unpacked):
    """Return a list of trackers whose package namespace is present in the app."""
    dirs = _package_dirs(unpacked)
    found = {}
    for prefix, name, cat in TRACKER_SIGS:
        if name in found:
            continue
        if any(d == prefix or d.startswith(prefix + "/") for d in dirs):
            found[name] = {"name": name, "category": cat, "package": prefix.replace("/", ".")}
    return sorted(found.values(), key=lambda t: (t["category"], t["name"]))


def _data_from_perms(perms):
    out, seen = [], set()
    for p in perms or []:
        short = str(p).rsplit(".", 1)[-1]
        if short in PERMISSION_DATA and short not in seen:
            seen.add(short)
            data, sev = PERMISSION_DATA[short]
            out.append({"permission": short, "data": data, "sensitivity": sev})
    return sorted(out, key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x["sensitivity"]], x["data"]))


def analyze(unpacked, perms):
    """Return (privacy_block, findings)."""
    trackers = detect_trackers(unpacked)
    data = _data_from_perms(perms)

    categories = {}
    for t in trackers:
        categories[t["category"]] = categories.get(t["category"], 0) + 1

    block = {
        "trackers": trackers,
        "tracker_count": len(trackers),
        "categories": categories,
        "data_collected": sorted({d["data"] for d in data}),
        "permissions": data,
    }

    findings = []
    if trackers:
        ad_or_id = any(t["category"] in ("Advertisement", "Identification") for t in trackers)
        names = ", ".join(t["name"] for t in trackers[:12]) + ("…" if len(trackers) > 12 else "")
        cat_txt = ", ".join("%s: %d" % (c, n) for c, n in sorted(categories.items()))
        findings.append({
            "id": "third-party-trackers",
            "title": "Third-party trackers bundled (%d)" % len(trackers),
            "severity": "low" if ad_or_id else "info",
            "category": "pii",
            "location": "bundled SDK packages",
            "evidence": "%s  [%s]" % (names, cat_txt),
            "description": "The app bundles third-party tracking / analytics / advertising SDKs: "
                           + names + ". These can collect device identifiers, usage and (with the "
                           "relevant permissions) location or contacts, and share them with the SDK vendor.",
            "risk": "User data is exposed to third parties, often without a clear in-app disclosure. "
                    "Advertising and identification SDKs correlate users across apps; this is a privacy "
                    "and (GDPR / Play Data-safety) compliance concern.",
            "reproduce": [
                "Confirm at runtime: proxy the app and watch for calls to the SDK vendors' endpoints.",
                "Cross-check the app's Play 'Data safety' / privacy policy against the SDKs found here.",
            ],
            "mitigation": "Remove unused tracking SDKs; gate the rest behind explicit user consent; "
                          "disclose all data collection. Prefer privacy-preserving / on-device analytics.",
            "masvs": "MASVS-PRIVACY-1",
        })
    return block, findings
