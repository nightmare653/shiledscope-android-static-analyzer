"""
Permission abuse mapping (#13): for each permission the app declares, what it can
do and how it is abused. Produces a `permissions` block (full breakdown) and a
single high-risk-permissions finding. Offline.
"""
# short permission name -> (severity, capability, how it's abused)
PERM_RISK = {
    # location / sensors
    "ACCESS_FINE_LOCATION": ("high", "Precise GPS location",
                             "Track the user's exact movements; sold/leaked by ad SDKs."),
    "ACCESS_COARSE_LOCATION": ("medium", "Approximate location", "Coarse user tracking / profiling."),
    "ACCESS_BACKGROUND_LOCATION": ("high", "Location while backgrounded",
                                   "Continuous tracking even when the app isn't open."),
    "BODY_SENSORS": ("high", "Body/health sensors", "Access heart-rate and health data."),
    "ACTIVITY_RECOGNITION": ("medium", "Physical activity", "Infer activity/habits."),
    # messaging / telephony
    "READ_SMS": ("high", "Read SMS", "Steal OTPs / 2FA codes and private messages."),
    "RECEIVE_SMS": ("high", "Receive SMS", "Intercept incoming OTPs / 2FA."),
    "SEND_SMS": ("high", "Send SMS", "Premium-SMS toll fraud; send on the user's behalf."),
    "READ_CALL_LOG": ("high", "Read call log", "Harvest who the user calls — sensitive PII."),
    "WRITE_CALL_LOG": ("high", "Modify call log", "Tamper with call history."),
    "CALL_PHONE": ("medium", "Place calls", "Dial premium numbers without confirmation."),
    "ANSWER_PHONE_CALLS": ("medium", "Answer calls", "Programmatically answer calls."),
    "PROCESS_OUTGOING_CALLS": ("medium", "Intercept outgoing calls", "Reroute/record outgoing calls."),
    "READ_PHONE_STATE": ("medium", "Phone state / identifiers", "Read IMEI/IMSI, call state for tracking."),
    "READ_PHONE_NUMBERS": ("medium", "Phone number", "Harvest the device phone number."),
    # personal data
    "READ_CONTACTS": ("high", "Read contacts", "Exfiltrate the user's entire address book."),
    "WRITE_CONTACTS": ("high", "Modify contacts", "Alter/inject contacts."),
    "GET_ACCOUNTS": ("medium", "List device accounts", "Enumerate the user's accounts/emails."),
    "READ_CALENDAR": ("medium", "Read calendar", "Harvest schedule / private events."),
    "WRITE_CALENDAR": ("medium", "Modify calendar", "Inject events / spam."),
    # a/v capture
    "CAMERA": ("high", "Camera", "Covert photo/video capture — surveillance."),
    "RECORD_AUDIO": ("high", "Microphone", "Covert audio recording — eavesdropping."),
    # storage
    "WRITE_EXTERNAL_STORAGE": ("medium", "Write shared storage", "Drop files readable by other apps."),
    "READ_EXTERNAL_STORAGE": ("medium", "Read shared storage", "Read other apps' shared files/media."),
    "MANAGE_EXTERNAL_STORAGE": ("high", "All-files access", "Read/modify virtually all user files."),
    "READ_MEDIA_IMAGES": ("medium", "Photos", "Access the photo library."),
    "READ_MEDIA_VIDEO": ("medium", "Videos", "Access the video library."),
    "READ_MEDIA_AUDIO": ("medium", "Audio", "Access audio files."),
    # powerful / abuse-prone
    "SYSTEM_ALERT_WINDOW": ("high", "Draw over other apps",
                            "Overlay/tapjacking & clickjacking; fake login screens."),
    "BIND_ACCESSIBILITY_SERVICE": ("high", "Accessibility service",
                                   "Read all on-screen content and inject input — the top Android-malware abuse."),
    "REQUEST_INSTALL_PACKAGES": ("high", "Install APKs", "Side-load/drop additional APKs (malware delivery)."),
    "QUERY_ALL_PACKAGES": ("medium", "List all installed apps", "Fingerprint/profile the user."),
    "PACKAGE_USAGE_STATS": ("medium", "App usage stats", "See which apps the user runs and when."),
    "WRITE_SETTINGS": ("medium", "Change system settings", "Alter device configuration."),
    "RECEIVE_BOOT_COMPLETED": ("low", "Auto-start on boot", "Background persistence without user action."),
    "FOREGROUND_SERVICE": ("low", "Foreground service", "Long-running background execution."),
    "DISABLE_KEYGUARD": ("medium", "Disable lock screen", "Bypass the keyguard."),
    "BLUETOOTH_CONNECT": ("medium", "Bluetooth devices", "Connect to / enumerate nearby devices."),
    "NEARBY_WIFI_DEVICES": ("medium", "Nearby Wi-Fi", "Infer location from nearby networks."),
    "GET_TASKS": ("medium", "Running tasks", "Infer foreground app (legacy spyware signal)."),
}
_RANK = {"high": 0, "medium": 1, "low": 2}


def analyze(perms):
    rows, seen = [], set()
    for p in perms or []:
        short = str(p).rsplit(".", 1)[-1]
        if short in PERM_RISK and short not in seen:
            seen.add(short)
            sev, cap, abuse = PERM_RISK[short]
            rows.append({"permission": short, "severity": sev, "capability": cap, "abuse": abuse})
    rows.sort(key=lambda r: (_RANK[r["severity"]], r["permission"]))

    findings = []
    high = [r for r in rows if r["severity"] == "high"]
    if high:
        names = ", ".join(r["permission"] for r in high[:10])
        findings.append({
            "id": "high-risk-permissions",
            "title": "High-risk permissions declared (%d)" % len(high),
            "severity": "low", "category": "permission",
            "location": "AndroidManifest.xml <uses-permission>",
            "evidence": names + ("…" if len(high) > 10 else ""),
            "description": "The app declares permissions with high abuse potential: "
                           + "; ".join("%s (%s)" % (r["permission"], r["capability"]) for r in high[:10]) + ".",
            "risk": "Each high-risk permission widens what a compromise — or an over-reaching SDK — can do: "
                    + "; ".join("%s → %s" % (r["permission"], r["abuse"]) for r in high[:6]) + ".",
            "reproduce": ["Confirm each permission is actually used; check which component/SDK requests it.",
                          "`adb shell dumpsys package <pkg> | grep permission`."],
            "mitigation": "Request only the permissions the core feature needs; drop SDK-driven ones; "
                          "use scoped/one-time alternatives (photo picker, approximate location) where possible.",
            "masvs": "MASVS-PRIVACY-2",
        })

    counts = {"high": len(high),
              "medium": len([r for r in rows if r["severity"] == "medium"]),
              "low": len([r for r in rows if r["severity"] == "low"])}
    return {"permissions": rows, "count": len(rows), "by_severity": counts}, findings
