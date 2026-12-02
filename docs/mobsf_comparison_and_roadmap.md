# ShieldScope vs MobSF — comparison, gaps, and roadmap

Goal: make ShieldScope **do everything MobSF does, and more**. This document is in
three parts:

1. **Bugs found while comparing** (why outputs differ from MobSF right now) — fix these first.
2. **Feature-by-feature comparison** (MobSF feature → ShieldScope status → action).
3. **Prioritised roadmap** to parity-and-beyond.

---

## Part 1 — Bugs that make ShieldScope *look* weaker than it is

These are not design gaps; they are defects that silently drop or corrupt findings.
Fixing them closes a surprising amount of the gap with MobSF on their own.

### 1.1 Manifest config is broken on androguard 4.x  (**critical, systemic**)

`masvs.py` and `apk.py` read manifest attributes with **`a.get_element(tag, name)`**:

```python
# masvs.py:288
v = a.get_element(tag, name)          # androguard 3.x API
```

But `requirements.txt` pins **`androguard>=4.1`**, and **androguard 4.1.3 removed
`get_element`** — the object now exposes `get_attribute_value` / `get_all_attribute_value`.
Verified on this machine:

```
get_element(application, allowBackup)  -> AttributeError
hasattr(a, "get_element")              -> False
androguard __version__                 -> 4.1.3
tree allowBackup attr (real value)     -> 'false'
```

The `attr()` helper swallows the exception and returns `None`, and the code treats
`None` as "attribute unset." Consequences across the whole **config** category:

- **False positives** where "unset" is assumed insecure. mCan's manifest literally
  says `android:allowBackup="false"`, yet ShieldScope reports *"adb backup enabled
  (allowBackup unset, defaults true)."* Wrong.
- **False negatives** where a genuinely insecure value is set. An app with
  `android:debuggable="true"` reads `None` → `None != "true"` → **not flagged**. A
  real debuggable release build would be missed.

Every manifest attribute read through this path (allowBackup, debuggable,
networkSecurityConfig-referenced, …) is affected. MobSF reads the manifest
correctly, which is a big reason its config section looks fuller.

**Fix:** make the read version-agnostic (try the 3.x shim method, then the 4.x method):

```python
def _attr(a, tag, name):
    for meth in ("get_element", "get_attribute_value"):
        fn = getattr(a, meth, None)
        if fn is None:
            continue
        try:
            v = fn(tag, name)
        except Exception:
            continue
        if v is not None:
            return str(v).lower()
    return None
```

Apply at `masvs.py:288` and `apk.py:68-69`. Then re-test: allowBackup must *not*
fire on mCan, and a crafted `debuggable="true"` APK *must* fire. (The apktool
`ManifestShim` in `manifest_fallback.py` already exposes `get_element`, so the shim
path keeps working — only the real-androguard path was broken.)

### 1.2 Custom bundled-CA trust anchors are not detected  (the mCan cert gap)

`_nsc_trust_findings()` in `detect.py` only looks for two things in the network
security config: `<certificates src="user">` and `<debug-overrides>`. It **never
reports a custom bundled CA** — `<certificates src="@raw/…"/>`.

mCan ships exactly that:

```xml
<trust-anchors>
    <certificates src="@raw/mobily_otel_certificate" />   <!-- CN=Mobily Root CA -->
    <certificates src="system" />
</trust-anchors>
```

ShieldScope stays silent. A bundled private CA is worth reporting: it tells the
tester the app trusts a non-public issuer (often internal infra / a corporate
proxy), it's a de-facto trust-scoping decision, and MobSF surfaces the full NSC
including trust anchors.

**Fix:** in `_scan_nsc` / `_nsc_trust_findings`, also parse `<certificates src="...">`
where `src` is neither `system` nor `user` (i.e. a `@raw/…` resource), extract the
cert from `res/raw/`, read its subject/issuer/validity (the code already does this
with `X509Certificate2`/`cryptography`), and emit an **info/low** finding:
"App bundles and trusts a private CA (`CN=…`) for domains X, Y." Also list
per-domain `cleartextTrafficPermitted` and any pin expiry.

### 1.3 SSL pinning over-reporting — **fixed this session** (context)

Library classes (OkHttp `CertificatePinner`, OpenTelemetry TrustManagers) were
scored as app pinning, inflating mCan to "6 layers / 100 Very strong" on an app we
MITM'd with only a system cert. Fixed by: evidence-gating signals on an
**app-owned** pin literal/builder, library-namespace additions, and a scoring
discount for unverified mechanisms. See `_gate_ssl_evidence` / `_eff` in `detect.py`.

---

## Part 2 — Feature comparison

Legend: ✅ have · 🟡 partial · ❌ missing

### Where ShieldScope already BEATS MobSF
| Capability | ShieldScope | MobSF |
|---|---|---|
| Root/pinning **mechanism** detection + per-mechanism bypass guides | ✅ deep | 🟡 generic |
| **Trust-all vs real pinning** (reads `checkServerTrusted` body) | ✅ | ❌ |
| Auto-generated **Frida script hooking the app's own discovered classes** | ✅ | 🟡 generic scripts |
| Native `.so` **Ghidra/objdump** decompile + Flutter(blutter)/Hermes(hbctool) dives | ✅ | 🟡 shallow |
| Packer/RASP/**PairIP** breadth | ✅ | 🟡 |
| Per-finding **reproduce commands** + bypass playbooks | ✅ | 🟡 |
| Interactive **MASTG/MASVS checklist** auto-annotated from the scan | ✅ | ❌ |
| Secret **liveness validation** (probe vendor APIs) | ✅ | ❌ |
| **SARIF** + **Burp scope** exports | ✅ | 🟡 (JSON/PDF only) |
| Confidence model (verified / corroborated / unverified) | ✅ | ❌ |
| Bring-your-own-LLM attack planning | ✅ | ❌ |

### Where MobSF is AHEAD (the gaps to close)
| MobSF feature | ShieldScope | Action |
|---|---|---|
| **Manifest config correctness** | 🟡 (bug 1.1) | **P0** fix androguard API |
| **Full NSC parse** (trust anchors, bundled CAs, per-domain) | 🟡 (bug 1.2) | **P0** |
| **Trackers / privacy** (Exodus-style ad/analytics SDK detection) | ❌ | **P1** |
| **Permission abuse mapping** (per-permission risk label + description) | 🟡 | P1 |
| **Domain/URL intelligence**: malware blocklist, reputation, **geolocation map** | ❌ | P1 |
| **Firebase live check** (`/.json` open-DB probe) | 🟡 flags URL only | P1 (quick) |
| **VirusTotal / hash lookup / YARA** on the APK | ❌ | P2 |
| **Broad SAST ruleset** (hundreds of code rules; semgrep-mobile) | 🟡 narrow behavioural set | P1 |
| **Dynamic analysis (DAST)**: instrument device, capture TLS, auto-install CA, test exported activities, runtime pinning bypass, API monitor, logcat | ❌ | **P1 — our differentiator** |
| **Recon tab**: emails, URLs, strings, trackers, firebase in one view | 🟡 scattered | P2 |
| **PDF report** | 🟡 HTML only | P2 |
| **Diff / compare two scans** | ❌ | P2 |
| **CVSS / weighted security scorecard** aligned to MobSF's | 🟡 own score | P2 |
| **REST API** for CI | 🟡 Flask routes exist | P2 harden/doc |

---

## Part 3 — Roadmap (parity, then beyond)

### P0 — correctness (do first; makes current output trustworthy)
1. **Fix the androguard 4.x manifest read** (bug 1.1). Add a regression test with a
   known-good manifest (allowBackup=false must not fire; debuggable=true must fire).
2. **Full NSC parse** (bug 1.2): bundled CAs, per-domain cleartext, trust-anchor
   scoping, pin expiry. New findings: `nsc-custom-ca`, `nsc-cleartext-domain`.
3. Audit the rest of the `config` category for other androguard-3→4 API drift
   (`get_permissions`, `get_providers`, exported-component reads).

### P1 — close the biggest MobSF gaps
4. **Trackers & privacy**: ship an Exodus-style signature set (ad/analytics/crash
   SDK package prefixes → tracker name + category) and a permissions→data-type map.
   New tab "Privacy": trackers, data collected, third-party SDKs.
5. **Domain intelligence**: resolve + geolocate hosts (offline GeoIP), flag against a
   malware/blocklist feed, show a server-location list/map. Feed it from the API
   endpoints you already harvest.
6. **Firebase open-DB probe** (opt-in, like `--validate-secrets`): for each
   `*.firebaseio.com`, GET `/.json` and report readable DBs.
7. **SAST ruleset expansion**: either grow the behavioural rules or wrap
   **semgrep** with a mobile ruleset over the decompiled Java; map rules → CWE/MASVS.
8. **Dynamic analysis module (our edge over MobSF too):** fold in the work already
   built this session —
   - the **ADB Logcat Reader** (runtime leak/pinning/root observation), and
   - the **Burp CA system-cert install + proxy automation** —
   into a ShieldScope "Dynamic" tab. Because the static engine already knows the
   app's **decompiled class names**, correlate runtime logcat hits to static
   findings ("the `CertificatePinner` the static scan flagged just fired at
   runtime"). Add exported-activity launching (`adb am start` from the IPC PoCs you
   already generate), runtime pinning bypass (reuse the generated Frida script), and
   traffic capture. This is the single highest-value addition and plays to
   ShieldScope's existing strengths.

### P2 — polish & reach parity on the rest
9. VirusTotal hash lookup + YARA scan of the APK (opt-in/network-gated, like secret
   validation).
10. Recon tab (emails/URLs/strings/trackers/firebase consolidated).
11. PDF export of the HTML report.
12. Scan **diff** (compare two JSON results; regression/CI gate on new findings).
13. Permission abuse mapping with per-permission risk descriptions.
14. Document and harden the REST API for CI use.

### What keeps ShieldScope *ahead* while catching up
Keep leaning on the things MobSF does poorly: mechanism-level pinning/root analysis,
the trust-all distinction, app-specific Frida generation, native/framework deep
dives, the interactive checklist, secret liveness, and the confidence model. With
P0+P1 done, ShieldScope matches MobSF's breadth **and** keeps a depth advantage —
plus a static↔dynamic correlation MobSF doesn't have.

---

*Prepared from a code read of ShieldScope + a comparison scan of mCan (com.mobily.mCan).
The bundled-CA gap and the androguard-4.x manifest bug were reproduced directly.*
