#!/usr/bin/env python3
"""
ShieldScope CLI — headless deep analysis of an APK / IPA / extracted data dir.

Examples:
  python cli.py app.apk                      # readable summary to the terminal
  python cli.py app.apk --json out.json      # full result as JSON
  python cli.py app.apk --keep-decompiled    # keep + print the decompiled tree path
  python cli.py app.apk -q --json out.json    # quiet, machine-readable only

The GUI is the web app (`python app.py`); this is the same engine without it.
"""

import argparse
import json
import os
import sys

# findings contain Unicode (→, em-dashes); the Windows console is cp1252 by
# default and would raise UnicodeEncodeError — force UTF-8 with safe fallback.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyzer import analyze_file  # noqa: E402

# ---- tiny ANSI helpers (auto-disabled when not a TTY / on Windows w/o support) ----
_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
def _c(code, s):
    return ("\033[%sm%s\033[0m" % (code, s)) if _USE_COLOR else s
def bold(s): return _c("1", s)
def red(s): return _c("31", s)
def yellow(s): return _c("33", s)
def green(s): return _c("32", s)
def cyan(s): return _c("36", s)
def dim(s): return _c("2", s)

_SEV_COLOR = {"high": red, "medium": yellow, "low": cyan, "info": dim}


def _print_summary(r):
    f = r.get("file", {})
    plat = r.get("platform", "?")
    print(bold("\nShieldScope — %s  (%s, %s)" % (f.get("name", "?"), plat, _fmt_size(f.get("size", 0)))))
    if f.get("sha256"):
        print(dim("sha256 " + f["sha256"]))

    if r.get("score") is not None:
        print("\n" + bold("Protection: ") + "%s / 100  — %s" % (r["score"], r.get("rating", "")))
    obf = r.get("obfuscation")
    if obf:
        print("Obfuscation: %s (%s)" % (obf.get("level"), obf.get("ratio")))
    fw = [x.get("name") for x in r.get("frameworks", [])]
    if fw:
        print("Frameworks: " + ", ".join(fw))

    # which decompile/scan engines actually ran (coverage transparency)
    up = r.get("unpack", {})
    if up.get("stages"):
        print()
        print(bold("Engines / coverage:"))
        for stage in up["stages"]:
            print(dim("  - " + stage))

    for bucket, label in (("root", "Root / integrity / anti-tamper"), ("ssl", "SSL / pinning")):
        b = r.get(bucket, {})
        mechs = b.get("mechanisms", [])
        head = "%s: %d layer(s)" % (label, b.get("layers", 0)) if b.get("implemented") else "%s: none" % label
        print("\n" + bold(head))
        for m in mechs:
            tag = green("PAIRIP") if m.get("id") == "pairip" else m.get("confidence", "")
            print("  - %s  [%s %s]" % (m.get("name"), m.get("layer", ""), tag))

    extra = r.get("extra", []) or []
    if extra:
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        extra = sorted(extra, key=lambda x: order.get(x.get("severity"), 9))
        counts = {}
        for x in extra:
            counts[x["severity"]] = counts.get(x["severity"], 0) + 1
        print("\n" + bold("Findings (%d): " % len(extra))
              + "  ".join(_SEV_COLOR.get(s, str)(("%s %d" % (s, counts[s])))
                          for s in ("high", "medium", "low", "info") if s in counts))
        for x in extra[:25]:
            col = _SEV_COLOR.get(x.get("severity"), str)
            print("  " + col("[%s]" % x.get("severity")) + " %s" % x.get("title")
                  + dim("  (%s)" % x.get("location", ""))[:120])
        if len(extra) > 25:
            print(dim("  … %d more (use --json for the full list)" % (len(extra) - 25)))

    sv = r.get("secret_validation")
    if sv and sv.get("ran"):
        print()
        print(bold("Secret validation: ")
              + green("%d live" % sv.get("live", 0)) + "  "
              + "%d invalid  %d unknown  (%d probed)"
              % (sv.get("invalid", 0), sv.get("unknown", 0), sv.get("probes", 0)))

    api = r.get("api", {})
    if api.get("counts", {}).get("total"):
        c = api["counts"]
        print("\n" + bold("API surface: ") + "%d endpoints, %d sensitive" % (c.get("total"), c.get("sensitive", 0)))
        for e in [e for e in api.get("endpoints", [])
                  if e.get("severity") in ("high", "medium") and e.get("category") != "third-party"][:12]:
            print("  " + _SEV_COLOR.get(e["severity"], str)("[%s]" % e["category_name"]) + " " + e["value"][:90])

    dom = r.get("domains") or {}
    if dom.get("count"):
        extras = []
        if dom.get("internal"):
            extras.append(yellow("%d internal" % len(dom["internal"])))
        if dom.get("dynamic_dns"):
            extras.append(red("%d dynamic-DNS" % len(dom["dynamic_dns"])))
        if dom.get("suspect_tld"):
            extras.append("%d suspect-TLD" % len(dom["suspect_tld"]))
        line = "%d host(s)" % dom["count"] + (("  (" + ", ".join(extras) + ")") if extras else "")
        print("\n" + bold("Domain intel: ") + line)
        for h in dom.get("hosts", [])[:10]:
            prov = (dim(" · " + h["provider"])) if h.get("provider") else ""
            fl = (dim("  [" + ",".join(h["flags"]) + "]")) if h.get("flags") else ""
            geo = (dim("  " + ",".join(h.get("geo", [])))) if h.get("geo") else ""
            print("  " + h["host"] + prov + fl + geo)
    fb = r.get("firebase_probe")
    if fb:
        openn = [p for p in fb if p["readable"]]
        print("\n" + bold("Firebase probe: ")
              + (red("%d OPEN database(s)!" % len(openn)) if openn else "none publicly readable"))
        for p in openn[:5]:
            print("  " + red("OPEN ") + p["url"])

    ti = r.get("threat_intel") or {}
    if ti:
        vt = ti.get("virustotal") or {}
        if vt.get("found"):
            flagged = (vt.get("malicious", 0) + vt.get("suspicious", 0))
            print("\n" + bold("VirusTotal: ") + (red("%d malicious / %d suspicious" %
                  (vt.get("malicious", 0), vt.get("suspicious", 0))) if flagged else green("clean")))
        elif vt.get("error"):
            print("\n" + bold("VirusTotal: ") + dim(vt["error"]))
        yr = ti.get("yara") or {}
        if yr.get("matches"):
            print(bold("YARA: ") + red("%d match(es): " % len(yr["matches"]))
                  + ", ".join(m["rule"] for m in yr["matches"][:6]))
        elif yr.get("error"):
            print(bold("YARA: ") + dim(yr["error"]))

    priv = r.get("privacy") or {}
    if priv.get("tracker_count") or priv.get("data_collected"):
        cats = ", ".join("%s: %d" % (c, n) for c, n in sorted((priv.get("categories") or {}).items()))
        print("\n" + bold("Privacy: ") + "%d tracker(s)%s" % (
            priv.get("tracker_count", 0), ("  [%s]" % cats) if cats else ""))
        for t in priv.get("trackers", [])[:12]:
            print(dim("  - ") + "%s %s" % (t["name"], dim("(%s)" % t["category"])))
        if priv.get("data_collected"):
            print(dim("  data (via permissions): ") + ", ".join(priv["data_collected"]))

    fr = r.get("frida", {})
    if fr and fr.get("command"):
        print("\n" + bold("Frida bypass: ") + fr["command"])
    if r.get("decompiled_dir"):
        print("\n" + bold("Decompiled tree kept at: ") + r["decompiled_dir"])
        print(dim("  apktool/ (smali + res + manifest), jadx/sources/ (java, when run), raw/ (unzipped)"))


def _fmt_size(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%.1f %s" % (n, u)
        n /= 1024.0


def _print_tool_status(rs, to=sys.stdout):
    """Render the tool-readiness report (present/missing + accuracy + install steps)."""
    col = {"ready": green, "partial": yellow, "insufficient": red}.get(rs["level"], str)
    print(bold("\nShieldScope — tool readiness"), file=to)
    print(col("  %s" % rs["headline"]), file=to)
    print(dim("  " + rs["detail"]), file=to)
    print("", file=to)
    tier_order = {"required": 0, "recommended": 1, "optional": 2}
    for r in sorted(rs["tools"], key=lambda x: (tier_order.get(x["tier"], 9), x["label"])):
        mark = green("present") if r["present"] else (red("MISSING") if r["tier"] == "required"
                                                       else yellow("missing"))
        print("  [%s] %-20s %s" % (mark, r["label"], dim("(%s · %s)" % (r["tier"], r["purpose"]))),
              file=to)
    missing = [r for r in rs["tools"] if not r["present"]]
    if missing:
        print(bold("\n  Install steps (for this OS):"), file=to)
        for r in sorted(missing, key=lambda x: tier_order.get(x["tier"], 9)):
            steps = r.get("steps") or ([r["install"]] if r.get("install") else [])
            if not steps:
                continue
            tier = red("REQUIRED") if r["tier"] == "required" else (
                yellow("recommended") if r["tier"] == "recommended" else dim("optional"))
            print("\n    %s [%s]:" % (bold(r["label"]), tier), file=to)
            for i, s in enumerate(steps, 1):
                is_cmd = s.strip().split(" ", 1)[0] in ("setx", "winget", "export", "pip",
                                                        "brew", "sudo", "apt", "choco", "scoop")
                if is_cmd:
                    print("        $ " + cyan(s), file=to)
                else:
                    print("      %2d. %s" % (i, s.replace("`", "")), file=to)
    else:
        print(green("\n  All tools present — nothing to install."), file=to)


def _print_diff(d):
    sd = d.get("score_delta", 0)
    arrow = green("▲%d" % sd) if sd > 0 else red("▼%d" % abs(sd)) if sd < 0 else "0"
    print(bold("\nShieldScope diff  %s → %s" % (d.get("file_old") or "old", d.get("file_new") or "new")))
    print("score: %s → %s  (%s)" % (d.get("score_old"), d.get("score_new"), arrow))
    print("\n" + bold("NEW findings (%d): " % d["added_count"])
          + ", ".join("%s %s" % (v, k) for k, v in sorted(d["added_by_severity"].items())))
    for f in d["added"][:30]:
        print("  " + _SEV_COLOR.get(f.get("severity"), str)("[+%s]" % f.get("severity")) + " " + f.get("title", "?"))
    print("\n" + bold("RESOLVED findings (%d): " % d["removed_count"])
          + ", ".join("%s %s" % (v, k) for k, v in sorted(d["removed_by_severity"].items())))
    for f in d["removed"][:20]:
        print("  " + dim("[-%s] %s" % (f.get("severity"), f.get("title", "?"))))
    for bucket in ("root", "ssl"):
        ch = d["mechanisms"][bucket]
        if ch["added"] or ch["removed"]:
            print("\n" + bold("%s mechanisms: " % bucket.upper())
                  + (green("+" + ", ".join(ch["added"])) if ch["added"] else "")
                  + ("  " + red("-" + ", ".join(ch["removed"])) if ch["removed"] else ""))


def _print_dynamic(r):
    print(bold("\nShieldScope — dynamic capture  (%s)" % (r.get("package") or "")))
    st = r.get("stats", {})
    print(dim("lines: %d  pids: %s" % (st.get("lines", 0), ", ".join(r.get("pids", [])) or "-")))
    finds = r.get("findings", [])
    print("\n" + bold("Runtime findings (%d):" % len(finds)))
    if not finds:
        print(dim("  (nothing flagged in this capture)"))
    for f in finds:
        col = _SEV_COLOR.get(f["severity"], str)
        print("  " + col("[%s]" % f["severity"]) + " %s  x%d" % (f["title"], f["count"]))
        if f.get("values"):
            print(dim("      " + " | ".join(f["values"][:4])))
    cors = r.get("correlations", [])
    if cors:
        print("\n" + bold("Static ↔ dynamic correlation:"))
        mark = {"confirm": green("✓"), "contradict": red("✗"),
                "leak-source": yellow("!"), "note": dim("·")}
        for c in cors:
            print("  " + mark.get(c["kind"], "·") + " " + c["text"])
    doms = r.get("domains", {})
    if doms:
        print("\n" + bold("Domains seen:"))
        for d, n in list(doms.items())[:12]:
            print("  %5d  %s" % (n, d))


def _print_data(r):
    print(bold("\nShieldScope — data-at-rest  (%s)" % (r.get("package") or "")))
    print(dim("access: %s" % r.get("access", "?")))
    st = r.get("stats", {})
    print(dim("listed %d entries · read %d files · %d dirs"
              % (st.get("listed", 0), st.get("read", 0), st.get("dirs", 0))))
    finds = r.get("findings", [])
    print("\n" + bold("Data-at-rest findings (%d):" % len(finds)))
    if not finds:
        print(dim("  (nothing sensitive found in the files read)"))
    for f in finds:
        col = _SEV_COLOR.get(f["severity"], str)
        print("  " + col("[%s]" % f["severity"]) + " %s  x%d" % (f["title"], f["count"]))
        print(dim("      " + f["why"]))
        for ex in f.get("examples", [])[:4]:
            loc = ex.get("path", "")
            det = ("  —  " + ex["detail"]) if ex.get("detail") else ""
            print(dim("        %s%s" % (loc, det)))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="shieldscope", description="Deep static analyzer for APK/IPA.")
    ap.add_argument("target", nargs="?", help="path to an .apk / .ipa / .ab / .tar / .zip")
    ap.add_argument("--check-tools", action="store_true",
                    help="check which analysis tools are installed, whether output will be "
                         "accurate, and print install steps for anything missing — then exit")
    ap.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    ap.add_argument("--keep-decompiled", action="store_true",
                    help="keep the decompiled tree (smali/java/res) and print its path")
    ap.add_argument("-q", "--quiet", action="store_true", help="suppress the readable summary")
    ap.add_argument("--fail-on", choices=["high", "medium", "low"],
                    help="exit non-zero if any finding at/above this severity exists (CI gate)")
    ap.add_argument("--validate-secrets", action="store_true",
                    help="OPT-IN: probe discovered vendor keys with a read-only API call to "
                         "confirm which are LIVE (network; authorized testing only)")
    ap.add_argument("--probe-firebase", action="store_true",
                    help="OPT-IN: GET <db>/.json on discovered Firebase URLs to confirm public "
                         "read access (network; authorized testing only)")
    ap.add_argument("--resolve-hosts", action="store_true",
                    help="OPT-IN: DNS-resolve harvested hosts (+ GeoIP if SHIELDSCOPE_GEOIP_DB is set)")
    ap.add_argument("--threat-intel", action="store_true",
                    help="OPT-IN: VirusTotal hash lookup (SHIELDSCOPE_VT_APIKEY) + YARA scan "
                         "(SHIELDSCOPE_YARA_RULES); network / optional yara-python")
    ap.add_argument("--diff", nargs=2, metavar=("OLD_JSON", "NEW_JSON"),
                    help="compare two prior --json results (added/removed findings, score delta) and exit")
    ap.add_argument("--fail-on-new", choices=["high", "medium", "low"],
                    help="with --diff: exit non-zero if any NEW finding at/above this severity appeared (CI gate)")
    # --- dynamic analysis (runtime, via adb) ---
    ap.add_argument("--dynamic", action="store_true",
                    help="DYNAMIC: capture runtime behaviour from a connected device via adb "
                         "(use with -p/--package)")
    ap.add_argument("--list-devices", action="store_true",
                    help="list connected adb devices and exit")
    ap.add_argument("-p", "--package", help="dynamic: app package to watch (e.g. com.example.app)")
    ap.add_argument("-s", "--serial", help="dynamic: adb device serial (when several are connected)")
    ap.add_argument("--duration", type=int, default=30, help="dynamic: capture seconds (default 30)")
    ap.add_argument("--correlate", metavar="STATIC_JSON",
                    help="dynamic: a prior static --json result to correlate runtime hits against")
    ap.add_argument("--no-clear", action="store_true", help="dynamic: don't clear the logcat buffer first")
    ap.add_argument("--relaunch", action="store_true", help="dynamic: relaunch the app before capture")
    ap.add_argument("--inspect-data", action="store_true",
                    help="DYNAMIC: read the app's private data dir (/data/data/<pkg>) via "
                         "adb and flag secrets at rest, world-readable files and unencrypted "
                         "DBs (needs run-as on a debuggable app, or a rooted device). Use with -p")
    ap.add_argument("--pull-data", metavar="DIR",
                    help="DYNAMIC: download the whole /data/data/<pkg> sandbox to DIR as a "
                         ".tar (via adb run-as/root). Use with -p; add --extract to unpack it")
    ap.add_argument("--extract", action="store_true",
                    help="with --pull-data: also unpack the .tar into DIR/<pkg>_data/")
    args = ap.parse_args(argv)

    if args.check_tools:
        from analyzer import tool_readiness
        _print_tool_status(tool_readiness())
        return 0

    if args.diff:
        from analyzer import diff as diffmod
        try:
            with open(args.diff[0], encoding="utf-8") as fh:
                old = json.load(fh)
            with open(args.diff[1], encoding="utf-8") as fh:
                new = json.load(fh)
        except (OSError, ValueError) as e:
            print(red("diff error: %s" % e), file=sys.stderr)
            return 2
        d = diffmod.diff(old, new)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(d, fh, indent=2)
        if not args.quiet:
            _print_diff(d)
        if args.fail_on_new and diffmod.exceeds(d, args.fail_on_new):
            return 3
        return 0

    if args.pull_data:
        from analyzer import dynamic
        if not args.package:
            ap.error("--pull-data requires -p/--package")
        if not args.quiet:
            print(dim("Pulling /data/data/%s → %s …" % (args.package, args.pull_data)),
                  file=sys.stderr, flush=True)
        r = dynamic.pull_data(args.serial, args.package, args.pull_data, extract=args.extract)
        if not r.get("ok"):
            print(red("pull error: " + r.get("error", "?")), file=sys.stderr)
            return 1
        mb = r["bytes"] / 1048576.0
        print(green("✓ saved ") + "%s  (%.1f MB, %s)" % (r["tar"], mb, r.get("access", "")))
        if r.get("dir"):
            print(green("✓ extracted ") + "%d file(s) → %s" % (r.get("files", 0), r["dir"]))
        elif r.get("extract_error"):
            print(red("extract failed: " + r["extract_error"]), file=sys.stderr)
        return 0

    if args.inspect_data:
        from analyzer import dynamic
        if not args.package:
            ap.error("--inspect-data requires -p/--package")
        if not args.quiet:
            print(dim("Inspecting /data/data/%s on device …" % args.package),
                  file=sys.stderr, flush=True)
        r = dynamic.inspect_data(args.serial, args.package)
        if not r.get("ok"):
            print(red("data inspection error: " + r.get("error", "?")), file=sys.stderr)
            return 1
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(r, fh, indent=2)
            if not args.quiet:
                print(dim("wrote " + args.json), file=sys.stderr)
        if not args.quiet:
            _print_data(r)
        return 0

    if args.list_devices:
        from analyzer import dynamic
        devs = dynamic.adb_devices()
        if not devs:
            print(dim("no adb devices (is an emulator/device connected?)"))
        for d in devs:
            print("%s\t%s" % (d["serial"], d["state"]))
        return 0

    if args.dynamic:
        from analyzer import dynamic
        if not args.package:
            ap.error("--dynamic requires -p/--package")
        static_result = None
        if args.correlate:
            with open(args.correlate, encoding="utf-8") as fh:
                static_result = json.load(fh)
        if not args.quiet:
            print(dim("Capturing %ds of logcat for %s … use the app now."
                      % (args.duration, args.package)), file=sys.stderr, flush=True)
        r = dynamic.run(args.serial, args.package, duration=args.duration,
                        clear=not args.no_clear, relaunch=args.relaunch,
                        static_result=static_result)
        if not r.get("ok"):
            print(red("dynamic error: " + r.get("error", "?")), file=sys.stderr)
            return 1
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(r, fh, indent=2)
            if not args.quiet:
                print(dim("wrote " + args.json), file=sys.stderr)
        if not args.quiet:
            _print_dynamic(r)
        return 0

    if not args.target:
        ap.error("a target file is required (or use --check-tools)")
    if not os.path.isfile(args.target):
        print(red("error: no such file: %s" % args.target), file=sys.stderr)
        return 2

    if not args.quiet:
        from analyzer import tool_readiness
        rs = tool_readiness()
        if rs["level"] != "ready":
            col = yellow if rs["level"] == "partial" else red
            print(col("⚠ tool readiness: %s" % rs["headline"]), file=sys.stderr)
            print(dim("  run `shieldscope --check-tools` for details & install steps"), file=sys.stderr)
        print(dim("Analyzing %s … (large apps take several minutes)" % os.path.basename(args.target)),
              file=sys.stderr, flush=True)
    if args.probe_firebase:
        os.environ["SHIELDSCOPE_PROBE_FIREBASE"] = "1"
    if args.resolve_hosts:
        os.environ["SHIELDSCOPE_RESOLVE_HOSTS"] = "1"
    if args.threat_intel:
        os.environ["SHIELDSCOPE_THREAT_INTEL"] = "1"
    r = analyze_file(args.target, original_name=os.path.basename(args.target),
                     keep_workdir=args.keep_decompiled,
                     validate_secrets=args.validate_secrets)

    if not r.get("ok"):
        print(red("Analysis failed: " + str(r.get("error"))), file=sys.stderr)
        return 1

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=1)
        if not args.quiet:
            print(dim("wrote " + args.json), file=sys.stderr)
    if not args.quiet:
        _print_summary(r)

    if args.fail_on:
        rank = {"high": 0, "medium": 1, "low": 2}
        thr = rank[args.fail_on]
        worst = min((rank.get(x.get("severity"), 9) for x in r.get("extra", [])), default=9)
        if worst <= thr:
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
