"""
ShieldScope — web UI.

Upload an APK or IPA; it statically detects root/jailbreak detection and SSL
pinning (which mechanisms, how many independent layers), then serves the
matching step-by-step bypass guides + resources.

Run:  python app.py     ->  http://127.0.0.1:5000
"""

import os
import tempfile
import traceback

from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename

from analyzer import analyze_file

BASE = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_MB = 600  # apk/ipa can be large

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024

# CORS is restricted to the local UI origin, NOT wildcarded. With `CORS(app)`
# (allow-all) any website you visited while the server ran could POST an APK to
# 127.0.0.1:5000 and read the JSON back (a drive-by). Same-origin requests from
# our own UI need no CORS headers at all; only explicitly-listed extra origins
# (override with SHIELDSCOPE_CORS_ORIGINS, comma-separated) are allowed.
_default_origins = ["http://127.0.0.1:5000", "http://localhost:5000"]
_cors_origins = [o.strip() for o in
                 os.environ.get("SHIELDSCOPE_CORS_ORIGINS", "").split(",") if o.strip()]     or _default_origins
CORS(app, resources={r"/api/*": {"origins": _cors_origins}})

# Optional shared-secret for the API (off by default — local use is unaffected).
# When SHIELDSCOPE_API_TOKEN is set, every /api/* call except /api/health must
# send a matching `X-API-Key` header. Use this when exposing the service to CI or
# a shared host so a drive-by page can't drive the analyzer.
_API_TOKEN = os.environ.get("SHIELDSCOPE_API_TOKEN")


@app.before_request
def _require_api_token():
    if not _API_TOKEN:
        return None
    if request.path.startswith("/api/") and request.path != "/api/health":
        if request.headers.get("X-API-Key") != _API_TOKEN:
            return jsonify({"ok": False, "error": "unauthorized — set the X-API-Key header"}), 401
    return None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "No file uploaded (field name must be 'file')."}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"ok": False, "error": "Empty filename."}), 400

    safe = secure_filename(f.filename)
    fd, tmp_path = tempfile.mkstemp(prefix="ss_", suffix="_" + safe, dir=UPLOAD_DIR)
    os.close(fd)
    try:
        f.save(tmp_path)
        result = analyze_file(tmp_path, original_name=safe)
        status = 200 if result.get("ok") else 422
        return jsonify(result), status
    except Exception as e:
        traceback.print_exc()
        return jsonify({"ok": False, "error": f"Analysis failed: {e}"}), 500
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


@app.route("/api/dynamic/devices")
def api_dynamic_devices():
    from analyzer import dynamic
    return jsonify({"ok": True, "devices": dynamic.adb_devices()})


@app.route("/api/dynamic/files", methods=["POST"])
def api_dynamic_files():
    from analyzer import dynamic
    body = request.get_json(force=True, silent=True) or {}
    package = (body.get("package") or "").strip()
    if not package:
        return jsonify({"ok": False, "error": "package is required"}), 400
    serial = (body.get("serial") or "").strip() or None
    try:
        r = dynamic.inspect_data(serial, package)
        return jsonify(r), (200 if r.get("ok") else 422)
    except Exception as e:
        traceback.print_exc()
        return jsonify({"ok": False, "error": "Data inspection failed: %s" % e}), 500


@app.route("/api/dynamic/pull", methods=["POST"])
def api_dynamic_pull():
    """Tar /data/data/<pkg> off the device and stream it to the browser as a download."""
    from analyzer import dynamic
    body = request.get_json(force=True, silent=True) or {}
    package = (body.get("package") or "").strip()
    if not package:
        return jsonify({"ok": False, "error": "package is required"}), 400
    serial = (body.get("serial") or "").strip() or None
    dest = tempfile.mkdtemp(prefix="ss_pull_")
    try:
        r = dynamic.pull_data(serial, package, dest)
    except Exception as e:
        traceback.print_exc()
        return jsonify({"ok": False, "error": "Pull failed: %s" % e}), 500
    if not r.get("ok"):
        return jsonify(r), 422
    return send_file(r["tar"], as_attachment=True,
                     download_name="%s_data.tar" % package,
                     mimetype="application/x-tar")


@app.route("/api/dynamic/capture", methods=["POST"])
def api_dynamic_capture():
    from analyzer import dynamic
    body = request.get_json(force=True, silent=True) or {}
    package = (body.get("package") or "").strip()
    if not package:
        return jsonify({"ok": False, "error": "package is required"}), 400
    serial = (body.get("serial") or "").strip() or None
    try:
        duration = int(body.get("duration", 30))
    except (TypeError, ValueError):
        duration = 30
    duration = max(3, min(duration, 180))
    try:
        r = dynamic.run(serial, package, duration=duration,
                        clear=bool(body.get("clear", True)),
                        relaunch=bool(body.get("relaunch", False)),
                        static_result=body.get("static") or None)
        return jsonify(r), (200 if r.get("ok") else 422)
    except Exception as e:
        traceback.print_exc()
        return jsonify({"ok": False, "error": "Dynamic capture failed: %s" % e}), 500


@app.route("/api/health")
def health():
    return jsonify({"ok": True, "service": "shieldscope"})


@app.route("/api/tools")
def api_tools():
    """Tool-readiness report: which analysis tools are present, whether the output
    will be accurate, and install steps for anything missing."""
    from analyzer import tool_readiness
    return jsonify(tool_readiness())


# ---------------------------------------------------------------------------
#  OPTIONAL AI layer (additive; off unless configured). Never touches analysis.
# ---------------------------------------------------------------------------
@app.route("/api/ai/status")
def ai_status():
    try:
        from ai import load_config, probe
        cfg = load_config()
        out = {"config": cfg.to_dict(redact=True)}
        out.update(probe(cfg))
        return jsonify(out)
    except Exception as e:
        return jsonify({"ok": False, "enabled": False, "detail": "AI unavailable: %s" % e})


@app.route("/api/ai/config", methods=["POST"])
def ai_config():
    try:
        from ai import save_config, probe
        cfg = save_config(request.get_json(force=True) or {})
        out = {"ok": True, "config": cfg.to_dict(redact=True)}
        out.update({"probe": probe(cfg)})
        return jsonify(out)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/api/ai/finding", methods=["POST"])
def ai_finding():
    try:
        from ai.analyst import analyze_finding
        body = request.get_json(force=True) or {}
        return jsonify(analyze_finding(body.get("finding") or {}, body.get("meta")))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/ai/plan", methods=["POST"])
def ai_plan():
    try:
        from ai.analyst import pentest_plan
        body = request.get_json(force=True) or {}
        return jsonify(pentest_plan(body.get("result") or body))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/ai/chat", methods=["POST"])
def ai_chat():
    try:
        from ai.chatbot import ask
        body = request.get_json(force=True) or {}
        return jsonify(ask(body.get("messages") or [], result=body.get("result")))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


# ---- dynamic: Frida device bridge + AI bypass agent (needs a device) ----
@app.route("/api/ai/frida/devices")
def ai_frida_devices():
    try:
        from ai import frida_runner
        return jsonify(frida_runner.list_devices())
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})


@app.route("/api/ai/frida/run", methods=["POST"])
def ai_frida_run():
    try:
        from ai import frida_runner
        b = request.get_json(force=True) or {}
        return jsonify(frida_runner.run_script(
            b.get("package"), b.get("script") or "", device_id=b.get("device_id"),
            collect_seconds=int(b.get("seconds", 6))))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/ai/frida/dexdump", methods=["POST"])
def ai_frida_dexdump():
    """Runtime-unpack a packed app (frida-dexdump) and re-scan the recovered DEX
    with the static engine, returning findings the packed APK hid. Needs a device."""
    import shutil, tempfile
    try:
        from ai import frida_runner
        from analyzer import apk_deep
        b = request.get_json(force=True) or {}
        pkg = b.get("package")
        dump = frida_runner.dump_dex(pkg, device_id=b.get("device_id"),
                                     timeout=int(b.get("seconds", 180)))
        if not dump.get("ok"):
            return jsonify({"ok": False, "stage": "dump", **dump}), 200
        workdir = tempfile.mkdtemp(prefix="ss_rescan_")
        try:
            rescan = apk_deep.rescan_dex_dir(dump["dex_dir"], workdir)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            shutil.rmtree(dump.get("dex_dir", ""), ignore_errors=True)
        return jsonify({"ok": rescan.get("ok", False), "dump": {
            "count": dump.get("count"), "output": dump.get("output")}, "rescan": rescan})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/ai/frida/bypass", methods=["POST"])
def ai_frida_bypass():
    try:
        from ai.frida_agent import bypass
        b = request.get_json(force=True) or {}
        return jsonify(bypass(b.get("result") or {}, b.get("package"),
                              goal=b.get("goal", "ssl"), device_id=b.get("device_id"),
                              max_iters=int(b.get("max_iters", 4))))
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


if __name__ == "__main__":
    print("ShieldScope running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
