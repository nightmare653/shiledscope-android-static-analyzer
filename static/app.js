(function () {
  const $ = (s) => document.querySelector(s);
  const drop = $("#drop"), fileInput = $("#file"), browse = $("#browse"),
        analyzeBtn = $("#analyze"), filenameEl = $("#filename"),
        statusEl = $("#status"), resultsEl = $("#results");
  let chosen = null;
  let readyInfo = null;   // last /api/tools readiness report, for post-scan reliability warnings

  // ---- file selection ----
  browse.addEventListener("click", (e) => { e.preventDefault(); fileInput.click(); });
  drop.addEventListener("click", (e) => { if (e.target.closest("button")) return; fileInput.click(); });
  fileInput.addEventListener("change", () => setFile(fileInput.files[0]));
  ["dragover", "dragenter"].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("drag"); }));
  drop.addEventListener("drop", e => { if (e.dataTransfer.files.length) setFile(e.dataTransfer.files[0]); });

  function setFile(f) {
    if (!f) return;
    chosen = f;
    filenameEl.textContent = `${f.name}  (${fmtSize(f.size)})`;
    analyzeBtn.disabled = false;
  }

  analyzeBtn.addEventListener("click", analyze);

  async function analyze() {
    if (!chosen) return;
    analyzeBtn.disabled = true;
    resultsEl.classList.add("hidden");
    resultsEl.innerHTML = "";
    showStatus(`<span class="spinner"></span>Analyzing <code>${esc(chosen.name)}</code> — unpacking, scanning dex/Mach-O, matching signatures…`, false);
    const fd = new FormData();
    fd.append("file", chosen);
    try {
      const res = await fetch("/api/analyze", { method: "POST", body: fd });
      const data = await res.json();
      if (!data.ok) { showStatus("❌ " + esc(data.error || "Analysis failed."), true); analyzeBtn.disabled = false; return; }
      statusEl.classList.add("hidden");
      render(data);
    } catch (err) {
      showStatus("❌ Request failed: " + esc(String(err)), true);
    }
    analyzeBtn.disabled = false;
  }

  function showStatus(html, isErr) {
    statusEl.className = "status" + (isErr ? " err" : "");
    statusEl.innerHTML = html;
  }

  // A scan can come back empty simply because the decompile tooling is missing —
  // that's a false negative, not a clean app. If the last readiness check flagged
  // missing tools, say so loudly in the results so an empty Protection tab (with a
  // deceptively high score) isn't mistaken for "no protections present".
  function scanReliabilityWarning(d) {
    if (!readyInfo || readyInfo.level === "ready") return "";
    const miss = (readyInfo.missing_required || []).concat(readyInfo.missing_recommended || []);
    const names = (readyInfo.tools || []).filter(t => miss.indexOf(t.key) !== -1)
                    .map(t => t.label);
    const list = names.length ? ` (${esc(names.join(", "))})` : "";
    if (readyInfo.level === "insufficient") {
      return `<div class="scanwarn sw-bad">⛔ <strong>Detection is unreliable on this machine.</strong>
        Required tooling is missing${list}, so this app could not be fully decompiled —
        root/SSL and other findings may be <b>false negatives</b>. An empty result does
        <u>not</u> mean the app is unprotected. Fix setup via the banner at the top, then re-scan.</div>`;
    }
    // partial: only alarm when the headline detections came back empty
    if (!d.root.implemented && !d.ssl.implemented) {
      return `<div class="scanwarn sw-warn">⚠️ <strong>No root/SSL detected — but this may be a false negative.</strong>
        Recommended tooling is missing${list}, which thins code coverage. Treat “no detection”
        as <b>inconclusive</b>, not “clean”, and confirm at runtime in the Dynamic tab.</div>`;
    }
    return "";
  }

  // ---- rendering ----
  function render(d) {
    if (d.kind === "datadir") return renderDataDir(d);
    const m = d.meta || {};
    const isApk = d.file.type === "apk";
    const metaRows = isApk ? [
      ["Package", m.package], ["Version", m.version_name],
      ["min / target SDK", `${m.min_sdk ?? "?"} / ${m.target_sdk ?? "?"}`],
      ["Debuggable", m.debuggable === true ? "⚠ Yes — debuggable!" : "No"],
      ["Permissions", m.permissions_count],
    ] : [
      ["Bundle ID", m.bundle_id], ["Version", m.version],
      ["Min iOS", m.min_os], ["Executable", m.executable],
      ["Encrypted (FairPlay)", m.encrypted === null ? "unknown" : String(m.encrypted)],
      ["Arch", m.arch],
    ];

    const pills = [];
    pills.push(d.root.implemented
      ? `<span class="pill root">Root/JB · ${d.root.layers} layer${d.root.layers>1?"s":""}</span>`
      : `<span class="pill none">No root/JB detection</span>`);
    pills.push(d.ssl.implemented
      ? `<span class="pill ssl">SSL pinning · ${d.ssl.layers} layer${d.ssl.layers>1?"s":""}</span>`
      : `<span class="pill none">No SSL pinning</span>`);

    // ---- build each section (reusing the existing block builders) ----
    const overviewHtml = `
      <div class="summary">
        <div class="card">
          <h2>${isApk ? "APK" : "IPA"} · ${esc(d.file.name)}</h2>
          ${metaRows.map(([k,v]) => `<div class="metaline"><span class="k">${esc(k)}</span><span class="v">${esc(v==null?"—":String(v))}</span></div>`).join("")}
          ${langLine(d)}
          <div class="metaline"><span class="k">SHA-256</span><span class="v" style="font-size:11px">${esc(d.file.sha256)}</span></div>
        </div>
        <div class="card">
          <h2>Protection strength</h2>
          ${(() => {
            const parts = String(d.rating || "").split(" — capped because ");
            const main = parts[0], reason = parts[1] || "";
            return `<div class="gauge">
            <div class="ring" style="--v:${d.score}"><b>${d.score}</b></div>
            <div class="gauge-meta">
              <div class="rating">${esc(main)}</div>
              <div class="rlabel">protection score / 100</div>
              <div class="pillrow">${pills.join("")}</div>
            </div>
          </div>
          ${reason ? `<div class="caprule">⚠ Rating capped — ${esc(reason)}</div>` : ""}`;
          })()}
          ${signingMini(d.signing)}
          ${engineMini(d)}
        </div>
      </div>` +
      ((d.frameworks && d.frameworks.length) ? `<div class="notes"><h3>App framework</h3><ul>` +
        d.frameworks.map(f => `<li><strong>${esc(f.name)}</strong>${f.note ? " — " + esc(f.note) : ""}</li>`).join("") + `</ul></div>` : "") +
      ((d.notes && d.notes.length) ? `<div class="notes"><h3>Notes</h3><ul>` +
        d.notes.map(n => `<li>${esc(n)}</li>`).join("") + `</ul></div>` : "");

    const protectionHtml =
      mechBlock("Root / Jailbreak detection", "root", d.root, isApk) +
      mechBlock("SSL / Certificate pinning", "ssl", d.ssl, isApk) +
      sslObservation(d);

    const tamperHtml = tamperBlock(d, isApk);
    const nTamper = ((d.root && d.root.mechanisms) || []).filter(m => TAMPER_IDS.indexOf(m.id || "") !== -1).length;

    const findingsHtml = masvsBlock(d.extra || []) || `<p class="empty">No additional findings.</p>`;
    const surfaceHtml = (ipcBlock(d.ipc || []) + apiBlock(d.api) + domainBlock(d.domains) + surfaceBlock(d.surface))
      || `<p class="empty">No attack-surface data harvested.</p>`;

    let bypassHtml = fridaBlock(d.frida);
    if (d.guides && d.guides.length) {
      const order = { easy: 0, medium: 1, hard: 2 };
      const gs = d.guides.slice().sort((a,b) => (order[a.difficulty]??9)-(order[b.difficulty]??9));
      bypassHtml += `<div class="block"><h2>🔓 Bypass playbooks (${d.guides.length})</h2>
        <p class="lead">Step-by-step guides for exactly the mechanisms found. Ordered easy → hard.</p>` +
        gs.map(renderGuide).join("") + `</div>`;
    }
    if (!bypassHtml) {
      bypassHtml = `<div class="block"><h2>🔓 Bypass</h2><p class="empty">No root/jailbreak or SSL-pinning mechanism was detected, so there's nothing to auto-bypass. If you expected protections, the app may use native or heavily obfuscated checks — try the <b>Dynamic</b> tab to see what fires at runtime.</p></div>`;
    }

    const checklistHtml = window.SSChecklist ? window.SSChecklist.tabHtml(d) : `<p class="empty">Checklist module not loaded.</p>`;
    const privacyHtml = privacyBlock(d.privacy);
    const reconHtml = reconTabHtml(d);
    const dynamicHtml = dynamicTabHtml(d);

    const nFindings = (d.extra || []).length;
    const nSurface = (d.ipc ? d.ipc.length : 0) + (d.api && d.api.counts ? (d.api.counts.total || 0) : 0);
    const nProt = Math.max(0, (d.root.layers || 0) - nTamper) + (d.ssl.layers || 0);

    const tabs = [
      { id: "overview", label: "Overview", html: overviewHtml },
      { id: "protection", label: "Protection", badge: nProt, html: protectionHtml || `<p class="empty">No root/pinning mechanisms detected.</p>` },
      { id: "tamper", label: "Tamper", icon: "🛡️", badge: nTamper, html: tamperHtml },
      { id: "findings", label: "Findings", badge: nFindings, html: findingsHtml },
      { id: "surface", label: "Attack surface", badge: nSurface, html: surfaceHtml },
      { id: "privacy", label: "Privacy", icon: "🕵️", badge: (d.privacy && d.privacy.tracker_count) || 0, html: privacyHtml },
      { id: "recon", label: "Recon", icon: "🔎", html: reconHtml },
      { id: "dynamic", label: "Dynamic", icon: "📡", html: dynamicHtml },
      { id: "bypass", label: "Bypass", html: bypassHtml || `<p class="empty">No bypass material.</p>` },
      { id: "checklist", label: "Checklist", icon: "✅", html: checklistHtml },
    ];

    const toolbar = `<div class="toolbar">
        <div class="tb-title"><span class="tb-name">${esc(d.file.name)}</span>
          <span class="tb-score sc-${d.score>=80?"hi":d.score>=55?"mid":d.score>=25?"lo":"none"}">${d.score}/100 · ${esc(d.rating)}</span></div>
        <div class="tb-actions">${exportBar()}<button class="mini" id="aiPlan">🤖 AI plan</button></div>
      </div>
      <div id="aiPlanOut"></div>`;

    const tabbar = `<div class="tabbar">` + tabs.map((t,i) =>
      `<button class="tab ${i===0?"active":""}" data-tab="${t.id}">${t.icon?t.icon+" ":""}${t.label}` +
      (t.badge ? `<span class="tabcount">${t.badge}</span>` : "") + `</button>`).join("") + `</div>`;

    const panes = `<div class="tabpanes">` + tabs.map((t,i) =>
      `<div class="tabpane ${i===0?"":"hidden"}" data-pane="${t.id}">${t.html}</div>`).join("") + `</div>`;

    resultsEl.innerHTML = toolbar + scanReliabilityWarning(d) + tabbar + panes +
      `<p class="disclaimer">⚠️ Static analysis infers from bytes/strings and can miss obfuscated or server-side checks. Confirm dynamically. Authorized testing only.</p>`;

    wireTabs(resultsEl);
    wireFrida(d.frida);
    wireIpc();
    wireExport(d);
    wireFindings(resultsEl);
    lastResult = d;
    wireAI(d);
    wireDynamic(d);
    if (window.SSChecklist) window.SSChecklist.wire(d, resultsEl);
    resultsEl.classList.remove("hidden");
    resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function permissionsBlock(p) {
    if (!p || !p.count) return "";
    const bs = p.by_severity || {};
    let h = `<div class="block"><h3>🔐 Permissions (${p.count}) <span class="lead">${bs.high || 0} high · ${bs.medium || 0} medium · ${bs.low || 0} low</span></h3>` +
      `<table class="ptable"><thead><tr><th>Permission</th><th>Capability</th><th>How it's abused</th><th>Risk</th></tr></thead><tbody>` +
      p.permissions.map(x => `<tr><td class="mono">${esc(x.permission)}</td><td>${esc(x.capability)}</td>` +
        `<td>${esc(x.abuse)}</td><td><span class="sev sev-${esc(x.severity)}">${esc(x.severity)}</span></td></tr>`).join("") +
      `</tbody></table></div>`;
    return h;
  }

  function reconTabHtml(d) {
    const sfc = d.surface || {};
    const emails = sfc.emails || [];
    const trackers = (d.privacy && d.privacy.trackers) || [];
    const fb = [...new Set(((d.api && d.api.endpoints) || [])
      .map(e => e.value || "").filter(v => /firebaseio|firebasedatabase/.test(v)))];
    const hosts = (d.domains && d.domains.hosts) || [];
    let h = `<div class="block"><h3>📧 Emails (${emails.length})</h3>` +
      (emails.length
        ? `<div class="chiplist">${emails.slice(0, 200).map(e => `<span class="chip mono">${esc(e)}</span>`).join("")}</div>`
          + (emails.length > 200 ? `<p class="dynhint">+${emails.length - 200} more</p>` : "")
        : `<p class="empty">None found.</p>`) + `</div>`;
    h += permissionsBlock(d.permissions);
    if (trackers.length) {
      h += `<div class="block"><h3>🕵️ Trackers (${trackers.length})</h3><p class="lead">${trackers.map(t => esc(t.name)).join(", ")}</p><p class="dynhint">Full detail in the Privacy tab.</p></div>`;
    }
    if (fb.length) {
      const openN = (d.firebase_probe || []).filter(p => p.readable).length;
      h += `<div class="block"><h3>🔥 Firebase endpoints (${fb.length})</h3><div class="chips">${fb.slice(0, 20).map(u => `<span class="mono">${esc(u)}</span>`).join("")}</div>` +
        (d.firebase_probe ? `<p class="lead">Probe: ${openN} publicly readable</p>` : `<p class="dynhint">Run with <code>--probe-firebase</code> to test for public read.</p>`) + `</div>`;
    }
    if (hosts.length) {
      h += `<div class="block"><h3>🌐 Hosts (${hosts.length})</h3><p class="dynhint">Full classification in the Attack surface tab.</p></div>`;
    }
    return h || `<p class="empty">No recon data harvested.</p>`;
  }

  function domainBlock(dom) {
    if (!dom || !dom.count) return "";
    const sevOf = f => (f === "cleartext" || f === "dynamic-dns") ? "sev-high"
      : (f === "internal" || f === "suspect-tld" || f === "bare-ip") ? "sev-medium" : "sev-low";
    const warns = [];
    if (dom.internal && dom.internal.length) warns.push(`${dom.internal.length} internal host(s)`);
    if (dom.dynamic_dns && dom.dynamic_dns.length) warns.push(`${dom.dynamic_dns.length} dynamic-DNS`);
    if (dom.suspect_tld && dom.suspect_tld.length) warns.push(`${dom.suspect_tld.length} suspicious-TLD`);
    let h = `<div class="block"><h2>🌐 Domain intelligence (${dom.count})</h2>`;
    if (warns.length) h += `<p class="lead">${esc(warns.join(" · "))}</p>`;
    h += `<table class="ptable"><thead><tr><th>Host</th><th>Provider / type</th><th>Flags</th>${dom.resolved ? "<th>Geo</th>" : ""}</tr></thead><tbody>` +
      (dom.hosts || []).map(x => `<tr><td class="mono">${esc(x.host)}</td>` +
        `<td>${esc(x.provider || x.category || "")}</td>` +
        `<td>${(x.flags || []).map(f => `<span class="sev ${sevOf(f)}">${esc(f)}</span>`).join(" ")}</td>` +
        (dom.resolved ? `<td class="mono">${esc((x.geo || []).join(", "))}</td>` : "") + `</tr>`).join("") +
      `</tbody></table></div>`;
    return h;
  }

  function dynamicTabHtml(d) {
    const pkg = (d.meta && d.meta.package) || "";
    return `<div class="block">
      <h2>📡 Dynamic analysis <span class="pill">runtime</span></h2>
      <p class="lead">Capture live <code>logcat</code> from a connected device/emulator, flag runtime leaks &amp;
      protections firing, and correlate them to the static findings. Needs <code>adb</code> + a connected device.
      Authorized testing only.</p>
      <div class="dynctl">
        <label>Device <select id="dynDevice"><option value="">(loading…)</option></select></label>
        <button class="mini" id="dynRefresh">↻</button>
        <label>Package <input id="dynPkg" type="text" value="${esc(pkg)}" placeholder="com.example.app"></label>
        <label>Seconds <input id="dynDur" type="number" value="30" min="3" max="180"></label>
        <label class="chk"><input type="checkbox" id="dynRelaunch"> relaunch app</label>
        <button class="primary" id="dynRun">▶ Capture</button>
      </div>
      <p class="dynhint">Tip: start the capture, then use the app (log in, open screens, make a request) so its
      behaviour is recorded.</p>
      <div id="dynOut"></div>

      <div class="block" style="margin-top:18px">
        <h3>🗄️ Data at rest <span class="pill">/data/data</span></h3>
        <p class="lead">Read the app's private sandbox (<code>shared_prefs</code>, <code>databases</code>,
        <code>files</code>) and flag <b>secrets stored in clear text</b>, world-readable files and
        unencrypted SQLite DBs. Works over <code>run-as</code> on a <b>debuggable</b> app, or with
        <b>root</b> on a rooted emulator (Nox / MEmu / Genymotion). Uses the device &amp; package above.</p>
        <button class="primary" id="dynFilesRun">🔍 Inspect data dir</button>
        <button class="mini" id="dynPull">⬇ Download folder (.tar)</button>
        <span id="dynPullMsg" class="dynhint" style="margin-left:8px"></span>
        <div id="dynFilesOut"></div>
      </div>
    </div>`;
  }

  function renderData(r) {
    if (!r || !r.ok) return `<div class="aierr">${esc((r && r.error) || "inspection failed")}</div>`;
    const sev = s => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
    const st = r.stats || {};
    let h = `<div class="dynsummary">Access: ${esc(r.access || r.method || "?")} · listed ${st.listed || 0} entries · read ${st.read || 0} files</div>`;
    const f = r.findings || [];
    h += `<div class="block"><h3>Data-at-rest findings (${f.length})</h3>`;
    if (!f.length) h += `<p class="empty">Nothing sensitive found in the files read. Launch &amp; log into the app first, then re-run.</p>`;
    f.forEach(x => {
      h += `<div class="finding sev-${esc(x.severity)}"><div class="fhead">${sev(x.severity)} <b>${esc(x.title)}</b> <span class="fcount">×${x.count}</span></div>
        <div class="lead" style="margin:4px 0">${esc(x.why)}</div>` +
        ((x.examples && x.examples.length) ? `<table class="ptable"><tbody>` +
          x.examples.map(e => `<tr><td class="mono" style="word-break:break-all">${esc(e.path)}</td><td class="mono" style="word-break:break-all">${esc(e.detail || "")}</td></tr>`).join("") +
          `</tbody></table>` : "") +
        `</div>`;
    });
    h += `</div>`;
    // quick file tree (read files first)
    const files = (r.files || []).filter(x => !x.is_dir);
    if (files.length) {
      const flag = x => x.world ? `world-${x.world}` : (x.sqlite ? "sqlite" : (x.read ? "read" : ""));
      h += `<details class="dfiles"><summary>Files listed (${files.length})</summary><table class="ptable"><tbody>` +
        files.slice(0, 300).map(x => `<tr><td class="mono" style="width:90px">${esc(x.perms || "")}</td><td class="mono" style="word-break:break-all">${esc(x.path)}</td><td class="mono" style="width:70px">${esc(flag(x))}</td></tr>`).join("") +
        `</tbody></table></details>`;
    }
    return h;
  }

  function renderDynamic(r) {
    if (!r || !r.ok) return `<div class="aierr">${esc((r && r.error) || "capture failed")}</div>`;
    const sev = s => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
    let h = `<div class="dynsummary">Captured ${r.stats ? r.stats.lines : 0} line(s) · pids: ${esc((r.pids || []).join(", ") || "-")}</div>`;
    const cors = r.correlations || [];
    if (cors.length) {
      const ic = { confirm: "✓", contradict: "✗", "leak-source": "!", note: "·" };
      h += `<div class="block"><h3>Static ↔ dynamic correlation</h3>` +
        cors.map(c => `<div class="corr corr-${esc(c.kind)}"><b>${ic[c.kind] || "·"}</b> ${esc(c.text)}</div>`).join("") + `</div>`;
    }
    const f = r.findings || [];
    h += `<div class="block"><h3>Runtime findings (${f.length})</h3>`;
    if (!f.length) h += `<p class="empty">Nothing flagged in this capture.</p>`;
    f.forEach(x => {
      h += `<div class="finding sev-${esc(x.severity)}"><div class="fhead">${sev(x.severity)} <b>${esc(x.title)}</b> <span class="fcount">×${x.count}</span></div>
        <div class="lead" style="margin:4px 0">${esc(x.why)}</div>` +
        (x.values && x.values.length ? `<div class="mono" style="font-size:12px">${x.values.slice(0, 6).map(esc).join(" | ")}</div>` : "") +
        (x.examples && x.examples.length ? `<pre class="frscript">${x.examples.map(e => esc("L" + e.line + "  " + e.text)).join("\n")}</pre>` : "") +
        `</div>`;
    });
    h += `</div>`;
    const doms = r.domains || {};
    const dk = Object.keys(doms);
    if (dk.length) {
      h += `<div class="block"><h3>Domains seen (${dk.length})</h3><table class="ptable"><tbody>` +
        dk.slice(0, 20).map(k => `<tr><td class="mono" style="text-align:right;width:60px">${doms[k]}</td><td class="mono">${esc(k)}</td></tr>`).join("") +
        `</tbody></table></div>`;
    }
    return h;
  }

  function wireDynamic(d) {
    const sel = $("#dynDevice"), refresh = $("#dynRefresh"), run = $("#dynRun"), out = $("#dynOut");
    if (!sel) return;
    const loadDevices = () => {
      sel.innerHTML = "<option value=''>(loading…)</option>";
      fetch("/api/dynamic/devices").then(r => r.json()).then(j => {
        const devs = (j.devices || []).filter(x => x.state === "device");
        sel.innerHTML = devs.length
          ? devs.map(x => `<option value="${esc(x.serial)}">${esc(x.serial)}</option>`).join("")
          : "<option value=''>(no devices — connect one)</option>";
      }).catch(() => { sel.innerHTML = "<option value=''>(adb unavailable)</option>"; });
    };
    loadDevices();
    if (refresh) refresh.onclick = loadDevices;
    if (run) run.onclick = async () => {
      const pkg = ($("#dynPkg").value || "").trim();
      if (!pkg) { out.innerHTML = "<div class='aierr'>Enter a package name.</div>"; return; }
      const dur = parseInt($("#dynDur").value || "30", 10) || 30;
      const relaunch = $("#dynRelaunch").checked;
      out.innerHTML = `<div class="dynrun"><span class='spinner'></span> capturing ${dur}s — use the app now…</div>`;
      try {
        const r = await (await fetch("/api/dynamic/capture", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ package: pkg, serial: sel.value || null, duration: dur, relaunch, static: lastResult })
        })).json();
        out.innerHTML = renderDynamic(r);
      } catch (e) { out.innerHTML = `<div class='aierr'>${esc(String(e))}</div>`; }
    };
    const filesRun = $("#dynFilesRun"), filesOut = $("#dynFilesOut");
    if (filesRun) filesRun.onclick = async () => {
      const pkg = ($("#dynPkg").value || "").trim();
      if (!pkg) { filesOut.innerHTML = "<div class='aierr'>Enter a package name above.</div>"; return; }
      filesOut.innerHTML = `<div class="dynrun"><span class='spinner'></span> reading /data/data/${esc(pkg)} …</div>`;
      try {
        const r = await (await fetch("/api/dynamic/files", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ package: pkg, serial: sel.value || null })
        })).json();
        filesOut.innerHTML = renderData(r);
      } catch (e) { filesOut.innerHTML = `<div class='aierr'>${esc(String(e))}</div>`; }
    };
    const pull = $("#dynPull"), pullMsg = $("#dynPullMsg");
    if (pull) pull.onclick = async () => {
      const pkg = ($("#dynPkg").value || "").trim();
      if (!pkg) { pullMsg.textContent = "Enter a package name above."; return; }
      pull.disabled = true;
      pullMsg.innerHTML = `<span class='spinner'></span> tarring /data/data/${esc(pkg)} off the device …`;
      try {
        const resp = await fetch("/api/dynamic/pull", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ package: pkg, serial: sel.value || null })
        });
        if (!resp.ok) {
          const j = await resp.json().catch(() => ({}));
          pullMsg.innerHTML = `<span class="aierr">${esc(j.error || ("HTTP " + resp.status))}</span>`;
          return;
        }
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url; a.download = pkg + "_data.tar";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 4000);
        pullMsg.textContent = `✓ downloaded ${(blob.size / 1048576).toFixed(1)} MB — ${pkg}_data.tar`;
      } catch (e) {
        pullMsg.innerHTML = `<span class="aierr">${esc(String(e))}</span>`;
      } finally { pull.disabled = false; }
    };
  }

  function privacyBlock(p) {
    if (!p || (!(p.trackers && p.trackers.length) && !(p.permissions && p.permissions.length)))
      return `<p class="empty">No third-party trackers or sensitive-permission data found.</p>`;
    const cats = p.categories || {};
    const catTxt = Object.keys(cats).sort().map(c => `${esc(c)}: ${cats[c]}`).join(" · ");
    let h = `<div class="block"><h2>🕵️ Third-party trackers (${p.tracker_count || 0})</h2>`;
    if (catTxt) h += `<p class="lead">${esc(catTxt)}</p>`;
    if (p.trackers && p.trackers.length) {
      h += `<table class="ptable"><thead><tr><th>Tracker</th><th>Category</th><th>Package</th></tr></thead><tbody>` +
        p.trackers.map(t => `<tr><td>${esc(t.name)}</td><td>${esc(t.category)}</td><td class="mono">${esc(t.package)}</td></tr>`).join("") +
        `</tbody></table>`;
    } else {
      h += `<p class="empty">No known tracker SDKs detected.</p>`;
    }
    h += `</div>`;
    if (p.permissions && p.permissions.length) {
      h += `<div class="block"><h2>📋 Data the app can collect (${p.permissions.length})</h2>
        <p class="lead">Categories of personal data derived from the app's declared dangerous permissions.</p>
        <table class="ptable"><thead><tr><th>Data</th><th>Permission</th><th>Sensitivity</th></tr></thead><tbody>` +
        p.permissions.map(x => `<tr><td>${esc(x.data)}</td><td class="mono">${esc(x.permission)}</td>` +
          `<td><span class="sev sev-${esc(x.sensitivity)}">${esc(x.sensitivity)}</span></td></tr>`).join("") +
        `</tbody></table></div>`;
    }
    if (p.data_collected && p.data_collected.length) {
      h += `<div class="notes"><h3>Data summary</h3><p>${p.data_collected.map(esc).join(", ")}</p></div>`;
    }
    return h;
  }

  function wireTabs(rootEl) {
    const tabs = rootEl.querySelectorAll(".tabbar .tab");
    const panes = rootEl.querySelectorAll(".tabpanes .tabpane");
    tabs.forEach(btn => btn.addEventListener("click", () => {
      tabs.forEach(b => b.classList.toggle("active", b === btn));
      panes.forEach(p => p.classList.toggle("hidden", p.dataset.pane !== btn.dataset.tab));
      rootEl.scrollIntoView({ behavior: "smooth", block: "start" });
    }));
  }

  function signingMini(s) {
    if (!s || !s.schemes) return "";
    const scheme = (s.schemes.length ? s.schemes.join("+") : "unsigned");
    const key = s.key_algo ? `${String(s.key_algo).toUpperCase()} ${s.key_bits || "?"}-bit / ${s.hash_algo || "?"}` : "—";
    const flag = s.debug_cert ? ` <span class="badge sevb high">DEBUG CERT</span>` : "";
    return `<div class="signrow">
      <span>🔑 Signing: <b>${esc(scheme)}</b> · ${esc(key)}${flag}</span>
      ${s.subject ? `<div class="signsub">${esc(s.subject)}</div>` : ""}
    </div>`;
  }

  function langLine(d) {
    const l = d.language;
    if (!l || !l.primary) return "";
    const prefix = (l.kind === "native") ? "native Android · " : "";
    const label = esc(prefix + l.primary);
    const det = l.detail ? ` title="${esc(l.detail)}"` : "";
    const pct = (l.kotlin_pct != null) ? ` <span class="rlabel" style="display:inline">${l.kotlin_pct}% Kotlin</span>` : "";
    return `<div class="metaline"${det}><span class="k">Language / build</span><span class="v">${label}${pct}</span></div>`;
  }

  function engineMini(d) {
    const o = d.obfuscation, s = d.stats || {};
    if (!o && !s.files_scanned) return "";
    const bits = [];
    if (o) bits.push(`🧩 Obfuscation: <b>${esc(o.level)}</b> (${esc(String(o.ratio))})`);
    if (s.files_scanned) bits.push(`🔬 ${esc(String(s.files_scanned))} files scanned`);
    if (s.nested_archives) bits.push(`📦 ${esc(String(s.nested_archives))} nested archive(s)`);
    return `<div class="signrow" style="font-size:12.5px">${bits.join(" · ")}</div>`;
  }

  function ipcBlock(rows) {
    if (!rows || !rows.length) return "";
    const unprot = rows.filter(r => !r.protected).length;
    return `<div class="block"><h2>📡 IPC attack surface (${rows.length})</h2>
      <p class="lead">Exported components reachable by other apps — ${unprot} without a permission guard. Each has a ready adb PoC.</p>
      <div class="tablewrap"><table class="ipc">
        <thead><tr><th>Type</th><th>Component</th><th>Guard</th><th>PoC</th></tr></thead>
        <tbody>${rows.map(r => `<tr>
          <td><span class="tp tp-${esc(r.type)}">${esc(r.type)}</span></td>
          <td class="cn" title="${esc(r.fqn)}">${esc(r.name)}</td>
          <td>${r.protected ? `<span class="badge">perm</span>` : `<span class="badge sevb medium">none</span>`}</td>
          <td class="poc"><code>${esc(r.poc)}</code><button class="mini cpoc" data-poc="${esc(r.poc)}">copy</button></td>
        </tr>`).join("")}</tbody>
      </table></div></div>`;
  }

  function apiBlock(api) {
    if (!api || !api.endpoints || !api.endpoints.length) return "";
    const c = api.counts || {};
    const sens = api.endpoints.filter(e => (e.severity === "high" || e.severity === "medium") && e.category !== "third-party");
    const rest = api.endpoints.filter(e => !sens.includes(e));
    const card = e => {
      const steps = (e.tests || []).map(t => `<li>${fmtStep(t)}</li>`).join("");
      const extra = [];
      if (e.payload) extra.push(`<div class="frow"><span class="fk">Payload / technique</span><span class="fv"><code>${esc(e.payload)}</code></span></div>`);
      if (e.tool) extra.push(`<div class="frow"><span class="fk">Tool</span><span class="fv">${esc(e.tool)}</span></div>`);
      return `<details class="finding sev-${esc(e.severity)}">
        <summary>
          <span class="fname">${esc(e.value)}</span>
          <span class="badges"><span class="badge sevb ${esc(e.severity)}">${esc(e.severity)}</span>
          <span class="badge layer">${esc(e.category_name)}</span>
          <span class="badge">${esc(e.kind)}</span></span>
        </summary>
        <div class="fbody">
          <div class="frow"><span class="fk">Why it matters</span><span class="fv">${esc(e.why)}</span></div>
          ${steps ? `<div class="frow"><span class="fk">How to test</span><span class="fv"><ol class="steps">${steps}</ol></span></div>` : ""}
          ${extra.join("")}
        </div>
      </details>`;
    };
    let h = `<div class="block"><h2>🎯 API endpoints &amp; attack surface (${c.total || api.endpoints.length}${c.sensitive ? `, ${c.sensitive} sensitive` : ""})</h2>
      <p class="lead">Endpoints harvested from the app (URLs + relative API paths, including ones built from a base URL). Sensitive ones carry a test playbook. Static leads — verify with an intercepting proxy on an authorized target.</p>`;
    if (sens.length) h += sens.map(card).join("");
    if (rest.length) {
      const list = rest.map(e => `${e.severity === "info" ? "·" : "•"} [${esc(e.category_name)}] ${esc(e.value)}`).join("\n");
      h += `<details class="guide"><summary><span class="gtitle">Other endpoints &amp; third-party (${rest.length})</span></summary>
        <div class="gbody"><pre class="frscript">${esc(list)}</pre></div></details>`;
    }
    return h + `</div>`;
  }

  function surfaceBlock(s) {
    if (!s) return "";
    const c = s.counts || {};
    const list = (title, items, total) => (items && items.length)
      ? `<details class="guide"><summary><span class="gtitle">${title} (${total})</span></summary>
          <div class="gbody"><pre class="frscript">${esc(items.join("\n"))}</pre></div></details>` : "";
    if (!(c.urls || c.buckets || c.ips)) return "";
    return `<div class="block"><h2>🌐 Network attack surface</h2>
      <p class="lead">URLs, cloud buckets and IPs harvested from the app — endpoints to probe (authorized scope only).</p>
      ${list("URLs / endpoints", s.urls, c.urls)}
      ${list("Cloud buckets (S3 / Firebase / GCS)", s.buckets, c.buckets)}
      ${list("IP addresses", s.ips, c.ips)}
    </div>`;
  }

  function exportBar() {
    return `<div class="exportbar">
      <span>Export report:</span>
      <button class="mini" id="exHtml">⬇ HTML</button>
      <button class="mini" id="exPdf">⬇ PDF</button>
      <button class="mini" id="exJson">⬇ JSON</button>
      <button class="mini" id="exSarif">⬇ SARIF</button>
      <button class="mini" id="exBurp">⬇ Burp scope</button>
      <button class="mini" id="exTargets">⬇ Targets</button>
    </div>`;
  }

  // hosts from harvested endpoints + surface, for a proxy scope
  function collectHosts(d) {
    const hosts = new Set();
    const add = u => { try { const h = new URL(u).hostname; if (h) hosts.add(h); } catch (e) {} };
    ((d.api && d.api.endpoints) || []).forEach(e => { if (e.kind === "url") add(e.value); });
    ((d.surface && d.surface.urls) || []).forEach(add);
    return [...hosts].sort();
  }
  function buildBurpScope(d) {
    const esc = h => "^" + h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$";
    const include = collectHosts(d).map(h => ({ enabled: true, host: esc(h), protocol: "any" }));
    return { target: { scope: { advanced_mode: true, include, exclude: [] } } };
  }
  function buildTargets(d) {
    const lines = [];
    lines.push("# ShieldScope targets — " + (d.file ? d.file.name : "app") + " (authorized testing only)");
    const eps = (d.api && d.api.endpoints) || [];
    const sens = eps.filter(e => (e.severity === "high" || e.severity === "medium") && e.category !== "third-party");
    if (sens.length) { lines.push("\n## sensitive endpoints"); sens.forEach(e => lines.push(`[${e.category_name}] ${e.value}`)); }
    const urls = eps.filter(e => e.kind === "url" && e.category !== "third-party").map(e => e.value);
    if (urls.length) { lines.push("\n## api urls"); [...new Set(urls)].forEach(u => lines.push(u)); }
    const paths = eps.filter(e => e.kind === "path").map(e => e.value);
    if (paths.length) { lines.push("\n## relative paths (append to a base host)"); [...new Set(paths)].forEach(p => lines.push(p)); }
    lines.push("\n## hosts (scope)"); collectHosts(d).forEach(h => lines.push(h));
    return lines.join("\n");
  }

  function mechBlock(title, cls, bucket, isApk) {
    const label = cls === "root"
      ? (isApk ? "Root detection" : "Jailbreak detection")
      : "SSL pinning";
    // Anti-tamper mechanisms live in the root bucket but have their own tab —
    // keep this block to genuine root/jailbreak detection only.
    const mechs = cls === "root"
      ? (bucket.mechanisms || []).filter(m => TAMPER_IDS.indexOf(m.id || "") === -1)
      : (bucket.mechanisms || []);
    let h = `<div class="block"><h2><span class="dot ${cls}"></span>${esc(title)}</h2>`;
    if (!bucket.implemented || !mechs.length) {
      h += `<div class="empty">No ${esc(label.toLowerCase())} detected by static signatures.
        ${cls==="ssl" ? "Traffic may be interceptable with just a proxy + trusted CA." :
          "The app likely runs fine on rooted/jailbroken devices without extra work."}</div></div>`;
      return h;
    }
    h += `<p class="lead">${mechs.length} independent layer${mechs.length>1?"s":""} detected.</p>`;
    h += mechs.map(mechCard).join("");
    return h + `</div>`;
  }

  // IDs that are anti-tamper / integrity verification (surfaced in their own tab)
  // Anti-tamper / integrity / RASP / anti-analysis mechanisms — shown in the Tamper
  // tab instead of the Root/JB block (which keeps genuine root/jailbreak detection:
  // su, root packages, Magisk, RootBeer, SafetyNet, Play Integrity, PairIP).
  const TAMPER_IDS = ["sig-verify", "installer-check", "integrity-checksum",
    "js-tamper-protection", "codepush-signing", "native-rasp",
    "app-shielding", "freerasp", "pairip",
    "anti-debug", "anti-frida", "anti-xposed", "emulator-check",
    "anti-frida-native", "native-emulator",
    "ios-code-integrity", "ios-js-tamper"];

  function mechCard(mech) {
    const evid = mech.evidence ? `<div class="evid">Matched: <code>${esc(mech.evidence)}</code></div>` : "";
    const snip = mech.config_snippet ? `<div class="evid" style="margin-top:6px">Config:<br><code style="white-space:pre-wrap;display:block;margin-top:4px">${esc(mech.config_snippet)}</code></div>` : "";
    const ex = [];
    if (mech.verified === true) ex.push('<span class="badge verified">✓ verified</span>');
    if (mech.signals >= 2) ex.push(`<span class="badge">${mech.signals} signals</span>`);
    if (mech.corroborated) ex.push('<span class="badge">corroborated</span>');
    if (mech.unverified) ex.push('<span class="badge low">unverified</span>');
    return `<div class="mech l-${esc(mech.layer)}">
      <div class="mhead">
        <span class="mname">${esc(mech.name)}</span>
        <span class="badges">
          <span class="badge ${esc(mech.confidence)}">${esc(mech.confidence)}</span>
          <span class="badge layer">${esc(mech.layer)}</span>
          ${mech.masvs ? `<span class="badge masvs">${esc(mech.masvs)}</span>` : ""}
          ${ex.join("")}
        </span>
      </div>
      <div class="mdesc">${esc(mech.desc)}</div>
      ${evid}${snip}
    </div>`;
  }

  function tamperBlock(d, isApk) {
    const mechs = ((d.root && d.root.mechanisms) || []).filter(m => TAMPER_IDS.indexOf(m.id || "") !== -1);
    let h = `<div class="block"><h2><span class="dot root"></span>🛡️ Tamper / integrity &amp; anti-analysis</h2>`;
    if (!mechs.length) {
      h += `<div class="empty">No anti-tamper / integrity / anti-analysis defenses detected by static signatures.
        The app does not appear to check its own signature, installer source, code checksum${isApk ? "" : ", SecCode validity"} or JS-bundle integrity,
        nor to run RASP / anti-debug / anti-Frida / emulator checks — repackaging, re-signing, patching and dynamic instrumentation face no in-app resistance.</div></div>`;
      return h;
    }
    h += `<p class="lead">${mechs.length} mechanism${mechs.length>1?"s":""} detected — integrity/anti-repackaging, RASP (incl. PairIP's VM anti-tamper), and anti-analysis (anti-debug / anti-Frida / emulator). These resist repackaging, re-signing, patching and dynamic instrumentation. <em>Root/jailbreak detection and device attestation (SafetyNet, Play Integrity) stay in the Protection tab.</em></p>`;
    h += mechs.map(mechCard).join("");
    const g = (d.guides || []).find(x => x.id === "tamper-bypass");
    if (g) h += `<p class="lead" style="margin-top:12px">→ See the <b>Tamper-bypass</b> playbook in the <b>Bypass</b> tab for step-by-step hooks (signature getters, installer check, checksum, Jscrambler / CodePush).</p>`;
    return h + `</div>`;
  }

  function renderDataDir(d) {
    const c = d.counts || {};
    const rows = [
      ["Files scanned", c.total_files], ["shared_prefs", c.prefs],
      ["databases", c.databases], ["other files", c.other_files],
      ["Findings", (d.findings || []).length],
    ];
    let html = `<div class="summary">
      <div class="card">
        <h2>Extracted data · ${esc(d.file.name)}</h2>
        ${rows.map(([k,v]) => `<div class="metaline"><span class="k">${esc(k)}</span><span class="v">${esc(v==null?"—":String(v))}</span></div>`).join("")}
        <div class="metaline"><span class="k">SHA-256</span><span class="v" style="font-size:11px">${esc(d.file.sha256)}</span></div>
      </div>
      <div class="card">
        <h2>Offline data-dir scan</h2>
        <p style="color:var(--muted);font-size:13.5px;margin:0 0 8px">This is a fully offline scan of an app's <em>runtime</em> data that you pulled yourself (adb backup / run-as / rooted copy).</p>
        <div class="pillrow">
          <span class="pill ${(d.findings||[]).some(f=>f.severity==='high')?'root':'none'}">${(d.findings||[]).filter(f=>f.severity==='high').length} high</span>
          <span class="pill none">${(d.findings||[]).filter(f=>f.severity==='medium').length} medium</span>
        </div>
      </div>
    </div>`;

    const items = d.findings || [];
    if (items.length) {
      html += `<div class="block"><h2>🗄️ Findings in extracted data (${items.length})</h2>
        <p class="lead">Cleartext secrets / PII found in shared_prefs and local databases.</p>` +
        items.map(f => renderFinding(f, f.severity === "high" ? "open" : "")).join("") + `</div>`;
    } else {
      html += `<div class="empty">No cleartext secrets or PII found in the extracted data. 👍</div>`;
    }
    html += `<p class="disclaimer">⚠️ Offline scan of data you provided. Absence of findings isn't proof of safety — coverage depends on what you pulled and whether stores are encrypted (SQLCipher DBs read as opaque). Authorized testing only.</p>`;
    resultsEl.innerHTML = html;
    resultsEl.classList.remove("hidden");
    resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
  const CAT_LABELS = {
    secret: "🔑 Secrets & credentials", ssl: "🔒 Network / TLS", network: "🌐 Network",
    config: "⚙️ Configuration", crypto: "🧮 Cryptography", storage: "💾 Data storage",
    platform: "📱 Platform / IPC", webview: "🪟 WebView", code: "🧩 Dangerous APIs",
    auth: "🔐 Authentication", signing: "✍️ Code signing", hardening: "🛡️ Binary hardening",
    permission: "🪪 Permissions", pii: "🙈 Privacy / PII", root: "🧱 Integrity",
  };
  const CAT_ORDER = ["secret", "ssl", "network", "config", "crypto", "storage", "platform",
    "webview", "code", "auth", "signing", "hardening", "permission", "pii"];

  function sevSummary(items) {
    const c = { high: 0, medium: 0, low: 0, info: 0 };
    items.forEach(f => { if (c[f.severity] !== undefined) c[f.severity]++; });
    return `<div class="sevsum">` +
      ["high", "medium", "low", "info"].map(s =>
        `<span class="sevpill ${s}"><b>${c[s]}</b> ${s}</span>`).join("") + `</div>`;
  }

  function masvsBlock(items) {
    if (!items || !items.length) return "";
    const groups = {};
    items.forEach(f => { (groups[f.category || "other"] = groups[f.category || "other"] || []).push(f); });
    const cats = Object.keys(groups).sort((a, b) => {
      const ia = CAT_ORDER.indexOf(a), ib = CAT_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    });
    let h = `<div class="findings-head"><h2>🔎 Findings (${items.length})</h2>
      ${sevSummary(items)}
      <div class="filter findings-filter">
        <button class="on" data-fsev="ALL">All</button>
        <button data-fsev="high">High</button><button data-fsev="medium">Medium</button>
        <button data-fsev="low">Low</button><button data-fsev="info">Info</button>
      </div></div>`;
    for (const cat of cats) {
      const gs = groups[cat].slice().sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
      const label = CAT_LABELS[cat] || ("📋 " + cat);
      const worst = gs[0] ? gs[0].severity : "info";
      h += `<section class="catsec"><h3 class="cathead"><span class="catdot sev-${esc(worst)}"></span>${esc(label)} <span class="catcount">${gs.length}</span></h3>` +
        gs.map(f => renderFinding(f, f.severity === "high" ? "open" : "")).join("") + `</section>`;
    }
    return `<div class="block findings-block">${h}</div>`;
  }

  function wireFindings(root) {
    const fb = root.querySelector(".findings-block");
    if (!fb) return;
    fb.querySelectorAll(".findings-filter button").forEach(b => b.onclick = () => {
      fb.querySelectorAll(".findings-filter button").forEach(x => x.classList.toggle("on", x === b));
      const s = b.dataset.fsev;
      fb.querySelectorAll("details.finding").forEach(d => {
        d.style.display = (s === "ALL" || d.classList.contains("sev-" + s)) ? "" : "none";
      });
      fb.querySelectorAll(".catsec").forEach(sec => {
        const any = [...sec.querySelectorAll("details.finding")].some(d => d.style.display !== "none");
        sec.style.display = any ? "" : "none";
      });
    });
  }

  function certTable(c) {
    const r = (k, v) => v ? `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>` : "";
    return `<div class="frow"><span class="fk">Certificate (decoded)</span><span class="fv">
      <table class="ptable certtbl"><tbody>
      ${r("Subject (who it's for)", c.subject)}${r("Issuer (who signed it)", c.issuer)}
      ${r("Self-signed", c.self_signed ? "yes — a root CA" : "no")}${r("Is a CA", c.is_ca ? "yes" : "no")}
      ${r("Valid from", c.valid_from)}${r("Valid until", c.expires)}
      ${r("Public key", (c.key_type || "") + (c.key_bits ? " " + c.key_bits + "-bit" : ""))}
      ${r("Signature", c.sig_algo)}${r("Serial", c.serial)}
      ${(c.sans && c.sans.length) ? r("Covers (SAN)", c.sans.join(", ")) : ""}
      ${r("SHA-256 fingerprint", c.sha256)}${r("SHA-1 fingerprint", c.sha1)}
      </tbody></table>
      ${c.pem ? `<details class="pemwrap"><summary>Show full certificate (PEM)</summary><pre class="fev">${esc(c.pem)}</pre></details>` : ""}
      </span></div>`;
  }

  function sslObservation(d) {
    const ca = (d.extra || []).find(f => f.id === "nsc-custom-ca");
    if (!ca) return "";
    const subj = (ca.cert && ca.cert.subject) || ca.evidence || "";
    return `<div class="obsbox"><h3>📌 Observation — this app trusts its own private CA</h3>
      <p class="mono">${esc(subj)}</p>
      <p>Besides Android's built-in certificate authorities, the app also trusts a certificate shipped
      inside the APK. There is <b>no certificate pinning</b>, so its HTTPS can still be read with a proxy —
      you just have to make the proxy's CA trusted the right way:</p>
      <ul>
        <li><b>Trusts user CAs</b> → install your Burp/mitmproxy CA from Settings (no root).</li>
        <li><b>Trusts only the system store</b> (this app) → install the proxy CA as a <b>system</b> cert on
        a rooted device/emulator (<code>/system/etc/security/cacerts/&lt;hash&gt;.0</code>) — the method we used.</li>
        <li><b>Pins certificates</b> (not here) → a trusted CA isn't enough; bypass pinning with Frida/objection.</li>
      </ul>
      <p class="lead">Full decoded certificate and step-by-step commands are in the
      <b>Findings</b> tab → “The app bundles and trusts its own private CA”.</p>
    </div>`;
  }

  function jwtRow(j) {
    const issues = (j.issues || []).map(i => `<li>${esc(i)}</li>`).join("");
    const kv = (o) => Object.keys(o || {}).map(k => {
      const v = o[k];
      return `<tr><td class="mono">${esc(k)}</td><td class="mono">${esc(typeof v === "object" ? JSON.stringify(v) : String(v))}</td></tr>`;
    }).join("");
    const exp = j.expired === true ? "⚠ expired" : j.expired === false ? "not expired" : "no exp claim";
    const times = (j.times && Object.keys(j.times).length)
      ? `<div class="jwt-times">${Object.entries(j.times).map(([k, v]) => `<span class="badge layer">${esc(k)} = ${esc(v)}</span>`).join(" ")}</div>` : "";
    return `<div class="frow"><span class="fk">JWT (fully decoded)</span><span class="fv">
      <div class="badges">
        <span class="badge layer">alg ${esc(j.alg)}</span>
        ${j.typ ? `<span class="badge layer">typ ${esc(j.typ)}</span>` : ""}
        ${j.kid ? `<span class="badge layer">kid ${esc(j.kid)}</span>` : ""}
        <span class="badge ${j.expired ? "sevb high" : "layer"}">${esc(exp)}</span>
        ${(j.sensitive_claims || []).length ? `<span class="badge medium">sensitive: ${esc(j.sensitive_claims.join(", "))}</span>` : ""}
      </div>${times}
      ${issues ? `<ul class="steps jwt-issues">${issues}</ul>` : ""}
      <div class="jwt-sec">Header</div><table class="ptable jwttbl"><tbody>${kv(j.header)}</tbody></table>
      <div class="jwt-sec">Payload — every claim</div><table class="ptable jwttbl"><tbody>${kv(j.claims)}</tbody></table>
      </span></div>`;
  }

  function descHtml(s) { return esc(s).replace(/\n/g, "<br>"); }

  function renderFinding(f, open) {
    const steps = (f.reproduce || []).map(s => `<li>${fmtStep(s)}</li>`).join("");
    const ev = f.evidence ? `<div class="frow"><span class="fk">Evidence</span>
        <span class="fv"><pre class="fev">${esc(f.evidence)}</pre></span></div>` : "";
    const row = (k, v) => v ? `<div class="frow"><span class="fk">${k}</span><span class="fv">${v}</span></div>` : "";
    return `<details class="finding sev-${esc(f.severity)}" ${open}>
      <summary>
        <span class="fname">${esc(f.title)}</span>
        <span class="badges"><span class="badge sevb ${esc(f.severity)}">${esc(f.severity)}</span>
        <span class="badge layer">${esc(f.category)}</span>
        ${f.masvs ? `<span class="badge masvs">${esc(f.masvs)}</span>` : ""}
        ${f.cwe ? `<span class="badge cwe">${esc(f.cwe)}</span>` : ""}</span>
      </summary>
      <div class="fbody">
        ${row("Location", f.location ? `<code>${esc(f.location)}</code>` : "")}
        ${ev}
        ${f.cert ? certTable(f.cert) : ""}
        ${f.jwt ? jwtRow(f.jwt) : ""}
        ${row("Description", descHtml(f.description || ""))}
        ${row("Risk", esc(f.risk || ""))}
        ${steps ? `<div class="frow"><span class="fk">Steps to reproduce</span><span class="fv"><ol class="steps">${steps}</ol></span></div>` : ""}
        ${row("Mitigation", esc(f.mitigation || ""))}
        <div class="ai-f"><button class="mini ai-analyze" data-fid="${esc(f.id)}">🤖 Analyze &amp; PoC</button><div class="ai-out"></div></div>
      </div>
    </details>`;
  }

  function fridaBlock(fr) {
    if (!fr || !fr.script) return "";
    const warn = (fr.warnings && fr.warnings.length)
      ? `<div class="frwarn">⚠️ ${fr.warnings.map(esc).join("<br>⚠️ ")}</div>` : "";
    const lines = (fr.script.match(/\n/g) || []).length + 1;
    const chips = (fr.hooks || []).map(h => `<span class="hookchip">${esc(h)}</span>`).join("");
    return `<div class="block bypass-block"><h2>⚡ One-click bypass</h2>
      <p class="lead">A single Frida script wired to <em>only</em> what this app actually uses — no wall of snippets to paste one by one.</p>
      ${chips ? `<div class="hookchips">Covers: ${chips}</div>` : ""}
      ${warn}
      <div class="run-steps">
        <div class="run-step">
          <div class="run-num">1</div>
          <div class="run-body"><b>Download the script</b>
            <div class="frbar">
              <button class="mini primary" id="dlfrida">⬇ shieldscope_bypass.js</button>
              <button class="mini" id="copyfrida">Copy script</button>
            </div>
          </div>
        </div>
        <div class="run-step">
          <div class="run-num">2</div>
          <div class="run-body"><b>Run it</b> (device connected, frida-server running)
            <div class="frcmd"><code>${esc(fr.command)}</code><button class="mini" id="copycmd">copy</button></div>
            <div class="cap">↳ what it does: launches the app and injects the bypass before it starts, so pinning/root checks never see the real values.</div>
          </div>
        </div>
      </div>
      <details class="frscript-wrap"><summary>View the generated script (${lines} lines)</summary>
        <pre class="frscript" id="frscript">${esc(fr.script)}</pre></details>
      <div class="fdyn ai-f">
        <h3>Dynamic — run &amp; AI bypass agent</h3>
        <p class="lead">Runs on a connected device/emulator (frida-server required). The AI agent writes its own scripts, runs them, and iterates — with Flutter-specific strategies.</p>
        <div class="frbar">
          <select id="fdevice"><option value="">(default USB)</option></select>
          <button class="mini" id="frunScript">▶ Run this script on device</button>
          <button class="mini" id="faiAgent">🤖 AI bypass agent</button>
        </div>
        <div id="fdynOut"></div>
      </div>
    </div>`;
  }

  function renderRun(o) {
    if (!o) return "";
    if (o.error && !o.iterations) return `<div class='aierr'>${esc(o.error)}</div>`;
    if (o.iterations) {
      const iters = o.iterations.map(it => {
        const con = (it.run.console || []).slice(0, 20).join("\n");
        return `<details class="guide"><summary><span class="gtitle">Iteration ${it.iter} — ${esc(it.verdict)}</span></summary>
          <div class="gbody">
            ${it.run.errors && it.run.errors.length ? `<div class='aierr'>${esc(it.run.errors.join("\n"))}</div>` : ""}
            <h4>Console</h4><pre class="frscript">${esc(con || "(none)")}</pre>
            <h4>Script</h4><pre class="frscript">${esc(it.script)}</pre>
          </div></details>`;
      }).join("");
      return `<div class="${o.confirmed ? "aiout" : "frwarn"}" style="margin:8px 0">
        ${o.confirmed ? "✓ hooks installed" : "· not confirmed yet"}${o.flutter ? " · Flutter mode" : ""}. ${esc(o.note || "")}</div>${iters}`;
    }
    // single run
    const con = (o.console || []).join("\n");
    return `<div class="${o.ok ? "aiout" : "frwarn"}" style="margin:8px 0">${o.ok ? "✓ loaded" : "· "+esc(o.error||"failed")}${(o.markers||[]).length ? " — "+esc(o.markers.join(" | ")) : ""}</div>
      ${con ? `<pre class="frscript">${esc(con)}</pre>` : ""}`;
  }

  function wireFrida(fr) {
    if (!fr || !fr.script) return;
    const dl = $("#dlfrida"), cf = $("#copyfrida"), cc = $("#copycmd");
    // dynamic: device list + run + AI agent
    const dev = $("#fdevice"), runBtn = $("#frunScript"), agent = $("#faiAgent"), out = $("#fdynOut");
    if (dev) fetch("/api/ai/frida/devices").then(r => r.json()).then(j => {
      (j.devices || []).forEach(d => { const o = document.createElement("option"); o.value = d.id; o.textContent = `${d.name} (${d.type})`; dev.appendChild(o); });
    }).catch(() => {});
    const pkg = () => (lastResult && lastResult.meta && lastResult.meta.package) || "";
    if (runBtn) runBtn.onclick = async () => {
      out.innerHTML = "<span class='spinner'></span> injecting…";
      try {
        const r = await (await fetch("/api/ai/frida/run", { method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ package: pkg(), script: fr.script, device_id: dev.value }) })).json();
        out.innerHTML = renderRun(r);
      } catch (e) { out.innerHTML = `<div class='aierr'>${esc(String(e))}</div>`; }
    };
    if (agent) agent.onclick = async () => {
      out.innerHTML = "<span class='spinner'></span> AI agent working (writing, running, refining)…";
      try {
        const r = await (await fetch("/api/ai/frida/bypass", { method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ result: lastResult, package: pkg(), goal: "ssl", device_id: dev.value }) })).json();
        out.innerHTML = r.enabled === false ? "<div class='aierr'>Configure an AI model above first.</div>" : renderRun(r);
      } catch (e) { out.innerHTML = `<div class='aierr'>${esc(String(e))}</div>`; }
    };
    if (dl) dl.onclick = () => {
      const blob = new Blob([fr.script], { type: "application/javascript" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = fr.filename || "shieldscope_bypass.js";
      a.click(); URL.revokeObjectURL(a.href);
    };
    if (cf) cf.onclick = () => copy(fr.script, cf);
    if (cc) cc.onclick = () => copy(fr.command, cc);
  }
  function copy(text, btn) {
    navigator.clipboard.writeText(text).then(() => {
      const t = btn.textContent; btn.textContent = "✓ copied";
      setTimeout(() => btn.textContent = t, 1200);
    });
  }

  function wireIpc() {
    document.querySelectorAll(".cpoc").forEach(b => b.onclick = () => copy(b.dataset.poc, b));
  }

  // ---- report export (fully client-side / offline) ----
  function download(name, text, mime) {
    const blob = new Blob([text], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = name; a.click();
    URL.revokeObjectURL(a.href);
  }
  function baseName(d) {
    return "shieldscope_" + (d.file && d.file.name ? d.file.name.replace(/\.[^.]+$/, "") : "report");
  }
  function wireExport(d) {
    const j = $("#exJson"), s = $("#exSarif"), h = $("#exHtml");
    if (j) j.onclick = () => download(baseName(d) + ".json", JSON.stringify(d, null, 2), "application/json");
    if (s) s.onclick = () => download(baseName(d) + ".sarif", JSON.stringify(buildSarif(d), null, 2), "application/json");
    if (h) h.onclick = () => download(baseName(d) + ".html", buildHtmlReport(d), "text/html");
    const pdf = $("#exPdf");
    if (pdf) pdf.onclick = () => {
      const w = window.open("", "_blank");
      if (!w) { alert("Allow pop-ups to export PDF, or use ⬇ HTML then print to PDF."); return; }
      w.document.open(); w.document.write(buildHtmlReport(d)); w.document.close();
      w.onload = () => { w.focus(); w.print(); };
      setTimeout(() => { try { w.focus(); w.print(); } catch (e) {} }, 600);
    };
    const b = $("#exBurp"), t = $("#exTargets");
    if (b) b.onclick = () => download(baseName(d) + "_burp_scope.json", JSON.stringify(buildBurpScope(d), null, 2), "application/json");
    if (t) t.onclick = () => download(baseName(d) + "_targets.txt", buildTargets(d), "text/plain");
  }

  function allFindings(d) {
    let f = (d.extra || []).concat(d.findings || []);
    (d.root && d.root.mechanisms || []).forEach(m => f.push(mechAsFinding(m, "root")));
    (d.ssl && d.ssl.mechanisms || []).forEach(m => f.push(mechAsFinding(m, "ssl")));
    return f;
  }
  function mechAsFinding(m, kind) {
    return { id: (kind + "-" + m.id), title: (kind === "root" ? "Root/JB: " : "SSL pinning: ") + m.name,
      severity: "info", category: kind, masvs: m.masvs, location: m.evidence || "",
      description: m.desc, risk: "", reproduce: [], mitigation: "" };
  }
  const SEV2SARIF = { high: "error", medium: "warning", low: "note", info: "none" };
  function buildSarif(d) {
    const fs = allFindings(d);
    const rules = {}, results = [];
    fs.forEach(f => {
      rules[f.id] = rules[f.id] || { id: f.id, name: f.title,
        shortDescription: { text: f.title },
        properties: { category: f.category, masvs: f.masvs || "" } };
      results.push({
        ruleId: f.id, level: SEV2SARIF[f.severity] || "note",
        message: { text: (f.description || f.title) + (f.risk ? "\nRisk: " + f.risk : "") },
        locations: [{ physicalLocation: { artifactLocation: { uri: (f.location || "app").toString() } } }],
        properties: { severity: f.severity, masvs: f.masvs || "", evidence: f.evidence || "" }
      });
    });
    return { $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
      runs: [{ tool: { driver: { name: "ShieldScope", informationUri: "https://owasp.org/mas/",
        version: "1.0", rules: Object.values(rules) } }, results }] };
  }

  function buildHtmlReport(d) {
    const m = d.meta || {}, s = d.signing || {};
    const fs = (d.extra || []).concat(d.findings || []);
    const sevCount = k => fs.filter(f => f.severity === k).length;
    const row = (k, v) => v == null ? "" : `<tr><td>${esc(k)}</td><td>${esc(String(v))}</td></tr>`;
    const fCard = f => `<div class="f sev-${esc(f.severity)}">
      <h3>${esc(f.title)} <span class="s">${esc(f.severity)}</span> ${f.masvs ? `<span class="mv">${esc(f.masvs)}</span>` : ""}</h3>
      ${f.location ? `<p><b>Location:</b> <code>${esc(f.location)}</code></p>` : ""}
      ${f.evidence ? `<p><b>Evidence:</b></p><pre>${esc(f.evidence)}</pre>` : ""}
      ${f.description ? `<p><b>Description:</b> ${esc(f.description)}</p>` : ""}
      ${f.risk ? `<p><b>Risk:</b> ${esc(f.risk)}</p>` : ""}
      ${(f.reproduce && f.reproduce.length) ? `<p><b>Steps:</b></p><ol>${f.reproduce.map(x => `<li>${esc(x)}</li>`).join("")}</ol>` : ""}
      ${f.mitigation ? `<p><b>Mitigation:</b> ${esc(f.mitigation)}</p>` : ""}
    </div>`;
    const mechRow = (m2, kind) => `<li>${esc(m2.name)} <span class="mv">${esc(m2.masvs || "")}</span> — <i>${esc(m2.confidence || "")}</i></li>`;
    const order = { high: 0, medium: 1, low: 2, info: 3 };
    const fsSorted = fs.slice().sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
    return `<!doctype html><html><head><meta charset="utf-8"><title>ShieldScope report — ${esc(d.file.name)}</title>
<style>body{font:14px/1.55 -apple-system,Segoe UI,Roboto,Arial;margin:0;color:#1a2330;background:#fff}
header{background:#0b1220;color:#fff;padding:22px 32px}header h1{margin:0;font-size:22px}
main{max-width:960px;margin:0 auto;padding:24px 20px 60px}
table{border-collapse:collapse;width:100%;margin:8px 0 20px}td{border:1px solid #e2e8f0;padding:6px 10px;vertical-align:top}
td:first-child{color:#64748b;width:190px}h2{border-bottom:2px solid #e2e8f0;padding-bottom:6px;margin-top:32px}
.f{border:1px solid #e2e8f0;border-left:5px solid #94a3b8;border-radius:8px;padding:10px 16px;margin:10px 0}
.f.sev-high{border-left-color:#dc2626}.f.sev-medium{border-left-color:#f97316}.f.sev-low{border-left-color:#eab308}.f.sev-info{border-left-color:#3b82f6}
.f h3{margin:4px 0 8px;font-size:15px}.s{font-size:11px;text-transform:uppercase;background:#334155;color:#fff;padding:2px 8px;border-radius:10px}
.mv{font-size:11px;background:#0d9488;color:#fff;padding:2px 8px;border-radius:10px}
pre{background:#f1f5f9;border:1px solid #e2e8f0;border-radius:6px;padding:8px 10px;white-space:pre-wrap;word-break:break-all;font-size:12px}
code{background:#f1f5f9;padding:1px 5px;border-radius:4px}.kpi{display:inline-block;margin-right:16px;font-weight:700}
.disc{color:#64748b;font-size:12px;margin-top:30px;border-top:1px solid #e2e8f0;padding-top:12px}</style></head>
<body><header><h1>🛡️ ShieldScope report</h1><div>${esc(d.file.name)} · ${esc(d.file.sha256)}</div></header><main>
<p><span class="kpi" style="color:#dc2626">${sevCount("high")} high</span>
<span class="kpi" style="color:#f97316">${sevCount("medium")} medium</span>
<span class="kpi" style="color:#eab308">${sevCount("low")} low</span>
<span class="kpi">Score ${esc(d.score)} (${esc(d.rating)})</span></p>
<h2>Application</h2><table>
${row("Package / Bundle", m.package || m.bundle_id)}${row("Version", m.version_name || m.version)}
${row("min / target SDK", (m.min_sdk ?? "?") + " / " + (m.target_sdk ?? "?"))}
${row("Frameworks", (d.frameworks || []).map(f => f.name).join(", "))}
${row("Signing", s.schemes ? s.schemes.join("+") + (s.debug_cert ? " (DEBUG CERT!)" : "") : null)}
${row("Signer", s.subject)}${row("Key", s.key_algo ? (String(s.key_algo).toUpperCase() + " " + s.key_bits + "-bit / " + s.hash_algo) : null)}</table>
<h2>Hardening detected</h2>
<p><b>Root/JB detection:</b> ${d.root && d.root.implemented ? d.root.layers + " layer(s)" : "none"} ·
<b>SSL pinning:</b> ${d.ssl && d.ssl.implemented ? d.ssl.layers + " layer(s)" : "none"}</p>
<ul>${(d.root && d.root.mechanisms || []).map(x => mechRow(x, "root")).join("")}
${(d.ssl && d.ssl.mechanisms || []).map(x => mechRow(x, "ssl")).join("")}</ul>
<h2>Findings (${fs.length})</h2>${fsSorted.map(fCard).join("")}
${(d.ipc && d.ipc.length) ? `<h2>Exported IPC (${d.ipc.length})</h2><table><tr><td>Type</td><td>Component</td><td>PoC</td></tr>${d.ipc.map(r => `<tr><td>${esc(r.type)}</td><td>${esc(r.name)}${r.protected ? "" : " <b>[no perm]</b>"}</td><td><code>${esc(r.poc)}</code></td></tr>`).join("")}</table>` : ""}
<p class="disc">Generated by ShieldScope · offline static analysis · for authorized testing only. Static analysis can miss obfuscated/server-side logic and occasionally over-report.</p>
</main></body></html>`;
  }

  function renderGuide(g) {
    const needs = (g.needs||[]).map(n => `<span>${esc(n)}</span>`).join("");
    const steps = (g.steps||[]).map(s => `<li>${fmtStep(s)}</li>`).join("");
    const res = (g.resources||[]).map(r => `<a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.label)}</a>`).join("");
    return `<details class="guide">
      <summary><span class="gtitle">${esc(g.title)}</span><span class="diff ${esc(g.difficulty)}">${esc(g.difficulty)}</span></summary>
      <div class="gbody">
        ${needs ? `<h4>Prerequisites</h4><div class="needs">${needs}</div>` : ""}
        <h4>Steps</h4><ol class="steps">${steps}</ol>
        ${res ? `<h4>Resources</h4><div class="res">${res}</div>` : ""}
      </div>
    </details>`;
  }

  // wrap `backtick code` spans and preserve newlines within a step
  function fmtStep(s) {
    // a trailing "   — caption" (2+ spaces then a dash) explains, in plain words,
    // what the command just before it does; render it as a muted note beneath.
    let cap = "";
    const m = s.match(/\s{2,}[—–-]\s+(.+)$/);
    if (m) { cap = m[1]; s = s.slice(0, m.index); }
    let out = esc(s).replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`).replace(/\n/g, "<br>");
    if (cap) out += `<div class="cap">↳ what it does: ${esc(cap)}</div>`;
    return out;
  }

  function fmtSize(b) {
    if (b < 1024) return b + " B";
    if (b < 1048576) return (b/1024).toFixed(1) + " KB";
    return (b/1048576).toFixed(1) + " MB";
  }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  // ===================================================================
  //  Optional AI assist (additive; deterministic engine is unaffected)
  // ===================================================================
  let lastResult = null, aiEnabled = false;

  async function initAI() {
    const prov = $("#aiProvider"), base = $("#aiBaseUrl"), model = $("#aiModel"),
          key = $("#aiKey"), save = $("#aiSave"), tmo = $("#aiTimeout");
    if (!prov) return;
    try {
      const s = await (await fetch("/api/ai/status")).json();
      const c = s.config || {};
      prov.value = c.provider || "off"; base.value = c.base_url || "";
      model.value = c.model || ""; if (c.api_key === "***set***") key.placeholder = "(saved)";
      if (tmo) tmo.value = c.timeout || "";
      setAiStatus(s);
    } catch (e) { /* AI layer optional */ }
    if (save) save.onclick = async () => {
      setAiMsg("Saving…");
      try {
        const body = { provider: prov.value, base_url: base.value.trim(),
          model: model.value.trim() };
        if (key.value) body.api_key = key.value;
        if (tmo && tmo.value) body.timeout = parseInt(tmo.value, 10);
        const r = await (await fetch("/api/ai/config", { method: "POST",
          headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
        key.value = "";
        setAiStatus(r.probe ? Object.assign({ config: r.config }, r.probe) : r);
        setAiMsg(r.probe && r.probe.ok ? "✓ connected" : ("· " + ((r.probe && r.probe.detail) || r.error || "saved")));
        if (lastResult) render(lastResult);   // re-render to show AI buttons
      } catch (e) { setAiMsg("❌ " + e); }
    };
  }
  function setAiStatus(s) {
    aiEnabled = !!(s && s.enabled && (s.ok || s.reachable));
    const el = $("#aiStatus"); if (!el) return;
    if (!s.enabled) { el.textContent = "off"; el.className = "aistatus"; }
    else if (s.ok) { el.textContent = (s.provider || "on") + " ✓"; el.className = "aistatus on"; }
    else { el.textContent = (s.provider || "on") + " ?"; el.className = "aistatus warn"; }
    document.body.classList.toggle("ai-on", aiEnabled);
  }
  function setAiMsg(t) { const m = $("#aiMsg"); if (m) m.textContent = t; }

  // minimal, safe markdown -> html (headers, code, bold, lists)
  function mdToHtml(md) {
    const lines = String(md).split("\n"); let html = "", inList = false, inCode = false;
    const inline = s => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    for (let ln of lines) {
      if (/^```/.test(ln)) { inCode = !inCode; html += inCode ? "<pre class='aicode'>" : "</pre>"; continue; }
      if (inCode) { html += esc(ln) + "\n"; continue; }
      let m;
      if ((m = ln.match(/^(#{1,4})\s+(.*)/))) { if (inList) { html += "</ul>"; inList = false; }
        const lvl = Math.min(m[1].length + 2, 5); html += `<h${lvl}>${inline(m[2])}</h${lvl}>`; continue; }
      if ((m = ln.match(/^\s*[-*]\s+(.*)/)) || (m = ln.match(/^\s*\d+\.\s+(.*)/))) {
        if (!inList) { html += "<ul>"; inList = true; } html += `<li>${inline(m[1])}</li>`; continue; }
      if (inList) { html += "</ul>"; inList = false; }
      if (ln.trim()) html += `<p>${inline(ln)}</p>`;
    }
    if (inList) html += "</ul>"; if (inCode) html += "</pre>";
    return html;
  }

  function findFinding(d, id) {
    const pools = [d.extra || [], d.findings || []];
    for (const p of pools) { const f = p.find(x => x.id === id); if (f) return f; }
    for (const b of ["root", "ssl"]) for (const m of (d[b] && d[b].mechanisms) || [])
      if (m.id === id) return m;
    // API endpoints use value as key
    for (const e of (d.api && d.api.endpoints) || []) if (e.id === id || e.value === id) return e;
    return null;
  }

  function wireAI(d) {
    // per-finding analyze buttons
    document.querySelectorAll(".ai-analyze").forEach(btn => btn.onclick = async () => {
      const out = btn.parentElement.querySelector(".ai-out");
      const f = findFinding(d, btn.dataset.fid);
      if (!f) { out.innerHTML = "<em>finding not found</em>"; return; }
      btn.disabled = true; out.innerHTML = "<span class='spinner'></span> asking your model…";
      try {
        const r = await (await fetch("/api/ai/finding", { method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ finding: f, meta: d.meta }) })).json();
        out.innerHTML = r.ok ? `<div class='aiout'>${mdToHtml(r.markdown)}</div>`
          : `<div class='aierr'>AI: ${esc(r.error || "unavailable")}${r.enabled === false ? " — configure a model above." : ""}</div>`;
      } catch (e) { out.innerHTML = `<div class='aierr'>${esc(String(e))}</div>`; }
      btn.disabled = false;
    });
    // pentest plan button
    const plan = $("#aiPlan");
    if (plan) plan.onclick = async () => {
      const host = $("#aiPlanOut");
      host.innerHTML = "<span class='spinner'></span> building an app-specific plan…";
      try {
        const r = await (await fetch("/api/ai/plan", { method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ result: d }) })).json();
        host.innerHTML = r.ok ? `<div class='aiout'>${mdToHtml(r.markdown)}</div>`
          : `<div class='aierr'>AI: ${esc(r.error || "unavailable")}${r.enabled === false ? " — configure a model above." : ""}</div>`;
      } catch (e) { host.innerHTML = `<div class='aierr'>${esc(String(e))}</div>`; }
    };
  }

  // ---- AI chatbot ----
  function initChat() {
    const fab = $("#chatFab"), panel = $("#chatPanel"), close = $("#chatClose"),
          body = $("#chatBody"), text = $("#chatText"), send = $("#chatSend");
    if (!fab) return;
    const history = [];   // {role, content}
    fab.onclick = () => { panel.classList.toggle("hidden"); if (!panel.classList.contains("hidden")) text.focus(); };
    if (close) close.onclick = () => panel.classList.add("hidden");
    function add(role, html, cls) {
      const d = document.createElement("div");
      d.className = "chatmsg " + (cls || role);
      d.innerHTML = html;
      body.appendChild(d); body.scrollTop = body.scrollHeight;
      return d;
    }
    async function submit() {
      const q = text.value.trim();
      if (!q) return;
      text.value = "";
      add("user", esc(q));
      history.push({ role: "user", content: q });
      const pending = add("bot", "<span class='spinner'></span> thinking…");
      try {
        const r = await (await fetch("/api/ai/chat", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ messages: history, result: lastResult }) })).json();
        if (r.ok) {
          pending.innerHTML = mdToHtml(r.reply);
          history.push({ role: "assistant", content: r.reply });
        } else {
          pending.className = "chatmsg err";
          pending.innerHTML = "AI: " + esc(r.error || "unavailable") + (r.enabled === false ? " — configure a model in the AI assist panel." : "");
        }
      } catch (e) { pending.className = "chatmsg err"; pending.textContent = String(e); }
    }
    if (send) send.onclick = submit;
    if (text) text.addEventListener("keydown", e => {
      if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); }
    });
  }

  // small public API — render a previously saved result JSON
  window.ShieldScope = { render };
  initAI();
  initChat();
  initToolStatus();

  // ---- tool readiness banner (shown before scanning) ----
  async function initToolStatus() {
    const el = $("#toolStatus");
    if (!el) return;
    let rs;
    try {
      rs = await (await fetch("/api/tools")).json();
    } catch (e) { return; }
    if (!rs || !rs.level) return;
    readyInfo = rs;
    renderToolStatus(el, rs);
  }

  function renderToolStatus(el, rs) {
    const icon = { ready: "✅", partial: "⚠️", insufficient: "⛔" }[rs.level] || "ℹ️";
    const missing = (rs.tools || []).filter(t => !t.present);
    const present = (rs.tools || []).filter(t => t.present);
    const tierBadge = (t) => `<span class="ts-tier ts-${t.tier}">${t.tier}</span>`;
    let body = "";
    if (missing.length) {
      const isCmd = s => /^(setx|winget|export|pip|brew|sudo|apt|choco|scoop)\b/.test((s || "").trim());
      body += `<div class="ts-list"><h4>Missing — install to improve accuracy</h4>` +
        missing.map(t => {
          const steps = (t.steps && t.steps.length) ? t.steps : (t.install ? [t.install] : []);
          const stepsHtml = steps.length ? `<ol class="ts-steps">` + steps.map(s =>
            isCmd(s)
              ? `<li class="ts-cmd"><code>${esc(s)}</code><button class="mini ts-copy" data-cmd="${esc(s)}">copy</button></li>`
              : `<li>${fmtStep(s)}</li>`).join("") + `</ol>` : "";
          return `<div class="ts-row">
            <div class="ts-head">${tierBadge(t)} <strong>${esc(t.label)}</strong> <span class="ts-why">${esc(t.impact)}</span></div>
            ${stepsHtml}
          </div>`;
        }).join("") + `</div>`;
    }
    if (present.length) {
      body += `<div class="ts-present">Present: ${present.map(t => `<span class="ts-ok">${esc(t.label)}</span>`).join(" ")}</div>`;
    }
    el.innerHTML = `
      <div class="ts-banner ts-${rs.level}">
        <div class="ts-top">
          <span class="ts-icon">${icon}</span>
          <div class="ts-msg"><strong>${esc(rs.headline)}</strong><div class="ts-detail">${esc(rs.detail)}</div></div>
          ${missing.length ? `<button class="mini ts-toggle">details</button>` : ""}
        </div>
        <div class="ts-more hidden">${body}</div>
      </div>`;
    el.classList.remove("hidden");
    const toggle = el.querySelector(".ts-toggle"), more = el.querySelector(".ts-more");
    if (toggle && more) toggle.addEventListener("click", () => {
      more.classList.toggle("hidden");
      toggle.textContent = more.classList.contains("hidden") ? "details" : "hide";
    });
    el.querySelectorAll(".ts-copy").forEach(b =>
      b.addEventListener("click", () => copy(b.dataset.cmd, b)));
    // insufficient readiness is important — open it by default
    if (rs.level === "insufficient" && more) { more.classList.remove("hidden"); if (toggle) toggle.textContent = "hide"; }
  }
})();
