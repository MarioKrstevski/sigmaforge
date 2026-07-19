"use strict";
/* =============================================================================
   SIGMAFORGE — UI layer (app.js)
   Wires the three workspaces against the engine globals:
     DSParsers, DSEmitters, DSAnalyzer, DSBlueprints (loaded before this file).
   All engine access is guarded — a missing module degrades to a status
   message instead of crashing the app.
   ========================================================================== */
(function () {

  /* ---------------------------------------------------------------- helpers */
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.prototype.slice.call(document.querySelectorAll(sel));

  function debounce(fn, ms) {
    let t = null;
    return function () {
      const args = arguments;
      clearTimeout(t);
      t = setTimeout(() => fn.apply(null, args), ms);
    };
  }

  function download(filename, text) {
    try {
      const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1500);
    } catch (e) { /* non-fatal */ }
  }

  function copyText(text, btn) {
    const done = () => {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = "COPIED";
      setTimeout(() => { btn.textContent = orig; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(done);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch (e) { /* ignore */ }
      document.body.removeChild(ta);
      done();
    }
  }

  function setStatus(el, msg, kind) {
    if (!el) return;
    el.textContent = msg;
    el.classList.remove("ok", "err");
    if (kind) el.classList.add(kind);
  }

  function timeStamp() {
    return new Date().toLocaleTimeString([], { hour12: false });
  }

  /* --------------------------------------------------- line-number gutters */
  function bindGutter(textarea, gutter) {
    if (!textarea || !gutter) return;
    const refresh = () => {
      const lines = textarea.value.split("\n").length || 1;
      let out = "";
      for (let i = 1; i <= lines; i++) out += i + (i < lines ? "\n" : "");
      gutter.textContent = out || "1";
      gutter.scrollTop = textarea.scrollTop;
    };
    textarea.addEventListener("input", refresh);
    textarea.addEventListener("scroll", () => { gutter.scrollTop = textarea.scrollTop; });
    refresh();
    return refresh;
  }

  /* ------------------------------------------------------------ tab router */
  const TAB_META = {
    studio:   { title: "Multi-Directional Logic Studio",
                crumb: "SIGMAFORGE / Studio / Translation",
                badge: "4-WAY TRANSLATION" },
    analyzer: { title: "Telemetry & False-Positive Analyzer",
                crumb: "SIGMAFORGE / Analyzer / Signal Quality",
                badge: "LOGIC AUDIT" },
    gitops:   { title: "GitOps Pipeline Configurator",
                crumb: "SIGMAFORGE / GitOps / Detection-as-Code",
                badge: "CI/CD BLUEPRINTS" }
  };

  function initTabs() {
    const items = $$(".nav-item");
    const headerTitle = $("#header-title");
    const headerCrumb = $("#header-crumb");
    const headerBadge = $("#header-badge");

    items.forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.getAttribute("data-tab");
        items.forEach((b) => b.classList.toggle("active", b === btn));
        $$(".pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + tab));
        const meta = TAB_META[tab];
        if (meta) {
          if (headerTitle) headerTitle.textContent = meta.title;
          if (headerCrumb) headerCrumb.textContent = meta.crumb;
          if (headerBadge) headerBadge.textContent = meta.badge;
        }
      });
    });
  }

  /* ================================================================= TAB 1 */
  const LANG_LABEL = {
    sigma: "Sigma (YAML)",
    kql: "Microsoft Sentinel (KQL)",
    spl: "Splunk (SPL)",
    elastalert: "Elastalert2 (YAML)",
    lucene: "Lucene (query only)"
  };
  const PARSER_FN  = { sigma: "parseSigma", kql: "parseKQL", spl: "parseSPL", elastalert: "parseElastalert", lucene: "parseLucene" };
  const EMITTER_FN = { sigma: "emitSigma", kql: "emitKQL", spl: "emitSPL", elastalert: "emitElastalert", lucene: "emitLucene" };

  const inputEditor  = $("#input-editor");
  const outputEditor = $("#output-editor");
  const inputLang    = $("#input-lang");
  const outputLang   = $("#output-lang");
  const inputStatus  = $("#input-status");
  const outputStatus = $("#output-status");

  let refreshInputGutter = null;
  let refreshOutputGutter = null;

  function readMetaCtx() {
    return {
      product:     ($("#meta-product")  ? $("#meta-product").value.trim()  : ""),
      service:     ($("#meta-service")  ? $("#meta-service").value.trim()  : ""),
      category:    ($("#meta-category") ? $("#meta-category").value.trim() : ""),
      title:       ($("#meta-title")    ? $("#meta-title").value.trim()    : ""),
      description: ($("#meta-description") ? $("#meta-description").value.trim() : "")
    };
  }

  function countLeaves(node) {
    if (!node) return 0;
    if (window.DSCore && DSCore.walkLeaves) {
      let n = 0;
      DSCore.walkLeaves(node, () => { n++; });
      return n;
    }
    if (Array.isArray(node.rules)) {
      return node.rules.reduce((acc, r) => acc + countLeaves(r), 0);
    }
    return 1;
  }

  function setOutput(text) {
    if (!outputEditor) return;
    outputEditor.value = text;
    if (refreshOutputGutter) refreshOutputGutter();
  }

  function translate() {
    if (!inputEditor) return;
    const text = inputEditor.value;
    const from = inputLang ? inputLang.value : "kql";
    const to   = outputLang ? outputLang.value : "sigma";

    if (!text.trim()) {
      setOutput("");
      setStatus(inputStatus, "Ready.", null);
      setStatus(outputStatus, "Awaiting translation.", null);
      return;
    }

    if (!window.DSParsers || !window.DSEmitters) {
      setStatus(inputStatus, "engine module missing — translation engine not loaded yet", "err");
      setStatus(outputStatus, "engine module missing", "err");
      return;
    }

    if (from === to) {
      setOutput(text);
      setStatus(inputStatus, "✓ passthrough — input and output language match", "ok");
      setStatus(outputStatus, "note: same-language passthrough · " + timeStamp(), null);
      return;
    }

    let envelope;
    try {
      const parseFn = DSParsers[PARSER_FN[from]];
      if (typeof parseFn !== "function") throw new Error("parser for " + LANG_LABEL[from] + " unavailable");
      envelope = parseFn(text);
      const leaves = countLeaves(envelope && envelope.ast);
      let lsInfo = "";
      const ls = envelope && envelope.logsource;
      if (ls && (ls.category || ls.product)) {
        lsInfo = " · logsource: " + [ls.category, ls.product].filter(Boolean).join("/") +
          (ls.inferred ? " (inferred)" : "");
      }
      setStatus(inputStatus, "✓ parsed — " + leaves + " condition " + (leaves === 1 ? "leaf" : "leaves") + lsInfo, "ok");
    } catch (e) {
      setStatus(inputStatus, "parse error: " + (e && e.message ? e.message : String(e)), "err");
      setStatus(outputStatus, "translation halted · " + timeStamp(), "err");
      return;
    }

    try {
      const emitFn = DSEmitters[EMITTER_FN[to]];
      if (typeof emitFn !== "function") throw new Error("emitter for " + LANG_LABEL[to] + " unavailable");
      const result = emitFn(envelope, readMetaCtx());
      setOutput(typeof result === "string" ? result : String(result));
      const notes = (envelope && Array.isArray(envelope.notes) && envelope.notes.length)
        ? " · " + envelope.notes.length + " translator note" + (envelope.notes.length === 1 ? "" : "s")
        : "";
      setStatus(outputStatus, "emitted " + LANG_LABEL[to] + " · " + timeStamp() + notes, "ok");
    } catch (e) {
      setStatus(outputStatus, "emit error: " + (e && e.message ? e.message : String(e)), "err");
    }
  }

  const translateDebounced = debounce(translate, 250);

  function initStudio() {
    /* metadata context panel expand/collapse */
    const metaPanel = $("#meta-panel");
    const metaToggle = $("#meta-toggle");
    if (metaToggle && metaPanel) {
      metaToggle.addEventListener("click", () => {
        const open = metaPanel.classList.toggle("open");
        metaToggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
    }

    refreshInputGutter  = bindGutter(inputEditor, $("#input-gutter"));
    refreshOutputGutter = bindGutter(outputEditor, $("#output-gutter"));

    if (inputEditor) inputEditor.addEventListener("input", translateDebounced);
    if (inputLang)  inputLang.addEventListener("change", translateDebounced);
    if (outputLang) outputLang.addEventListener("change", translateDebounced);

    ["#meta-product", "#meta-service", "#meta-category", "#meta-title", "#meta-description"]
      .forEach((sel) => {
        const el = $(sel);
        if (el) el.addEventListener("input", translateDebounced);
      });

    const swapBtn = $("#swap-btn");
    if (swapBtn) {
      swapBtn.addEventListener("click", () => {
        if (!inputLang || !outputLang || !inputEditor || !outputEditor) return;
        const a = inputLang.value;
        inputLang.value = outputLang.value;
        outputLang.value = a;
        if (outputEditor.value.trim()) {
          inputEditor.value = outputEditor.value;
          if (refreshInputGutter) refreshInputGutter();
        }
        translate();
      });
    }

    const copyBtn = $("#copy-output");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        if (outputEditor && outputEditor.value) copyText(outputEditor.value, copyBtn);
      });
    }

    /* prefill starter query so first paint shows a live translation */
    if (inputEditor && !inputEditor.value) {
      inputEditor.value =
        'DeviceProcessEvents\n' +
        '| where FileName in~ ("powershell.exe", "pwsh.exe")\n' +
        '| where ProcessCommandLine has "-encodedcommand" or ProcessCommandLine has "-enc"';
      if (refreshInputGutter) refreshInputGutter();
    }
    translate();
  }

  /* ================================================================= TAB 2 */
  const SEVERITY_CLASS = {
    severe: "f-severe",
    amber: "f-amber",
    info: "f-info",
    pass: "f-pass"
  };
  const SEVERITY_ICON = {
    severe: "⚠",
    amber: "▲",
    info: "ℹ",
    pass: "✓"
  };

  function renderFinding(finding, index) {
    const card = document.createElement("article");
    card.className = "finding-card " + (SEVERITY_CLASS[finding.severity] || "f-info");
    card.style.animationDelay = (index * 60) + "ms";

    const icon = document.createElement("span");
    icon.className = "finding-icon";
    icon.textContent = finding.icon || SEVERITY_ICON[finding.severity] || "•";
    card.appendChild(icon);

    const title = document.createElement("div");
    title.className = "finding-title";
    title.textContent = finding.title || "(untitled finding)";
    card.appendChild(title);

    const msg = document.createElement("p");
    msg.className = "finding-msg";
    msg.textContent = finding.message || "";
    card.appendChild(msg);

    if (finding.detail) {
      const detail = document.createElement("p");
      detail.className = "finding-detail";
      detail.textContent = finding.detail;
      card.appendChild(detail);
    }

    if (Array.isArray(finding.evidence) && finding.evidence.length) {
      const ev = document.createElement("div");
      ev.className = "finding-evidence";
      finding.evidence.forEach((item) => {
        const chip = document.createElement("code");
        chip.className = "evidence-chip";
        chip.textContent = String(item);
        ev.appendChild(chip);
      });
      card.appendChild(ev);
    }
    return card;
  }

  function initAnalyzer() {
    const editor = $("#analyzer-editor");
    const status = $("#analyzer-status");
    const results = $("#analyzer-results");
    const btn = $("#analyze-btn");
    bindGutter(editor, $("#analyzer-gutter"));
    if (!btn) return;

    btn.addEventListener("click", () => {
      if (!results) return;
      results.textContent = "";

      const text = editor ? editor.value : "";
      if (!text.trim()) {
        setStatus(status, "nothing to analyze — paste a rule first", "err");
        return;
      }
      if (!window.DSAnalyzer || typeof DSAnalyzer.analyze !== "function") {
        setStatus(status, "engine module missing — analyzer not loaded yet", "err");
        return;
      }

      try {
        const findings = DSAnalyzer.analyze(text) || [];
        if (!findings.length) {
          const empty = document.createElement("div");
          empty.className = "results-empty";
          empty.textContent = "No findings returned — the analyzer produced no observations for this logic.";
          results.appendChild(empty);
        } else {
          findings.forEach((f, i) => results.appendChild(renderFinding(f, i)));
        }
        setStatus(status, "✓ " + findings.length + " finding" + (findings.length === 1 ? "" : "s") +
          " · " + timeStamp(), "ok");
      } catch (e) {
        setStatus(status, "analysis error: " + (e && e.message ? e.message : String(e)), "err");
      }
    });
  }

  /* ================================================================= TAB 3 */
  function baseName(path, fallback) {
    if (!path) return fallback;
    const parts = String(path).split("/");
    return parts[parts.length - 1] || fallback;
  }

  function initGitops() {
    const platform = $("#gitops-platform");
    const branch = $("#gitops-branch");
    const rulesDir = $("#gitops-rulesdir");
    const arch = $("#gitops-arch");
    const repo = $("#gitops-repo");
    const tenant = $("#gitops-tenant");
    const workspace = $("#gitops-workspace");
    const tenantLabel = $("#gitops-tenant-label");
    const workspaceLabel = $("#gitops-workspace-label");
    const format = $("#gitops-format");
    const clientId = $("#gitops-client");
    const subscription = $("#gitops-subscription");
    const rg = $("#gitops-rg");
    const tenantEditor = $("#tenant-editor");
    const tenantRows = $("#tenant-rows");
    const tenantAdd = $("#tenant-add");
    const btn = $("#generate-btn");
    const status = $("#gitops-status");
    const outputWrap = $("#gitops-output");
    const wfName = $("#bp-workflow-name");
    const wfCode = $("#bp-workflow-code");
    const ctName = $("#bp-controller-name");
    const ctCode = $("#bp-controller-code");

    let lastResult = null;
    let generatedOnce = false;

    /* platform-aware relabeling: the tenant/workspace inputs carry different
       deployment identities depending on the target backend. */
    function relabelForPlatform() {
      const p = platform ? platform.value : "sentinel";
      if (p === "elastalert") {
        if (tenantLabel) tenantLabel.textContent = "Cluster API URL";
        if (tenant) tenant.placeholder = "https://elastalert.example.com:8080";
        if (workspaceLabel) workspaceLabel.textContent = "Rules Namespace";
        if (workspace) workspace.placeholder = "default";
      } else {
        if (tenantLabel) tenantLabel.textContent = "Azure Tenant ID";
        if (tenant) tenant.placeholder = "00000000-0000-0000-0000-000000000000";
        if (workspaceLabel) workspaceLabel.textContent = "Sentinel Workspace Name/ID";
        if (workspace) workspace.placeholder = "sec-prod-workspace";
      }
      document.querySelectorAll(".field.sentinel-only").forEach((el) => {
        el.hidden = p !== "sentinel";
      });
      refreshTenantRowsForPlatform();
      updateTenantEditorVisibility();
    }

    function updateTenantEditorVisibility() {
      if (tenantEditor) tenantEditor.hidden = !(arch && arch.value === "multitenant");
    }

    /* ---- Tenant Registry editor (multi-tenant arch) ---- */
    const TENANT_FIELDS = [
      { key: "name", sentinel: "Tenant name (e.g. Client_A)", elastalert: "Tenant name (e.g. Client_A)" },
      { key: "tenantId", sentinel: "Azure Tenant ID", elastalert: "ElastAlert API URL" },
      { key: "subscriptionId", sentinel: "Subscription ID", elastalert: null },
      { key: "resourceGroup", sentinel: "Resource Group", elastalert: null },
      { key: "workspaceId", sentinel: "Workspace name/ID", elastalert: "Rules namespace" }
    ];

    function addTenantRow(prefill) {
      if (!tenantRows) return;
      const row = document.createElement("div");
      row.className = "tenant-row";
      TENANT_FIELDS.forEach((f) => {
        const input = document.createElement("input");
        input.type = "text";
        input.dataset.key = f.key;
        input.autocomplete = "off";
        if (prefill && prefill[f.key]) input.value = prefill[f.key];
        row.appendChild(input);
      });
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "mini-btn tenant-remove";
      rm.textContent = "✕";
      rm.title = "Remove tenant";
      rm.addEventListener("click", () => { row.remove(); regen(); });
      row.appendChild(rm);
      tenantRows.appendChild(row);
      refreshTenantRowsForPlatform();
    }

    function refreshTenantRowsForPlatform() {
      if (!tenantRows) return;
      const p = platform ? platform.value : "sentinel";
      tenantRows.querySelectorAll(".tenant-row").forEach((row) => {
        row.querySelectorAll("input").forEach((input) => {
          const spec = TENANT_FIELDS.find((f) => f.key === input.dataset.key);
          if (!spec) return;
          const label = spec[p];
          input.hidden = label === null;
          input.placeholder = label || "";
        });
      });
    }

    function collectTenants() {
      if (!tenantRows || !arch || arch.value !== "multitenant") return [];
      const out = [];
      tenantRows.querySelectorAll(".tenant-row").forEach((row) => {
        const t = {};
        row.querySelectorAll("input").forEach((input) => {
          if (input.dataset.key) t[input.dataset.key] = input.value.trim();
        });
        if (t.name) out.push(t);
      });
      return out;
    }

    function generate() {
      if (!window.DSBlueprints || typeof DSBlueprints.generate !== "function") {
        setStatus(status, "engine module missing — blueprint generator not loaded yet", "err");
        return;
      }
      try {
        lastResult = DSBlueprints.generate({
          platform: platform ? platform.value : "sentinel",
          branch: branch ? (branch.value.trim() || "main") : "main",
          rulesDir: rulesDir ? (rulesDir.value.trim() || "rules/") : "rules/",
          arch: arch ? arch.value : "single",
          repo: repo ? repo.value.trim() : "",
          tenantId: tenant ? tenant.value.trim() : "",
          workspaceId: workspace ? workspace.value.trim() : "",
          clientId: clientId ? clientId.value.trim() : "",
          subscriptionId: subscription ? subscription.value.trim() : "",
          resourceGroup: rg ? rg.value.trim() : "",
          ruleFormat: format ? format.value : "native",
          tenants: collectTenants()
        });
        if (wfName) wfName.textContent = lastResult.workflowPath || ".github/workflows/deploy.yml";
        if (ctName) ctName.textContent = lastResult.controllerPath || "scripts/deploy_rules.py";
        if (wfCode) wfCode.textContent = lastResult.workflowYml || "";
        if (ctCode) ctCode.textContent = lastResult.controllerPy || "";
        if (outputWrap) outputWrap.hidden = false;
        generatedOnce = true;
        setStatus(status, "✓ assets generated · " + timeStamp(), "ok");
      } catch (e) {
        setStatus(status, "generation error: " + (e && e.message ? e.message : String(e)), "err");
      }
    }

    if (btn) btn.addEventListener("click", generate);

    const regen = debounce(() => { if (generatedOnce) generate(); }, 250);
    [platform, branch, rulesDir, arch, repo, tenant, workspace,
     format, clientId, subscription, rg].forEach((el) => {
      if (!el) return;
      el.addEventListener("change", regen);
      el.addEventListener("input", regen);
    });
    if (tenantRows) tenantRows.addEventListener("input", regen);
    if (tenantAdd) tenantAdd.addEventListener("click", () => { addTenantRow(); regen(); });
    if (platform) platform.addEventListener("change", relabelForPlatform);
    if (arch) arch.addEventListener("change", updateTenantEditorVisibility);
    relabelForPlatform();

    const wfCopy = $("#bp-workflow-copy");
    const wfDl = $("#bp-workflow-dl");
    const ctCopy = $("#bp-controller-copy");
    const ctDl = $("#bp-controller-dl");

    if (wfCopy) wfCopy.addEventListener("click", () => {
      if (lastResult) copyText(lastResult.workflowYml || "", wfCopy);
    });
    if (wfDl) wfDl.addEventListener("click", () => {
      if (lastResult) download(baseName(lastResult.workflowPath, "deploy.yml"), lastResult.workflowYml || "");
    });
    if (ctCopy) ctCopy.addEventListener("click", () => {
      if (lastResult) copyText(lastResult.controllerPy || "", ctCopy);
    });
    if (ctDl) ctDl.addEventListener("click", () => {
      if (lastResult) download(baseName(lastResult.controllerPath, "deploy_rules.py"), lastResult.controllerPy || "");
    });
  }

  /* ------------------------------------------------------------------ boot */
  function boot() {
    initTabs();
    initStudio();
    initAnalyzer();
    initGitops();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
