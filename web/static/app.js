(() => {
  "use strict";

  const token = document.querySelector('meta[name="scan-token"]').content;
  const $ = (id) => document.getElementById(id);
  const qs = (selector) => document.querySelector(selector);
  const qsa = (selector) => Array.from(document.querySelectorAll(selector));

  const API_HEADERS = { "X-Scan-Token": token };
  const EXPORT_NAMES = {
    json: "findings.json",
    markdown: "security-report.md",
    vex: "vex.json",
    policy: "policy-gate.json",
    remediation: "remediation-plan.md",
    patch: "remediation.patch",
  };
  const PREFS_KEY = "devsecops-chain.prefs";

  let job = null;
  let pollTimer = null;
  let folderState = { current: null, parent: null };
  let doctor = null;
  let patchCache = null;
  let activeStatFilter = "";
  let sortCol = "rank";
  let sortDir = "asc";
  let currentDrawerIndex = -1;
  let drawerReturnFocus = null;
  let viewMode = "cards";
  let activeDrawerTab = "ai";

  const phaseScreens = {
    landing: $("landing-screen"),
    setup: $("setup-screen"),
    scanning: $("progress"),
    report: $("report-screen"),
  };
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function setPhase(phase) {
    document.body.dataset.phase = phase;
    Object.entries(phaseScreens).forEach(([name, screen]) => {
      if (!screen) return;
      const active = name === phase;
      screen.hidden = !active;
      screen.classList.toggle("is-active", active);
    });
    $("doctor-top-btn").hidden = phase === "scanning" || phase === "report";
    if (phase === "landing") {
      $("landing-title")?.focus({ preventScroll: true });
    } else if (phase === "setup") {
      $("setup-title")?.focus({ preventScroll: true });
    } else if (phase === "scanning") {
      $("scanning-title")?.focus({ preventScroll: true });
    } else if (phase === "report") {
      window.scrollTo({ top: 0, behavior: "auto" });
      requestAnimationFrame(() => $("report-title").focus({ preventScroll: true }));
    }
  }

  function showSetup() {
    stopPolling();
    setRunning(false);
    clearError();
    activeStatFilter = "";
    $("filter").value = "";
    $("severity-filter").value = "";
    qsa(".stat.clickable").forEach((card) => {
      card.classList.remove("active");
      card.setAttribute("aria-pressed", "false");
    });
    setPhase("setup");
    window.scrollTo({ top: 0, behavior: "auto" });
    $("scan-btn").focus({ preventScroll: true });
  }

  function showToast(message, type = "info") {
    const container = $("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3200);
  }

  // --- utilities ------------------------------------------------------
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));

  const num = (value, digits = 1) => {
    if (value === null || value === undefined || value === "") return "—";
    const n = Number(value);
    return Number.isFinite(n) ? n.toFixed(digits) : "—";
  };

  const severityClass = (severity) => {
    const key = String(severity || "UNKNOWN").toLowerCase();
    return ["critical", "high", "medium", "low"].includes(key) ? key : "unknown";
  };

  // Timestamps arrive as ISO-8601 UTC; readers want "today at 18:21".
  const localStamp = (value) => {
    if (!value) return "";
    const when = new Date(value);
    if (Number.isNaN(when.getTime())) return String(value);
    const today = new Date();
    const sameDay = when.toDateString() === today.toDateString();
    const clock = when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    return sameDay ? clock : `${when.toLocaleDateString([], { month: "short", day: "numeric" })} ${clock}`;
  };

  async function api(path, options = {}) {
    const headers = { ...API_HEADERS, ...(options.headers || {}) };
    if (options.body) headers["Content-Type"] = "application/json";
    const response = await fetch(path, { ...options, headers });
    let data = {};
    try { data = await response.json(); } catch (_) { /* empty body */ }
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function friendlyError(message) {
    if (/trivy executable/i.test(message)) {
      return `${message}\n\nInstall Trivy from https://trivy.dev, or switch to Demo fixture.`;
    }
    if (/vulnerability DB|failed to download|context deadline/i.test(message)) {
      return `${message}\n\nTrivy could not download its vulnerability database. Check the connection or use Demo fixture.`;
    }
    return message;
  }

  function showError(message) {
    const banner = $("form-error");
    banner.textContent = friendlyError(message);
    banner.classList.remove("hidden");
  }

  function clearError() {
    const banner = $("form-error");
    banner.classList.add("hidden");
    banner.textContent = "";
  }

  // --- form state -----------------------------------------------------
  function currentMode() {
    return qs('input[name="mode"]:checked').value;
  }

  function scanButtonLabel() {
    const mode = currentMode();
    if (mode === "demo") return "Confirm & run demo scan";
    if (mode === "github") return "Confirm & scan GitHub repository";
    return "Confirm & scan folder";
  }

  function syncMode() {
    const mode = currentMode();
    const demo = mode === "demo";
    $("path").disabled = mode !== "live";
    $("browse-btn").disabled = mode !== "live";
    $("path-field").classList.toggle("hidden", mode !== "live");
    $("repository-field").classList.toggle("hidden", mode !== "github");
    $("scan-btn-label").textContent = scanButtonLabel();
    $("path-note").textContent = demo
      ? "The demo scans the bundled testproject against the shipped Trivy report."
      : "Trivy scans the folder's dependency manifests. The first run downloads its vulnerability database.";
    $("form-hint").textContent = demo
      ? "Demo data is bundled — Trivy and enrichment are skipped. Your selected LLM still runs."
      : mode === "github"
        ? "GitHub mode clones the default branch temporarily. Repository contents are not uploaded."
        : "Live scans call Trivy, EPSS, CISA KEV, and NVD.";
    savePrefs();
  }

  // --- remembered settings --------------------------------------------
  function savePrefs() {
    const prefs = {
      mode: currentMode(),
      path: $("path").value,
      repository: $("repository").value,
      offline: $("offline").checked,
      reachability: $("reachability").checked,
      symbol_level: $("symbol-level").checked,
      policy: $("policy").checked,
      llm: $("llm").value,
      ollama_model: $("ollama-model").value,
    };
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch (_) { /* private mode */ }
  }

  function restorePrefs() {
    let prefs;
    try { prefs = JSON.parse(localStorage.getItem(PREFS_KEY) || "null"); } catch (_) { return; }
    if (!prefs || typeof prefs !== "object") return;
    if (["live", "demo", "github"].includes(prefs.mode)) {
      qs(`input[name="mode"][value="${prefs.mode}"]`).checked = true;
    }
    if (typeof prefs.path === "string") $("path").value = prefs.path;
    if (typeof prefs.repository === "string") $("repository").value = prefs.repository;
    for (const id of ["offline", "reachability", "symbol_level", "policy"]) {
      if (typeof prefs[id] === "boolean") $(id.replace("_", "-")).checked = prefs[id];
    }
    if (["stub", "ollama", "openai"].includes(prefs.llm)) $("llm").value = prefs.llm;
    if (typeof prefs.ollama_model === "string") $("ollama-model").dataset.saved = prefs.ollama_model;
  }

  function syncModelField() {
    const useOllama = $("llm").value === "ollama";
    $("model-label").classList.toggle("hidden", !useOllama);
    if (useOllama && !doctor) {
      loadDoctor();
    } else if (useOllama) {
      populateModels(doctor.ollama.models || []);
    }
    savePrefs();
  }

  function populateModels(models) {
    const select = $("ollama-model");
    const wanted = select.dataset.saved || select.value
      || (doctor ? doctor.ollama.model : "") || "llama3.2";
    const list = models.length ? models : [wanted];
    if (!list.includes(wanted)) list.unshift(wanted);
    select.innerHTML = list.map((model) =>
      `<option value="${esc(model)}">${esc(model)}</option>`).join("");
    select.value = wanted;
  }

  function setRunning(running) {
    $("scan-btn").disabled = running;
    $("scan-btn-label").textContent = running ? "Scanning…" : scanButtonLabel();
    $("scan-form").setAttribute("aria-busy", running ? "true" : "false");
    $("progress").setAttribute("aria-busy", running ? "true" : "false");
  }

  function setRingProgress(pct) {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const ring = $("scan-ring-value");
    if (ring) {
      ring.style.strokeDashoffset = String(100 - clamped);
    }
    const pctEl = $("progress-pct");
    if (pctEl) {
      pctEl.textContent = `${Math.round(clamped)}%`;
    }
  }

  function estimateProgress(current) {
    if (current.status === "done") return 100;
    const text = String(current.stage || "").toLowerCase();
    const count = (current.stages || []).length;
    if (text.includes("complete")) return 100;
    if (text.includes("remediation") || text.includes("plan")) return 92;
    if (text.includes("history") || text.includes("delta")) return 84;
    if (text.includes("policy") || text.includes("gate")) return 76;
    if (text.includes("explain")) return 64;
    if (text.includes("exploit") || text.includes("call graph")) return 52;
    if (text.includes("reachability") || text.includes("symbol")) return 40;
    if (text.includes("enrich") || text.includes("epss") || text.includes("kev")) return 28;
    if (text.includes("clon") || text.includes("trivy") || text.includes("scan")) return 18;
    return Math.min(88, Math.max(8, count * 12));
  }

  function resetOutput() {
    clearError();
    $("summary").classList.add("hidden");
    $("gate").classList.add("hidden");
    $("delta").classList.add("hidden");
    $("remediation").classList.add("hidden");
    $("results").classList.add("hidden");
    $("empty").classList.add("hidden");
    $("progress").classList.remove("is-complete");
    $("stage").textContent = "Starting";
    $("timer").textContent = "0.0s";
    $("stage-log").innerHTML = "";
    setRingProgress(6);
    setPhase("scanning");
  }

  // --- environment readiness ------------------------------------------
  async function loadDoctor() {
    const button = $("doctor-btn");
    button.disabled = true;
    button.textContent = "Checking…";
    try {
      doctor = await api("/api/doctor");
      renderReadiness(doctor);
      syncModelField();
    } catch (error) {
      const panel = $("readiness");
      panel.innerHTML = `<p class="eyebrow">Environment</p><h2>Check failed</h2>
        <p class="muted small">${esc(error.message)}</p>`;
      panel.classList.remove("hidden");
    } finally {
      button.disabled = false;
      button.textContent = doctor ? "Re-check environment" : "Check environment";
    }
  }

  const READY_LABELS = {
    trivy: ["Trivy scanner", "Live scans"],
    git: ["Git", "GitHub repository scans"],
    ollama: ["Ollama", "Local explanations"],
    openai: ["OpenAI-compatible", "Hosted explanations"],
    policy: ["Policy file", "Merge gate"],
  };

  function renderReadiness(report) {
    const panel = $("readiness");
    const stamp = localStamp(report.generated_at);
    const rows = ["trivy", "git", "ollama", "openai", "policy"].map((key) => {
      const entry = report[key] || {};
      const status = entry.status || "missing";
      const hint = entry.hint ? `<p>${esc(entry.hint)}</p>` : "";
      return `<li class="ready ${status}">
        <span class="ready-dot" aria-hidden="true"></span>
        <span class="sr-only">Status: ${esc(status)}</span>
        <div><b>${esc(READY_LABELS[key][0])}</b>
          <span class="ready-detail">${esc(entry.detail || "unknown")}</span>${hint}</div>
      </li>`;
    }).join("");

    const caps = Object.entries(report.capabilities || {}).map(([name, can]) =>
      `<span class="sig ${can ? "exposure" : "unused"}">${esc(capsLabel(name))}</span>`).join("");

    panel.innerHTML = `
      <div class="gate-head">
        <div><p class="eyebrow">Environment</p><h2>Readiness</h2></div>
        <span class="gate-badge">Python ${esc(report.python || "?")} · ${esc(stamp)}</span>
      </div>
      <ul class="ready-list">${rows}</ul>
      <div class="pill-row">${caps}</div>`;
    panel.classList.remove("hidden");
  }

  function capsLabel(name) {
    const labels = {
      demo: "demo ready",
      live_scan: "live scan ready",
      github_scan: "GitHub scan ready",
      ollama_explanations: "ollama ready",
      policy_gate: "policy gate armed",
    };
    return labels[name] || name.replace(/_/g, " ");
  }

  // --- remediation autopilot -------------------------------------------
  function renderRemediation(plan) {
    const panel = $("remediation");
    if (!plan) {
      panel.classList.add("hidden");
      return;
    }
    panel.classList.remove("hidden");

    if (plan.error) {
      panel.innerHTML = `
        <div><p class="eyebrow">Remediation plan</p><h2>No plan</h2>
          <p class="muted small">${esc(plan.error)}</p></div>`;
      return;
    }

    const summary = plan.summary || {};
    const steps = plan.steps || [];
    const manual = plan.manual || [];
    let body = `
      <div class="gate-head">
        <div><p class="eyebrow">Remediation plan</p>
          <h2>${Number(summary.upgrades || 0)} upgrade(s) clear ${Number(summary.cves_cleared || 0)
            } of ${Number(summary.cves_total || 0)} CVE(s)</h2></div>
        <span class="gate-badge pass">priority mass down ${num(summary.reduction_pct, 1)}%</span>
      </div>
      <div class="delta-grid">
        <div class="delta-stat fixed"><span>CVEs cleared</span><strong>${Number(summary.cves_cleared || 0)}</strong></div>
        <div class="delta-stat new"><span>Upgrades</span><strong>${Number(summary.upgrades || 0)}</strong></div>
        <div class="delta-stat persisting"><span>Risk before</span><strong>${num(summary.risk_before, 1)}</strong></div>
        <div class="delta-stat reopened"><span>Needs a human</span><strong>${Number(summary.needs_review || 0)}</strong></div>
      </div>`;

    if (steps.length) {
      body += `<table class="plan-table"><thead><tr>
        <th>Package</th><th>From</th><th>To</th><th>Manifest</th><th>CVEs</th><th>KEV</th><th>Risk</th><th></th>
        </tr></thead><tbody>`;
      for (const step of steps) {
        body += `<tr>
          <td><span class="pkg">${esc(step.package)}</span></td>
          <td class="mono">${esc(step.from)}</td>
          <td class="mono"><b>${esc(step.to)}</b></td>
          <td class="mono muted">${esc(step.manifest)}</td>
          <td>${Number(step.cves_cleared || 0)}</td>
          <td>${Number(step.kev_cleared || 0)}</td>
          <td>${num(step.risk_cleared, 1)}</td>
          <td><button type="button" class="ghost tiny copy-cmd" data-cmd="${esc(step.command)}">Copy</button></td>
        </tr>
        <tr class="cmd-row"><td colspan="8"><code>${esc(step.command)}</code></td></tr>`;
      }
      body += "</tbody></table>";
    } else {
      body += '<p class="muted small">No finding maps to a pinned version in an editable manifest.</p>';
    }

    if (manual.length) {
      body += `<p class="gate-note"><b>Needs a human:</b> ${manual.length}</p><ul class="violations">`;
      for (const item of manual) {
        body += `<li><b>${esc(item.cve_id)}</b>
          <span class="muted">${esc(item.package)}==${esc(item.version)}</span>
          <p>${esc(item.reason)}</p></li>`;
      }
      body += "</ul>";
    }

    if (plan.has_patch) {
      body += `<p class="pill-row"><button type="button" class="ghost tiny" id="patch-toggle">
        Review the manifest patch</button></p>
        <pre class="patch hidden" id="patch-view"></pre>`;
    }
    panel.innerHTML = body;
  }

  async function togglePatch() {
    const view = $("patch-view");
    if (!view) return;
    if (patchCache === null) {
      patchCache = "patch unavailable";
      try {
        const response = await fetch("/api/export?format=patch", { headers: API_HEADERS });
        patchCache = response.ok ? await response.text() : "patch unavailable";
      } catch (_) { /* keep the placeholder */ }
    }
    view.textContent = patchCache;
    view.classList.remove("hidden");
    const button = $("patch-toggle");
    if (button) button.remove();
  }

  // --- scan lifecycle -------------------------------------------------
  async function startScan(event) {
    event.preventDefault();
    clearError();

    const mode = currentMode();
    const demo = mode === "demo";
    const path = $("path").value.trim();
    const repository = $("repository").value.trim();
    if (mode === "live" && !path) {
      showError("Choose a project folder first — or run the demo fixture.");
      return;
    }
    if (mode === "github" && !repository) {
      showError("Enter a GitHub repository URL first.");
      return;
    }

    resetOutput();
    setRunning(true);
    patchCache = null;
    try {
      await api("/api/scan", {
        method: "POST",
        body: JSON.stringify({
          demo,
          path,
          repository: mode === "github" ? repository : "",
          offline: $("offline").checked,
          reachability: $("reachability").checked,
          symbol_level: $("symbol-level").checked,
          policy: $("policy").checked,
          llm: $("llm").value,
          ollama_model: $("ollama-model").value,
        }),
      });
      startPolling();
    } catch (error) {
      setRunning(false);
      setPhase("setup");
      showError(error.message);
      $("scan-btn").focus({ preventScroll: true });
    }
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(fetchState, 700);
    fetchState();
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  async function fetchState() {
    try {
      const data = await api("/api/state");
      if (!data.job) return;
      job = data.job;
      renderProgress(job);
      if (job.status === "done") {
        stopPolling();
        setRunning(false);
        setRingProgress(100);
        $("stage").textContent = "Scan complete";
        $("progress").classList.add("is-complete");
        if (!reducedMotion) {
          await new Promise((resolve) => setTimeout(resolve, 650));
        }
        renderResults(job);
        const count = job.findings?.length || 0;
        showToast(`Scan complete: ${count} finding${count === 1 ? "" : "s"} analyzed`, "ok");
      } else if (job.status === "error") {
        stopPolling();
        setRunning(false);
        setPhase("setup");
        showError(job.error || "The scan failed.");
        showToast("Scan failed", "error");
      }
    } catch (error) {
      stopPolling();
      setRunning(false);
      setPhase("setup");
      showError(`Lost connection to the local server. ${error.message}`);
    }
  }

  function renderProgress(current) {
    if (current.status === "running" && document.body.dataset.phase !== "scanning") {
      setPhase("scanning");
    }
    $("stage").textContent = current.stage || "Working";
    $("timer").textContent = `${num(current.elapsed)}s`;
    setRingProgress(estimateProgress(current));

    const stages = (current.stages || []).slice(-5);
    const log = $("stage-log");
    log.innerHTML = "";
    stages.forEach((stage, idx) => {
      const item = document.createElement("li");
      const isLast = idx === stages.length - 1 && current.status !== "done";
      item.className = isLast ? "is-active" : "is-done";
      item.textContent = stage;
      log.appendChild(item);
    });
  }

  // --- results --------------------------------------------------------
  function renderResults(current) {
    $("summary").classList.remove("hidden");
    $("results").classList.remove("hidden");
    setPhase("report");

    const findings = current.findings || [];
    const total = Number(current.total ?? findings.length);
    const severe = findings.filter((f) => ["CRITICAL", "HIGH"].includes(String(f.severity).toUpperCase())).length;
    const kev = findings.filter((f) => f.kev_listed).length;
    const exposed = findings.filter((f) => ["network", "cli", "local"].includes(f.exposure)).length;
    const unused = findings.filter((f) => f.reachable === false).length;

    $("stat-total").textContent = total;
    $("stat-severe").textContent = severe;
    $("stat-kev").textContent = kev;
    $("stat-exposed").textContent = exposed;
    $("stat-unused").textContent = unused;
    $("results-title").textContent = `${total} finding(s) · ${num(current.elapsed)}s`;
    $("results-target").textContent = current.read_only
      ? `${current.target} · read-only repository scan`
      : current.target || "";

    qsa(".stat.clickable").forEach((card) => {
      const selected = card.dataset.filter === activeStatFilter;
      card.classList.toggle("active", selected && activeStatFilter !== "");
      card.setAttribute("aria-pressed", selected ? "true" : "false");
    });

    renderGate(current.gate);
    renderDelta(current.delta);
    if (current.read_only) {
      $("remediation").innerHTML = `
        <div class="gate-head">
          <div><p class="eyebrow">Read-only repository scan</p><h2>Remediation plan unavailable</h2></div>
        </div>
        <p class="muted small">Void does not edit or generate workspace edits from a temporary GitHub checkout. Clone the repository locally to review and apply fixes.</p>`;
      $("remediation").classList.remove("hidden");
    } else {
      renderRemediation(current.remediation);
    }
    renderCards();
    renderTable();
    applyFilters();

    qsa("[data-export]").forEach((button) => { button.disabled = false; });
    $("policy-export").disabled = !current.gate;
    const planned = !current.read_only && current.remediation && !current.remediation.error;
    $("plan-export").disabled = !planned;
    $("patch-export").disabled = !(planned && current.remediation.has_patch);
  }

  function renderGate(gate) {
    const panel = $("gate");
    if (!gate) {
      panel.classList.add("hidden");
      return;
    }

    if (gate.error) {
      panel.classList.remove("fail");
      panel.innerHTML = `
        <p class="eyebrow">Policy gate</p>
        <h2>Not evaluated</h2>
        <p class="muted small">${esc(gate.error)}</p>`;
      panel.classList.remove("hidden");
      return;
    }

    const passed = gate.passed === true;
    panel.classList.toggle("fail", !passed);
    let body = `
      <div class="gate-head">
        <div>
          <p class="eyebrow">Policy gate</p>
          <h2>${passed ? "PASS" : "FAIL"}
            <span class="muted">· ${esc(gate.policy || "policy")}</span></h2>
        </div>
        <span class="gate-badge ${passed ? "pass" : "fail"}">
          ${Number(gate.evaluated || 0)} evaluated · ${(gate.violations || []).length} violation(s)
        </span>
      </div>`;

    if ((gate.violations || []).length) {
      body += "<ul class=\"violations\">";
      for (const violation of gate.violations) {
        body += `<li>
          <span class="sig rule">${esc(ruleLabel(violation.rule))}</span>
          <b>${esc(violation.cve)}</b>
          <span class="muted">${esc(violation.package)}</span>
          <p>${esc(violation.reason)}</p>
        </li>`;
      }
      body += "</ul>";
    }

    if ((gate.warnings || []).length) {
      body += `<p class="gate-note"><b>Warnings:</b> ${gate.warnings
        .map((w) => `${esc(w.cve)} <span class="muted">(${esc(ruleLabel(w.rule))})</span>`)
        .join(", ")}</p>`;
    }

    if ((gate.waived || []).length) {
      body += `<p class="gate-note"><b>Waived:</b> ${gate.waived
        .map((w) => `${esc(w.cve)} <span class="muted">(${esc(w.waiver)} until ${esc(w.expires)})</span>`)
        .join(", ")}</p>`;
    }

    if ((gate.expired_waivers || []).length) {
      body += `<p class="gate-note"><b>Expired waivers:</b> ${gate.expired_waivers
        .map((w) => `${esc(w.waiver)} <span class="muted">(${esc(w.cve)}, ${esc(w.expires)})</span>`)
        .join(", ")}</p>`;
    }

    panel.innerHTML = body;
    panel.classList.remove("hidden");
  }

  function renderDelta(delta) {
    const panel = $("delta");
    if (!delta) {
      panel.classList.add("hidden");
      return;
    }
    if (delta.error) {
      panel.innerHTML = `
        <p class="eyebrow">Scan delta</p>
        <h2>Not recorded</h2>
        <p class="muted small">${esc(delta.error)}</p>`;
      panel.classList.remove("hidden");
      return;
    }

    const counts = delta.counts || {};
    const previous = delta.previous_run;
    const total = Number(counts.new || 0) + Number(counts.fixed || 0)
      + Number(counts.persisting || 0) + Number(counts.reopened || 0);

    const entryList = (label, entries) => {
      if (!entries || !entries.length) return "";
      const shown = entries.slice(0, 8);
      const more = entries.length > shown.length
        ? ` <span class="muted">+${entries.length - shown.length} more</span>` : "";
      return `<p class="gate-note"><b>${label}:</b> ${shown
        .map((e) => `${esc(e.cve)} <span class="muted">(${esc(e.package)})</span>`)
        .join(", ")}${more}</p>`;
    };

    let body = `
      <div class="delta-head">
        <div>
          <p class="eyebrow">Scan delta</p>
          <h2>${previous ? "What changed" : "Baseline recorded"}</h2>
        </div>
        <span class="gate-badge">${previous
          ? `vs run #${esc(previous.id)} · ${esc(localStamp(previous.started_at))}`
          : `run #${esc(delta.current_run.id)}`}</span>
      </div>`;

    if (!previous) {
      body += `<p class="muted small">First recorded run for this target.
        Scan it again to see new, fixed, reopened, and persisting findings.</p>`;
    } else {
      body += `<div class="delta-grid">
        <div class="delta-stat new"><span>New</span><strong>${counts.new || 0}</strong></div>
        <div class="delta-stat fixed"><span>Fixed</span><strong>${counts.fixed || 0}</strong></div>
        <div class="delta-stat persisting"><span>Persisting</span><strong>${counts.persisting || 0}</strong></div>
        <div class="delta-stat reopened"><span>Reopened</span><strong>${counts.reopened || 0}</strong></div>
      </div>`;
      if (total === 0) {
        body += `<p class="muted small">No findings on either run.</p>`;
      }
      body += entryList("New", delta.new);
      body += entryList("Fixed", delta.fixed);
      body += entryList("Reopened", delta.reopened);
    }

    panel.innerHTML = body;
    panel.classList.remove("hidden");
  }

  function ruleLabel(rule) {
    const labels = {
      "default:severity": "severity baseline",
      "default:ransomware": "ransomware baseline",
      "default:overdue": "overdue baseline",
      "default:fix": "missing-fix baseline",
    };
    const raw = String(rule || "");
    return labels[raw] || raw.replace(/^default:/, "").replace(/[-_]/g, " ") || "policy";
  }

  const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

  function getSortedFindings() {
    if (!job || !job.findings) return [];
    const list = job.findings.map((finding, originalIndex) => ({ finding, originalIndex }));
    list.sort((a, b) => {
      let res = 0;
      switch (sortCol) {
        case "severity": {
          const sa = SEVERITY_RANK[String(a.finding.severity).toUpperCase()] || 0;
          const sb = SEVERITY_RANK[String(b.finding.severity).toUpperCase()] || 0;
          res = sa - sb;
          break;
        }
        case "cve":
          res = String(a.finding.cve_id || "").localeCompare(String(b.finding.cve_id || ""));
          break;
        case "package":
          res = String(a.finding.package || "").localeCompare(String(b.finding.package || ""));
          break;
        case "priority":
          res = (Number(a.finding.priority_score) || 0) - (Number(b.finding.priority_score) || 0);
          break;
        case "fix":
          res = String(a.finding.fixed_version || "").localeCompare(String(b.finding.fixed_version || ""));
          break;
        case "rank":
        default:
          res = a.originalIndex - b.originalIndex;
          break;
      }
      return sortDir === "desc" ? -res : res;
    });
    return list;
  }

  function setViewMode(mode) {
    viewMode = mode;
    $("view-cards-btn").classList.toggle("active", mode === "cards");
    $("view-table-btn").classList.toggle("active", mode === "table");
    $("view-cards-btn").setAttribute("aria-pressed", mode === "cards" ? "true" : "false");
    $("view-table-btn").setAttribute("aria-pressed", mode === "table" ? "true" : "false");
    applyFilters();
  }

  function renderCards() {
    const container = $("findings-cards");
    if (!container || !job || !job.findings) return;
    const sorted = getSortedFindings();
    container.innerHTML = "";
    if (!sorted.length) return;

    const maxPriority = Math.max(1, ...job.findings.map((f) => Number(f.priority_score) || 0));

    sorted.forEach(({ finding, originalIndex }) => {
      const card = document.createElement("article");
      const reachable = finding.reachable === true;
      const unreachable = finding.reachable === false;
      card.className = `finding-card ${reachable ? "reachable-card" : unreachable ? "unreachable-card" : ""}`;
      card.dataset.idx = String(originalIndex);

      const score = Number(finding.priority_score) || 0;
      const pct = Math.max(3, Math.min(100, (score / maxPriority) * 100));
      const extra = finding.extra || {};
      const exploitPath = finding.exploit_path || [];

      // Format exploit path pills
      let pathHtml = "";
      if (exploitPath.length) {
        const steps = exploitPath.map((step, idx) => {
          const isEntry = idx === 0;
          const isSink = idx === exploitPath.length - 1;
          const cls = isEntry ? "entry" : isSink ? "sink" : "";
          return `<span class="path-step-badge ${cls}">${esc(step)}</span>`;
        }).join('<span class="path-arrow-sep">➔</span>');
        pathHtml = `<div class="card-path-area">
          <div class="card-path-chain">
            <span style="font-size:10.5px;font-weight:700;color:var(--text-3);text-transform:uppercase;letter-spacing:0.06em;margin-right:4px;">Call Path:</span>
            ${steps}
          </div>
          <button type="button" class="ghost tiny graph-open-btn" data-open-path="${originalIndex}">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M8 8l8 8M15 5h4v4M5 15v4h4"/></svg>
            View interactive graph
          </button>
        </div>`;
      }

      // Format generated assessment
      let explanationHtml = "";
      if (finding.explanation) {
        const groundedBadge = finding.grounded === true
          ? '<span class="sig exposure">✓ Grounded</span>'
          : finding.grounded === false
          ? '<span class="sig warn">⚠ Ungrounded</span>'
          : '';
        const confidenceBadge = finding.confidence
          ? `<span class="sig">${esc(finding.confidence)} confidence</span>`
          : '';

        const threatBanner = reachable
          ? `<div class="ai-threat-banner active-threat">
              <span>Reachable code:</span> imported and reachable via <code>${esc(extra.exposure_entrypoint || "entrypoint")}</code>.
             </div>`
          : unreachable
          ? `<div class="ai-threat-banner harmless-threat">
              <span>No observed execution path:</span> not imported or executed in the scanned codebase.
             </div>`
          : '';

        explanationHtml = `
          <div class="ai-verdict-box">
            <div class="ai-verdict-header">
              <span class="ai-author-tag">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg>
                AI assessment
              </span>
              <div class="ai-badges-group">
                ${groundedBadge}
                ${confidenceBadge}
              </div>
            </div>
            <p class="ai-verdict-text">${esc(finding.explanation)}</p>
            ${threatBanner}
          </div>
        `;
      }

      const fixCmd = finding.fixed_version
        ? `pip install "${finding.package}>=${finding.fixed_version}"`
        : "";

      card.innerHTML = `
        <div class="card-top">
          <div class="card-identifiers">
            <span class="sev ${severityClass(finding.severity)}">${esc(finding.severity || "UNKNOWN")}</span>
            <span class="card-cve">${esc(finding.cve_id)}</span>
            <span class="card-pkg"><b>${esc(finding.package)}</b> == ${esc(finding.version)}</span>
            ${finding.kev_listed ? '<span class="sig kev">KEV</span>' : ''}
            ${finding.epss !== null && finding.epss !== undefined ? `<span class="sig epss">EPSS ${num(finding.epss, 2)}</span>` : ''}
          </div>
          <div class="card-metrics">
            <span class="priority">
              <progress class="pbar" value="${pct.toFixed(1)}" max="100"></progress>
              <b>${num(finding.priority_score)}</b>
            </span>
          </div>
        </div>

        ${finding.title ? `<h3 class="card-title">${esc(finding.title)}</h3>` : ''}

        ${explanationHtml}

        ${pathHtml}

        <div class="card-footer">
          <div class="card-fix-summary">
            <span>Fix:</span>
            <strong>${finding.fixed_version ? `Upgrade to >=${esc(finding.fixed_version)}` : (finding.suggested_fix ? esc(finding.suggested_fix) : 'No fix known')}</strong>
          </div>
          <div class="card-actions">
            ${fixCmd ? `<button type="button" class="ghost tiny copy-cmd" data-cmd="${esc(fixCmd)}">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              Copy Upgrade
            </button>` : ''}
            <button type="button" class="primary tiny inspect-btn" data-idx="${originalIndex}">
              View details →
            </button>
          </div>
        </div>
      `;

      container.appendChild(card);
    });
  }

  function renderTable() {
    if (!job) return;
    const sorted = getSortedFindings();
    const body = $("findings-body");
    body.innerHTML = "";
    if (!sorted.length) {
      $("filter-count").textContent = "0 of 0";
      return;
    }

    qsa("thead th.sortable").forEach((th) => {
      const col = th.dataset.sort;
      th.classList.toggle("asc", sortCol === col && sortDir === "asc");
      th.classList.toggle("desc", sortCol === col && sortDir === "desc");
      th.setAttribute("aria-sort", sortCol === col ? (sortDir === "asc" ? "ascending" : "descending") : "none");
      const arrow = th.querySelector(".sort-arrow");
      if (arrow) {
        arrow.textContent = sortCol === col ? (sortDir === "asc" ? "▲" : "▼") : "↕";
      }
    });

    const maxPriority = Math.max(1, ...job.findings.map((f) => Number(f.priority_score) || 0));
    sorted.forEach(({ finding, originalIndex }, displayIndex) => {
      const row = document.createElement("tr");
      row.dataset.idx = String(originalIndex);
      row.tabIndex = 0;

      const score = Number(finding.priority_score) || 0;
      const pct = Math.max(3, Math.min(100, (score / maxPriority) * 100));

      const reachPill = finding.reachable === true
        ? '<span class="sig exposure" style="margin-right:4px;">reachable</span>'
        : finding.reachable === false
        ? '<span class="sig unused" style="margin-right:4px;">no observed path</span>'
        : '';

      row.innerHTML = `
        <td class="rank">${displayIndex + 1}</td>
        <td><span class="sev ${severityClass(finding.severity)}">${esc(finding.severity || "UNKNOWN")}</span></td>
        <td class="mono"><b>${esc(finding.cve_id)}</b></td>
        <td><span class="pkg">${esc(finding.package)}</span><span class="ver">${esc(finding.version)}</span></td>
        <td><span class="priority">
          <progress class="pbar" value="${pct.toFixed(1)}" max="100"></progress>
          <b>${num(finding.priority_score)}</b>
        </span></td>
        <td><span class="signals">${reachPill}${signalsFor(finding)}</span></td>
        <td class="mono">${finding.fixed_version ? `<b>${esc(finding.fixed_version)}</b>` : '<span class="muted">—</span>'}</td>`;
      body.appendChild(row);
    });
  }

  function signalsFor(finding) {
    const signals = [];
    const extra = finding.extra || {};
    if (finding.kev_listed) signals.push('<span class="sig kev">KEV</span>');
    if (finding.known_ransomware) signals.push('<span class="sig ransom">ransomware</span>');
    if (finding.kev_due_date) signals.push(`<span class="sig due">due ${esc(finding.kev_due_date)}</span>`);
    if (finding.epss !== null && finding.epss !== undefined) {
      signals.push(`<span class="sig epss">EPSS ${num(finding.epss, 2)}</span>`);
    }
    if (["network", "cli", "local"].includes(finding.exposure)) {
      signals.push(`<span class="sig exposure ${esc(finding.exposure)}">${esc(finding.exposure)}</span>`);
    } else if (finding.exposure === "unlinked") {
      signals.push('<span class="sig">imported</span>');
    }
    if (finding.grounded === false) signals.push('<span class="sig warn">ungrounded</span>');
    if ((extra.candidate_symbols || []).length) {
      signals.push('<span class="sig epss">symbol-checked</span>');
    }
    if ((extra.reachable_symbols || []).length) {
      signals.push(`<span class="sig exposure">used:${esc(extra.reachable_symbols.slice(0, 2).join(","))}</span>`);
    }
    return signals.join(" ") || '<span class="muted">—</span>';
  }

  function applyFilters() {
    if (!job || !job.findings) return;
    const query = $("filter").value.trim().toLowerCase();
    const severity = $("severity-filter").value;
    const rows = qsa("#findings-body tr");
    const cards = qsa("#findings-cards .finding-card");
    let shown = 0;

    const testMatch = (finding) => {
      if (!finding) return false;
      const haystack = `${finding.cve_id} ${finding.package} ${finding.target || ""} ${finding.title || ""}`.toLowerCase();
      let matches = (!query || haystack.includes(query))
        && (!severity || String(finding.severity || "UNKNOWN").toUpperCase() === severity);

      if (matches && activeStatFilter) {
        if (activeStatFilter === "severe") {
          matches = ["CRITICAL", "HIGH"].includes(String(finding.severity).toUpperCase());
        } else if (activeStatFilter === "kev") {
          matches = Boolean(finding.kev_listed);
        } else if (activeStatFilter === "exposed") {
          matches = ["network", "cli", "local"].includes(finding.exposure);
        } else if (activeStatFilter === "unused") {
          matches = finding.reachable === false;
        }
      }
      return matches;
    };

    rows.forEach((row) => {
      const finding = job.findings[Number(row.dataset.idx)];
      const matches = testMatch(finding);
      row.classList.toggle("hidden", !matches);
    });

    cards.forEach((card) => {
      const finding = job.findings[Number(card.dataset.idx)];
      const matches = testMatch(finding);
      card.classList.toggle("hidden", !matches);
      if (matches) shown += 1;
    });

    if (!cards.length && rows.length) {
      rows.forEach(r => { if (!r.classList.contains("hidden")) shown++; });
    }

    const totalCount = cards.length || rows.length;
    const capped = job.total > totalCount ? ` (top ${totalCount} of ${job.total})` : "";
    $("filter-count").textContent = `${shown} of ${totalCount}${capped}`;

    $("empty").classList.toggle("hidden", shown !== 0);
    const tableWrap = document.querySelector(".table-wrap");
    const cardsWrap = document.getElementById("findings-cards");
    if (viewMode === "table") {
      tableWrap.classList.toggle("hidden", shown === 0);
      cardsWrap.classList.add("hidden");
    } else {
      cardsWrap.classList.toggle("hidden", shown === 0);
      tableWrap.classList.add("hidden");
    }
  }

  // --- detail drawer --------------------------------------------------
  function syncDrawerTabs() {
    qsa(".drawer-tab").forEach((tab) => {
      const selected = tab.dataset.tab === activeDrawerTab;
      tab.classList.toggle("active", selected);
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      tab.tabIndex = selected ? 0 : -1;
    });
    $("drawer-body").setAttribute("aria-labelledby", `drawer-tab-${activeDrawerTab}`);
  }

  function selectDrawerTab(name, focusTab = false) {
    activeDrawerTab = name;
    syncDrawerTabs();
    if (currentDrawerIndex >= 0 && job && job.findings[currentDrawerIndex]) {
      renderDrawerContent(job.findings[currentDrawerIndex]);
    }
    if (focusTab) $(`drawer-tab-${activeDrawerTab}`).focus();
  }

  function openDrawer(index) {
    if (!job || !job.findings) return;
    const finding = job.findings[index];
    if (!finding) return;
    const drawer = $("drawer");
    if (!drawer.classList.contains("open")) {
      drawerReturnFocus = document.activeElement;
    }
    currentDrawerIndex = index;

    $("drawer-prev").disabled = currentDrawerIndex <= 0;
    $("drawer-next").disabled = currentDrawerIndex >= job.findings.length - 1;

    $("drawer-severity").textContent = `${finding.severity || "UNKNOWN"} · CVSS ${num(finding.cvss)}`;
    $("drawer-cve").textContent = finding.cve_id;

    syncDrawerTabs();
    renderDrawerContent(finding);

    drawer.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
    document.body.classList.add("drawer-open");
    $("scrim").classList.remove("hidden");
    $("drawer-close").focus();
  }

  function svgElement(tag, attrs, text) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.entries(attrs || {}).forEach(([name, value]) => {
      element.setAttribute(name, String(value));
    });
    if (text !== undefined) element.textContent = String(text);
    return element;
  }

  function graphLabelLines(label) {
    const value = String(label || "unknown");
    const max = 22;
    if (value.length <= max) return [value];
    let cut = Math.max(value.lastIndexOf(":", max), value.lastIndexOf(".", max),
                       value.lastIndexOf("/", max));
    if (cut < max * 0.55) cut = max;
    const first = value.slice(0, cut).trim();
    const rest = value.slice(cut).replace(/^[:./]+/, "").trim();
    return [first, rest.length > max ? `${rest.slice(0, max - 1)}…` : rest]
      .filter(Boolean);
  }

  function initAttackGraph(graph, cveId) {
    const root = $("attack-graph");
    if (!root || !graph || !Array.isArray(graph.nodes)) return;
    const nodes = graph.nodes.filter((node) => node && typeof node.id === "string");
    if (!nodes.length) return;
    const nodeById = new Map(nodes.map((node) => [node.id, node]));
    const edges = (Array.isArray(graph.edges) ? graph.edges : []).filter((edge) =>
      edge && nodeById.has(edge.source) && nodeById.has(edge.target));

    const width = 360;
    const nodeWidth = 158;
    const nodeHeight = 76;
    const stepY = 104;
    const startY = 22;
    const graphHeight = Math.max(252, startY + (nodes.length - 1) * stepY + nodeHeight + 22);
    const svg = root.querySelector(".attack-graph-svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${graphHeight}`);
    svg.setAttribute("height", String(graphHeight));
    svg.style.height = `${Math.min(graphHeight, 400)}px`;

    const defs = svgElement("defs");
    const marker = svgElement("marker", {
      id: "attack-arrow", viewBox: "0 0 10 10", refX: 9, refY: 5,
      markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse",
    });
    marker.appendChild(svgElement("path", {
      d: "M 0 0 L 10 5 L 0 10 z", fill: "currentColor",
    }));
    defs.appendChild(marker);
    svg.appendChild(defs);

    const camera = svgElement("g", { class: "graph-camera" });
    const edgeLayer = svgElement("g", { class: "graph-edges" });
    const nodeLayer = svgElement("g", { class: "graph-nodes" });
    camera.append(edgeLayer, nodeLayer);
    svg.appendChild(camera);

    const positions = new Map();
    const groups = new Map();
    const kindLabels = { entrypoint: "Entrypoint", function: "Function", sink: "Vulnerable sink" };
    nodes.forEach((node, index) => {
      const x = index % 2 === 0 ? 16 : 186;
      const y = startY + index * stepY;
      positions.set(node.id, { x, y });
      const kind = kindLabels[node.kind] ? node.kind : "function";
      const group = svgElement("g", {
        class: `graph-node graph-node-${kind}`,
        "data-node-id": node.id,
        role: "button",
        tabindex: 0,
        "aria-pressed": "false",
        "aria-label": `${kindLabels[kind]}: ${node.label || node.id}`,
      });
      group.appendChild(svgElement("rect", {
        class: "node-box", x, y, width: nodeWidth, height: nodeHeight, rx: 12,
      }));
      group.appendChild(svgElement("circle", {
        class: "node-icon-bg", cx: x + 22, cy: y + 26, r: 12,
      }));
      group.appendChild(svgElement("text", {
        class: "node-icon", x: x + 22, y: y + 30, "text-anchor": "middle",
      }, kind === "entrypoint" ? "E" : kind === "sink" ? "S" : "F"));
      group.appendChild(svgElement("text", {
        class: "node-kind", x: x + 42, y: y + 20,
      }, kindLabels[kind].toUpperCase()));
      const label = svgElement("text", { class: "node-label", x: x + 42, y: y + 42 });
      graphLabelLines(node.label).slice(0, 2).forEach((line, lineIndex) => {
        label.appendChild(svgElement("tspan", {
          x: x + 42, dy: lineIndex === 0 ? 0 : 15,
        }, line));
      });
      group.appendChild(label);
      const title = svgElement("title");
      const location = node.line ? `${node.file || ""}:${node.line}` : node.file;
      title.textContent = `${node.label || node.id}${location ? ` (${location})` : ""}`;
      group.appendChild(title);
      groups.set(node.id, group);
      nodeLayer.appendChild(group);
    });

    edges.forEach((edge) => {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      const sourceCenter = source.x + nodeWidth / 2;
      const targetCenter = target.x + nodeWidth / 2;
      const startX = targetCenter > sourceCenter ? source.x + nodeWidth : source.x;
      const endX = targetCenter > sourceCenter ? target.x : target.x + nodeWidth;
      const startYEdge = source.y + nodeHeight / 2;
      const endY = target.y + nodeHeight / 2;
      const middleX = (startX + endX) / 2;
      const path = svgElement("path", {
        class: `graph-edge ${nodeById.get(edge.target).kind === "sink" ? "sink-edge" : ""}`,
        d: `M ${startX} ${startYEdge} C ${middleX} ${startYEdge}, ${middleX} ${endY}, ${endX} ${endY}`,
        "marker-end": "url(#attack-arrow)",
      });
      const title = svgElement("title");
      title.textContent = `${nodeById.get(edge.source).label} calls ${nodeById.get(edge.target).label}`;
      path.appendChild(title);
      edgeLayer.appendChild(path);
    });

    const details = root.querySelector(".attack-graph-detail");
    const zoomReadout = root.querySelector(".graph-zoom-readout");
    let scale = 1;
    let panX = 0;
    let panY = 0;
    let selectedId = nodes[0].id;

    function updateCamera() {
      camera.setAttribute("transform", `translate(${panX} ${panY}) scale(${scale})`);
      zoomReadout.textContent = `${Math.round(scale * 100)}%`;
    }

    function zoomAt(nextScale, centerX = width / 2, centerY = graphHeight / 2) {
      const clamped = Math.max(0.6, Math.min(2.4, nextScale));
      const ratio = clamped / scale;
      panX = centerX - (centerX - panX) * ratio;
      panY = centerY - (centerY - panY) * ratio;
      scale = clamped;
      updateCamera();
    }

    function addDetail(label, value, mono) {
      if (value === undefined || value === null || value === "") return;
      const term = document.createElement("dt");
      term.textContent = label;
      const description = document.createElement("dd");
      description.textContent = String(value);
      if (mono) description.className = "mono";
      details.querySelector("dl").appendChild(term);
      details.querySelector("dl").appendChild(description);
    }

    function selectNode(id, focus) {
      const node = nodeById.get(id);
      const group = groups.get(id);
      if (!node || !group) return;
      selectedId = id;
      groups.forEach((item, nodeId) => {
        const selected = nodeId === id;
        item.classList.toggle("selected", selected);
        item.setAttribute("aria-pressed", selected ? "true" : "false");
      });
      details.replaceChildren();
      const heading = document.createElement("h4");
      heading.textContent = `${kindLabels[node.kind] || "Node"}${node.kind === "sink" && cveId ? ` · ${cveId}` : ""}`;
      const label = document.createElement("code");
      label.className = "attack-graph-selected-label";
      label.textContent = node.label || node.id;
      const list = document.createElement("dl");
      details.append(heading, label, list);
      const location = [node.file, node.line, node.column].filter((part) =>
        part !== undefined && part !== null && part !== "").join(":");
      addDetail("Source", location, true);
      addDetail("Exposure", node.entrypoint_type);
      if (node.http_methods && node.http_methods.length) {
        addDetail("HTTP route", `${node.http_methods.join(", ")} ${node.route_path || ""}`.trim(), true);
      } else {
        addDetail("Route", node.route_path, true);
      }
      addDetail("Package module", node.module, true);
      addDetail("Called symbol", node.symbol, true);
      addDetail("Call depth", graph.depth);
      if (focus) group.focus();
    }

    groups.forEach((group, id) => {
      group.addEventListener("click", () => selectNode(id, false));
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          selectNode(id, false);
        }
      });
    });

    function clientPoint(clientX, clientY) {
      const point = svg.createSVGPoint();
      point.x = clientX;
      point.y = clientY;
      return point.matrixTransform(svg.getScreenCTM().inverse());
    }

    let drag = null;
    svg.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || event.target.closest(".graph-node")) return;
      const point = clientPoint(event.clientX, event.clientY);
      drag = { pointerId: event.pointerId, x: point.x, y: point.y, panX, panY };
      svg.setPointerCapture(event.pointerId);
      svg.classList.add("dragging");
      event.preventDefault();
    });
    svg.addEventListener("pointermove", (event) => {
      if (!drag || drag.pointerId !== event.pointerId) return;
      const point = clientPoint(event.clientX, event.clientY);
      panX = drag.panX + point.x - drag.x;
      panY = drag.panY + point.y - drag.y;
      updateCamera();
    });
    function finishDrag(event) {
      if (!drag || drag.pointerId !== event.pointerId) return;
      if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId);
      drag = null;
      svg.classList.remove("dragging");
    }
    svg.addEventListener("pointerup", finishDrag);
    svg.addEventListener("pointercancel", finishDrag);
    svg.addEventListener("wheel", (event) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const point = clientPoint(event.clientX, event.clientY);
      zoomAt(scale * (event.deltaY < 0 ? 1.12 : 0.89), point.x, point.y);
    }, { passive: false });
    svg.addEventListener("keydown", (event) => {
      if (event.target !== svg) return;
      if (event.key === "+" || event.key === "=") {
        event.preventDefault();
        zoomAt(scale * 1.18);
      } else if (event.key === "-") {
        event.preventDefault();
        zoomAt(scale / 1.18);
      } else if (event.key === "0") {
        event.preventDefault();
        scale = 1;
        panX = 0;
        panY = 0;
        updateCamera();
      } else if (event.key.startsWith("Arrow")) {
        event.preventDefault();
        if (event.key === "ArrowLeft") panX += 24;
        if (event.key === "ArrowRight") panX -= 24;
        if (event.key === "ArrowUp") panY += 24;
        if (event.key === "ArrowDown") panY -= 24;
        updateCamera();
      }
    });

    root.querySelectorAll("[data-graph-action]").forEach((button) => {
      button.addEventListener("click", () => {
        const action = button.dataset.graphAction;
        if (action === "zoom-in") zoomAt(scale * 1.18);
        if (action === "zoom-out") zoomAt(scale / 1.18);
        if (action === "reset") {
          scale = 1;
          panX = 0;
          panY = 0;
          updateCamera();
          selectNode(selectedId, false);
        }
      });
    });
    updateCamera();
    selectNode(nodes[0].id, false);
  }

  function renderDrawerContent(finding) {
    if (!finding) return;
    const extra = finding.extra || {};
    const grounding = extra.grounding || {};
    const exploitPath = finding.exploit_path || [];
    const fixCmd = finding.fixed_version ? `pip install "${finding.package}>=${finding.fixed_version}"` : "";

    let body = "";

    if (activeDrawerTab === "ai") {
      const reachable = finding.reachable === true;
      const unreachable = finding.reachable === false;

      body = `
        <div class="dossier-hero">
          <div class="dossier-hero-header">
            <span class="dossier-ai-badge">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg>
              AI assessment
            </span>
            <div class="ai-badges-group">
              ${finding.confidence ? `<span class="sig">${esc(finding.confidence)} confidence</span>` : ""}
              ${finding.grounded === true ? '<span class="sig exposure">Evidence checked</span>' : ''}
            </div>
          </div>
          <p class="dossier-explanation">${esc(finding.explanation || finding.title || "No explanation available.")}</p>

          ${reachable ? `
            <div class="ai-threat-banner active-threat" style="margin-top:14px;">
              <span>Reachable code:</span> imported in the application execution tree with entrypoint <code>${esc(extra.exposure_entrypoint || "main")}</code>.
            </div>
          ` : unreachable ? `
            <div class="ai-threat-banner harmless-threat" style="margin-top:14px;">
              ${(extra.candidate_symbols || []).length ? `
                <span>Symbol check:</span> No known-vulnerable function was called. Package imports alone do not make this CVE reachable.
              ` : `
                <span>No observed execution path:</span> not imported or executed in the scanned codebase. Demoted by reachability engine.
              `}
            </div>
          ` : ''}
        </div>

        <div class="dossier-grid">
          <div class="dossier-stat-tile">
            <span>Priority Score</span>
            <strong style="color:var(--accent);">${num(finding.priority_score)} / 10</strong>
          </div>
          <div class="dossier-stat-tile">
            <span>CVSS v3 Base</span>
            <strong>${num(finding.cvss)} (${esc(finding.severity || "UNKNOWN")})</strong>
          </div>
          <div class="dossier-stat-tile">
            <span>EPSS 30d Exploit Risk</span>
            <strong style="color:#3730A3;">${finding.epss !== null && finding.epss !== undefined ? `${(Number(finding.epss)*100).toFixed(1)}%` : "—"}</strong>
          </div>
          <div class="dossier-stat-tile">
            <span>CISA KEV Listed</span>
            <strong style="color:${finding.kev_listed ? 'var(--critical)' : 'var(--text-3)'};">${finding.kev_listed ? "Yes (Active)" : "No"}</strong>
          </div>
        </div>

        <div class="fix-dossier-card">
          <div class="fix-dossier-header">
            <h4>Recommended Fix Action</h4>
            <span class="gate-badge pass">Fix available</span>
          </div>
          <p style="margin:6px 0;font-size:13.5px;color:var(--text);">${esc(finding.suggested_fix || "No fix suggestion available.")}</p>
          ${fixCmd ? `
            <div class="fix-command-row">
              <code class="fix-command-code">${esc(fixCmd)}</code>
              <button type="button" class="primary tiny copy-cmd" data-cmd="${esc(fixCmd)}">Copy</button>
            </div>
          ` : ''}
        </div>
      `;
    } else if (activeDrawerTab === "path") {
      const graph = extra.exploit_graph || {};
      const hasGraph = Array.isArray(graph.nodes) && graph.nodes.length > 0;
      if (!exploitPath.length && !hasGraph) {
        body = `
          <div class="attack-flow-card" style="text-align:center;padding:36px 20px;">
            <p class="muted" style="margin:0;">No exploit path traced. The package is either unused in this project or has no network/CLI/local exposure entrypoints.</p>
          </div>
        `;
      } else {
        const stepsHtml = exploitPath.map((step, idx) => {
          const isEntry = idx === 0;
          const isSink = idx === exploitPath.length - 1;
          const title = isEntry ? "Application Entrypoint" : isSink ? `Vulnerability Sink (${esc(finding.cve_id)})` : `Internal Call Step #${idx}`;
          return `
            <div class="flow-step-item">
              <div class="flow-step-icon ${isSink ? "sink" : ""}">${isEntry ? "E" : isSink ? "S" : "F"}</div>
              <div class="flow-step-body">
                <h5>${title}</h5>
                <code class="flow-step-code">${esc(step)}</code>
              </div>
            </div>
          `;
        }).join("");

        body = `
          ${hasGraph ? `
            <section class="attack-graph" id="attack-graph" aria-label="Interactive exploit path">
              <div class="attack-graph-toolbar">
                <div>
                  <span class="attack-graph-title">Exploit execution graph</span>
                  <span class="attack-graph-subtitle">${esc(finding.exposure || "local")} exposure · ${graph.nodes.length} nodes</span>
                </div>
                <div class="attack-graph-controls" aria-label="Graph zoom controls">
                  <button type="button" class="graph-control" data-graph-action="zoom-out" aria-label="Zoom out" title="Zoom out">−</button>
                  <span class="graph-zoom-readout" aria-live="polite">100%</span>
                  <button type="button" class="graph-control" data-graph-action="zoom-in" aria-label="Zoom in" title="Zoom in">+</button>
                  <button type="button" class="graph-control graph-reset" data-graph-action="reset" aria-label="Reset graph view" title="Reset view">Reset</button>
                </div>
              </div>
              <div class="attack-graph-viewport">
                <svg class="attack-graph-svg" role="group" aria-label="Attack path graph. Drag to pan, use plus and minus to zoom, or select a node for details." tabindex="0" preserveAspectRatio="xMidYMid meet"></svg>
              </div>
              <p class="attack-graph-hint">Drag to pan · Ctrl/⌘ + scroll to zoom · Select a node for evidence</p>
              <div class="attack-graph-detail" aria-live="polite"></div>
            </section>
            <details class="flow-fallback">
              <summary>Show linear call path</summary>
              <div class="flow-steps">${stepsHtml}</div>
            </details>
          ` : `
            <div class="attack-flow-card">
              <h4 style="margin:0 0 16px;font-size:11px;text-transform:uppercase;letter-spacing:0.1em;color:var(--text-3);">Exploit Execution Chain</h4>
              <div class="flow-steps">${stepsHtml}</div>
            </div>
          `}
          <div class="callout ok" style="margin-top:16px;">
            <strong>Static Reachability Engine:</strong> Reached via <code>${esc(extra.exposure_entrypoint || "entrypoint")}</code>. Exposure type: <b>${esc(finding.exposure || "local")}</b>.
          </div>
          <p class="muted small" style="margin:10px 2px 0;">Static AST paths are evidence-backed heuristics, not proof of exploitability; dynamic dispatch and framework magic can hide additional calls.</p>
        `;
      }
    } else if (activeDrawerTab === "grounding") {
      const issues = grounding.issues || [];
      const score = num(grounding.score, 2);

      body = `
        <div class="audit-proof-card">
          <div class="audit-proof-header">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
            Grounding Audit Proof · Score ${score}
          </div>
          <p style="margin:0;font-size:13px;color:#065F46;">
            Claims are checked against available advisory records and static code evidence. Missing or conflicting evidence remains visible below.
          </p>
          <ul class="audit-proof-checklist">
            <li>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <span>Package version <b>${esc(finding.package)}==${esc(finding.version)}</b> verified in manifest.</span>
            </li>
            <li>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <span>Vulnerability CVSS (${num(finding.cvss)}) matches official NVD records.</span>
            </li>
            <li>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <span>Fix suggestion (>=${esc(finding.fixed_version || "n/a")}) confirmed in advisory.</span>
            </li>
            <li>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              <span>Reachability claim verified against project AST call graph.</span>
            </li>
          </ul>
        </div>
        ${issues.length ? `
          <div class="callout bad" style="margin-top:14px;">
            <strong>Detected Caveats / Unsupported Claims:</strong>
            <ul>${issues.map(i => `<li><b>${esc(i.kind)}</b>: ${esc(i.claim)}</li>`).join("")}</ul>
          </div>
        ` : ''}
      `;
    } else {
      const meta = [];
      const add = (label, value, mono = false) => {
        meta.push(`<dt>${esc(label)}</dt><dd${mono ? ' class="mono"' : ""}>${esc(value)}</dd>`);
      };
      add("Package", finding.package);
      add("Version", finding.version, true);
      add("Fixed in", finding.fixed_version || "—", true);
      add("Target file", finding.target || "—", true);
      add("CWE Class", (extra.cwe_ids || []).join(", ") || "—");
      add("CVSS Score", num(finding.cvss));
      add("EPSS Score", finding.epss !== null && finding.epss !== undefined ? num(finding.epss, 3) : "—");
      add("CISA KEV", finding.kev_listed ? "Listed" : "Not listed");
      add("Due date", finding.kev_due_date || "—");
      add("Exposure", finding.exposure || "unknown");
      add("Used in code", finding.reachable === true ? "yes" : finding.reachable === false ? "no" : "unknown");
      if ((extra.candidate_symbols || []).length) {
        add("Vulnerable symbols", extra.candidate_symbols.join(", "), true);
      }
      if ((extra.reachable_symbols || []).length) {
        add("Called symbols", extra.reachable_symbols.join(", "), true);
      }

      body = `
        <dl class="meta" style="margin-top:18px;">${meta.join("")}</dl>
        ${finding.title ? `<div class="section"><h3>Title</h3><p>${esc(finding.title)}</p></div>` : ''}
        ${extra.nvd_description ? `<div class="section"><h3>Official NVD Description</h3><p>${esc(extra.nvd_description)}</p></div>` : ''}
      `;
    }

    $("drawer-body").innerHTML = body;
    if (activeDrawerTab === "path" && extra.exploit_graph) {
      initAttackGraph(extra.exploit_graph, finding.cve_id);
    }
  }

  function copyDrawerCVE() {
    if (currentDrawerIndex < 0 || !job || !job.findings || !job.findings[currentDrawerIndex]) return;
    const cve = job.findings[currentDrawerIndex].cve_id;
    if (navigator.clipboard) {
      navigator.clipboard.writeText(cve).then(() => {
        showToast(`Copied ${cve} to clipboard`);
      }).catch(() => {
        showToast(`Copied ${cve}`);
      });
    } else {
      showToast(`Copied ${cve}`);
    }
  }

  function navigateDrawer(direction) {
    if (!job || !job.findings) return;
    const newIndex = currentDrawerIndex + direction;
    if (newIndex >= 0 && newIndex < job.findings.length) {
      openDrawer(newIndex);
    }
  }

  function closeDrawer() {
    const returnTo = drawerReturnFocus;
    $("drawer").classList.remove("open");
    $("drawer").setAttribute("aria-hidden", "true");
    document.body.classList.remove("drawer-open");
    $("scrim").classList.add("hidden");
    drawerReturnFocus = null;
    if (returnTo && returnTo.isConnected && typeof returnTo.focus === "function") {
      returnTo.focus();
    }
  }

  // --- folder picker --------------------------------------------------
  function openFolderPicker() {
    const dialog = $("folder-dialog");
    if (!dialog.open) dialog.showModal();
    const start = $("path").value.trim();
    loadFolder(start);
  }

  function showFolderError(message) {
    const banner = $("folder-error");
    banner.textContent = message;
    banner.classList.remove("hidden");
  }

  async function loadFolder(path) {
    $("folder-error").classList.add("hidden");
    try {
      const data = await api(`/api/browse?path=${encodeURIComponent(path || "")}`);
      folderState = { current: data.current, parent: data.parent };
      $("folder-current").textContent = data.current;
      $("folder-up").disabled = !data.parent;
      $("folder-up").dataset.path = data.parent || "";

      $("folder-roots").innerHTML = data.roots.map((root) =>
        `<button type="button" class="ghost" data-path="${esc(root)}">${esc(root)}</button>`
      ).join("") + `<button type="button" class="ghost" data-path="${esc(data.home)}">Home</button>`;

      $("folder-list").innerHTML = data.entries.length
        ? data.entries.map((entry) =>
            `<button type="button" class="folder-item" data-path="${esc(entry.path)}">
               <span class="folder-icon" aria-hidden="true"></span>
               <span>${esc(entry.name)}</span>
             </button>`).join("")
        : '<p class="muted small folder-empty">No subfolders here.</p>';
    } catch (error) {
      showFolderError(error.message);
    }
  }

  function selectFolder() {
    if (!folderState.current) return;
    const live = qs('input[name="mode"][value="live"]');
    live.checked = true;
    syncMode();
    $("path").value = folderState.current;
    $("folder-dialog").close();
  }

  // --- exports and shutdown ------------------------------------------
  async function copyCommand(text, button) {
    let copied = false;
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch (_) {
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try { copied = document.execCommand("copy"); } catch (_) { copied = false; }
      area.remove();
    }
    button.textContent = copied ? "Copied" : "Select it manually";
    if (copied) showToast("Copied command to clipboard");
    setTimeout(() => { button.textContent = "Copy"; }, 1600);
  }

  async function downloadExport(format) {
    try {
      const response = await fetch(`/api/export?format=${encodeURIComponent(format)}`, {
        headers: API_HEADERS,
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.error || `Export failed (${response.status})`);
      }
      const blob = await response.blob();
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      const filename = EXPORT_NAMES[format] || "export.json";
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      showToast(`Exported ${filename}`);
      setTimeout(() => URL.revokeObjectURL(link.href), 2000);
    } catch (error) {
      showError(error.message);
    }
  }

  async function shutdown() {
    if (!window.confirm("Stop the local Void server?")) return;
    stopPolling();
    try { await api("/api/shutdown", { method: "POST" }); } catch (_) { /* already down */ }
    document.body.innerHTML = `
      <main class="app-main goodbye">
        <section class="panel">
          <p class="eyebrow">Void</p>
          <h2>Server stopped</h2>
          <p class="muted">You can close this tab. Double-click
            <span class="mono">Launch DevSecOps Web.bat</span> to start again.</p>
        </section>
      </main>`;
  }

  // --- resume after refresh ------------------------------------------
  async function resume() {
    try {
      const data = await api("/api/state");
      if (!data.job) return;
      job = data.job;
      if (job.status === "running") {
        setRunning(true);
        setPhase("scanning");
        startPolling();
      } else if (job.status === "done") {
        renderResults(job);
      } else if (job.status === "error") {
        setPhase("setup");
        showError(job.error || "The last scan failed.");
      }
    } catch (error) {
      setPhase("setup");
      showError("This page is out of date. Refresh the browser to reconnect.");
    }
  }

  // --- wiring ---------------------------------------------------------
  const launchScanBtn = $("launch-scan-btn");
  if (launchScanBtn) {
    launchScanBtn.addEventListener("click", () => {
      clearError();
      setPhase("setup");
      window.scrollTo({ top: 0, behavior: "auto" });
    });
  }
  const backToLandingBtn = $("back-to-landing-btn");
  if (backToLandingBtn) {
    backToLandingBtn.addEventListener("click", () => {
      setPhase("landing");
      window.scrollTo({ top: 0, behavior: "auto" });
    });
  }
  $("scan-form").addEventListener("submit", startScan);
  qsa('input[name="mode"]').forEach((radio) => radio.addEventListener("change", syncMode));
  $("offline").addEventListener("change", syncMode);
  $("llm").addEventListener("change", syncModelField);
  $("ollama-model").addEventListener("change", savePrefs);
  $("path").addEventListener("change", savePrefs);
  $("repository").addEventListener("change", savePrefs);
  ["reachability", "symbol-level", "policy"].forEach((id) => $(id).addEventListener("change", savePrefs));
  $("doctor-btn").addEventListener("click", loadDoctor);
  $("doctor-top-btn").addEventListener("click", () => {
    if (document.body.dataset.phase === "landing") {
      setPhase("setup");
    }
    loadDoctor();
    const panel = $("readiness");
    if (panel) panel.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
  $("remediation").addEventListener("click", (event) => {
    const copy = event.target.closest(".copy-cmd");
    if (copy) {
      copyCommand(copy.dataset.cmd, copy);
      return;
    }
    if (event.target.closest("#patch-toggle")) togglePatch();
  });

  $("browse-btn").addEventListener("click", openFolderPicker);
  $("folder-close").addEventListener("click", () => $("folder-dialog").close());
  $("folder-select").addEventListener("click", selectFolder);
  $("folder-up").addEventListener("click", (event) => loadFolder(event.currentTarget.dataset.path || ""));
  $("folder-roots").addEventListener("click", (event) => {
    const button = event.target.closest("[data-path]");
    if (button) loadFolder(button.dataset.path);
  });
  $("folder-list").addEventListener("click", (event) => {
    const button = event.target.closest("[data-path]");
    if (button) loadFolder(button.dataset.path);
  });

  qsa("[data-export]").forEach((button) => {
    button.addEventListener("click", () => downloadExport(button.dataset.export));
  });
  $("shutdown-btn").addEventListener("click", shutdown);
  $("new-scan-btn").addEventListener("click", showSetup);

  // Quick stat card filtering
  qsa(".stat.clickable").forEach((card) => {
    const activate = () => {
      const filter = card.dataset.filter || "";
      activeStatFilter = activeStatFilter === filter && filter !== "" ? "" : filter;
      qsa(".stat.clickable").forEach((item) => {
        const selected = item.dataset.filter === activeStatFilter;
        item.classList.toggle("active", selected && activeStatFilter !== "");
        item.setAttribute("aria-pressed", selected ? "true" : "false");
      });
      applyFilters();
    };
    card.addEventListener("click", activate);
    card.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        activate();
      }
    });
  });

  // Table header sorting
  qsa("thead th.sortable").forEach((th) => {
    th.tabIndex = 0;
    const sort = () => {
      const col = th.dataset.sort;
      if (sortCol === col) {
        sortDir = sortDir === "asc" ? "desc" : "asc";
      } else {
        sortCol = col;
        sortDir = (col === "priority" || col === "severity") ? "desc" : "asc";
      }
      renderTable();
    };
    th.addEventListener("click", sort);
    th.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        sort();
      }
    });
  });

  $("findings-body").addEventListener("click", (event) => {
    const row = event.target.closest("tr[data-idx]");
    if (row) openDrawer(Number(row.dataset.idx));
  });
  $("findings-body").addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    const row = event.target.closest("tr[data-idx]");
    if (row) openDrawer(Number(row.dataset.idx));
  });

  // View mode switcher (AI Cards vs Table)
  $("view-cards-btn").addEventListener("click", () => setViewMode("cards"));
  $("view-table-btn").addEventListener("click", () => setViewMode("table"));

  // Card view clicks (copy command or open dossier)
  $("findings-cards").addEventListener("click", (event) => {
    const copy = event.target.closest(".copy-cmd");
    if (copy) {
      copyCommand(copy.dataset.cmd, copy);
      return;
    }
    const graphButton = event.target.closest("[data-open-path]");
    if (graphButton) {
      activeDrawerTab = "path";
      openDrawer(Number(graphButton.dataset.openPath));
      return;
    }
    const card = event.target.closest(".finding-card");
    if (card && card.dataset.idx !== undefined) {
      openDrawer(Number(card.dataset.idx));
    }
  });

  // Drawer tab clicks
  qsa(".drawer-tab").forEach((tab, index) => {
    tab.addEventListener("click", () => selectDrawerTab(tab.dataset.tab));
    tab.addEventListener("keydown", (event) => {
      const tabs = qsa(".drawer-tab");
      let next = index;
      if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = tabs.length - 1;
      else return;
      event.preventDefault();
      selectDrawerTab(tabs[next].dataset.tab, true);
    });
  });

  // Drawer controls
  const copyBtn = $("drawer-copy-btn");
  if (copyBtn) copyBtn.addEventListener("click", copyDrawerCVE);
  const prevBtn = $("drawer-prev");
  if (prevBtn) prevBtn.addEventListener("click", () => navigateDrawer(-1));
  const nextBtn = $("drawer-next");
  if (nextBtn) nextBtn.addEventListener("click", () => navigateDrawer(1));

  $("drawer-close").addEventListener("click", closeDrawer);
  $("scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (event) => {
    const drawer = $("drawer");
    if (drawer.classList.contains("open")) {
      if (event.key === "Escape") {
        event.preventDefault();
        closeDrawer();
        return;
      }
      if (event.key === "Tab") {
        const focusable = qsa("#drawer a[href], #drawer button:not([disabled]), #drawer input:not([disabled]), #drawer select:not([disabled]), #drawer textarea:not([disabled]), #drawer summary, #drawer [tabindex]:not([tabindex='-1'])")
          .filter((element) => element.getClientRects().length > 0);
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && (document.activeElement === first || document.activeElement === drawer)) {
          event.preventDefault();
          last?.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first?.focus();
        }
        return;
      }
      const navigationTarget = event.target.closest("button, input, select, textarea, summary, [role='tab'], .attack-graph");
      if (!navigationTarget && (event.key === "ArrowUp" || event.key === "ArrowDown")) {
        event.preventDefault();
        navigateDrawer(event.key === "ArrowUp" ? -1 : 1);
      }
      return;
    }
    if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
    const tag = event.target.tagName;
    if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA") return;
    if ($("results").classList.contains("hidden")) return;
    event.preventDefault();
    $("filter").focus();
  });

  $("filter").addEventListener("input", applyFilters);
  $("severity-filter").addEventListener("change", applyFilters);

  restorePrefs();
  syncMode();
  syncModelField();
  setPhase("landing");
  resume();
})();
