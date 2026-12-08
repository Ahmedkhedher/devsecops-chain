(() => {
  "use strict";
  const vscode = acquireVsCodeApi();
  const initial = window.__DEVSECOPS_INITIAL__ || { settings: {}, workspaceName: "" };
  const byId = (id) => document.getElementById(id);
  const state = {
    job: null,
    sessionId: "",
    selectedIndex: null,
    selectedNodeId: null,
    activeTab: "overview",
    graph: null,
    preview: null,
    busy: false,
    assistantBusy: false,
    assistantRequest: 0,
    evidenceRequest: 0,
    chatFinding: null,
  };

  function post(type, payload = {}) { vscode.postMessage({ type, ...payload }); }
  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function setStatus(text, error = false) {
    byId("status").textContent = text;
    byId("status").classList.toggle("error", error);
  }
  function setBusy(value) {
    state.busy = value;
    byId("scan").disabled = value;
    byId("demo").disabled = value;
  }
  function scanOptions() {
    return {
      offline: byId("offline").checked,
      reachability: byId("reachability").checked,
      symbol_level: byId("symbol").checked,
      policy: byId("policy").checked,
      llm: byId("llm").value,
    };
  }
  function currentFinding() {
    return state.job && Number.isInteger(state.selectedIndex) ? state.job.findings[state.selectedIndex] : null;
  }
  function graphFor(finding) {
    return finding && finding.extra && finding.extra.exploit_graph;
  }
  function normalizeName(name) { return String(name || "").replace(/[-_.]+/g, "-").toLowerCase(); }
  function findingKey(finding) { return finding ? `${finding.cve_id}:${finding.package}:${finding.version}` : ""; }
  function clearPreview() {
    state.preview = null;
    byId("preview-panel").classList.add("hidden");
    byId("apply").classList.add("hidden");
    byId("diffs").replaceChildren();
  }
  function resetChat(finding) {
    const key = findingKey(finding);
    if (state.chatFinding === key) return;
    state.chatFinding = key;
    state.assistantRequest += 1;
    state.assistantBusy = false;
    byId("cancel-assistant").classList.add("hidden");
    byId("ask").disabled = false;
    const chat = byId("chat");
    chat.replaceChildren();
    const message = element("div", "chat-message assistant");
    message.appendChild(element("p", "", "I can explain the attack path, compare the risk signals, and point you to the validated fix. I cannot rewrite application code."));
    chat.appendChild(message);
  }

  function renderProgress(job) {
    const running = job && job.status === "running";
    byId("progress").classList.toggle("hidden", !running);
    if (running) {
      byId("stage").textContent = job.stage || "Scanning";
      byId("elapsed").textContent = `${Number(job.elapsed || 0).toFixed(1)}s elapsed`;
      const stages = Array.isArray(job.stages) ? job.stages : [];
      const index = Math.max(0, stages.indexOf(job.stage));
      byId("progress-fill").style.width = `${Math.min(95, 15 + index * 18)}%`;
    }
  }

  function filteredFindings() {
    const query = byId("search").value.trim().toLowerCase();
    const severity = byId("severity-filter").value;
    const exposure = byId("exposure-filter").value;
    return (state.job.findings || []).map((finding, index) => ({ finding, index })).filter(({ finding }) => {
      if (severity && finding.severity !== severity) return false;
      if (exposure && (finding.exposure || "none") !== exposure) return false;
      if (!query) return true;
      return [finding.package, finding.cve_id, finding.title, finding.version].some((value) => String(value || "").toLowerCase().includes(query));
    });
  }

  function renderSummary() {
    const findings = (state.job && state.job.findings) || [];
    const plan = state.job && state.job.remediation;
    const upgrades = plan && plan.summary ? plan.summary.upgrades : 0;
    byId("metric-severe").textContent = findings.filter((finding) => ["CRITICAL", "HIGH"].includes(finding.severity)).length;
    byId("metric-reachable").textContent = findings.filter((finding) => finding.reachable).length;
    byId("metric-kev").textContent = findings.filter((finding) => finding.kev_listed).length;
    byId("metric-fixes").textContent = upgrades;
    byId("summary").classList.toggle("hidden", !state.job || state.job.status !== "done");
  }

  function renderFindingList() {
    if (!state.job) return;
    const list = byId("findings-list");
    list.replaceChildren();
    const filtered = filteredFindings();
    const total = state.job.total || (state.job.findings || []).length;
    byId("finding-count").textContent = `${filtered.length} shown${total > filtered.length ? ` / ${total}` : ""}`;
    if (!filtered.length) {
      list.appendChild(element("p", "notice", "No findings match these filters."));
      return;
    }
    for (const { finding, index } of filtered) {
      const card = element("button", `finding-card${index === state.selectedIndex ? " selected" : ""}`);
      card.type = "button";
      card.setAttribute("role", "listitem");
      card.setAttribute("aria-pressed", index === state.selectedIndex ? "true" : "false");
      const top = element("div", "finding-card-top");
      const identity = element("div");
      identity.appendChild(element("strong", "", `${finding.package}@${finding.version}`));
      identity.appendChild(element("div", "cve", finding.cve_id));
      top.append(identity, element("span", `severity ${finding.severity || "UNKNOWN"}`, finding.severity || "UNKNOWN"));
      const bottom = element("div", "finding-card-bottom");
      bottom.appendChild(element("span", "chip", `risk ${finding.priority_score === null || finding.priority_score === undefined ? "—" : Number(finding.priority_score).toFixed(1)}`));
      bottom.appendChild(element("span", `chip${finding.reachable ? " reachable" : ""}`, finding.reachable ? "reachable" : finding.reachable === false ? "unused / unlinked" : "not analyzed"));
      if (finding.exposure && finding.exposure !== "none") bottom.appendChild(element("span", "chip", finding.exposure));
      if (finding.kev_listed) bottom.appendChild(element("span", "chip kev", "KEV"));
      card.append(top, bottom);
      card.addEventListener("click", () => selectFinding(index));
      list.appendChild(card);
    }
  }

  function selectFinding(index) {
    if (index === state.selectedIndex && !byId("detail").classList.contains("hidden")) return;
    state.selectedIndex = index;
    state.selectedNodeId = null;
    if (state.graph) { state.graph.destroy(); state.graph = null; }
    renderFindingList();
    renderDetail();
    byId("detail").classList.remove("hidden");
    byId("detail").scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }

  function fact(label, value) {
    const box = element("div", "fact");
    box.append(element("small", "", label), element("strong", "", value === null || value === undefined || value === "" ? "Unknown" : String(value)));
    return box;
  }

  function switchTab(name) {
    state.activeTab = name;
    for (const button of document.querySelectorAll("[data-tab]")) button.setAttribute("aria-selected", button.dataset.tab === name ? "true" : "false");
    for (const panel of document.querySelectorAll(".tab-panel")) panel.classList.toggle("hidden", panel.id !== `panel-${name}`);
    if (name === "attack" && !state.graph) renderAttackGraph();
  }

  function renderDetail() {
    const finding = currentFinding();
    if (!finding) { byId("detail").classList.add("hidden"); return; }
    resetChat(finding);
    byId("detail-severity").className = `severity ${finding.severity || "UNKNOWN"}`;
    byId("detail-severity").textContent = finding.severity || "UNKNOWN";
    byId("detail-title").textContent = finding.package;
    byId("detail-subtitle").textContent = `${finding.cve_id} · ${finding.version} → ${finding.fixed_version || "review"}`;
    const facts = byId("overview-facts");
    facts.replaceChildren(
      fact("CVSS", finding.cvss === null || finding.cvss === undefined ? "Unknown" : finding.cvss),
      fact("EPSS (30d)", finding.epss === null || finding.epss === undefined ? "Unknown" : `${(finding.epss * 100).toFixed(2)}%`),
      fact("Exposure", finding.exposure || "not analyzed"),
      fact("Priority score", finding.priority_score),
      fact("CISA KEV", finding.kev_listed ? "Known exploited" : "Not listed"),
      fact("Ransomware", finding.known_ransomware ? "Known campaign use" : "Not reported"),
    );
    byId("finding-explanation").textContent = finding.explanation || "No explanation was stored for this finding.";
    byId("suggested-fix").textContent = finding.suggested_fix || (finding.fixed_version ? `Upgrade ${finding.package} to ${finding.fixed_version} or later.` : "No fixed version is recorded; review mitigations and dependency usage.");
    const grounding = finding.extra && finding.extra.grounding;
    const groundingBox = byId("grounding");
    groundingBox.replaceChildren();
    if (grounding) {
      const badge = element("span", `grounding-badge${grounding.grounded ? "" : " warning"}`, grounding.grounded ? "Grounded explanation" : "Review explanation claims");
      const score = element("span", "muted small", `${Math.round(Number(grounding.score || 0) * 100)}% evidence score · ${grounding.checked_claims || 0} checked claims`);
      groundingBox.append(badge, score);
      for (const issue of (grounding.issues || []).slice(0, 3)) groundingBox.appendChild(element("p", "notice", `${issue.kind}: ${issue.detail}`));
    } else groundingBox.appendChild(element("span", "muted small", finding.grounded === false ? "The stored explanation did not pass grounding." : "Grounding was not evaluated."));
    renderFixSteps(finding);
    renderSourceList(finding);
    renderAttackGraph();
    switchTab(state.activeTab);
  }

  function matchingSteps(finding) {
    const plan = state.job.remediation;
    return plan && Array.isArray(plan.steps) ? plan.steps.filter((step) => normalizeName(step.package) === normalizeName(finding.package)
      && (!Array.isArray(step.cleared_cves) || step.cleared_cves.includes(finding.cve_id))) : [];
  }

  function renderFixSteps(finding) {
    const container = byId("fix-steps");
    container.replaceChildren();
    const steps = matchingSteps(finding);
    if (!steps.length) {
      const plan = state.job.remediation || {};
      const manual = (plan.manual || []).filter((item) => item.cve_id === finding.cve_id || normalizeName(item.package) === normalizeName(finding.package));
      container.appendChild(element("p", "notice", manual.length ? `${manual.length} related item(s) need manual review. No automatic manifest edit is available for this finding.` : "No automatic upgrade is planned for this finding. Review the dependency and mitigation guidance."));
    }
    for (const step of steps) {
      const card = element("div", "fix-step");
      card.append(element("strong", "", `${step.package}: ${step.from || "current"} → ${step.to}`), element("p", "", `${step.manifest} · ${step.ecosystem} · clears ${step.cves_cleared || 0} CVE(s)`));
      container.appendChild(card);
    }
    byId("preview").disabled = !steps.length || state.busy;
  }

  function renderAttackGraph() {
    const finding = currentFinding();
    const container = byId("attack-graph");
    if (!finding || !window.DevSecOpsAttackGraph) return;
    if (state.graph) state.graph.destroy();
    const graph = graphFor(finding) || { exposure: finding.exposure, nodes: [], edges: [] };
    state.graph = window.DevSecOpsAttackGraph.render(container, graph, (node) => {
      state.selectedNodeId = node.id;
      renderNodeEvidence(node);
    });
    const path = byId("linear-path");
    path.replaceChildren();
    for (const label of finding.exploit_path || []) path.appendChild(element("li", "", label));
    const details = container.parentElement.querySelector(".linear-path");
    details.hidden = !(finding.exploit_path || []).length;
  }

  function renderNodeEvidence(node) {
    const container = byId("node-evidence");
    container.replaceChildren();
    const title = element("strong", "", `${node.kind || "function"} · ${node.label || node.id}`);
    const detail = element("p", "muted small");
    detail.textContent = node.file && node.line ? `${node.file}:${node.line}${node.column ? `:${node.column}` : ""}` : node.symbol ? `${node.module || "package"}.${node.symbol}()` : node.id;
    const actions = element("div", "node-actions");
    const inspect = element("button", "tiny-button secondary", "Inspect source");
    const open = element("button", "tiny-button secondary", "Open in VS Code");
    const demo = state.job.mode !== "live";
    inspect.disabled = demo || !node.file || !node.line;
    open.disabled = demo || !node.file || !node.line;
    inspect.addEventListener("click", () => loadEvidence(node));
    open.addEventListener("click", () => post("navigateToSource", { finding_index: state.selectedIndex, node_id: node.id }));
    actions.append(inspect, open);
    container.append(title, detail, actions);
  }

  function sourceNodes(finding) {
    const graph = graphFor(finding);
    return graph && Array.isArray(graph.nodes) ? graph.nodes.filter((node) => node.file && Number.isInteger(node.line) && node.line > 0) : [];
  }

  function renderSourceList(finding) {
    const container = byId("source-list");
    container.replaceChildren();
    const nodes = sourceNodes(finding);
    if (!nodes.length) {
      container.appendChild(element("p", "notice", state.job.mode === "demo" ? "The offline demo uses a fixture project. Run a live workspace scan to inspect and open your source." : "No source locations were recorded for this finding."));
      return;
    }
    for (const node of nodes) {
      const row = element("div", "source-item");
      const label = element("span", "", `${node.label || node.id} · ${node.file}:${node.line}`);
      const actions = element("div", "node-actions");
      const inspect = element("button", "tiny-button secondary", "Inspect");
      const open = element("button", "tiny-button secondary", "Open");
      inspect.disabled = state.job.mode !== "live";
      open.disabled = state.job.mode !== "live";
      inspect.addEventListener("click", () => loadEvidence(node));
      open.addEventListener("click", () => post("navigateToSource", { finding_index: state.selectedIndex, node_id: node.id }));
      actions.append(inspect, open);
      row.append(label, actions);
      container.appendChild(row);
    }
  }

  function loadEvidence(node) {
    state.evidenceRequest += 1;
    post("loadEvidence", {
      finding_index: state.selectedIndex,
      node_id: node.id,
      request_id: state.evidenceRequest,
    });
    const preview = byId("source-preview");
    preview.replaceChildren(element("p", "muted", `Loading current source around ${node.file}:${node.line}…`));
  }

  function renderEvidence(payload) {
    const preview = byId("source-preview");
    preview.replaceChildren();
    const heading = element("h3", "", `${payload.file}:${payload.line}`);
    const note = element("p", "muted small", `Current workspace content · lines ${payload.startLine}–${payload.endLine} of ${payload.totalLines}. This is not a scan-time snapshot.`);
    const code = element("pre", "source-code", payload.excerpt);
    const open = element("button", "tiny-button secondary", "Open this location");
    open.disabled = state.job.mode !== "live";
    open.addEventListener("click", () => post("navigateToSource", { finding_index: payload.finding_index, node_id: payload.node_id }));
    preview.append(heading, note, code, open);
  }

  function addChat(role, text) {
    const message = element("div", `chat-message ${role}`);
    message.appendChild(element("p", "", text));
    byId("chat").appendChild(message);
    byId("chat").scrollTop = byId("chat").scrollHeight;
    return message;
  }

  function askAssistant(questionOverride) {
    const finding = currentFinding();
    const question = String(questionOverride || byId("question").value).trim();
    if (!finding || !question || state.assistantBusy) return;
    state.assistantBusy = true;
    const requestId = ++state.assistantRequest;
    addChat("user", question);
    const pending = addChat("assistant", "Reading the selected scan evidence…");
    byId("question").value = "";
    byId("ask").disabled = true;
    byId("cancel-assistant").classList.remove("hidden");
    post("assistantQuestion", {
      finding_index: state.selectedIndex,
      node_id: state.selectedNodeId,
      question,
      request_id: requestId,
    });
    pending.dataset.requestId = requestId;
  }

  function renderAssistant(payload) {
    if (payload.request_id !== state.assistantRequest) return;
    const pending = byId("chat").querySelector(`[data-request-id="${payload.request_id}"]`);
    if (pending) pending.remove();
    const message = addChat("assistant", payload.answer);
    const meta = element("div", "chat-meta");
    meta.appendChild(element("span", "chip", payload.provider || "stub"));
    const grounded = payload.grounding && payload.grounding.grounded;
    meta.appendChild(element("span", `chip${grounded ? " reachable" : " kev"}`, grounded ? "grounded" : "review claims"));
    message.prepend(meta);
    if (payload.warning) message.appendChild(element("p", "chat-warning", payload.warning));
    if ((payload.recommended_steps || []).length) {
      const steps = element("div", "chat-steps");
      steps.appendChild(element("strong", "", "Validated remediation"));
      for (const step of payload.recommended_steps) steps.appendChild(element("p", "", `${step.package}: ${step.from} → ${step.to} · ${step.manifest}`));
      if (payload.can_preview) {
        const review = element("button", "tiny-button secondary", "Review exact changes");
        review.addEventListener("click", () => { switchTab("fix"); post("previewFix"); });
        steps.appendChild(review);
      }
      message.appendChild(steps);
    }
    state.assistantBusy = false;
    byId("ask").disabled = false;
    byId("cancel-assistant").classList.add("hidden");
  }

  function renderPreview(payload) {
    if (!state.job || payload.job_id !== state.job.id || payload.session_id !== state.sessionId) return;
    state.preview = payload;
    byId("preview-summary").textContent = `${payload.files.length} validated manifest(s). Red lines are removed; green lines are added.`;
    if (window.DevSecOpsDiffView) window.DevSecOpsDiffView.render(byId("diffs"), payload.diffs || []);
    byId("preview-panel").classList.remove("hidden");
    byId("apply").classList.remove("hidden");
    switchTab("fix");
    setStatus("Preview ready. Nothing has changed.");
  }

  function renderState(payload) {
    const previousId = state.job && state.job.id;
    const previousSession = state.sessionId;
    state.sessionId = payload.session_id || "";
    state.job = payload.job || null;
    if (!state.job || previousId !== state.job.id || (previousSession && previousSession !== state.sessionId)) {
      clearPreview();
      state.selectedIndex = null;
      state.selectedNodeId = null;
      state.chatFinding = null;
      state.assistantRequest += 1;
      state.assistantBusy = false;
      byId("ask").disabled = false;
      byId("cancel-assistant").classList.add("hidden");
      if (state.graph) { state.graph.destroy(); state.graph = null; }
      byId("detail").classList.add("hidden");
    }
    renderProgress(state.job);
    renderSummary();
    const done = state.job && state.job.status === "done";
    byId("findings-section").classList.toggle("hidden", !done);
    byId("empty-state").classList.toggle("hidden", Boolean(state.job && (state.job.status === "running" || (state.job.findings || []).length)));
    if (!state.job || (done && !(state.job.findings || []).length)) {
      const empty = byId("empty-state");
      empty.querySelector("h2").textContent = done ? "No vulnerabilities found" : "No scan results yet";
      empty.querySelector("p").textContent = done ? "This completed scan produced no dependency findings. Run another scan after changing manifests." : "Scan your workspace to trace vulnerabilities to source, or run the offline demo to explore safely.";
    }
    if (done) {
      renderFindingList();
      const findings = state.job.findings || [];
      if (state.selectedIndex === null && findings.length) selectFinding(0);
      else if (state.selectedIndex !== null && findings[state.selectedIndex]) renderDetail();
      else { state.selectedIndex = null; byId("detail").classList.add("hidden"); }
    } else if (state.job && state.job.status === "running") {
      byId("detail").classList.add("hidden");
      byId("findings-section").classList.add("hidden");
    }
    setBusy(Boolean(state.job && state.job.status === "running"));
  }

  window.addEventListener("message", (event) => {
    const message = event.data || {};
    if (message.type === "state") renderState(message.payload);
    if (message.type === "status") setStatus(message.text, Boolean(message.error));
    if (message.type === "preview") renderPreview(message);
    if (message.type === "applied") { clearPreview(); setStatus(`Applied fixes to ${message.files.join(", ")}.`); }
    if (message.type === "assistantResponse") renderAssistant(message);
    if (message.type === "assistantError" && message.request_id === state.assistantRequest) {
      const pending = byId("chat").querySelector(`[data-request-id="${message.request_id}"]`);
      if (pending) pending.remove();
      const error = addChat("assistant", message.text || "The assistant request failed.");
      error.classList.add("chat-warning");
      state.assistantBusy = false;
      byId("ask").disabled = false;
      byId("cancel-assistant").classList.add("hidden");
      setStatus(message.text || "The assistant request failed.", true);
    }
    if (message.type === "assistantCancelled") {
      if (message.request_id === state.assistantRequest) {
        const pending = byId("chat").querySelector(`[data-request-id="${message.request_id}"]`);
        if (pending) pending.remove();
        addChat("assistant", "Question cancelled.");
        state.assistantBusy = false;
        byId("ask").disabled = false;
        byId("cancel-assistant").classList.add("hidden");
      }
    }
    if (message.type === "evidence" && message.request_id === state.evidenceRequest) renderEvidence(message);
    if (message.type === "error") { clearPreview(); setStatus(message.text, true); }
  });

  byId("workspace").textContent = initial.workspaceName ? `Workspace · ${initial.workspaceName}` : "No workspace folder open; the offline demo is available.";
  byId("offline").checked = Boolean(initial.settings.offline);
  byId("reachability").checked = Boolean(initial.settings.reachability);
  byId("symbol").checked = Boolean(initial.settings.symbolLevel);
  byId("policy").checked = Boolean(initial.settings.policy);
  byId("llm").value = initial.settings.llm || "stub";
  byId("scan").addEventListener("click", () => { clearPreview(); setBusy(true); post("scan", scanOptions()); });
  byId("demo").addEventListener("click", () => { clearPreview(); setBusy(true); post("demo", scanOptions()); });
  byId("empty-demo").addEventListener("click", () => post("demo", scanOptions()));
  byId("stop").addEventListener("click", () => post("stopServer"));
  byId("search").addEventListener("input", renderFindingList);
  byId("severity-filter").addEventListener("change", renderFindingList);
  byId("exposure-filter").addEventListener("change", renderFindingList);
  byId("close-detail").addEventListener("click", () => {
    state.selectedIndex = null;
    if (state.graph) { state.graph.destroy(); state.graph = null; }
    byId("detail").classList.add("hidden");
    renderFindingList();
  });
  for (const button of document.querySelectorAll("[data-tab]")) button.addEventListener("click", () => switchTab(button.dataset.tab));
  byId("graph-in").addEventListener("click", () => state.graph && state.graph.zoomIn());
  byId("graph-out").addEventListener("click", () => state.graph && state.graph.zoomOut());
  byId("graph-reset").addEventListener("click", () => state.graph && state.graph.reset());
  byId("preview").addEventListener("click", () => post("previewFix"));
  byId("apply").addEventListener("click", () => post("applyFix"));
  byId("ask").addEventListener("click", () => askAssistant());
  byId("cancel-assistant").addEventListener("click", () => {
    const requestId = state.assistantRequest;
    const pending = byId("chat").querySelector(`[data-request-id="${requestId}"]`);
    if (pending) pending.remove();
    state.assistantRequest += 1;
    state.assistantBusy = false;
    byId("ask").disabled = false;
    byId("cancel-assistant").classList.add("hidden");
    addChat("assistant", "Question cancelled.");
    post("cancelAssistant", { request_id: requestId });
  });
  byId("question").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); askAssistant(); }
  });
  for (const button of document.querySelectorAll("[data-question]")) button.addEventListener("click", () => { byId("question").value = button.dataset.question; askAssistant(button.dataset.question); });
  post("ready");
})();
