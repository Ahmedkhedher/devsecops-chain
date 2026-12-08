"use strict";

function scriptJson(value) {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

function inlineScript(value) {
  return String(value || "").replace(/<\/script/gi, "<\\/script");
}

function inlineStyle(value) {
  return String(value || "").replace(/<\/style/gi, "<\\/style");
}

function renderWebview({ nonce, settings, workspaceName, styles, scripts }) {
  const bundle = scripts || {};
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src data:; connect-src none; font-src 'none'; base-uri 'none'; form-action 'none';">
<title>Void</title>
<style nonce="${nonce}">${inlineStyle(styles)}</style>
</head>
<body>
<header class="hero">
  <div class="brand-row">
    <div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32"><path d="M16 3 27 7v8c0 7-5 11-11 14C10 26 5 22 5 15V7Z"/><path d="m11 16 3 3 7-8"/></svg></div>
    <div><p class="eyebrow">LOCAL SECURITY COPILOT</p><h1>Attack path workspace</h1></div>
  </div>
  <p id="workspace" class="workspace muted"></p>
  <div class="scan-row">
    <button id="scan" class="primary">Scan workspace</button>
    <button id="demo" class="secondary">Run demo</button>
    <button id="stop" class="icon-button secondary" title="Stop extension-owned server" aria-label="Stop server">■</button>
  </div>
  <details class="scan-options"><summary>Scan options</summary>
    <div class="option-grid">
      <label><input id="offline" type="checkbox"> Offline</label>
      <label><input id="reachability" type="checkbox"> Reachability</label>
      <label><input id="symbol" type="checkbox"> Strict symbols</label>
      <label><input id="policy" type="checkbox"> Policy gate</label>
    </div>
    <label class="provider-label">Explanation backend <select id="llm"><option value="stub">Offline stub</option><option value="ollama">Ollama (local)</option><option value="openai">OpenAI-compatible</option></select></label>
  </details>
</header>
<p id="status" class="status muted" role="status" aria-live="polite">Connecting…</p>
<section id="progress" class="progress hidden" aria-label="Scan progress">
  <div><strong id="stage">Starting</strong><span id="elapsed" class="muted small"></span></div>
  <div class="progress-track"><span id="progress-fill"></span></div>
</section>
<section id="summary" class="metrics hidden" aria-label="Scan summary">
  <div class="metric"><span id="metric-severe">0</span><small>Critical / high</small></div>
  <div class="metric"><span id="metric-reachable">0</span><small>Reachable</small></div>
  <div class="metric"><span id="metric-kev">0</span><small>Known exploited</small></div>
  <div class="metric"><span id="metric-fixes">0</span><small>Planned upgrades</small></div>
</section>
<section id="findings-section" class="hidden" aria-label="Findings">
  <div class="section-heading"><div><p class="eyebrow">TRIAGE</p><h2>Findings</h2></div><span id="finding-count" class="count-badge muted">0</span></div>
  <div class="filters">
    <label class="search-field"><span class="sr-only">Search findings</span><input id="search" type="search" placeholder="Package, CVE, or title…"></label>
    <div class="filter-row">
      <label><span class="sr-only">Severity</span><select id="severity-filter"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>UNKNOWN</option></select></label>
      <label><span class="sr-only">Exposure</span><select id="exposure-filter"><option value="">All exposure</option><option value="network">Network</option><option value="cli">CLI</option><option value="local">Local</option><option value="unlinked">Unlinked</option><option value="none">No path</option></select></label>
    </div>
  </div>
  <div id="findings-list" class="findings-list" role="list"></div>
</section>
<section id="detail" class="detail hidden" aria-label="Selected finding">
  <div class="detail-heading">
    <div><p id="detail-severity" class="severity"></p><h2 id="detail-title"></h2><p id="detail-subtitle" class="muted small"></p></div>
    <button id="close-detail" class="icon-button secondary" aria-label="Close finding">×</button>
  </div>
  <div class="tabs" role="tablist" aria-label="Finding views">
    <button role="tab" data-tab="overview" aria-selected="true">Overview</button>
    <button role="tab" data-tab="attack" aria-selected="false">Attack path</button>
    <button role="tab" data-tab="evidence" aria-selected="false">Evidence</button>
    <button role="tab" data-tab="fix" aria-selected="false">Fix</button>
    <button role="tab" data-tab="assistant" aria-selected="false">Ask AI</button>
  </div>
  <section id="panel-overview" class="tab-panel" role="tabpanel">
    <div id="overview-facts" class="fact-grid"></div>
    <h3>What the scanner found</h3><p id="finding-explanation" class="prose"></p>
    <div id="grounding" class="grounding"></div>
    <h3>Recommended next step</h3><p id="suggested-fix" class="prose"></p>
    <p class="notice">Reachability is static evidence, not proof that an exploit occurred. Dynamic imports and some entry points may be invisible.</p>
  </section>
  <section id="panel-attack" class="tab-panel hidden" role="tabpanel">
    <div class="panel-intro"><h3>From entry point to vulnerable call</h3><p class="muted small">Select a node for source evidence. Drag to pan; Ctrl/⌘ + wheel to zoom.</p></div>
    <div class="graph-toolbar"><button id="graph-out" class="tiny-button secondary" aria-label="Zoom out">−</button><span id="graph-zoom" class="muted small">100%</span><button id="graph-in" class="tiny-button secondary" aria-label="Zoom in">+</button><button id="graph-reset" class="tiny-button secondary">Reset</button></div>
    <div id="attack-graph" class="attack-graph" aria-label="Interactive attack path"></div>
    <div id="node-evidence" class="node-evidence muted small">Select an entry point, function, or vulnerable sink.</div>
    <details class="linear-path"><summary>Show linear call path</summary><ol id="linear-path"></ol></details>
  </section>
  <section id="panel-evidence" class="tab-panel hidden" role="tabpanel">
    <div class="panel-intro"><h3>Source evidence</h3><p class="muted small">Current workspace content around scan-time locations. The excerpt may have changed since the scan.</p></div>
    <div id="source-list" class="source-list"></div>
    <div id="source-preview" class="source-preview"><p class="muted">Choose a source location to inspect its current content.</p></div>
  </section>
  <section id="panel-fix" class="tab-panel hidden" role="tabpanel">
    <div class="panel-intro"><h3>Validated remediation</h3><p class="muted small">Only dependency versions can change. AI output never supplies a patch or file contents.</p></div>
    <div id="fix-steps"></div>
    <div class="action-row"><button id="preview" class="primary">Preview exact changes</button><button id="apply" class="danger hidden">Apply reviewed changes</button></div>
    <div id="preview-panel" class="preview-panel hidden"><h3>Exact before / after</h3><p id="preview-summary" class="muted small"></p><div id="diffs"></div><p class="notice">Nothing has changed yet. Applying requires a second VS Code confirmation and remains undoable.</p></div>
  </section>
  <section id="panel-assistant" class="tab-panel hidden" role="tabpanel">
    <div class="assistant-intro"><div class="ai-mark" aria-hidden="true">AI</div><div><h3>Ask about this finding</h3><p class="muted small">Grounded in this scan and the selected graph node. Advisory only.</p></div></div>
    <div id="chat" class="chat" aria-live="polite"><div class="chat-message assistant"><p>I can explain the attack path, compare the risk signals, and point you to the validated fix. I cannot rewrite application code.</p></div></div>
    <div id="quick-prompts" class="quick-prompts"><button data-question="Explain this vulnerability in plain language.">Explain risk</button><button data-question="Is the vulnerable function reachable, and what are the limits?">Reachability</button><button data-question="What is the safest validated fix?">Fix options</button><button data-question="What evidence is missing or uncertain?">Limits</button></div>
    <label class="question-label" for="question">Your question</label><textarea id="question" rows="3" maxlength="2000" placeholder="Ask about this finding…"></textarea>
    <div class="action-row"><button id="ask" class="primary">Ask AI</button><button id="cancel-assistant" class="secondary hidden">Stop</button></div>
    <p id="assistant-note" class="muted small">The selected evidence is sent to the scan’s configured provider. Local Ollama and the stub keep inference on this machine.</p>
  </section>
</section>
<div id="empty-state" class="empty-state"><div class="empty-orbit" aria-hidden="true"></div><h2>No scan results yet</h2><p>Scan your workspace to trace vulnerabilities to source, or run the offline demo to explore safely.</p><button id="empty-demo" class="secondary">Explore the demo</button></div>
<footer>Read-only analysis · Explicit approval for manifest edits · Undoable changes</footer>
<noscript><p class="notice">JavaScript is required for the Void sidebar.</p></noscript>
<script nonce="${nonce}">window.__DEVSECOPS_INITIAL__ = ${scriptJson({ settings, workspaceName })};</script>
<script nonce="${nonce}">${inlineScript(bundle.graph)}</script>
<script nonce="${nonce}">${inlineScript(bundle.diff)}</script>
<script nonce="${nonce}">${inlineScript(bundle.app)}</script>
</body>
</html>`;
}

module.exports = { renderWebview, scriptJson };
