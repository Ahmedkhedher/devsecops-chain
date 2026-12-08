"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vscode = require("vscode");
const { ServerClient } = require("./serverClient");
const { renderWebview } = require("./webview");
const { applyValidatedEdits, sha256, validateRemediation } = require("./fixWorkflow");
const { readSourceEvidence, resolveSourceFile, samePath, sourcePosition } = require("./sourceEvidence");

const CONFIG_SECTION = "devsecopsChain";
const TEST_TIMEOUT_MS = 10 * 60_000;

function configuration() {
  return vscode.workspace.getConfiguration(CONFIG_SECTION);
}

function scanRoot() {
  const active = vscode.window.activeTextEditor;
  const activeFolder = active && vscode.workspace.getWorkspaceFolder(active.document.uri);
  const folder = activeFolder || (vscode.workspace.workspaceFolders || [])[0];
  return folder ? folder.uri.fsPath : "";
}

function isAppRoot(root) {
  return Boolean(root && fs.existsSync(path.join(root, "web", "server.py"))
    && fs.existsSync(path.join(root, "remediation", "planner.py")));
}

function detectAppRoot() {
  const configured = String(configuration().get("appRoot", "") || "").trim();
  if (configured) return path.resolve(configured);
  const candidates = [
    path.resolve(__dirname, "..", ".."),
    ...(vscode.workspace.workspaceFolders || []).map((folder) => folder.uri.fsPath),
  ];
  return candidates.find(isAppRoot) || "";
}

function webviewSettings() {
  return {
    offline: configuration().get("offline", false),
    reachability: configuration().get("reachability", true),
    symbolLevel: configuration().get("symbolLevel", false),
    policy: configuration().get("policy", true),
    llm: configuration().get("llm", "stub"),
  };
}

function remediationFingerprint(remediation, validated) {
  return sha256(JSON.stringify({
    session_id: remediation.session_id,
    job_id: remediation.job_id,
    target_root: remediation.target_root,
    patch: remediation.patch,
    edits: validated.edits.map((edit) => ({
      manifest: edit.manifest,
      ecosystem: edit.ecosystem,
      before_sha256: edit.before_sha256,
      after_sha256: edit.after_sha256,
      after: edit.after,
    })),
  }));
}

function executeTestTask(vscode, task) {
  return new Promise((resolve, reject) => {
    let running = null;
    const earlyCompletions = [];
    let settled = false;
    let disposable;
    let timeout;
    const cleanup = () => {
      clearTimeout(timeout);
      if (disposable) disposable.dispose();
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const finish = (event) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (event.exitCode === 0) resolve();
      else reject(new Error(`test command exited with code ${event.exitCode}`));
    };
    disposable = vscode.tasks.onDidEndTaskProcess((event) => {
      if (running && event.execution === running) finish(event);
      else if (!running) earlyCompletions.push(event);
    });
    timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      if (running) running.terminate();
      reject(new Error("test command timed out after 10 minutes"));
    }, TEST_TIMEOUT_MS);
    vscode.tasks.executeTask(task).then((execution) => {
      running = execution;
      if (settled) execution.terminate();
      else {
        const completion = earlyCompletions.find((event) => event.execution === execution);
        if (completion) finish(completion);
      }
    }, fail);
  });
}

class DevSecOpsProvider {
  constructor(context) {
    this.context = context;
    this.view = null;
    this.client = null;
    this.pollTimer = null;
    this.preview = null;
    this.sessionId = null;
    this.state = null;
    this.lastScan = null;
    this.operationTail = Promise.resolve();
    this.assistantController = null;
    this.assistantRequestId = null;
    this.assistantSerial = 0;
  }

  resolveWebviewView(view) {
    this.view = view;
    const mediaRoot = path.resolve(__dirname, "..", "media");
    view.webview.options = {
      enableScripts: true,
      localResourceRoots: [],
    };
    const readAsset = (name) => fs.readFileSync(path.join(mediaRoot, name), "utf8");
    const nonce = crypto.randomBytes(18).toString("base64");
    const folder = scanRoot();
    view.webview.html = renderWebview({
      nonce,
      settings: webviewSettings(),
      workspaceName: folder ? path.basename(folder) : "",
      styles: readAsset("styles.css"),
      scripts: {
        app: readAsset("app.js"),
        graph: readAsset("attackGraph.js"),
        diff: readAsset("diffView.js"),
      },
    });
    view.webview.onDidReceiveMessage((message) => this.onMessage(message), null, this.context.subscriptions);
    view.onDidDispose(() => {
      this.view = null;
      this.clearPolling();
    }, null, this.context.subscriptions);
  }

  post(message) {
    if (this.view) this.view.webview.postMessage(message);
  }

  status(text, error = false) {
    this.post({ type: "status", text, error });
  }

  error(error) {
    const text = error && error.message ? error.message : String(error);
    this.status(text, true);
    this.post({ type: "error", text });
  }

  clearPreview() {
    this.preview = null;
  }

  ensureTrusted() {
    if (vscode.workspace.isTrusted) return;
    throw new Error("This workspace is not trusted. Trust it before scanning, testing, or applying fixes.");
  }

  async ensureClient() {
    this.ensureTrusted();
    const appRoot = detectAppRoot();
    if (!isAppRoot(appRoot)) {
      throw new Error("Application folder not found. Run ‘Void: Select Application Folder’.");
    }
    const pythonPath = String(configuration().get("pythonPath", "") || "").trim();
    const port = Number(configuration().get("port", 8765));
    if (!this.client || this.client.appRoot !== appRoot) {
      if (this.client) this.client.dispose();
      this.client = new ServerClient({ appRoot, pythonPath, port });
    } else {
      this.client.pythonPath = pythonPath;
      this.client.startPort = port;
    }
    await this.client.ensure();
    this.status(`Connected to ${this.client.url}`);
    return this.client;
  }

  onMessage(message) {
    if (!message || typeof message.type !== "string") return Promise.resolve();
    if (message.type === "cancelAssistant") return this.cancelAssistant(message);
    if (message.type === "assistantQuestion") {
      return this.assistantQuestion(message).catch((error) => {
        this.post({ type: "assistantError", request_id: message.request_id, text: error.message || String(error) });
      });
    }
    const operation = this.operationTail.then(() => this.handleMessage(message));
    this.operationTail = operation.catch(() => {});
    return operation;
  }

  async handleMessage(message) {
    try {
      if (message.type === "ready") await this.start();
      if (message.type === "scan") await this.scan(false, message);
      if (message.type === "demo") await this.scan(true, message);
      if (message.type === "previewFix") await this.previewFix();
      if (message.type === "applyFix") await this.applyFix();
      if (message.type === "stopServer") await this.stopServer();
      if (message.type === "loadEvidence") await this.loadEvidence(message);
      if (message.type === "navigateToSource") await this.navigateToSource(message);
    } catch (error) {
      this.error(error);
    }
  }

  scanJobRoot(job) {
    if (this.lastScan && (!job || job.id === undefined || this.lastScan.jobId === job.id)) {
      return this.lastScan.root;
    }
    return job && job.target ? job.target : scanRoot();
  }

  selectedSourceNode(job, message) {
    const index = message.finding_index;
    if (!Number.isInteger(index) || index < 0 || index >= job.findings.length) {
      throw new Error("The selected finding changed; select it again.");
    }
    const finding = job.findings[index];
    const graph = finding.extra && finding.extra.exploit_graph;
    const nodes = graph && Array.isArray(graph.nodes) ? graph.nodes : [];
    const matches = nodes.filter((node) => node && node.id === message.node_id);
    if (matches.length !== 1 || typeof matches[0].file !== "string"
        || !Number.isInteger(matches[0].line) || matches[0].line < 1) {
      throw new Error("The selected source location is not part of this scan.");
    }
    return { finding, index, node: matches[0] };
  }

  liveSourceRoot(job) {
    if (job.mode !== "live" || !job.target) {
      throw new Error("Source navigation is available for live workspace scans, not the demo fixture.");
    }
    const root = this.scanJobRoot(job);
    const folder = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(root));
    if (!folder) throw new Error("Open the scanned workspace folder before navigating to source.");
    return root;
  }

  async loadEvidence(message) {
    const { state, job } = await this.completedJob();
    this.state = state;
    const { index, node } = this.selectedSourceNode(job, message);
    const root = this.liveSourceRoot(job);
    const requestId = Number.isInteger(message.request_id) ? message.request_id : 0;
    const evidence = readSourceEvidence(root, node.file, node.line);
    if (!this.state || this.state.session_id !== state.session_id || !this.state.job || this.state.job.id !== job.id) return;
    this.post({
      type: "evidence",
      request_id: requestId,
      finding_index: index,
      node_id: node.id,
      session_id: state.session_id,
      job_id: job.id,
      ...evidence,
    });
  }

  async navigateToSource(message) {
    const { state, job } = await this.completedJob();
    this.state = state;
    const { node } = this.selectedSourceNode(job, message);
    const root = this.liveSourceRoot(job);
    const absolutePath = resolveSourceFile(root, node.file);
    const uri = vscode.Uri.file(absolutePath);
    if (!vscode.workspace.getWorkspaceFolder(uri)) throw new Error("Source is outside the open workspace.");
    const document = await vscode.workspace.openTextDocument(uri);
    const line = sourcePosition(node.line);
    const column = sourcePosition(node.column);
    const clampedLine = Math.min(line, Math.max(1, document.lineCount));
    const character = Math.min(column - 1, document.lineAt(clampedLine - 1).text.length);
    const selection = new vscode.Range(clampedLine - 1, character, clampedLine - 1, character);
    await vscode.window.showTextDocument(document, { selection, preview: true });
  }

  cancelAssistant(message) {
    if (this.assistantRequestId !== null && message.request_id !== this.assistantRequestId) {
      return Promise.resolve();
    }
    this.assistantSerial += 1;
    if (this.assistantController) this.assistantController.abort();
    this.assistantController = null;
    this.assistantRequestId = null;
    this.status("Question cancelled.");
    return Promise.resolve();
  }

  async assistantQuestion(message) {
    const requestId = Number.isInteger(message.request_id) ? message.request_id : 0;
    const question = typeof message.question === "string" ? message.question.trim() : "";
    if (!question) throw new Error("Ask a question first.");
    if (this.assistantController) this.assistantController.abort();
    const controller = new AbortController();
    this.assistantController = controller;
    this.assistantRequestId = requestId;
    const serial = ++this.assistantSerial;
    const timer = setTimeout(() => controller.abort(), 135_000);
    try {
      const { client, state, job } = await this.completedJob();
      this.state = state;
      const index = message.finding_index;
      if (!Number.isInteger(index) || index < 0 || index >= job.findings.length) {
        throw new Error("The selected finding changed; select it again.");
      }
      const finding = job.findings[index];
      const nodeId = message.node_id;
      if (nodeId !== null && nodeId !== undefined) {
        const graph = finding.extra && finding.extra.exploit_graph;
        const nodes = graph && Array.isArray(graph.nodes) ? graph.nodes : [];
        const matches = nodes.filter((node) => node && node.id === nodeId);
        if (matches.length !== 1) throw new Error("The selected graph node changed; select it again.");
      }
      const response = await client.askAssistant({
        session_id: state.session_id,
        job_id: job.id,
        finding_index: index,
        cve_id: finding.cve_id,
        package: finding.package,
        node_id: nodeId || null,
        question,
      }, { signal: controller.signal });
      if (controller.signal.aborted || serial !== this.assistantSerial || this.client !== client) return;
      if (response.session_id !== state.session_id || response.job_id !== job.id) return;
      if (this.state && (this.state.session_id !== state.session_id || !this.state.job || this.state.job.id !== job.id)) return;
      this.post({ type: "assistantResponse", request_id: requestId, ...response });
    } catch (error) {
      if (controller.signal.aborted || serial !== this.assistantSerial) return;
      this.post({ type: "assistantError", request_id: requestId, text: error.message || String(error) });
    } finally {
      clearTimeout(timer);
      if (this.assistantController === controller) {
        this.assistantController = null;
        this.assistantRequestId = null;
      }
    }
  }

  async start() {
    await this.ensureClient();
    await this.refreshState();
  }

  async scan(demo, options = {}, rootOverride = "") {
    const client = await this.ensureClient();
    const root = rootOverride || scanRoot();
    if (!demo && !root) throw new Error("Open a workspace folder before scanning it.");
    this.clearPreview();
    this.assistantSerial += 1;
    if (this.assistantController) this.assistantController.abort();
    this.assistantController = null;
    this.assistantRequestId = null;
    this.lastScan = { demo, root, options: { ...options } };
    const payload = {
      demo,
      path: demo ? "" : root,
      offline: Boolean(options.offline),
      reachability: Boolean(options.reachability),
      symbol_level: Boolean(options.symbol_level),
      policy: Boolean(options.policy),
      llm: String(options.llm || "stub"),
    };
    this.status(demo ? "Starting the offline demo scan…" : `Scanning ${root}…`);
    const started = await client.startScan(payload);
    this.lastScan.jobId = started.job_id;
    await this.refreshState();
  }

  async refreshState() {
    if (!this.client || !this.client.connected) return;
    const state = await this.client.getState();
    if (this.sessionId && state.session_id !== this.sessionId) {
      this.clearPreview();
      this.assistantSerial += 1;
      if (this.assistantController) this.assistantController.abort();
      this.assistantController = null;
      this.assistantRequestId = null;
    }
    this.sessionId = state.session_id;
    this.state = state;
    this.post({ type: "state", payload: state });
    const job = state.job;
    if (job && job.status === "running") {
      this.ensurePolling();
    } else {
      this.clearPolling();
      if (job && job.status === "done") this.status(`Scan complete: ${job.total} finding(s).`);
      if (job && job.status === "error") this.error(new Error(job.error || "The scan failed."));
    }
  }

  ensurePolling() {
    if (this.pollTimer) return;
    this.pollTimer = setInterval(() => {
      this.refreshState().catch((error) => this.error(error));
    }, 1000);
  }

  clearPolling() {
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
  }

  async completedJob() {
    const client = await this.ensureClient();
    const state = await client.getState();
    const job = state.job;
    if (!job || job.status !== "done") throw new Error("Run a completed scan before previewing fixes.");
    this.state = state;
    this.sessionId = state.session_id;
    return { client, state, job };
  }

  dirtyPaths() {
    return vscode.workspace.textDocuments
      .filter((document) => document.isDirty && document.uri.scheme === "file")
      .map((document) => document.uri.fsPath);
  }

  async previewFix() {
    const { client, state, job } = await this.completedJob();
    const root = scanRoot();
    if (!root) throw new Error("Open the scanned workspace folder before applying fixes.");
    const remediation = await client.getRemediation();
    if (!state.session_id || remediation.session_id !== state.session_id) {
      throw new Error("The server session changed; run the scan again.");
    }
    const targetRoot = this.scanJobRoot(job);
    if (!samePath(targetRoot, root)) throw new Error("The active workspace changed after the scan; reopen the scanned folder.");
    const validated = validateRemediation(remediation, {
      workspaceRoot: targetRoot,
      expectedJobId: job.id,
      dirtyPaths: this.dirtyPaths(),
    });
    this.preview = {
      jobId: job.id,
      sessionId: state.session_id,
      fingerprint: remediationFingerprint(remediation, validated),
    };
    this.post({
      type: "preview",
      job_id: job.id,
      session_id: state.session_id,
      files: validated.edits.map((edit) => edit.manifest),
      diffs: validated.edits.map((edit) => ({
        manifest: edit.manifest,
        ecosystem: edit.ecosystem,
        before: edit.before,
        after: edit.after,
      })),
    });
  }

  async applyFix() {
    if (!this.preview) throw new Error("Preview the fixes before applying them.");
    const { client, state, job } = await this.completedJob();
    if (job.id !== this.preview.jobId || state.session_id !== this.preview.sessionId) {
      this.clearPreview();
      throw new Error("The scan or server session changed after the preview; preview again.");
    }
    const remediation = await client.getRemediation();
    if (remediation.session_id !== this.preview.sessionId) {
      this.clearPreview();
      throw new Error("The server session changed after the preview; preview again.");
    }
    const targetRoot = this.scanJobRoot(job);
    if (!samePath(targetRoot, scanRoot())) {
      this.clearPreview();
      throw new Error("The active workspace changed after the scan; preview again.");
    }
    const validated = validateRemediation(remediation, {
      workspaceRoot: targetRoot,
      expectedJobId: this.preview.jobId,
      dirtyPaths: this.dirtyPaths(),
    });
    if (remediationFingerprint(remediation, validated) !== this.preview.fingerprint) {
      this.clearPreview();
      throw new Error("The remediation changed after the preview; preview again.");
    }
    const files = validated.edits.map((edit) => edit.manifest).join(", ");
    const decision = await vscode.window.showWarningMessage(
      `Apply dependency fixes to ${validated.edits.length} manifest(s)?\n${files}\nOnly reviewed manifest changes will be written, and the edit can be undone.`,
      "Apply Fixes",
      "Cancel",
    );
    if (decision !== "Apply Fixes") {
      this.status("Fix application cancelled.");
      return;
    }

    const applied = await applyValidatedEdits(vscode, validated);
    this.clearPreview();
    this.post({ type: "applied", files: applied });
    this.status(`Applied fixes to ${applied.join(", ")}.`);

    let testsPassed = true;
    if (configuration().get("runTestsAfterFix", false)) {
      const run = await vscode.window.showWarningMessage(
        "Manifest fixes applied. Run the configured test command?",
        "Run Tests",
        "Skip",
      );
      if (run === "Run Tests") {
        try {
          await this.runTests(validated.root);
          this.status("Tests passed.");
        } catch (error) {
          testsPassed = false;
          this.error(new Error(`${error.message} Changes remain applied; undo the workspace edit if needed.`));
        }
      }
    }

    if (testsPassed && configuration().get("rescanAfterFix", true) && this.lastScan) {
      await this.scan(this.lastScan.demo, this.lastScan.options, this.lastScan.root);
    }
  }

  async runTests(root) {
    const command = configuration().get("testCommand", []);
    if (!Array.isArray(command) || !command.length
        || command.some((part) => typeof part !== "string" || !part)) {
      throw new Error("Set the Void post-fix test command to an executable and argument array.");
    }
    const folder = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(root));
    const scope = folder || root;
    const execution = new vscode.ProcessExecution(command[0], command.slice(1), { cwd: root });
    const task = new vscode.Task(
      { type: "devsecops-chain", command: "test" },
      scope,
      "Void",
      "Void tests",
      execution,
    );
    await executeTestTask(vscode, task);
  }

  async stopServer() {
    if (!this.client) {
      this.status("The local server is not running.");
      return;
    }
    const stopped = await this.client.shutdownOwned();
    this.clearPolling();
    this.clearPreview();
    this.state = null;
    this.status(stopped ? "Extension-owned server stopped." : "External server left running.");
  }

  async selectAppRoot() {
    const selected = await vscode.window.showOpenDialog({
      canSelectFiles: false,
      canSelectFolders: true,
      openLabel: "Use Void Folder",
    });
    if (!selected || !selected[0]) return;
    const root = selected[0].fsPath;
    if (!isAppRoot(root)) {
      throw new Error("Choose the folder containing web/server.py and remediation/planner.py.");
    }
    const target = vscode.workspace.workspaceFolders
      ? vscode.ConfigurationTarget.Workspace
      : vscode.ConfigurationTarget.Global;
    await configuration().update("appRoot", root, target);
    if (this.client) this.client.dispose();
    this.client = null;
    this.status(`Application folder set to ${root}.`);
  }

  dispose() {
    this.clearPolling();
    this.assistantSerial += 1;
    if (this.assistantController) this.assistantController.abort();
    this.assistantController = null;
    this.assistantRequestId = null;
    if (this.client) this.client.dispose();
    this.client = null;
    this.state = null;
  }
}

function activate(context) {
  const provider = new DevSecOpsProvider(context);
  context.subscriptions.push(provider);
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider("devsecopsChain.sidebar", provider),
  );

  const commands = [
    ["scan", () => provider.scan(false, { ...webviewSettings(), symbol_level: webviewSettings().symbolLevel })],
    ["demo", () => provider.scan(true, { ...webviewSettings(), symbol_level: webviewSettings().symbolLevel })],
    ["previewFix", () => provider.previewFix()],
    ["applyFix", () => provider.applyFix()],
    ["stopServer", () => provider.stopServer()],
    ["selectAppRoot", () => provider.selectAppRoot()],
  ];
  for (const [name, callback] of commands) {
    const guarded = async () => {
      try {
        await callback();
      } catch (error) {
        provider.error(error);
      }
    };
    context.subscriptions.push(vscode.commands.registerCommand(`devsecopsChain.${name}`, guarded));
  }
  return provider;
}

function deactivate() {}

module.exports = { activate, deactivate, executeTestTask };
