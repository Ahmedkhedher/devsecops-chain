"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { sha256 } = require("../src/fixWorkflow");

function loadExtension(vscode) {
  const Module = require("node:module");
  const originalLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "vscode") return vscode;
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    const extensionPath = require.resolve("../src/extension");
    delete require.cache[extensionPath];
    return require(extensionPath);
  } finally {
    Module._load = originalLoad;
  }
}

function plan(root, sessionId, target = "2.31.0") {
  const before = "requests==2.6.0\n";
  const after = `requests==${target}\n`;
  return {
    session_id: sessionId,
    job_id: 7,
    target_root: root,
    patch: "preview",
    steps: [{ manifest: "requirements.txt", ecosystem: "python", package: "requests", to: target }],
    edits: [{
      manifest: "requirements.txt",
      ecosystem: "python",
      before_sha256: sha256(before),
      after_sha256: sha256(after),
      after,
    }],
  };
}

test("preview and apply reject restarted sessions and stale same-job plans", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devsecops-chain-preview-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, "requirements.txt"), "requests==2.6.0\n");
  const folder = { uri: { fsPath: root } };
  const documentUri = { scheme: "file", fsPath: path.join(root, "requirements.txt") };
  const vscode = {
    commands: {
      registerCommand: () => ({ dispose() {} }),
    },
    workspace: {
      isTrusted: true,
      workspaceFolders: [folder],
      textDocuments: [],
      getWorkspaceFolder: () => folder,
      getConfiguration: () => ({ get: (_key, fallback) => fallback }),
    },
    window: {
      activeTextEditor: { document: { uri: documentUri } },
      registerWebviewViewProvider: () => ({ dispose() {} }),
      registerCommand: () => ({ dispose() {} }),
    },
  };
  const { activate } = loadExtension(vscode);
  const provider = activate({ subscriptions: [] });
  t.after(() => provider.dispose());
  const state = { session_id: "session-a", job: { id: 7, status: "done" } };
  let remediation = plan(root, "session-a");
  const client = { getRemediation: async () => remediation };
  provider.ensureClient = async () => client;
  provider.completedJob = async () => ({ client, state, job: state.job });
  const messages = [];
  provider.post = (message) => messages.push(message);

  await provider.previewFix();
  assert.equal(provider.preview.sessionId, "session-a");
  const preview = messages.find((message) => message.type === "preview");
  assert.equal(preview.diffs[0].before, "requests==2.6.0\n");
  assert.equal(preview.diffs[0].after, "requests==2.31.0\n");
  assert.equal(preview.patch, undefined);

  state.session_id = "session-b";
  remediation = plan(root, "session-b");
  await assert.rejects(provider.applyFix(), /server session changed/);
  assert.equal(provider.preview, null);

  state.session_id = "session-a";
  remediation = plan(root, "session-a");
  await provider.previewFix();
  remediation = plan(root, "session-a", "2.32.0");
  await assert.rejects(provider.applyFix(), /remediation changed/);
  assert.equal(provider.preview, null);
});

function hostFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devsecops-chain-host-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, "app.py"), Array.from({ length: 30 }, (_, index) => `line_${index + 1} = ${index + 1}`).join("\n"));
  const folder = { uri: { fsPath: root } };
  const opened = [];
  const shown = [];
  const vscode = {
    Uri: { file: (fsPath) => ({ scheme: "file", fsPath }) },
    Range: class Range {
      constructor(startLine, startCharacter, endLine, endCharacter) {
        Object.assign(this, { startLine, startCharacter, endLine, endCharacter });
      }
    },
    commands: { registerCommand: () => ({ dispose() {} }) },
    workspace: {
      isTrusted: true,
      workspaceFolders: [folder],
      textDocuments: [],
      getWorkspaceFolder: (uri) => uri.fsPath.toLowerCase().startsWith(root.toLowerCase()) ? folder : null,
      getConfiguration: () => ({ get: (_key, fallback) => fallback }),
      openTextDocument: async (uri) => {
        opened.push(uri.fsPath);
        return { uri, lineCount: 30, lineAt: (line) => ({ text: `line_${line + 1} = ${line + 1}` }) };
      },
    },
    window: {
      registerWebviewViewProvider: () => ({ dispose() {} }),
      registerCommand: () => ({ dispose() {} }),
      showTextDocument: async (document, options) => { shown.push({ document, options }); },
    },
  };
  const { activate } = loadExtension(vscode);
  const provider = activate({ subscriptions: [] });
  t.after(() => provider.dispose());
  return { root, provider, opened, shown };
}

test("webview HTML embeds its packaged styles and scripts", (t) => {
  const vscode = {
    commands: { registerCommand: () => ({ dispose() {} }) },
    workspace: {
      isTrusted: true,
      workspaceFolders: [],
      textDocuments: [],
      getWorkspaceFolder: () => null,
      getConfiguration: () => ({ get: (_key, fallback) => fallback }),
    },
    window: {
      activeTextEditor: null,
      registerWebviewViewProvider: () => ({ dispose() {} }),
      registerCommand: () => ({ dispose() {} }),
    },
  };
  const { activate } = loadExtension(vscode);
  const provider = activate({ subscriptions: [] });
  t.after(() => provider.dispose());
  let receiveMessage = null;
  const view = {
    webview: {
      options: null,
      html: "",
      onDidReceiveMessage: (handler) => { receiveMessage = handler; },
    },
    onDidDispose: () => ({ dispose() {} }),
  };
  provider.resolveWebviewView(view);
  assert.deepEqual(view.webview.options.localResourceRoots, []);
  assert.equal(typeof receiveMessage, "function");
  assert.ok(view.webview.html.includes(".hero {"));
  assert.ok(view.webview.html.includes("window.DevSecOpsAttackGraph"));
  assert.ok(view.webview.html.includes("window.DevSecOpsDiffView"));
  assert.ok(view.webview.html.includes("post(\"ready\")"));
  assert.doesNotMatch(view.webview.html, /<script[^>]+src=|<link[^>]+rel="stylesheet"/);
});

function hostState(root) {
  return {
    session_id: "session-a",
    job: {
      id: 7,
      status: "done",
      mode: "live",
      target: root,
      findings: [{
        cve_id: "CVE-2020-14343",
        package: "PyYAML",
        extra: { exploit_graph: { nodes: [
          { id: "app:load", kind: "entrypoint", label: "app.py:load", file: "app.py", line: 4 },
          { id: "sink:app:load", kind: "sink", label: "yaml.safe_load()", file: "app.py", line: 20, column: 8 },
        ], edges: [{ source: "app:load", target: "sink:app:load", kind: "calls" }] } },
      }],
    },
  };
}

test("host reconstructs assistant context and rejects stale answers", async (t) => {
  const { root, provider } = hostFixture(t);
  const state = hostState(root);
  let resolveAnswer;
  let sent;
  const client = {
    dispose() {},
    getState: async () => state,
    askAssistant: (payload) => {
      sent = payload;
      return new Promise((resolve) => { resolveAnswer = resolve; });
    },
  };
  provider.client = client;
  provider.ensureClient = async () => client;
  const messages = [];
  provider.post = (message) => messages.push(message);
  const pending = provider.onMessage({
    type: "assistantQuestion", finding_index: 0, node_id: "sink:app:load",
    question: "Explain this", request_id: 3,
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(sent, {
    session_id: "session-a", job_id: 7, finding_index: 0,
    cve_id: "CVE-2020-14343", package: "PyYAML", node_id: "sink:app:load", question: "Explain this",
  });
  resolveAnswer({ answer: "Advice", job_id: 7, session_id: "session-a" });
  await pending;
  assert.equal(messages.find((message) => message.type === "assistantResponse").request_id, 3);

  const stale = provider.onMessage({ type: "assistantQuestion", finding_index: 0, question: "Again", request_id: 4 });
  await new Promise((resolve) => setImmediate(resolve));
  provider.state = { ...state, session_id: "session-b" };
  resolveAnswer({ answer: "Stale", job_id: 7, session_id: "session-a" });
  await stale;
  assert.equal(messages.filter((message) => message.type === "assistantResponse").length, 1);

  provider.state = state;
  client.askAssistant = async () => { throw new Error("provider offline"); };
  await provider.onMessage({ type: "assistantQuestion", finding_index: 0, question: "Again", request_id: 6 });
  const failure = messages.find((message) => message.type === "assistantError");
  assert.equal(failure.request_id, 6);
  assert.equal(failure.text, "provider offline");
  assert.equal(messages.some((message) => message.type === "error"), false);
});

test("cancelling an assistant question aborts transport and ignores its answer", async (t) => {
  const { root, provider } = hostFixture(t);
  const state = hostState(root);
  const client = {
    dispose() {},
    getState: async () => state,
    askAssistant: (_payload, { signal }) => new Promise((_resolve, reject) => {
      signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })), { once: true });
    }),
  };
  provider.client = client;
  provider.ensureClient = async () => client;
  const messages = [];
  provider.post = (message) => messages.push(message);
  const pending = provider.onMessage({ type: "assistantQuestion", finding_index: 0, question: "Explain", request_id: 5 });
  await new Promise((resolve) => setImmediate(resolve));
  await provider.onMessage({ type: "cancelAssistant", request_id: 5 });
  await pending;
  assert.equal(messages.some((message) => message.type === "assistantResponse"), false);
  assert.equal(messages.some((message) => message.type === "error"), false);
});

test("source evidence is read only from scan graph nodes and navigation is exact", async (t) => {
  const { root, provider, opened, shown } = hostFixture(t);
  const state = hostState(root);
  provider.ensureClient = async () => ({ getState: async () => state });
  const messages = [];
  provider.post = (message) => messages.push(message);
  await provider.onMessage({ type: "loadEvidence", finding_index: 0, node_id: "sink:app:load", request_id: 8 });
  const evidence = messages.find((message) => message.type === "evidence");
  assert.equal(evidence.file, "app.py");
  assert.equal(evidence.line, 20);
  assert.match(evidence.excerpt, /20 │ line_20 = 20/);
  assert.equal(evidence.currentContent, true);

  await provider.onMessage({ type: "navigateToSource", finding_index: 0, node_id: "sink:app:load" });
  assert.deepEqual(opened, [path.join(root, "app.py")]);
  assert.equal(shown[0].options.selection.startLine, 19);
  assert.equal(shown[0].options.selection.startCharacter, 7);

  const errors = [];
  provider.error = (error) => errors.push(error);
  await provider.onMessage({ type: "loadEvidence", finding_index: 0, node_id: "sink:invented", request_id: 9 });
  assert.match(errors[0].message, /not part of this scan/);
});

test("host serializes scan and apply messages", async (t) => {
  const { provider } = hostFixture(t);
  let active = 0;
  let maximum = 0;
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  provider.start = async () => {
    active += 1;
    maximum = Math.max(maximum, active);
    await gate;
    active -= 1;
  };
  const first = provider.onMessage({ type: "ready" });
  const second = provider.onMessage({ type: "scan" });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(active, 1);
  release();
  await Promise.all([first, second]);
  assert.equal(maximum, 1);
});

test("observes a test task that finishes before executeTask resolves", { timeout: 2000 }, async () => {
  const listeners = new Set();
  const execution = { terminate() {} };
  const vscode = {
    tasks: {
      onDidEndTaskProcess(listener) {
        listeners.add(listener);
        return { dispose: () => listeners.delete(listener) };
      },
      executeTask() {
        for (const listener of listeners) listener({ execution, exitCode: 0 });
        return Promise.resolve(execution);
      },
    },
  };
  const { executeTestTask } = loadExtension(vscode);
  await executeTestTask(vscode, {});
  assert.equal(listeners.size, 0);
});
