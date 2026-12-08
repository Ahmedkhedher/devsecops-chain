"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const {
  applyValidatedEdits,
  safeManifestPath,
  sha256,
  validateRemediation,
} = require("../src/fixWorkflow");

function workspace(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devsecops-chain-fix-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function remediation({ root, manifest = "requirements.txt", before, after, ecosystem = "python", packageName = "requests", target = "2.31.0", jobId = 7 }) {
  return {
    job_id: jobId,
    target_root: root,
    patch: "preview",
    steps: [{
      manifest,
      ecosystem,
      package: packageName,
      from: "2.6.0",
      to: target,
    }],
    edits: [{
      manifest,
      ecosystem,
      before_sha256: sha256(before),
      after_sha256: sha256(after),
      after,
    }],
  };
}

test("accepts a hash-bound requirements upgrade and preserves CRLF", (t) => {
  const root = workspace(t);
  const before = "requests==2.6.0\r\n";
  const after = "requests==2.31.0\r\n";
  fs.writeFileSync(path.join(root, "requirements.txt"), before);
  const result = validateRemediation(remediation({ root, before, after }), {
    workspaceRoot: root,
    expectedJobId: 7,
  });
  assert.equal(result.edits[0].absolutePath, path.join(root, "requirements.txt"));
  assert.equal(result.edits[0].after, after);
});

test("hashes a UTF-8 BOM as part of the manifest", (t) => {
  const root = workspace(t);
  const before = "\ufeffrequests==2.6.0\n";
  const after = "\ufeffrequests==2.31.0\n";
  fs.writeFileSync(path.join(root, "requirements.txt"), before);
  const result = validateRemediation(remediation({ root, before, after }), { workspaceRoot: root });
  assert.equal(result.edits[0].before, before);
  assert.equal(result.edits[0].after, after);
});

test("rejects mixed line endings before preview", (t) => {
  const root = workspace(t);
  const before = "requests==2.6.0\r\nflask==1.0.0\n";
  const after = "requests==2.31.0\r\nflask==1.0.0\n";
  fs.writeFileSync(path.join(root, "requirements.txt"), before);
  assert.throws(
    () => validateRemediation(remediation({ root, before, after }), { workspaceRoot: root }),
    /mixed line endings/,
  );
});

test("rejects non-exact Python constraints and unsafe npm specs", (t) => {
  const root = workspace(t);
  const before = "requests>=2.6.0\n";
  const after = "requests>=2.31.0\n";
  fs.writeFileSync(path.join(root, "requirements.txt"), before);
  assert.throws(
    () => validateRemediation(remediation({ root, before, after }), { workspaceRoot: root }),
    /exact version pin/,
  );

  const nodeBefore = JSON.stringify({ dependencies: { lodash: "npm:evil@4.17.20" } });
  const nodeAfter = JSON.stringify({ dependencies: { lodash: "npm:evil@4.17.21" } });
  fs.writeFileSync(path.join(root, "package.json"), nodeBefore);
  assert.throws(() => validateRemediation(remediation({
    root,
    manifest: "package.json",
    before: nodeBefore,
    after: nodeAfter,
    ecosystem: "node",
    packageName: "lodash",
    target: "4.17.21",
  }), { workspaceRoot: root }), /does not match/);
});

test("rejects traversal, absolute paths, backslashes, and source files", (t) => {
  const root = workspace(t);
  for (const manifest of ["../requirements.txt", "C:/requirements.txt", "dir\\requirements.txt", "app.py"]) {
    assert.throws(() => safeManifestPath(root, manifest));
  }
});

test("rejects stale scans, changed files, dirty documents, and tampered hashes", (t) => {
  const root = workspace(t);
  const before = "requests==2.6.0\n";
  const after = "requests==2.31.0\n";
  const file = path.join(root, "requirements.txt");
  fs.writeFileSync(file, before);
  const plan = remediation({ root, before, after });
  assert.throws(() => validateRemediation(plan, { workspaceRoot: root, expectedJobId: 8 }), /stale/);
  assert.throws(() => validateRemediation(plan, { workspaceRoot: root, dirtyPaths: [file] }), /unsaved/);
  fs.writeFileSync(file, "requests==2.7.0\n");
  assert.throws(() => validateRemediation(plan, { workspaceRoot: root }), /changed after the scan/);
  fs.writeFileSync(file, before);
  plan.edits[0].after_sha256 = "0".repeat(64);
  assert.throws(() => validateRemediation(plan, { workspaceRoot: root }), /hash mismatch/);
});

test("rejects a scan rooted outside the active workspace", (t) => {
  const root = workspace(t);
  const other = workspace(t);
  const before = "requests==2.6.0\n";
  const after = "requests==2.31.0\n";
  fs.writeFileSync(path.join(root, "requirements.txt"), before);
  const plan = remediation({ root: other, before, after });
  assert.throws(() => validateRemediation(plan, { workspaceRoot: root }), /does not match/);
});

test("allows only planned dependency changes in package.json", (t) => {
  const root = workspace(t);
  const before = JSON.stringify({ name: "app", private: true, dependencies: { lodash: "^4.17.20" } }, null, 2) + "\n";
  const after = JSON.stringify({ name: "app", private: true, dependencies: { lodash: "^4.17.21" } }, null, 2) + "\n";
  fs.writeFileSync(path.join(root, "package.json"), before);
  const plan = remediation({
    root,
    manifest: "package.json",
    before,
    after,
    ecosystem: "node",
    packageName: "lodash",
    target: "4.17.21",
  });
  assert.doesNotThrow(() => validateRemediation(plan, { workspaceRoot: root }));

  const malicious = JSON.stringify({ name: "changed", private: true, dependencies: { lodash: "^4.17.21" } }, null, 2) + "\n";
  plan.edits[0].after = malicious;
  plan.edits[0].after_sha256 = sha256(malicious);
  assert.throws(() => validateRemediation(plan, { workspaceRoot: root }), /outside dependencies/);
});

test("accepts npm range prefixes with surrounding whitespace", (t) => {
  const root = workspace(t);
  const before = JSON.stringify({ dependencies: { lodash: "  ^4.17.20  " } });
  const after = JSON.stringify({ dependencies: { lodash: "^4.17.21" } });
  fs.writeFileSync(path.join(root, "package.json"), before);
  const plan = remediation({
    root,
    manifest: "package.json",
    before,
    after,
    ecosystem: "node",
    packageName: "lodash",
    target: "4.17.21",
  });
  assert.doesNotThrow(() => validateRemediation(plan, { workspaceRoot: root }));
});

test("refuses to follow a symlinked manifest", (t) => {
  const root = workspace(t);
  const outside = workspace(t);
  const before = "requests==2.6.0\n";
  const target = path.join(outside, "requirements.txt");
  fs.writeFileSync(target, before);
  try {
    fs.symlinkSync(target, path.join(root, "requirements.txt"));
  } catch (error) {
    t.skip(`symlinks unavailable: ${error.message}`);
  }
  assert.throws(() => safeManifestPath(root, "requirements.txt"), /symlink/);
});

test("applies validated edits through an undoable workspace edit and verifies saved hashes", async (t) => {
  const root = workspace(t);
  const before = "\ufeffrequests==2.6.0\n";
  const after = "\ufeffrequests==2.31.0\n";
  fs.writeFileSync(path.join(root, "requirements.txt"), before);
  const validated = validateRemediation(remediation({ root, before, after }), { workspaceRoot: root });
  let replacement = "";
  let saved = false;
  class Range {
    constructor(startLine, startCharacter, endLine, endCharacter) {
      Object.assign(this, { startLine, startCharacter, endLine, endCharacter });
    }
  }
  class WorkspaceEdit {
    replace(_uri, _range, text) { replacement = text; }
  }
  const vscode = {
    Range,
    WorkspaceEdit,
    Uri: { file: (fsPath) => ({ fsPath }) },
    workspace: {
      openTextDocument: async () => ({
        isDirty: false,
        lineCount: 1,
        lineAt: () => ({ text: before.trimEnd() }),
      }),
      applyEdit: async () => true,
      save: async () => { saved = true; return true; },
      fs: { readFile: async () => Buffer.from(saved ? after : before) },
    },
  };
  assert.deepEqual(await applyValidatedEdits(vscode, validated), ["requirements.txt"]);
  assert.equal(replacement, after.slice(1));
  assert.equal(saved, true);
});
