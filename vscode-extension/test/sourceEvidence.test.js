"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { MAX_EXCERPT_CHARS, readSourceEvidence, resolveSourceFile } = require("../src/sourceEvidence");

function workspace(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devsecops-chain-source-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test("returns a bounded current-source excerpt with line numbers", (t) => {
  const root = workspace(t);
  const lines = Array.from({ length: 40 }, (_, index) => `value_${index + 1} = ${index + 1}`);
  fs.writeFileSync(path.join(root, "app.py"), lines.join("\n"));
  const evidence = readSourceEvidence(root, "app.py", 20);
  assert.equal(evidence.file, "app.py");
  assert.equal(evidence.line, 20);
  assert.equal(evidence.startLine, 13);
  assert.equal(evidence.endLine, 28);
  assert.match(evidence.excerpt, /13 │ value_13 = 13/);
  assert.match(evidence.excerpt, /20 │ value_20 = 20/);
  assert.doesNotMatch(evidence.excerpt, /value_1 = 1/);
  assert.equal(evidence.currentContent, true);

  fs.writeFileSync(path.join(root, "app.py"), "x".repeat(5_000));
  const clipped = readSourceEvidence(root, "app.py", 1);
  assert.match(clipped.excerpt, /1 │ x+…/);
  assert.ok(clipped.excerpt.length < MAX_EXCERPT_CHARS);
});

test("rejects traversal, absolute paths, backslashes, and non-files", (t) => {
  const root = workspace(t);
  fs.mkdirSync(path.join(root, "src"));
  fs.writeFileSync(path.join(root, "src", "app.py"), "pass\n");
  for (const value of ["../app.py", "/etc/passwd", "C:\\Windows\\win.ini", "src\\app.py", "src", "src/", "src/./app.py", "src/app.py\0"]) {
    assert.throws(() => resolveSourceFile(root, value), undefined, value);
  }
});

test("rejects invalid UTF-8 and oversized source files", (t) => {
  const root = workspace(t);
  fs.writeFileSync(path.join(root, "binary.py"), Buffer.from([0xff, 0xfe, 0x00]));
  assert.throws(() => readSourceEvidence(root, "binary.py"), /not valid UTF-8/);
  fs.writeFileSync(path.join(root, "large.py"), Buffer.alloc(1024 * 1024 + 1, 0x61));
  assert.throws(() => readSourceEvidence(root, "large.py"), /too large/);
});

test("refuses to read a symlinked source file", (t) => {
  const root = workspace(t);
  const outside = workspace(t);
  const target = path.join(outside, "secret.py");
  fs.writeFileSync(target, "secret = True\n");
  try {
    fs.symlinkSync(target, path.join(root, "app.py"));
  } catch (error) {
    t.skip(`symlinks unavailable: ${error.message}`);
  }
  assert.throws(() => readSourceEvidence(root, "app.py"), /symlink/);
});
