"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { isDeepStrictEqual } = require("node:util");
const { TextDecoder } = require("node:util");

const MAX_MANIFEST_BYTES = 200_000;
const REQUIREMENT = /^([\s\ufeff]*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9_.!+*-]+)(.*)$/;
const NPM_RANGES = ["~", "^", ">=", "=", "v"];
const NPM_VERSION = /^[vV]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function normalizePackage(name) {
  return name.replace(/[-_.]+/g, "-").toLowerCase();
}

function npmPrefix(spec) {
  const value = String(spec).trim();
  return NPM_RANGES.find((prefix) => value.startsWith(prefix)) || "";
}

function stripNpmRange(spec) {
  const prefix = npmPrefix(spec);
  return prefix ? String(spec).trim().slice(prefix.length).trim() : String(spec).trim();
}

function npmVersion(spec) {
  const value = stripNpmRange(spec);
  return NPM_VERSION.test(value) ? value : "";
}

function samePath(left, right) {
  const normalize = (value) => {
    const resolved = path.resolve(value);
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  return normalize(left) === normalize(right);
}

function safeManifestPath(root, manifest) {
  if (typeof manifest !== "string" || !manifest || manifest.includes("\\") || manifest.includes("\0")) {
    throw new Error("invalid manifest path");
  }
  if (path.posix.isAbsolute(manifest) || path.win32.isAbsolute(manifest)) {
    throw new Error("manifest path must be relative");
  }
  const segments = manifest.split("/");
  if (segments.some((segment) => !segment || segment === "." || segment === "..")) {
    throw new Error("manifest path contains traversal");
  }
  const basename = segments[segments.length - 1];
  if (basename !== "package.json" && !/^requirements[^/]*\.txt$/.test(basename)) {
    throw new Error(`refusing to edit non-manifest file: ${manifest}`);
  }
  const absolutePath = path.resolve(root, ...segments);
  const relative = path.relative(root, absolutePath);
  if (!relative || path.isAbsolute(relative) || relative === ".." || relative.startsWith(`..${path.sep}`)) {
    throw new Error("manifest path escapes the workspace");
  }

  let current = root;
  let stat;
  for (const segment of segments) {
    current = path.join(current, segment);
    stat = fs.lstatSync(current);
    if (stat.isSymbolicLink()) throw new Error(`refusing to edit symlink: ${manifest}`);
    if (current !== absolutePath && !stat.isDirectory()) {
      throw new Error(`manifest parent is not a directory: ${manifest}`);
    }
  }
  if (!stat.isFile()) throw new Error(`manifest is not a regular file: ${manifest}`);
  return absolutePath;
}

function allowedTargets(remediation, edit) {
  const targets = new Map();
  for (const step of remediation.steps || []) {
    if (step.manifest !== edit.manifest || step.ecosystem !== edit.ecosystem) continue;
    if (typeof step.package !== "string" || typeof step.to !== "string") continue;
    targets.set(normalizePackage(step.package), step.to);
  }
  return targets;
}

function requireConsistentLineEndings(text, label) {
  const endings = new Set(text.match(/\r\n|\n|\r/g) || []);
  if (endings.size > 1) throw new Error(`${label} has mixed line endings`);
}

function validateRequirements(before, after, targets) {
  requireConsistentLineEndings(before, "requirements edit");
  requireConsistentLineEndings(after, "requirements edit");
  const beforeLines = before.split(/\r\n|\n|\r/);
  const afterLines = after.split(/\r\n|\n|\r/);
  const beforeEndings = before.match(/\r\n|\n|\r/g) || [];
  const afterEndings = after.match(/\r\n|\n|\r/g) || [];
  if (beforeLines.length !== afterLines.length || !isDeepStrictEqual(beforeEndings, afterEndings)) {
    throw new Error("requirements edit changes line structure");
  }
  let changed = 0;
  for (let index = 0; index < beforeLines.length; index += 1) {
    if (beforeLines[index] === afterLines[index]) continue;
    changed += 1;
    const oldMatch = REQUIREMENT.exec(beforeLines[index]);
    const newMatch = REQUIREMENT.exec(afterLines[index]);
    if (!oldMatch || !newMatch) throw new Error("requirements edit changes a non-dependency line");
    if (normalizePackage(oldMatch[2]) !== normalizePackage(newMatch[2])) {
      throw new Error("requirements edit changes a package name");
    }
    if (oldMatch[1] !== newMatch[1] || oldMatch[3] !== newMatch[3]
        || oldMatch[4] !== newMatch[4] || oldMatch[6] !== newMatch[6]) {
      throw new Error("requirements edit changes more than the pinned version");
    }
    if (oldMatch[4] !== "==" || newMatch[4] !== "==") {
      throw new Error("requirements edit must use an exact version pin");
    }
    const target = targets.get(normalizePackage(newMatch[2]));
    if (!target || newMatch[5] !== target) {
      throw new Error("requirements edit does not match the remediation plan");
    }
  }
  if (!changed) throw new Error("requirements edit contains no version changes");
}

function withoutDependencies(data) {
  const copy = { ...data };
  delete copy.dependencies;
  delete copy.devDependencies;
  return copy;
}

function validatePackageJson(before, after, targets) {
  requireConsistentLineEndings(before, "package.json edit");
  requireConsistentLineEndings(after, "package.json edit");
  let oldData;
  let newData;
  try {
    oldData = JSON.parse(before);
    newData = JSON.parse(after);
  } catch (_) {
    throw new Error("package.json edit is not valid JSON");
  }
  if (!oldData || !newData || Array.isArray(oldData) || Array.isArray(newData)
      || typeof oldData !== "object" || typeof newData !== "object") {
    throw new Error("package.json edit must contain JSON objects");
  }
  if (!isDeepStrictEqual(withoutDependencies(oldData), withoutDependencies(newData))) {
    throw new Error("package.json edit changes fields outside dependencies");
  }
  let changed = 0;
  for (const section of ["dependencies", "devDependencies"]) {
    const oldBlock = oldData[section] || {};
    const newBlock = newData[section] || {};
    if (!isDeepStrictEqual(Object.keys(oldBlock).sort(), Object.keys(newBlock).sort())) {
      throw new Error("package.json edit adds or removes dependencies");
    }
    for (const name of Object.keys(oldBlock)) {
      if (oldBlock[name] === newBlock[name]) continue;
      changed += 1;
      const target = targets.get(normalizePackage(name));
      if (!target || !NPM_VERSION.test(target)
          || !npmVersion(oldBlock[name]) || npmVersion(newBlock[name]) !== target
          || stripNpmRange(newBlock[name]) !== target
          || npmPrefix(oldBlock[name]) !== npmPrefix(newBlock[name])) {
        throw new Error(`package.json edit for ${name} does not match the remediation plan; expected one range prefix and concrete target ${target || "(missing)"}`);
      }
    }
  }
  if (!changed) throw new Error("package.json edit contains no dependency changes");
}

function validateManifestContent(edit, before, after, remediation) {
  const targets = allowedTargets(remediation, edit);
  if (!targets.size) throw new Error(`no planned upgrades for ${edit.manifest}`);
  if (edit.ecosystem === "python") {
    validateRequirements(before, after, targets);
  } else if (edit.ecosystem === "node") {
    validatePackageJson(before, after, targets);
  } else {
    throw new Error(`unsupported manifest ecosystem: ${edit.ecosystem}`);
  }
}

function validateRemediation(remediation, options = {}) {
  if (!remediation || !Array.isArray(remediation.edits) || !remediation.edits.length) {
    throw new Error("no automatic manifest fixes are available");
  }
  if (options.expectedJobId !== undefined && remediation.job_id !== options.expectedJobId) {
    throw new Error("the remediation preview is stale; run the scan again");
  }
  const root = fs.realpathSync(options.workspaceRoot);
  const targetRoot = fs.realpathSync(remediation.target_root);
  if (!samePath(root, targetRoot)) {
    throw new Error("the scan target does not match the active workspace");
  }

  const dirty = options.dirtyPaths || [];
  const validated = [];
  for (const edit of remediation.edits) {
    const absolutePath = safeManifestPath(root, edit.manifest);
    if (dirty.some((dirtyPath) => samePath(dirtyPath, absolutePath))) {
      throw new Error(`save or discard unsaved changes in ${edit.manifest} before applying fixes`);
    }
    const bytes = fs.readFileSync(absolutePath);
    if (bytes.length > MAX_MANIFEST_BYTES) throw new Error(`manifest is too large: ${edit.manifest}`);
    let before;
    try {
      before = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch (_) {
      throw new Error(`manifest is not valid UTF-8: ${edit.manifest}`);
    }
    if (sha256(before) !== edit.before_sha256) {
      throw new Error(`${edit.manifest} changed after the scan; preview the fixes again`);
    }
    if (typeof edit.after !== "string" || Buffer.byteLength(edit.after, "utf8") > MAX_MANIFEST_BYTES) {
      throw new Error(`invalid replacement text for ${edit.manifest}`);
    }
    if (sha256(edit.after) !== edit.after_sha256) {
      throw new Error(`replacement hash mismatch for ${edit.manifest}`);
    }
    validateManifestContent(edit, before, edit.after, remediation);
    validated.push({ ...edit, absolutePath, before });
  }
  return { root, edits: validated, jobId: remediation.job_id };
}

async function applyValidatedEdits(vscode, validated) {
  const edit = new vscode.WorkspaceEdit();
  const documents = [];
  for (const item of validated.edits) {
    const absolutePath = safeManifestPath(validated.root, item.manifest);
    if (!samePath(absolutePath, item.absolutePath)) {
      throw new Error(`${item.manifest} changed path after validation; preview again`);
    }
    const uri = vscode.Uri.file(absolutePath);
    const currentBytes = await vscode.workspace.fs.readFile(uri);
    if (sha256(currentBytes) !== item.before_sha256) {
      throw new Error(`${item.manifest} changed immediately before applying; preview again`);
    }
    const document = await vscode.workspace.openTextDocument(uri);
    if (!samePath(safeManifestPath(validated.root, item.manifest), absolutePath)) {
      throw new Error(`${item.manifest} changed path after opening; preview again`);
    }
    const openedBytes = await vscode.workspace.fs.readFile(uri);
    if (sha256(openedBytes) !== item.before_sha256) {
      throw new Error(`${item.manifest} changed while opening; preview again`);
    }
    if (document.isDirty) throw new Error(`save or discard unsaved changes in ${item.manifest}`);
    const lastLine = document.lineCount - 1;
    const range = new vscode.Range(0, 0, lastLine, document.lineAt(lastLine).text.length);
    // VS Code tracks the UTF-8 BOM as file encoding, not document text.
    const replacement = item.after.startsWith("\ufeff") ? item.after.slice(1) : item.after;
    edit.replace(uri, range, replacement);
    documents.push({ uri, item });
  }
  const applied = await vscode.workspace.applyEdit(edit);
  if (!applied) throw new Error("VS Code rejected the manifest edit");
  for (const { uri, item } of documents) {
    const saved = await vscode.workspace.save(uri);
    if (!saved) throw new Error(`could not save ${item.manifest}`);
    const bytes = await vscode.workspace.fs.readFile(uri);
    if (sha256(bytes) !== item.after_sha256) {
      throw new Error(`saved file hash mismatch for ${item.manifest}; undo the workspace edit`);
    }
  }
  return documents.map(({ item }) => item.manifest);
}

module.exports = {
  MAX_MANIFEST_BYTES,
  applyValidatedEdits,
  normalizePackage,
  safeManifestPath,
  sha256,
  stripNpmRange,
  validateManifestContent,
  validateRemediation,
};
