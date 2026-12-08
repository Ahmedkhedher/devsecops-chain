"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { TextDecoder } = require("node:util");

const MAX_SOURCE_BYTES = 1024 * 1024;
const MAX_EXCERPT_CHARS = 12_000;

function samePath(left, right) {
  const normalize = (value) => {
    const resolved = path.resolve(value);
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  };
  return normalize(left) === normalize(right);
}

function resolveSourceFile(workspaceRoot, relativePath) {
  if (typeof relativePath !== "string" || !relativePath || relativePath.includes("\\")
      || relativePath.includes("\0") || path.posix.isAbsolute(relativePath)
      || path.win32.isAbsolute(relativePath)) {
    throw new Error("invalid source path");
  }
  const segments = relativePath.split("/");
  if (segments.some((segment) => !segment || segment === "." || segment === "..")) {
    throw new Error("source path contains traversal");
  }
  const root = fs.realpathSync(workspaceRoot);
  const absolutePath = path.resolve(root, ...segments);
  const relative = path.relative(root, absolutePath);
  if (!relative || path.isAbsolute(relative) || relative === ".." || relative.startsWith(`..${path.sep}`)) {
    throw new Error("source path escapes the scan root");
  }
  let current = root;
  for (const segment of segments) {
    current = path.join(current, segment);
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink()) throw new Error(`refusing to read symlink: ${relativePath}`);
    if (current !== absolutePath && !stat.isDirectory()) {
      throw new Error(`source parent is not a directory: ${relativePath}`);
    }
  }
  const stat = fs.lstatSync(absolutePath);
  if (!stat.isFile()) throw new Error(`source is not a regular file: ${relativePath}`);
  if (!samePath(fs.realpathSync(absolutePath), absolutePath)) {
    throw new Error("source path changed while resolving");
  }
  return absolutePath;
}

function readSourceEvidence(workspaceRoot, relativePath, requestedLine = 1) {
  const absolutePath = resolveSourceFile(workspaceRoot, relativePath);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const descriptor = fs.openSync(absolutePath, flags);
  let bytes;
  try {
    const stat = fs.fstatSync(descriptor);
    if (!stat.isFile()) throw new Error(`source is not a regular file: ${relativePath}`);
    if (stat.size > MAX_SOURCE_BYTES) throw new Error(`source file is too large: ${relativePath}`);
    const buffer = Buffer.alloc(MAX_SOURCE_BYTES + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const read = fs.readSync(descriptor, buffer, offset, buffer.length - offset, offset);
      if (!read) break;
      offset += read;
    }
    if (offset > MAX_SOURCE_BYTES) throw new Error(`source file is too large: ${relativePath}`);
    bytes = buffer.subarray(0, offset);
  } finally {
    fs.closeSync(descriptor);
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (_) {
    throw new Error(`source file is not valid UTF-8: ${relativePath}`);
  }
  const lines = text.split(/\r\n|\n|\r/);
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  const lineNumber = Number.isInteger(requestedLine) && requestedLine > 0
    ? Math.min(requestedLine, Math.max(1, lines.length)) : 1;
  const startLine = Math.max(1, lineNumber - 7);
  const endLine = Math.min(lines.length, lineNumber + 8);
  let excerpt = "";
  let renderedEnd = startLine - 1;
  for (let line = startLine; line <= endLine; line += 1) {
    const content = String(lines[line - 1] || "");
    const clipped = content.length > 600 ? `${content.slice(0, 599)}…` : content;
    const row = `${String(line).padStart(4, " ")} │ ${clipped}\n`;
    if (excerpt.length + row.length > MAX_EXCERPT_CHARS) break;
    excerpt += row;
    renderedEnd = line;
  }
  return {
    file: relativePath,
    line: lineNumber,
    totalLines: lines.length,
    startLine,
    endLine: renderedEnd,
    excerpt,
    currentContent: true,
  };
}

function sourcePosition(value, fallback = 1) {
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

module.exports = {
  MAX_SOURCE_BYTES,
  MAX_EXCERPT_CHARS,
  readSourceEvidence,
  resolveSourceFile,
  samePath,
  sourcePosition,
};
