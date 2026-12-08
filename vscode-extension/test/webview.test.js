"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { renderWebview, scriptJson } = require("../src/webview");

const mediaRoot = path.resolve(__dirname, "..", "media");
const readMedia = (name) => fs.readFileSync(path.join(mediaRoot, name), "utf8");
const bundle = {
  styles: readMedia("styles.css"),
  scripts: {
    app: readMedia("app.js"),
    graph: readMedia("attackGraph.js"),
    diff: readMedia("diffView.js"),
  },
};

test("escapes untrusted values embedded in the webview bootstrap", () => {
  const encoded = scriptJson({ name: "</script><script>alert(1)</script>" });
  assert.ok(encoded.includes("\\u003c/script>"));
  assert.ok(!encoded.includes("</script>"));
  const html = renderWebview({
    nonce: "test-nonce",
    workspaceName: "</script><script>alert(1)</script>",
    settings: {},
    ...bundle,
  });
  assert.ok(!html.includes("</script><script>alert(1)</script>"));
  assert.ok(html.includes("\\u003c/script>"));
});

test("prevents bundled assets from closing their inline containers", () => {
  const html = renderWebview({
    nonce: "n",
    workspaceName: "project",
    settings: {},
    styles: '/* </style><style>alert(1)</style> */',
    scripts: { app: 'window.marker = "</script><script>alert(1)</script>";', graph: "", diff: "" },
  });
  assert.ok(html.includes("<\\/style>"));
  assert.ok(html.includes("<\\/script>"));
  assert.ok(!html.includes('window.marker = "</script>'));
  assert.ok(!html.includes("/* </style>"));
});

test("renders a strict CSP with self-contained packaged assets", () => {
  const html = renderWebview({
    nonce: "test-nonce",
    workspaceName: "project",
    settings: { offline: false, reachability: true, symbolLevel: false, policy: true, llm: "stub" },
    ...bundle,
  });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-test-nonce'/);
  assert.match(html, /connect-src none/);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/);
  assert.doesNotMatch(html, /<script[^>]+src=|<link[^>]+rel="stylesheet"/);
  assert.ok(html.includes(bundle.styles));
  assert.ok(html.includes(bundle.scripts.app));
  assert.ok(html.includes(bundle.scripts.graph));
  assert.ok(html.includes(bundle.scripts.diff));
  const scripts = [...html.matchAll(/<script nonce="test-nonce">([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 4);
  for (const script of scripts) assert.doesNotThrow(() => new Function(script[1]));
});

test("includes the attack graph, exact diff, source evidence, and assistant surfaces", () => {
  const html = renderWebview({ nonce: "n", workspaceName: "project", settings: {}, ...bundle });
  for (const id of ["attack-graph", "source-list", "diffs", "chat", "question", "preview", "apply"]) {
    assert.ok(html.includes(`id="${id}"`), id);
  }
  assert.match(html, /Advisory only/);
  assert.match(html, /AI output never supplies a patch or file contents/);
});

test("packaged webview scripts are syntactically valid", () => {
  for (const name of ["app.js", "attackGraph.js", "diffView.js"]) {
    const source = fs.readFileSync(path.resolve(__dirname, "..", "media", name), "utf8");
    assert.doesNotThrow(() => new Function(source), name);
  }
});
