"use strict";

const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");
const {
  APP_ID,
  ServerClient,
  extractScanToken,
  parseServerUrl,
  pythonCandidates,
} = require("../src/serverClient");

test("extracts the per-process scan token without exposing it", () => {
  const html = '<html><meta name="scan-token" content="abc_123-Z"></html>';
  assert.equal(extractScanToken(html), "abc_123-Z");
  assert.equal(extractScanToken("<html></html>"), "");
});

test("parses only localhost DevSecOps Chain server URLs", () => {
  assert.deepEqual(
    parseServerUrl("DevSecOps Chain web UI: http://127.0.0.1:8765/\n"),
    { url: "http://127.0.0.1:8765/", port: 8765 },
  );
  assert.equal(parseServerUrl("http://example.com:8765/"), null);
  assert.equal(parseServerUrl("DevSecOps Chain web UI: http://127.0.0.1:99999/"), null);
});

test("uses safe direct Python candidates without a shell", () => {
  assert.deepEqual(pythonCandidates("", "win32", {}), [
    { command: "py", prefix: ["-3"] },
    { command: "python", prefix: [] },
    { command: "python3", prefix: [] },
  ]);
  assert.deepEqual(pythonCandidates("C:\\Python\\python.exe", "win32", {}), [
    { command: "C:\\Python\\python.exe", prefix: [] },
  ]);
  assert.deepEqual(pythonCandidates("", "linux", { PYTHON: "/opt/python" }), [
    { command: "/opt/python", prefix: [] },
  ]);
});

test("reuses an existing server and keeps its token in the extension host", async () => {
  const token = "host-only-token";
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      calls.push({ method: req.method, url: req.url, token: req.headers["x-scan-token"], body });
      if (req.url === "/api/health") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ app: APP_ID, version: "test" }));
      } else if (req.url === "/") {
        res.end(`<meta name="scan-token" content="${token}">`);
      } else if (req.url === "/api/state") {
        res.end(JSON.stringify({ job: null }));
      } else if (req.url === "/api/scan") {
        res.statusCode = 202;
        res.end(JSON.stringify({ job_id: Number(JSON.parse(body).demo ? 1 : 2) }));
      } else if (req.url === "/api/remediation") {
        res.end(JSON.stringify({ job_id: 1, edits: [] }));
      } else if (req.url === "/api/assistant") {
        res.end(JSON.stringify({ answer: "Grounded advice.", job_id: 1, session_id: "session-a", advisory_only: true }));
      } else {
        res.statusCode = 404;
        res.end("{}");
      }
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const client = new ServerClient({ appRoot: process.cwd(), port });
  try {
    await client.ensure();
    assert.equal(client.connected, true);
    assert.equal(client.owned, false);
    assert.equal(client.url, `http://127.0.0.1:${port}/`);
    assert.deepEqual(await client.startScan({ demo: true }), { job_id: 1 });
    assert.deepEqual(await client.getRemediation(), { job_id: 1, edits: [] });
    const question = { session_id: "session-a", job_id: 1, finding_index: 0, question: "Why?" };
    const answer = await client.askAssistant(question);
    assert.equal(answer.answer, "Grounded advice.");
    assert.equal(answer.advisory_only, true);
    const assistantCall = calls.find((call) => call.url === "/api/assistant");
    assert.equal(assistantCall.method, "POST");
    assert.equal(assistantCall.token, token);
    assert.deepEqual(JSON.parse(assistantCall.body), question);
    assert.equal(await client.shutdownOwned(), false);
    assert.ok(calls.some((call) => call.url === "/api/state" && call.token === token));
    assert.ok(calls.every((call) => call.url === "/api/health" || call.url === "/" || call.token === token));
  } finally {
    client.dispose();
    await new Promise((resolve) => server.close(resolve));
  }
});
