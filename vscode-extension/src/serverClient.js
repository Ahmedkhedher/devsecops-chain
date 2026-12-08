"use strict";

const http = require("node:http");
const { spawn } = require("node:child_process");

const APP_ID = "devsecops-chain-web";
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

function request(port, pathname, options = {}) {
  const method = options.method || "GET";
  const timeout = options.timeout || 10_000;
  const maxBytes = options.maxBytes || DEFAULT_MAX_BYTES;
  const body = options.body === undefined
    ? undefined
    : Buffer.from(typeof options.body === "string" ? options.body : JSON.stringify(options.body));

  return new Promise((resolve, reject) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      reject(new Error("invalid local server port"));
      return;
    }
    if (!pathname.startsWith("/") || /[\r\n]/.test(pathname)) {
      reject(new Error("invalid local API path"));
      return;
    }

    const headers = { Accept: "*/*" };
    if (options.token) headers["X-Scan-Token"] = options.token;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = body.length;
    }

    const req = http.request({
      hostname: "127.0.0.1",
      port,
      path: pathname,
      method,
      headers,
      signal: options.signal,
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          req.destroy(new Error("local server response is too large"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        resolve({
          status: res.statusCode || 0,
          headers: res.headers,
          body: Buffer.concat(chunks),
        });
      });
      res.on("error", reject);
    });
    req.setTimeout(timeout, () => req.destroy(new Error("local server request timed out")));
    req.on("error", reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function extractScanToken(html) {
  const match = html.match(/<meta\s+name=["']scan-token["']\s+content=["']([^"']+)["']/i);
  return match ? match[1] : "";
}

function parseServerUrl(text) {
  const match = text.match(/DevSecOps Chain web UI:\s+(http:\/\/127\.0\.0\.1:(\d+)\/?)/i);
  if (!match) return null;
  const port = Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { url: match[1], port };
}

function pythonCandidates(configured, platform = process.platform, env = process.env) {
  if (configured && configured.trim()) {
    return [{ command: configured.trim(), prefix: [] }];
  }
  if (env.PYTHON && env.PYTHON.trim()) {
    return [{ command: env.PYTHON.trim(), prefix: [] }];
  }
  if (platform === "win32") {
    return [
      { command: "py", prefix: ["-3"] },
      { command: "python", prefix: [] },
      { command: "python3", prefix: [] },
    ];
  }
  return [
    { command: "python3", prefix: [] },
    { command: "python", prefix: [] },
  ];
}

class ServerClient {
  constructor(options = {}) {
    this.appRoot = options.appRoot;
    this.pythonPath = options.pythonPath || "";
    this.startPort = options.port || 8765;
    this.platform = options.platform || process.platform;
    this.env = options.env || process.env;
    this.onLog = options.onLog || (() => {});
    this.port = null;
    this.token = "";
    this.child = null;
    this.owned = false;
    this.starting = null;
  }

  get connected() {
    return Boolean(this.port && this.token);
  }

  get url() {
    return this.port ? `http://127.0.0.1:${this.port}/` : "";
  }

  async ensure() {
    if (!this.appRoot) throw new Error("Void application folder is not configured");
    if (this.connected) {
      const response = await request(this.port, "/api/health", { timeout: 1500 });
      if (response.status === 200 && this._isApp(response.body)) return this;
      if (this.child) this.child.kill();
      this._clearConnection();
    }
    if (!this.starting) {
      this.starting = this._connect().finally(() => { this.starting = null; });
    }
    await this.starting;
    return this;
  }

  async _connect() {
    for (let port = this.startPort; port < Math.min(this.startPort + 25, 65536); port += 1) {
      try {
        const response = await request(port, "/api/health", { timeout: 500 });
        if (response.status === 200 && this._isApp(response.body)) {
          await this._attach(port);
          return;
        }
      } catch (_) {
        // Try the next candidate port.
      }
    }
    await this._spawn();
  }

  _isApp(body) {
    try {
      return JSON.parse(body.toString("utf8")).app === APP_ID;
    } catch (_) {
      return false;
    }
  }

  async _attach(port) {
    const keepOwned = this.owned && Boolean(this.child);
    const page = await request(port, "/", { timeout: 5000, maxBytes: 2 * 1024 * 1024 });
    if (page.status !== 200) throw new Error("could not read the local server page");
    const token = extractScanToken(page.body.toString("utf8"));
    if (!token) throw new Error("local server did not provide a scan token");
    const state = await this._raw(port, "/api/state", { token });
    if (state.status !== 200) throw new Error("could not authenticate with the local server");
    this.port = port;
    this.token = token;
    this.owned = keepOwned;
  }

  async _spawn() {
    const failures = [];
    for (const candidate of pythonCandidates(this.pythonPath, this.platform, this.env)) {
      try {
        await this._spawnCandidate(candidate);
        return;
      } catch (error) {
        failures.push(`${candidate.command}: ${error.message}`);
      }
    }
    throw new Error(`unable to start Void (${failures.join("; ")})`);
  }

  _spawnCandidate(candidate) {
    return new Promise((resolve, reject) => {
      const args = [...candidate.prefix, "-m", "web.server", "--port", "0", "--no-browser", "--idle-timeout", "0"];
      const child = spawn(candidate.command, args, {
        cwd: this.appRoot,
        env: { ...this.env, PYTHONUNBUFFERED: "1" },
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        child.stdout.off("data", onStdout);
        child.stderr.off("data", onStderr);
        child.off("error", onError);
        child.off("exit", onExit);
      };
      const fail = (error) => {
        if (settled) return;
        settled = true;
        cleanup();
        child.kill();
        reject(error);
      };
      const onStdout = (chunk) => {
        stdout = (stdout + chunk.toString("utf8")).slice(-8000);
        const parsed = parseServerUrl(stdout);
        if (!parsed || settled) return;
        settled = true;
        cleanup();
        this._attach(parsed.port).then(() => {
          this.child = child;
          this.owned = true;
          child.once("exit", () => {
            if (this.child === child) this._clearConnection();
          });
          resolve();
        }).catch((error) => {
          child.kill();
          reject(error);
        });
      };
      const onStderr = (chunk) => { stderr = (stderr + chunk.toString("utf8")).slice(-8000); };
      const onError = (error) => fail(error);
      const onExit = (code) => fail(new Error(
        `Python exited with code ${code}${stderr.trim() ? `: ${stderr.trim()}` : ""}`));
      const timer = setTimeout(() => fail(new Error("server startup timed out")), 20_000);
      child.stdout.on("data", onStdout);
      child.stderr.on("data", onStderr);
      child.once("error", onError);
      child.once("exit", onExit);
    });
  }

  async _raw(port, pathname, options = {}) {
    return request(port, pathname, { ...options, token: options.token || this.token });
  }

  async _authorized(pathname, options = {}) {
    let response = await this._raw(this.port, pathname, options);
    if (response.status === 401 && this.port) {
      await this._attach(this.port);
      response = await this._raw(this.port, pathname, options);
    }
    return response;
  }

  async _json(pathname, options = {}) {
    const response = await this._authorized(pathname, options);
    let payload = null;
    try {
      payload = JSON.parse(response.body.toString("utf8"));
    } catch (_) {
      throw new Error("local server returned invalid JSON");
    }
    if (response.status < 200 || response.status >= 300) {
      throw new Error(payload && payload.error ? payload.error : `local server returned HTTP ${response.status}`);
    }
    return payload;
  }

  getState() {
    return this._json("/api/state");
  }

  startScan(payload) {
    return this._json("/api/scan", { method: "POST", body: payload, timeout: 30_000 });
  }

  getRemediation() {
    return this._json("/api/remediation", { timeout: 30_000 });
  }

  askAssistant(payload, options = {}) {
    return this._json("/api/assistant", {
      method: "POST",
      body: payload,
      timeout: 130_000,
      maxBytes: 1024 * 1024,
      signal: options.signal,
    });
  }

  async shutdownOwned() {
    if (!this.owned || !this.port) return false;
    try {
      await this._authorized("/api/shutdown", { method: "POST", body: {}, timeout: 5000 });
    } finally {
      if (this.child) this.child.kill();
      this._clearConnection();
    }
    return true;
  }

  dispose() {
    if (this.child) this.child.kill();
    this._clearConnection();
  }

  _clearConnection() {
    this.port = null;
    this.token = "";
    this.child = null;
    this.owned = false;
  }
}

module.exports = {
  APP_ID,
  ServerClient,
  extractScanToken,
  parseServerUrl,
  pythonCandidates,
  request,
};
