const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const profile = path.resolve("output/void-workflow-profile");
const browser = spawn("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", [
  "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
  "--hide-scrollbars", "--remote-debugging-port=9223", `--user-data-dir=${profile}`, "about:blank",
], { stdio: "ignore" });
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let ws;
const errors = [];

(async () => {
  let targets;
  for (let i = 0; i < 80; i++) {
    try {
      targets = await (await fetch("http://127.0.0.1:9223/json/list")).json();
      if (targets.some((target) => target.type === "page")) break;
    } catch {}
    await delay(100);
  }
  ws = new WebSocket(targets.find((target) => target.type === "page").webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  let id = 0;
  const pending = new Map();
  ws.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (message.method === "Runtime.exceptionThrown") errors.push(message.params.exceptionDetails.text);
    if (message.method === "Runtime.consoleAPICalled" && message.params.type === "error") {
      errors.push(message.params.args.map((arg) => arg.value || arg.description).join(" "));
    }
    if (!message.id || !pending.has(message.id)) return;
    pending.get(message.id)(message);
    pending.delete(message.id);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const next = ++id;
    pending.set(next, (message) => message.error
      ? reject(new Error(message.error.message))
      : resolve(message.result));
    ws.send(JSON.stringify({ id: next, method, params }));
  });
  const evaluate = async (expression) => {
    const result = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.text);
    return result.result.value;
  };
  const waitFor = async (expression, label) => {
    for (let i = 0; i < 300; i++) {
      if (await evaluate(expression)) return;
      await delay(100);
    }
    throw new Error(`${label} not ready: ${JSON.stringify(await evaluate(`({phase:document.body.dataset.phase,error:document.querySelector('#form-error')?.textContent,stage:document.querySelector('#stage')?.textContent})`))}`);
  };
  const capture = async (name, beyond = false) => {
    const result = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: beyond });
    fs.writeFileSync(path.resolve("output", name), Buffer.from(result.data, "base64"));
  };
  const setViewport = (width, height) => send("Emulation.setDeviceMetricsOverride", {
    width, height, deviceScaleFactor: 1, mobile: false, screenWidth: width, screenHeight: height,
  });

  await send("Page.enable");
  await send("Runtime.enable");
  await setViewport(1440, 1000);
  await send("Page.navigate", { url: "http://127.0.0.1:54298/" });
  await waitFor("document.readyState==='complete'&&document.body.dataset.phase==='setup'&&!!document.getElementById('scan-btn')", "Setup");
  await delay(500);
  const setup = await evaluate(`(() => {
    const button = document.getElementById('scan-btn').getBoundingClientRect();
    const modes = document.querySelector('.modes').getBoundingClientRect();
    return {
      phase: document.body.dataset.phase,
      buttonBottom: Math.round(button.bottom),
      optionsTop: Math.round(modes.top),
      setupVisible: !document.getElementById('setup-screen').hidden,
      scanHidden: document.getElementById('progress').hidden,
      reportHidden: document.getElementById('report-screen').hidden,
      overflow: document.documentElement.scrollWidth - innerWidth,
      unnamedButtons: [...document.querySelectorAll('button')].filter((button) => !button.textContent.trim() && !button.getAttribute('aria-label')).length,
    };
  })()`);
  console.log("Setup:", JSON.stringify(setup));
  await capture("void-workflow-setup-desktop.png", true);

  await evaluate(`document.querySelector('input[value="github"]').click()`);
  const github = await evaluate(`({repoVisible:!document.getElementById('repository-field').classList.contains('hidden'),pathHidden:document.getElementById('path-field').classList.contains('hidden')})`);
  await evaluate(`document.getElementById('scan-form').requestSubmit()`);
  await waitFor("!document.getElementById('form-error').classList.contains('hidden')", "Validation");
  const validation = await evaluate(`({phase:document.body.dataset.phase,error:document.getElementById('form-error').textContent})`);
  console.log("GitHub:", JSON.stringify(github), "Validation:", JSON.stringify(validation));

  await evaluate(`document.querySelector('input[value="demo"]').click();document.getElementById('scan-btn').click()`);
  await waitFor("document.body.dataset.phase==='scanning'", "Scanning");
  const scanning = await evaluate(`({phase:document.body.dataset.phase,setupHidden:document.getElementById('setup-screen').hidden,scanVisible:!document.getElementById('progress').hidden,reportHidden:document.getElementById('report-screen').hidden,focus:document.activeElement.id,ring:!!document.querySelector('.scan-ring-value')})`);
  console.log("Scanning:", JSON.stringify(scanning));
  await capture("void-workflow-scanning-desktop.png", true);

  await waitFor("document.body.dataset.phase==='report'&&document.querySelectorAll('#findings-body tr').length===5", "Report");
  await delay(750);
  const report = await evaluate(`({phase:document.body.dataset.phase,setupHidden:document.getElementById('setup-screen').hidden,scanHidden:document.getElementById('progress').hidden,reportVisible:!document.getElementById('report-screen').hidden,focus:document.activeElement.id,findings:document.querySelectorAll('#findings-body tr').length,overflow:document.documentElement.scrollWidth-innerWidth})`);
  console.log("Report:", JSON.stringify(report));
  await capture("void-workflow-report-desktop.png", true);

  const drawer = await evaluate(`(() => {
    const button = [...document.querySelectorAll('#findings-cards button')].find((item) => item.textContent.includes('View details'));
    button.focus();
    button.click();
    const opened = {hidden:document.getElementById('drawer').getAttribute('aria-hidden'),focus:document.activeElement.id};
    document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
    return {opened,closed:document.getElementById('drawer').getAttribute('aria-hidden'),restored:document.activeElement===button};
  })()`);
  console.log("Drawer:", JSON.stringify(drawer));

  await evaluate(`document.getElementById('new-scan-btn').click()`);
  await waitFor("document.body.dataset.phase==='setup'", "New scan");
  console.log("New scan:", JSON.stringify(await evaluate(`({phase:document.body.dataset.phase,focus:document.activeElement.id})`)));

  await setViewport(390, 844);
  await send("Page.navigate", { url: "http://127.0.0.1:54298/" });
  await waitFor("document.body.dataset.phase==='report'", "Resume report");
  await evaluate(`document.getElementById('new-scan-btn').click()`);
  await delay(500);
  const mobileSetup = await evaluate(`({width:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth,modes:getComputedStyle(document.querySelector('.modes')).gridTemplateColumns,options:getComputedStyle(document.querySelector('.options')).gridTemplateColumns})`);
  console.log("Mobile setup:", JSON.stringify(mobileSetup));
  await capture("void-workflow-setup-mobile.png", true);

  await evaluate(`document.getElementById('scan-btn').click()`);
  await waitFor("document.body.dataset.phase==='scanning'", "Mobile scanning");
  await capture("void-workflow-scanning-mobile.png", true);
  await waitFor("document.body.dataset.phase==='report'", "Mobile report");
  await delay(750);
  const mobileReport = await evaluate(`({width:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth,summary:getComputedStyle(document.getElementById('summary')).gridTemplateColumns})`);
  console.log("Mobile report:", JSON.stringify(mobileReport));
  await capture("void-workflow-report-mobile.png", true);

  console.log("Browser errors:", JSON.stringify(errors));
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
}).finally(() => {
  ws?.close();
  browser.kill();
  setTimeout(() => fs.rmSync(profile, { recursive: true, force: true }), 300);
});
