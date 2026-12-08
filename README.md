# Void

A local-first security pipeline that doesn't just list CVEs — it decides
what to fix first, proves why, and enforces the decision in CI.

Trivy finds **what is present**. Void answers the harder questions:
*is it actually exploitable here, who exploits it in the wild, is the vulnerable
code reachable from a real entrypoint, can we ship a machine-readable VEX
statement for it, and should this pull request be blocked?* Every answer is
traceable to evidence, and every run is diffed against the last one.

```
[Codebase / PR]
      │
      ▼
[Trivy] ──────────────► raw findings (CVE, package, version, CVSS)
      │
      ▼
[Prioritization] ─────► EPSS + CISA KEV + ransomware flag + CISA due date
      │
      ▼
[Reachability] ───────► distribution name → import name → symbol usage
      │
      ▼
[Exploit paths] ──────► call graph from network/CLI/local entrypoints
      │
      ▼
[Explanation] ────────► NVD-grounded LLM output → claim-level audit
      │
      ▼
[Decision layer] ─────► OpenVEX + policy gate + SQLite scan delta
      │
      ▼
[Delivery] ───────────► CLI · PR comment · GUI · offline HTML lab · CI artifacts
```

Every stage consumes and produces the same core shape — a `Finding` object
(`common/finding.py`) — so stages stay decoupled and independently testable.

## Status

- [x] **Phase 1 — Detection** (Trivy wrapper → `Finding` objects)
- [x] **Phase 2 — Risk prioritization** (EPSS + KEV + ransomware + CISA deadlines)
- [x] **Phase 3 — Grounded explanations** (NVD context + injectable LLM + claim audit)
- [x] **Phase 4 — CI/CD** (GitHub Actions → idempotent PR comment)
- [x] **Phase 5 — Reachability** (AST imports, symbol usage, exploit-path exposure)
- [x] **Phase 6 — Evaluation** (recall / precision / FP reduction / hallucination rate)
- [x] **Decision layer** (OpenVEX 0.2.0, policy-as-code with expiring waivers)
- [x] **History** (SQLite deltas: new / fixed / reopened / persisting / escalated)
- [x] **Remediation autopilot** (grouped upgrade plan, risk cleared, manifest patch)
- [x] **Environment readiness** (Trivy/Git/Ollama/OpenAI/policy preflight in every UI)
- [x] **GitHub repository scans** (validated HTTPS URLs, shallow temporary clone, read-only results)
- [x] **Interfaces** (tkinter desktop app, local web console, VS Code sidebar, self-contained offline HTML lab)
- [x] **Continuous watch MVP** (two-minute local scan loop, SQLite deltas, state file, local alerts)
- [x] **Void Linux appliance** (Ubuntu 24.04 VM/standalone provisioning, hardened systemd watcher, boot-time startup)

## What's in the box

| Capability | Why it matters |
|---|---|
| Exploitability-aware ranking | CVSS measures worst-case impact; EPSS measures whether anyone actually exploits it. A KEV-listed medium outranks a non-exploited critical. |
| Ransomware + CISA deadlines | `knownRansomwareCampaignUse` adds weight; `dueDate` turns a score into a compliance deadline. Overdue findings can fail the gate. |
| Exploit-path exposure | Not just "is it imported" but *how an attacker reaches it*: `app.py:load_config → yaml.safe_load()`, from a Flask route, CLI, or `__main__`. The web console renders the evidence as an interactive, zoomable graph. |
| OpenVEX 0.2.0 output | Machine-readable `affected` / `not_affected` / `under_investigation` statements other tools can consume, with deterministic document IDs. |
| Policy-as-code | Declarative fail/warn rules over severity, exposure, KEV, ransomware, fixes, and deadlines. No permanent exceptions: every waiver needs an owner, reason, and expiry. |
| LLM claim auditing | The explanation is checked claim-by-claim against NVD/KEV/EPSS evidence. Conflicts and unsupported claims mark the finding ungrounded; eval reports hallucination rate. |
| Scan history + delta | SQLite fingerprints produce new/fixed/reopened/persisting counts and priority escalation between runs — the "did we actually improve?" signal. |
| Offline decision lab | A single self-contained HTML file with a remediation simulator, evidence inspector, and exposure inventory. No CDN, no server, no network. |
| Local web console | The whole pipeline behind a browser UI on `127.0.0.1` — demo, local-folder, and direct GitHub repository scans with progress, filters, exploit-path drawer, policy verdict, and exports. Stdlib only, token-guarded, browser-tested. |
| VS Code integration | A native attack-path workspace with an interactive graph, current source excerpts, exact before/after diffs, and a grounded advisory assistant. It applies only confirmed, hash-validated manifest edits through VS Code's undoable workspace API. |
| Remediation autopilot | Findings are grouped per manifest and package into the fewest version bumps that clear the most priority mass, with `pip`/`npm` commands, a reviewable unified diff, and an explicit "needs a human" list for transitive or unfixed CVEs. |
| Environment readiness | Before a scan fails, the UI says why: Trivy version and vulnerability-DB age, Git availability for GitHub scans, whether Ollama is up and which models it has, OpenAI configuration (never the key), policy validity and expired waivers. |
| Hardened Trivy wrapper | GHCR DB mirror by default (the `mirror.gcr.io` endpoint is often slow/blocked), 30-minute download timeout, and a long subprocess deadline. |
| Continuous watch | A cross-platform daemon snapshots a project, rescans every two minutes by default, persists SQLite deltas, and alerts on new, reopened, escalated, fixed, or policy-failing issues. |
| Void Linux appliance | Reproducible Ubuntu 24.04 VM or standalone install with key-only SSH, UFW, unattended security updates, a dedicated read-only scanner account, and a hardened watcher enabled at boot. |

## Layout

```
devsecops-chain/
├── common/finding.py             # shared Finding dataclass (core data shape)
├── scanner/run_trivy.py          # P1: Trivy wrapper + JSON parser + mirror hardening
├── prioritization/
│   ├── epss_client.py            # P2: EPSS exploit probability (cached)
│   ├── kev_client.py             # P2: KEV membership, ransomware flag, due dates
│   ├── scorer.py                 # P2: CVSS + EPSS + KEV + ransomware → priority
│   └── enrich.py                 # P2: orchestrates enrichment + re-ranking
├── reachability/
│   ├── ast_checker.py            # P5: import / symbol reachability
│   ├── symbols.py                # P5+: advisory/NVD → vulnerable function names
│   └── exposure.py               # P5+: call graph → entrypoints → exploit paths
├── explanation/
│   ├── cve_context.py            # P3: NVD retrieval (cached)
│   ├── explainer.py              # P3: LLM explanation + fix + confidence
│   └── grounding.py              # P3+: claim-level hallucination audit
├── output/vex.py                 # OpenVEX 0.2.0 document builder
├── policy/gate.py                # policy-as-code gate + expiring waivers
├── remediation/planner.py        # upgrade grouping + risk math + manifest patch
├── diagnostics/doctor.py         # environment readiness preflight report
├── history/store.py              # SQLite run history + delta reports
├── continuous/watcher.py         # fixed-cadence watch daemon + local alerts
├── void/                         # Vagrant VM + standalone Linux provisioning
│   ├── Vagrantfile               # pinned Ubuntu 24.04 + localhost-only SSH
│   ├── provision.sh              # packages, accounts, SSH/UFW, systemd install
│   ├── void-watcher.service      # hardened boot-time scanner service
│   ├── void-trivy-db.timer       # daily vulnerability-DB refresh
│   ├── void-watcher              # validated environment-to-CLI wrapper
│   └── voidctl                   # status, live journal, scan, config commands
├── reporting/dashboard.py        # self-contained offline HTML decision lab
├── ci/post_pr_comment.py         # P4: idempotent GitHub PR commenter
├── gui/app.py                    # tkinter desktop front-end
├── web/server.py                 # localhost HTTP server + scan API (stdlib)
├── web/static/                   # index.html, style.css, app.js (no framework)
├── scanner/github.py             # validated read-only GitHub clone boundary
├── vscode-extension/             # native sidebar + guarded manifest-fix workflow
│   ├── src/                      # server client, webview, source evidence, guarded edits
│   ├── media/                    # graph, diff, chat, and theme assets (no CDN)
│   └── test/                     # Node-based offline extension tests
├── launch.pyw                    # double-click desktop launcher (no console)
├── launch_web.pyw                # one-click web console launcher
├── Launch DevSecOps Chain.bat    # fallback launcher if .pyw is unassociated
├── Launch DevSecOps Web.bat      # fallback web launcher
├── scripts/make_shortcut.ps1     # optional Desktop shortcut
├── eval/benchmark.py             # P6: labeled evaluation harness
├── pipeline.py                   # orchestrator + CLI
├── .security/policy.json         # sample production merge gate
├── .github/workflows/security-scan.yml
├── testproject/                  # deliberately vulnerable seed project
└── tests/                        # 412 offline unit tests + Trivy fixture
```

## Requirements

- Python 3.10+ (developed on 3.15). **Everything runs on the standard library** —
  HTTP via `urllib`, source analysis via `ast`, storage via `sqlite3`.
- [Trivy](https://trivy.dev) for live scans. Optional: every stage can be
  exercised offline against `tests/fixtures/trivy_report.json`.
- [Git](https://git-scm.com) for direct GitHub repository scans in the web
  console. Public HTTPS repositories work without credentials; private
  repositories require an existing Git credential configuration.
- An LLM for live explanations — [Ollama](https://ollama.com) locally (start
  the app and `ollama pull llama3.2`), or any OpenAI-compatible endpoint via
  `OPENAI_API_KEY` / `OPENAI_BASE_URL`. Optional: a deterministic `StubLLM`
  keeps the pipeline fully functional offline.

On Windows, Python is invoked via the `py` launcher; on Linux/CI use `python3`.

## Quickstart (offline: no Trivy, LLM, or network)

```bash
# Full pipeline over the shipped fixture + seed project
py -m pipeline --from-json tests/fixtures/trivy_report.json \
    --code-root testproject --offline --top 5

# Produce every artifact: VEX, gate report, delta, remediation plan, HTML lab
py -m pipeline --from-json tests/fixtures/trivy_report.json \
    --code-root testproject --offline \
    --vex-out data/vex.json \
    --policy .security/policy.json \
    --policy-out data/policy_gate.json \
    --policy-markdown-out data/policy_gate.md \
    --no-policy-fail \
    --history data/history.db \
    --delta-markdown-out data/delta.md \
    --remediation-out data/remediation_plan.md \
    --patch-out data/remediation.patch \
    --html-out data/decision_lab.html

# Local web console (browser UI, same pipeline)
py -m web.server

# Continuous watch: immediate baseline, then a scan every two minutes
py -m continuous.watcher . --interval 120

# One-shot watch scan (useful before leaving it running)
py -m continuous.watcher . --once --notify console

# 412-test suite (all offline, deterministic)
py -m unittest discover -s tests

# VS Code extension tests
cd vscode-extension && npm test

# Evaluation harness — the "proof it works" numbers
py -m eval.benchmark --top 2
```

## Live usage

```bash
# Scan a real target with Trivy, enrich from EPSS/KEV/NVD, explain via Ollama
py -m pipeline myproject --code-root myproject --llm ollama \
    --ollama-model llama3.2 --top 15 \
    --json-out data/findings.json --markdown-out data/pr_comment.md \
    --remediation-out data/remediation_plan.md --patch-out data/remediation.patch

# Apply the plan after reviewing it
git apply data/remediation.patch

# Hosted LLM instead of local
set OPENAI_API_KEY=...   # Windows
py -m pipeline myproject --code-root myproject --llm openai
```

### Trivy database downloads

The wrapper sets `TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db:2` unless the
environment already defines it, and passes `--timeout 30m`. This avoids the
default `mirror.gcr.io` endpoint, which is frequently rate-limited or blocked.
Override the env var to use another mirror; the subprocess deadline is 1900s.

## CLI surface

| Flag | Effect |
|---|---|
| `--offline` | No network: CVSS-only ranking, no EPSS/KEV/NVD. An explicitly chosen `--llm` still runs. |
| `--top N` | Trim printed/exported findings. Analysis, policy, and history still see the full set. |
| `--json-out` / `--markdown-out` | Findings JSON / PR-comment markdown. |
| `--vex-out` | OpenVEX 0.2.0 document. |
| `--remediation-out` | Upgrade plan as markdown: bumps, CVEs and risk cleared, commands, "needs a human" list. |
| `--patch-out` | Unified diff of the manifest bumps — review it, then `git apply`. |
| `--policy FILE` | Evaluate a JSON policy; exit 1 when the gate fails. |
| `--policy-out` / `--policy-markdown-out` | Gate evidence as JSON / PR-ready markdown. |
| `--no-policy-fail` | Publish the gate result but always exit 0 (CI enforces later). |
| `--history [DB]` | Record this run in SQLite and print the delta (default `data/history.db`). |
| `--delta-markdown-out` | Delta as PR-comment markdown. |
| `--html-out` | Self-contained offline decision lab. |
| `--no-exposure` | Skip call-graph exploit-path tracing. |
| `--symbol-level` | Derive vulnerable functions from curated advisories/NVD and require an actual call site; stricter than import-only, Python only. |
| `--no-reachability` / `--no-prioritize` / `--no-explain` | Disable individual stages. |

## How the stages work

**Prioritization (P2).**

```
priority = CVSS·0.4 + EPSS·100·0.4 + 20 (KEV) + 10 (ransomware)
```

Weights live in `ScorerConfig`. Unused dependencies receive a `0.5×` penalty
after reachability, so dead-dependency noise sinks without being zeroed (SCA
cannot see dynamic imports). Ties break on CVSS, then CVE ID, for deterministic
output.

**Reachability (P5).** Trivy reports *distribution* names (`pyyaml`); code
imports *module* names (`yaml`). The AST checker resolves aliases and detects
imports. With `--symbol-level`, `reachability/symbols.py` combines curated
CVE-to-symbol assertions with high-precision extraction from advisory/NVD text,
then requires one of those functions to appear at a Python call site. Symbol
sets are scoped per CVE, including exposure tracing, so different CVEs in one
package cannot inherit each other's call evidence. Findings
record `candidate_symbols` and, when observed, `reachable_symbols`; text and
markdown reports label them `symbol-checked` and `used:<function>`. Explanations
and the grounding audit distinguish an imported package with no vulnerable call
site from a package that is not imported.

For example, importing PyYAML and calling only `yaml.safe_load()` demotes the
seeded `CVE-2020-14343` finding in strict mode, while `yaml.full_load()` keeps it
reachable. Packages without credible symbol evidence fall back to import-level
analysis. This opt-in mode is stricter than the default and deliberately does
not change default scoring: it is Python-only, static, and cannot see dynamic
imports or symbols omitted from the advisory. Reachability still requires
`--code-root`.

**Exploit-path exposure (P5+).** `reachability/exposure.py` builds a call graph
across modules and resolves entrypoints: web route decorators
(Flask/FastAPI/Django/DRF), CLI frameworks (`argparse`, `click`, `typer`), and
`if __name__ == "__main__"` blocks. Each finding gets an exposure level and a
shortest path:

```
none < unlinked < local < cli < network
```

```
Exposure:     local
Entrypoint:   app.py:load_config
Exploit path: app.py:load_config -> yaml.safe_load()
```

The same path is emitted as `finding.extra.exploit_graph`: a versioned node/edge
payload with stable IDs, entrypoint type, HTTP route metadata, package symbol,
and source line/column. Empty graphs represent `none` or `unlinked` findings so
consumers never mistake missing evidence for a traced path. This powers VEX
justifications, policy `exposure` conditions, and the interactive web graph.

**Grounded explanation (P3).** The prompt is grounded on retrieved NVD context
plus the finding's EPSS/KEV/reachability signals. After generation,
`explanation/grounding.py` extracts concrete claims — CVE IDs, CVSS/EPSS values,
fix versions, exploitation/ransomware assertions, vulnerability classes,
reachability statements — and checks each against the evidence. Conflicts and
unsupported claims set `grounded=False`; unverifiable claims lower the score but
do not fail. The eval harness reports the aggregate hallucination rate.

**OpenVEX.** Exposure maps to standards-compliant statements:

| Evidence | VEX status | Justification |
|---|---|---|
| package absent from code | `not_affected` | `vulnerable_code_not_present` |
| present but unreachable | `not_affected` | `vulnerable_code_not_in_execute_path` |
| local / cli / network path | `affected` | action statement with fix |
| no reachability evidence | `under_investigation` | — |

Statements are deduplicated by `(CVE, purl)` and the document ID is a
deterministic UUIDv5 derived from content, so identical scans produce identical
documents.

**Policy-as-code.** `.security/policy.json` defines defaults and rules
(abridged below):

```json
{
  "version": 1,
  "name": "production-merge-gate",
  "defaults": {
    "fail_on_severity": "CRITICAL",
    "fail_on_ransomware": true,
    "fail_on_overdue": true
  },
  "rules": [
    {
      "id": "no-kev-in-reachable-code",
      "when": { "kev_listed": true, "exposure": ["local", "cli", "network"] },
      "action": "fail",
      "waivable": false
    }
  ],
  "waivers": [
    {
      "id": "W-2026-001",
      "cve": "CVE-2018-20225",
      "package": "pip",
      "reason": "Build-time tool, not shipped at runtime.",
      "owner": "appsec@example.com",
      "ticket": "SEC-1421",
      "expires": "2027-06-30"
    }
  ]
}
```

Rules support compound conditions over severity, exposure, KEV, ransomware,
reachability, fix availability, CISA overdue status, priority/CVSS/EPSS
thresholds, CVE, and package. Every waiver requires an id, owner, reason, and
expiry. Expired waivers never suppress a violation and are always reported;
unused unexpired waivers are reported as stale; `waivable: false` rules ignore
waivers entirely.

**History and deltas.** `history/store.py` persists each run to SQLite, keyed by
a `(CVE, package, version, target)` fingerprint. The delta classifies findings
as **new**, **fixed**, **reopened** (absent last run, present in an older one),
or **persisting**, and flags persisting findings whose priority escalated.
`prune()` keeps the database bounded. CI caches the DB between runs.

**Remediation autopilot.** A list of 40 CVEs is not a work plan.
`remediation/planner.py` reads the scanned folder's editable manifests
(`requirements*.txt`, `package.json` — `node_modules`, virtualenvs and build
dirs are skipped), groups every finding by manifest and package, and picks the
single highest published fix that covers the group. Each step reports the CVEs
it clears, the priority mass it removes, and the exact `pip` / `npm` command;
the bumps are also emitted as one unified diff you can review and `git apply`.
Findings with no upstream fix, or that arrive only transitively or through a
lockfile, are never silently dropped — they land in a "needs a human" list with
the reason. Version ordering is a stdlib numeric-key comparison, so the whole
stage is deterministic and offline.

**Environment readiness.** `diagnostics/doctor.py` answers "why would this
scan fail?" before it does: Trivy's version and vulnerability-DB age, Git
availability for repository scans, whether Ollama answers and which models it
has, whether an OpenAI-compatible endpoint is configured (the API key is never
included in the report), and whether the policy file parses and still has live
waivers. The web console, the desktop app, and `POST /api/scan` all use the same
checks, so a stopped Ollama becomes one clear 400 instead of five "explanation
unavailable" rows.

**Evaluation (P6).** Labeled cases report detection recall, precision,
false-positive reduction (noise correctly pushed below the top-N cutoff), rank
quality (must-rank CVEs actually in the top N), and explanation hallucination
rate. On the seed project at a top-2 cutoff:

```
recall=1.00  precision=1.00  fp_reduction=1.00  top_rank_ok=True
true_positives=5  noise_demoted=3/3
hallucination_rate=0.00 (0/5 audited)
```

All three unused-dependency CVEs are demoted while both reachable findings stay
on top.

## Desktop interface (GUI)

A native tkinter front door to the same pipeline — pick a folder, click Scan,
read the results in a table. Ships with Python, no extra installs.

**Rapid launch (Windows).** Double-click `launch.pyw` — it runs under
`pythonw`, so the window opens immediately with no terminal left behind. If
`.pyw` files aren't associated with Python on your machine, run
`Launch DevSecOps Chain.bat` instead. For a permanent icon on the Desktop:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\make_shortcut.ps1
```

From a terminal, `py gui/app.py` still works.

- **Browse…** opens your OS folder picker; point it at any project.
- **Scan** runs Trivy → prioritization → reachability → exposure → explanation
  in a background thread (the window stays responsive). A progress bar animates,
  a live elapsed timer ticks, and the status line names the current stage, then
  reports the total time when the table fills.
- Rows are color-coded by severity and show KEV, ransomware, reachability, and
  exposure. Click a row to see the explanation, fix, CISA deadline, exploit
  path, and grounding verdict in the right pane.
- The right pane has two tabs: **Selected finding** detail and the
  **Remediation plan** — the upgrade steps with copy-ready commands, the
  "needs a human" list, and the manifest patch.
- Toggles: **Reachability** (also controls exposure tracing), **Symbol-level**
  (the stricter Python call-site check, available with Reachability), **Live
  network enrichment** (EPSS + KEV + NVD), the **Explanations** backend
  (stub / ollama / openai), and a **Top N** limit. Finding details show the
  vulnerable and called symbols when strict mode supplies that evidence.
- **Readiness** checks Trivy, Git, Ollama, OpenAI configuration, and the policy
  file in the background and reports each as ok / warn / missing with a fix hint.
  Choosing `ollama` and starting a scan also preflights it, so a stopped Ollama
  tells you to run `ollama serve` or `ollama pull` instead of filling the table
  with empty explanations.
- **Export JSON / Markdown / Plan + Patch** save the results (and the upgrade
  plan with its `.patch` alongside) to disk.

## Web interface (browser)

The same pipeline as a self-contained local web console — no FastAPI, no
React, no build step, no CDN. A Python stdlib server serves one page and a
small JSON API.

**Rapid launch (Windows).** Double-click `launch_web.pyw`; the server starts on
`127.0.0.1` and your default browser opens. If `.pyw` files are unassociated,
run `Launch DevSecOps Web.bat`. For a permanent Desktop icon:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\make_shortcut.ps1 -Web
```

From a terminal:

```bash
py -m web.server                  # opens http://127.0.0.1:8765
py -m web.server --port 9000     # pick a starting port (walks forward if busy)
py -m web.server --no-browser    # headless
```

- **Layout.** A two-pane working console on wide screens: a sticky control rail
  (scan form + environment readiness) beside the work surface (progress, stats,
  policy gate, delta, remediation, findings). Below 1240px it collapses to one
  column, and the detail drawer becomes a bottom sheet on narrow screens.
  Severity is encoded three ways at once (colour, shape, text), the findings
  table keeps a sticky rank column and scrolls inside its own container instead
  of stretching the page, `/` jumps to the filter, and the pipeline ribbon
  explains the five stages until the first scan renders. Pure CSS — no fonts,
  icons, or scripts from a CDN.
- **Demo fixture** runs instantly, fully offline, against the shipped Trivy
  report and `testproject/` so the whole evidence chain can be explored before
  Trivy is installed. It skips Trivy and enrichment, but an LLM you select
  explicitly still runs.
- Ollama is preflighted before a scan starts: a stopped server or missing model
  returns an actionable message instead of one failed explanation per finding.
  **Environment** in the top bar (which also runs when the page loads) shows the
  full readiness report — Trivy version and vulnerability-DB age, Git availability,
  Ollama models, OpenAI configuration, policy validity, expired waivers — and picking Ollama
  turns the model dropdown into whatever is actually installed locally.
- **Live folder** takes any path, either typed or chosen with the built-in
  folder picker (server-side directory browsing, no upload). Toggle
  reachability/exposure, stricter Python symbol-level checks, offline
  enrichment, the policy gate, and the LLM backend (stub / Ollama /
  OpenAI-compatible). Your folder and toggles are remembered in `localStorage`,
  so reopening the console starts where you left off. Symbol evidence appears
  in finding signals and the detail drawer.
- Scans run in a background thread; the page polls `/api/state` and streams the
  current stage — including `Explaining 7 of 41` — an elapsed timer, and the
  last eight log lines. Refreshing the page reattaches to a running or finished
  scan.
- Results are filterable by text and severity. Click any row for the full
  exploit path, entrypoint, EPSS/KEV/ransomware/CISA-due signals, grounded
  explanation, claim audit, and suggested fix. **View interactive graph** opens
  the Attack Path tab directly: select nodes for source evidence, drag to pan,
  zoom with the controls or Ctrl/⌘ + scroll, reset the view, or expand the linear
  path fallback. The policy verdict (violations, warnings, active and expired
  waivers) renders above the table.
- Each scan is recorded in `data/web_history.db` and diffed against the
  previous run of the same target and mode, so the page shows new, fixed,
  reopened, and persisting findings — no cross-project noise.
- **GitHub repository** accepts only `https://github.com/owner/repository`
  URLs. Void performs a shallow, noninteractive clone of the default branch
  into a temporary directory, reports clone and scan progress, and removes the
  checkout when the job finishes or fails. The scan is read-only: no repository
  files are changed, no source is uploaded, and `/api/remediation` rejects
  GitHub jobs. Clone locally first if you want to plan and apply fixes.
- **Remediation autopilot** renders under local-folder scans: how many CVEs each
  bump clears, the priority mass it removes, one-click copy of the `pip` / `npm`
  command, the findings that need a human, and the manifest patch inline for
  review.
- Exports: findings JSON, PR markdown, remediation plan markdown, manifest
  patch, OpenVEX, and the policy gate report.
- **Stop server** shuts it down; otherwise the process exits after 30 idle
  minutes. A second launcher opens the existing instance instead of starting
  another.

**Security posture.** It is a localhost tool, and the server treats it that way:
binds to loopback only, rejects foreign `Host` headers (DNS rebinding),
requires a per-process bearer token embedded in the page for every `/api/*`
call, sends a strict CSP (`script-src 'self'`, no inline script/style) and
`no-store`, serves only a fixed static allowlist, and caps request bodies at
1 MB. Folder scans never upload source code; GitHub mode downloads the public
repository into a temporary local clone and scans it in place. Only LLM prompts
go to the backend you select. Git credential prompts are disabled, and the
clone is shallow with LFS downloads skipped.

The JSON API is small enough to script against:

| Endpoint | Purpose |
|---|---|
| `GET /api/state` | Current job: status, stage log, findings (top 500), gate, delta, remediation plan. |
| `GET /api/remediation` | Completed-job ID, server session ID, target root, patch, and hash-bound manifest edits for the VS Code extension. |
| `POST /api/scan` | `{demo}`, `{path, ...}`, or `{repository, ...}`. The first two fields are mutually exclusive with `repository`. |
| `POST /api/assistant` | Read-only, token-guarded answers bound to the current session, job, finding, and optional graph node. Returns advisory text, grounding, and stored remediation steps only. |
| `GET /api/doctor` | Environment readiness report (Trivy, Git, Ollama, OpenAI, policy), including the `github_scan` capability. |
| `GET /api/browse?path=` | Directory listing for the folder picker. |
| `GET /api/export?format=json\|markdown\|vex\|policy\|remediation\|patch` | Download an artifact. |
| `POST /api/shutdown` | Stop the server. |

## VS Code extension

The extension in `vscode-extension/` puts the same pipeline in a native sidebar.
It launches or reuses the local Python server, scans the active workspace folder,
and polls progress. After a scan, select a finding and open **Attack path** to
explore the interactive entry-point-to-sink graph. **Evidence** shows bounded,
current source excerpts and opens exact locations in VS Code; **Fix** renders the
validated before/after manifest diff. **Ask AI** answers questions from the
selected finding and graph node, shows grounding results, and links back to the
stored remediation plan. **Preview fixes** changes nothing; **Apply fixes**
requires a second confirmation and writes only dependency changes through an
undoable VS Code workspace edit.

Package and install it locally:

```bash
cd vscode-extension
npx --yes @vscode/vsce@3.6.2 package
code --install-extension devsecops-chain-vscode-0.3.0.vsix
```

For extension development, open `vscode-extension/` in VS Code and press **F5**.
Open the project you want to scan as the workspace folder, trust the workspace,
then open the **Void** activity-bar view and choose **Scan workspace**.
The offline demo works without Trivy; live scans still require Trivy on `PATH`.
Demo source navigation is disabled because the fixture is not your workspace.

**Assistant data handling:** the question, selected finding, attack-path metadata,
and stored explanation evidence are sent to the scan's configured provider.
`stub` is deterministic and offline; `ollama` uses the configured local host;
`openai` uses `OPENAI_BASE_URL` and credentials from the server environment.
Source excerpts stay in the extension host and are not sent to the assistant.
Model output is advisory text only: it cannot supply paths, hashes, replacement
text, or apply commands. Responses that fail the grounding audit fall back to
the stored scan explanation, and stale session/job responses are ignored.

If the application folder or Python executable cannot be detected, run
**Void: Select Application Folder** from the Command Palette and set
`devsecopsChain.pythonPath` if needed. Post-fix tests are opt-in:

```json
{
  "devsecopsChain.runTestsAfterFix": true,
  "devsecopsChain.testCommand": ["py", "-m", "unittest", "discover", "-s", "tests"],
  "devsecopsChain.rescanAfterFix": true
}
```

The server remains read-only. Automatic edits are limited to exact Python
`==` pins and npm dependencies with a single range prefix plus a concrete
semantic version in `requirements*.txt` and `package.json`; Python ranges,
compound npm ranges, aliases, URLs, tags, lockfile-only dependencies, and
mixed-line-ending files need manual review. The extension keeps the scan token
in the extension host, blocks untrusted workspaces, rejects traversal/symlinks/
non-manifest edits, binds each preview to the server session/job/plan fingerprint,
checks before/after SHA-256 hashes, refuses dirty manifests, revalidates
immediately before writing, and never invokes a shell for fixes or tests.

## Offline decision lab

`--html-out` writes one portable HTML file (no scripts from CDNs, no server) that
opens directly from disk:

- **Remediation simulator** — select fixes and see the remaining risk and count.
- **Evidence inspector** — every finding's signals, fixes, and explanations.
- **Exposure inventory** — filter by known-exploited, import observed,
  reachability unknown, or no supplied fix.
- **Export plan** — download the selected remediation plan as JSON.

## Continuous development watch (Void Watch MVP)

`continuous/watcher.py` turns the existing pipeline into a local watch daemon.
It takes an immediate baseline snapshot and scan, then starts scans on a fixed
cadence (120 seconds by default). Edits made during an interval are coalesced
into the next scan; scanning continues even when the file snapshot is unchanged
so new threat intelligence and policy deadlines are still reconsidered.

```bash
# Baseline now, then rescan every two minutes
py -m continuous.watcher . --interval 120

# Console-only alerts, stricter per-CVE symbol reachability, merge policy
py -m continuous.watcher . --interval 120 --symbol-level \
    --policy .security/policy.json --notify console

# Opt in to network enrichment and grounded Ollama explanations
py -m continuous.watcher . --online --explain --llm ollama \
    --ollama-model llama3.2

# Finite runs for a terminal, script, or smoke test
py -m continuous.watcher . --max-runs 3 --notify none
py -m continuous.watcher . --once --notify console
```

Each run prints file changes and the SQLite delta. Alerts cover **new**,
**reopened**, **priority-escalated**, and **fixed** findings, scanner failures,
and policy-gate failures. `--notify auto` prints locally and attempts
`notify-send` on Linux or `osascript` on macOS; on Windows it uses the system
attention sound. `console` prints and bells for warnings/errors; `none` is
silent. A failed policy gate raises an alert but does not terminate the watcher.

Watch state lives in `.devsecops-watch/` by default (gitignored):

- `state.json` — scan count, status, last error, duration, file count, metadata
  digest, finding count, policy verdict, and latest delta counts; replaced
  atomically after every attempt.
- `history.db` — the same run/finding history used elsewhere, pruned to the
  newest 2,000 successful scans by default.

Override locations with `--state` and `--history`. Run one watcher per project
and state path. `--max-files` caps the metadata snapshot at 100,000 regular
files; generated directories such as `.git`, `node_modules`, virtualenvs,
caches, build output, and `.devsecops-watch` are skipped, and symlinks are not
followed. Snapshots compare path, size, and nanosecond modification time rather
than hashing file contents.

Defaults are deliberately conservative: offline EPSS/KEV/NVD enrichment, no
LLM calls, import-level reachability, and no execution of project code. Trivy
still performs the actual dependency scan and may use its local vulnerability
DB. Use `--online`, `--explain`, and `--symbol-level` only when wanted.

The watcher itself is **not** a sandbox, VM, SAST engine, secret scanner, or
automatic remediation system. Void adds VM and systemd isolation around the
scanner, but commands you run inside the guest still have normal developer
privileges. Restricted egress, SAST, secret scanning, and desktop pop-up
integration remain future layers.

## Void Linux developer appliance

`void/` turns the watcher into a reproducible Ubuntu 24.04 LTS developer
appliance. It is a normal Linux guest, not a custom operating system. Projects
stay inside the guest; there is no host shared folder.

### Launch the VM on Windows

Install [VirtualBox](https://www.virtualbox.org/wiki/Downloads) and
[Vagrant](https://developer.hashicorp.com/vagrant/install), then run:

```bash
cd void
vagrant up --provider=virtualbox
vagrant ssh
```

The first boot downloads a pinned Bento Ubuntu 24.04 box, installs Python and
Trivy from its signed apt repository, runs the offline test suite, downloads
the vulnerability DB, and starts the watcher. The VM has 4 GB RAM and two CPUs.
SSH is forwarded only to `127.0.0.1:2222`; shared folders, clipboard sharing,
drag-and-drop, password SSH, root SSH, and SSH agent forwarding are disabled.
Use Git or `rsync` to move source into the guest rather than a browser upload.

Inside the VM, create or clone projects under `/srv/void/projects`:

```bash
voidctl status
voidctl logs          # follow scan output and alerts; Ctrl+C stops following
voidctl scan          # restart for an immediate scan
```

The watcher service starts automatically **when the guest boots**. After a host
reboot, run `vagrant up` again unless you separately configure VirtualBox's VM
autostart. `vagrant halt` shuts the guest down cleanly.

### Install on an existing Ubuntu 24.04 host or cloud VM

From a checkout of this repository, run the same provisioner as root and point
it at the existing SSH user:

```bash
sudo env \
  VOID_DEV_USER="$USER" \
  VOID_DEV_AUTHORIZED_KEYS="$HOME/.ssh/id_ed25519.pub" \
  VOID_WATCH_ROOT=/srv/void/projects \
  VOID_SSH_PORT=22 \
  ./void/provision.sh
```

The script preserves an existing non-empty `authorized_keys` file. It restricts
SSH to `VOID_DEV_USER`, disables password/root SSH, rate-limits SSH with UFW,
enables unattended security updates, and installs the scanner under
`/opt/devsecops-chain` as root-owned, read-only code. Existing UFW rules are
preserved; review them with `sudo ufw status`. Set `VOID_SSH_PORT` if SSH uses a
nonstandard port. Keep the current SSH session open until a new key-only login
has been verified.

A new local account can be created by supplying an `authorized_keys` file and
omitting an existing `VOID_DEV_USER`; its password is locked. Set
`VOID_DEV_SUDO=1` only when that account should receive full passwordless sudo.
The default grants only start/stop/restart control over the watcher.

### Boot service, state, and configuration

- `void-watcher.service` runs as the dedicated `voidwatch` account, enabled in
  `multi-user.target`. It has no capabilities, read-only code with writes
  limited to state, Trivy cache, and `data/` enrichment caches, a private
  `/tmp`, filtered syscalls, and CPU,
  memory, task, and I/O limits. SIGTERM follows the watcher's graceful shutdown
  path.
- `/etc/void-watcher.env` controls the watched folder, cadence, policy,
  notification mode, file cap, optional online enrichment, and optional
  symbol-level reachability. Edit it with `voidctl config` (full sudo may be
  required), then run `voidctl scan`.
- `/srv/void/projects` is the default scan root and `/srv/void/policy.json` is
  the editable policy. The developer owns both; inherited read-only ACLs let
  the scanner follow new project files without granting write access, and it
  cannot traverse the developer's home directory.
- `/var/lib/void-watcher/state.json` and `history.db` hold scan status and
  deltas. `/var/cache/void-watcher/trivy` holds the vulnerability DB.
- `void-trivy-db.timer` refreshes that DB daily around 06:00 with up to 30
  minutes of random delay. Missed runs are caught up after boot.
- The appliance defaults to offline enrichment, no LLM, import-level
  reachability, and journal/console alerts. Use `voidctl logs` for immediate
  local reporting; system services do not inherit a desktop notification bus.

The VM boundary is the isolation mechanism for development tools and project
code. The hardened systemd unit additionally constrains the scanner, but it is
not a substitute for keeping secrets out of projects, reviewing dependencies,
or testing untrusted code in a disposable environment.

## CI/CD

`.github/workflows/security-scan.yml` runs three jobs:

1. **Unit tests** — the full suite gates everything else.
2. **Self-scan + policy gate** — installs Trivy (GHCR DB mirror, cached DB),
   scans the repository while excluding the intentionally vulnerable
   `testproject/` and `tests/`, then runs the pipeline with VEX, policy,
   remediation plan/patch, HTML, and history outputs. The gate is enforced in a
   **final** step, after artifacts have been uploaded and the PR comment
   updated, so a failing policy still leaves reviewers with evidence. PR
   comments are skipped for fork PRs (no write token).
3. **Demo (push/dispatch only)** — runs the full chain offline against the
   vulnerable fixture, uploads VEX/policy/delta/remediation/lab artifacts, and
   publishes a step summary with the upgrade plan. Its gate is expected to
   fail; it never blocks the build.

Scan and demo history databases are cached between runs, so PR comments include
a real delta rather than a permanent baseline. Set `OPENAI_API_KEY` as a repo
secret for live LLM explanations; without it the job uses the offline stub.

## Tests

```bash
py -m unittest discover -s tests -v
cd vscode-extension && npm test
```

398 Python tests cover every stage, all runnable offline: network clients are injected
as fakes, the LLM defaults to a deterministic stub, and the scanner has a
fixture path. Coverage includes scanner command construction and DB-mirror
resolution, import-level and automatic symbol-level reachability (including
`safe_load` versus `full_load`), advisory symbol extraction and noise rejection,
exposure graph resolution, structured node/edge/source metadata and API/export
preservation, VEX status mapping, policy/waiver edge cases,
grounding conflict detection, read-only assistant selection/fallback/provider
invariants, history diff semantics, evaluation metrics, GUI
window-independent logic, the web server's auth/Host/CSP guards, folder API,
demo scan, exports, validated GitHub URLs, shallow temporary clones, cleanup and
read-only export guards, readiness preflight (with Trivy, Git, and Ollama
subprocess/HTTP edges patched), and the remediation planner's manifest discovery,
version ordering, hash-bound structured edits, CRLF/BOM preservation, unsafe-spec
routing, patch output, and "needs a human" handling, plus watcher snapshots,
ignored/symlinked paths, fake-clock cadence, long-scan gaps, graceful stop,
atomic state, duplicate handling, history pruning, alert precedence, CLI
option/policy wiring, graceful SIGTERM handling, and Void's pinned VM, signed
Trivy repository, SSH/UFW/update hardening, systemd sandbox, boot timer, runtime
wrapper, management commands, and shell syntax. The Ruby syntax check is
skipped when Ruby is unavailable; provisioning runs `systemd-analyze verify`
inside the Ubuntu guest before enabling the units. The VS Code extension adds
31 Node tests for server reuse/token isolation, self-contained webview bundling, CSP and escaping, graph/
diff/chat assets, source containment and excerpts, assistant transport/cancellation/
stale-response rejection, serialized host operations, path containment, stale/
dirty/symlink rejection, dependency-only validation, hash verification, BOM/
mixed-EOL handling, session-bound previews, short-lived test tasks, and undoable
workspace-edit behavior.
