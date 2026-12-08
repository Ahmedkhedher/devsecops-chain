"""Continuous filesystem watching and rescanning for Void.

The watcher never executes project code. It snapshots file metadata, invokes
the existing Trivy-backed pipeline on a fixed cadence, records SQLite deltas,
and emits compact local alerts. Defaults favour a responsive two-minute loop:
offline ranking, no LLM calls, and import-level reachability.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common.finding import Finding
from history.store import DeltaReport, HistoryStore, fingerprint
from pipeline import DEFAULT_OLLAMA_MODEL, PipelineOptions, scan_and_run

DEFAULT_INTERVAL = 120.0
DEFAULT_MAX_FILES = 100_000
DEFAULT_HISTORY_KEEP = 2_000
WATCH_DIR = ".devsecops-watch"

DEFAULT_IGNORES = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    ".next", ".cache", "dist", "build", "coverage", WATCH_DIR,
}


class WatchError(RuntimeError):
    """Raised when the watched tree or watch state cannot be processed."""


@dataclass(frozen=True)
class FileStamp:
    size: int
    mtime_ns: int


@dataclass
class Changes:
    added: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.added) + len(self.modified) + len(self.deleted)

    @property
    def paths(self) -> list[str]:
        return sorted(self.added + self.modified + self.deleted)

    def summary(self) -> str:
        return (
            f"+{len(self.added)} added, {len(self.modified)} modified, "
            f"{len(self.deleted)} deleted"
        )


@dataclass
class WatchScanResult:
    findings: list[Finding]
    policy: Optional[dict] = None


Snapshot = dict[str, FileStamp]
Notifier = Callable[[str, str, str], None]


def snapshot_tree(
    root: Path,
    ignored_dirs: Iterable[str] = DEFAULT_IGNORES,
    excluded_paths: Iterable[Path] = (),
    max_files: int = DEFAULT_MAX_FILES,
) -> Snapshot:
    """Collect relative-path metadata without following symlinks."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise WatchError(f"folder not found: {root}")
    if max_files < 1:
        raise WatchError("max-files must be at least 1")
    ignored = set(ignored_dirs)
    excluded = {Path(path).resolve() for path in excluded_paths}
    stamps: Snapshot = {}

    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        kept_dirs = []
        for name in sorted(dirs):
            candidate = current_path / name
            if name in ignored or candidate.is_symlink() or candidate in excluded:
                continue
            kept_dirs.append(name)
        dirs[:] = kept_dirs

        for name in sorted(files):
            path = current_path / name
            if path in excluded or path.is_symlink():
                continue
            try:
                info = path.stat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            relative = path.relative_to(root).as_posix()
            stamps[relative] = FileStamp(info.st_size, info.st_mtime_ns)
            if len(stamps) > max_files:
                raise WatchError(
                    f"watched tree exceeds {max_files} files; narrow --path or "
                    "raise --max-files"
                )
    return stamps


def diff_snapshots(before: Snapshot, after: Snapshot) -> Changes:
    added = sorted(set(after) - set(before))
    deleted = sorted(set(before) - set(after))
    modified = sorted(
        path for path in set(before) & set(after)
        if before[path] != after[path]
    )
    return Changes(added=added, modified=modified, deleted=deleted)


def snapshot_digest(snapshot: Snapshot) -> str:
    payload = "\n".join(
        f"{path}\t{stamp.size}\t{stamp.mtime_ns}"
        for path, stamp in sorted(snapshot.items())
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _desktop_notify(title: str, message: str) -> bool:
    """Best-effort native notification; always safe to fail."""
    try:
        if sys.platform.startswith("linux"):
            if not shutil.which("notify-send"):
                return False
            subprocess.run(
                ["notify-send", title, message],
                capture_output=True, timeout=5, check=False,
            )
            return True
        if sys.platform == "darwin":
            script = (
                'display notification '
                + json.dumps(message)
                + ' with title '
                + json.dumps(title)
            )
            subprocess.run(
                ["osascript", "-e", script],
                capture_output=True, timeout=5, check=False,
            )
            return True
        if sys.platform == "win32":
            ctypes.windll.user32.MessageBeep(0xFFFFFFFF)
            return True
    except (OSError, subprocess.SubprocessError):
        return False
    return False


def make_notifier(mode: str = "auto") -> Notifier:
    def notify(title: str, message: str, level: str = "info") -> None:
        if mode != "none":
            print(f"\n[{level.upper()}] {title}: {message}", flush=True)
        if mode == "auto":
            _desktop_notify(title, message)
        if mode != "none" and level in ("warning", "error"):
            print("\a", end="", flush=True)

    return notify


def alert_for(delta: DeltaReport, policy: Optional[dict]) -> Optional[tuple[str, str, str]]:
    escalated = [entry for entry in delta.persisting if (entry.priority_change or 0) > 0]
    policy_failed = bool(policy and not policy.get("passed", True))
    urgent = len(delta.new) + len(delta.reopened) + len(escalated)

    if not urgent and not delta.fixed and not policy_failed:
        return None

    if policy_failed:
        title = "Void watch: policy gate failed"
        level = "error"
    elif urgent:
        title = f"Void watch: {urgent} new or escalated issue(s)"
        level = "warning"
    else:
        title = f"Void watch: {len(delta.fixed)} issue(s) fixed"
        level = "info"

    parts = [
        f"+{len(delta.new)} new",
        f"-{len(delta.fixed)} fixed",
        f"{len(delta.persisting)} persisting",
    ]
    if delta.reopened:
        parts.append(f"{len(delta.reopened)} reopened")
    if escalated:
        parts.append(f"{len(escalated)} escalated")
    if policy_failed:
        parts.append(f"{len(policy.get('violations', []))} policy violation(s)")

    highlighted = (delta.new + delta.reopened + escalated)[:3]
    if highlighted:
        parts.append("; ".join(
            f"{entry.cve_id} {entry.package}=={entry.version}"
            for entry in highlighted
        ))
    return title, " | ".join(parts), level


class WatchService:
    """Fixed-cadence scan loop with injectable scanner, clock, and sleeper."""

    def __init__(
        self,
        root: Path,
        scanner: Callable[[], WatchScanResult],
        interval: float = DEFAULT_INTERVAL,
        history_path: Optional[Path] = None,
        state_path: Optional[Path] = None,
        notifier: Optional[Notifier] = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        stop_event: Optional[threading.Event] = None,
        ignored_dirs: Iterable[str] = DEFAULT_IGNORES,
        max_files: int = DEFAULT_MAX_FILES,
        history_keep: int = DEFAULT_HISTORY_KEEP,
    ) -> None:
        if not math.isfinite(interval) or interval < 1:
            raise WatchError("interval must be at least 1 second")
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise WatchError(f"folder not found: {self.root}")
        if max_files < 1 or history_keep < 1:
            raise WatchError("max-files and history-keep must be at least 1")
        self.scanner = scanner
        self.interval = float(interval)
        watch_dir = self.root / WATCH_DIR
        self.history_path = Path(history_path) if history_path else watch_dir / "history.db"
        self.state_path = Path(state_path) if state_path else watch_dir / "state.json"
        resolved_state = self.state_path.resolve()
        resolved_history = self.history_path.resolve()
        if resolved_state in (resolved_history, Path(str(resolved_history) + "-journal")):
            raise WatchError("state and history paths must be different")
        if Path(str(resolved_state) + ".tmp") == resolved_history:
            raise WatchError("history path conflicts with the temporary state file")
        self.notifier = notifier or make_notifier("none")
        self.clock = clock
        self.sleeper = sleeper
        self.stop_event = stop_event or threading.Event()
        self.ignored_dirs = set(ignored_dirs)
        self.max_files = max_files
        self.history_keep = history_keep
        self.previous_state = self._load_state()
        try:
            self.scans = max(0, int(self.previous_state.get("scans", 0)))
        except (TypeError, ValueError):
            self.scans = 0
        try:
            self.last_finding_count = max(
                0, int(self.previous_state.get("finding_count", 0))
            )
        except (TypeError, ValueError):
            self.last_finding_count = 0

    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {}
        try:
            payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return payload if isinstance(payload, dict) else {}

    def _save_state(self, payload: dict) -> None:
        temporary = self.state_path.with_name(self.state_path.name + ".tmp")
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(
                json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8"
            )
            temporary.replace(self.state_path)
        except OSError as exc:
            raise WatchError(f"could not write watch state: {exc}") from exc

    def _snapshot(self) -> Snapshot:
        return snapshot_tree(
            self.root,
            ignored_dirs=self.ignored_dirs,
            excluded_paths=(
                self.state_path,
                self.state_path.with_name(self.state_path.name + ".tmp"),
                self.history_path,
            ),
            max_files=self.max_files,
        )

    def _wait(self, seconds: float) -> None:
        deadline = self.clock() + seconds
        while not self.stop_event.is_set():
            remaining = deadline - self.clock()
            if remaining <= 0:
                return
            self.sleeper(min(remaining, 1.0))

    def _record(
        self,
        result: WatchScanResult,
        duration: float,
        snapshot: Snapshot,
        status: str,
        error: Optional[str],
        delta: Optional[DeltaReport],
    ) -> dict:
        self.scans += 1
        if status == "ok":
            self.last_finding_count = len(result.findings)
        payload = {
            "version": 1,
            "root": str(self.root),
            "status": status,
            "interval_seconds": self.interval,
            "scans": self.scans,
            "last_scan_at": _utcnow(),
            "last_duration_seconds": round(duration, 3),
            "file_count": len(snapshot),
            "snapshot_digest": snapshot_digest(snapshot),
            "finding_count": self.last_finding_count,
            "last_error": error,
            "policy_passed": (result.policy or {}).get("passed"),
        }
        if delta is not None:
            payload["last_delta"] = delta.to_dict()["counts"]
        self._save_state(payload)
        return payload

    def run(self, once: bool = False, max_runs: Optional[int] = None) -> int:
        if max_runs is not None and max_runs < 1:
            raise WatchError("max-runs must be at least 1")
        snapshot = self._snapshot()
        last_status = "ok"
        runs_this_session = 0

        with HistoryStore(self.history_path) as history:
            while not self.stop_event.is_set():
                reason = "baseline" if runs_this_session == 0 else "scheduled rescan"
                changes = Changes()
                if runs_this_session:
                    current = self._snapshot()
                    changes = diff_snapshots(snapshot, current)
                    snapshot = current
                    reason = f"scheduled rescan; {changes.summary()}"

                started = self.clock()
                print(
                    f"\n[{_utcnow()}] Scan {self.scans + 1}: {self.root} "
                    f"({reason})",
                    flush=True,
                )
                result = WatchScanResult(findings=[])
                error = None
                delta = None
                try:
                    scanned = self.scanner()
                    if isinstance(scanned, WatchScanResult):
                        result = scanned
                    else:
                        result = WatchScanResult(findings=list(scanned))
                    unique = {}
                    for finding in result.findings:
                        unique.setdefault(fingerprint(finding), finding)
                    result.findings = list(unique.values())
                    previous = history.latest_run()
                    run_id = history.record(
                        result.findings, target=str(self.root), mode="watch"
                    )
                    delta = history.diff(
                        run_id, previous.id if previous else None
                    )
                    history.prune(self.history_keep)
                    last_status = "ok"
                except Exception as exc:
                    error = str(exc)
                    last_status = "error"
                    print(f"scan failed: {error}", file=sys.stderr, flush=True)
                    self.notifier("Void watch: scan failed", error, "error")

                duration = max(0.0, self.clock() - started)
                self._record(
                    result, duration, snapshot, last_status, error, delta
                )
                runs_this_session += 1

                if delta is not None:
                    print(
                        f"{len(result.findings)} finding(s) in {duration:.1f}s. "
                        + delta.render_text(limit=5),
                        flush=True,
                    )
                    alert = alert_for(delta, result.policy)
                    if alert:
                        self.notifier(*alert)
                    if result.policy is not None:
                        gate = "PASS" if result.policy.get("passed") else "FAIL"
                        print(f"Policy gate: {gate}", flush=True)

                if once or (max_runs is not None and runs_this_session >= max_runs):
                    break

                delay = max(1.0, started + self.interval - self.clock())
                self._wait(delay)

        return 0 if last_status == "ok" else 2


def _positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number < 1:
        raise argparse.ArgumentTypeError("must be a finite number of at least 1 second")
    return number


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="py -m continuous.watcher",
        description="Continuously scan a development folder with Void.",
    )
    parser.add_argument("path", nargs="?", default=".", help="folder to watch")
    parser.add_argument(
        "--interval", type=_positive_float, default=DEFAULT_INTERVAL,
        help="seconds between scans (default: 120)",
    )
    parser.add_argument("--once", action="store_true", help="run one scan and exit")
    parser.add_argument("--max-runs", type=_positive_int, help="stop after N scans")
    parser.add_argument(
        "--online", action="store_true",
        help="enable EPSS/KEV/NVD enrichment (offline by default)",
    )
    parser.add_argument(
        "--explain", action="store_true",
        help="generate explanations after each scan",
    )
    parser.add_argument(
        "--llm", choices=["stub", "ollama", "openai"], default="stub",
        help="explanation backend used with --explain",
    )
    parser.add_argument("--ollama-model", default=None)
    parser.add_argument("--symbol-level", action="store_true")
    parser.add_argument("--no-reachability", action="store_true")
    parser.add_argument("--no-exposure", action="store_true")
    parser.add_argument("--policy", help="JSON policy file to evaluate every scan")
    parser.add_argument("--trivy-bin", default="trivy")
    parser.add_argument("--state", help="watch state JSON path")
    parser.add_argument("--history", help="watch history SQLite path")
    parser.add_argument(
        "--notify", choices=["auto", "console", "none"], default="auto",
        help="alert destination (default: auto)",
    )
    parser.add_argument(
        "--max-files", type=_positive_int, default=DEFAULT_MAX_FILES,
        help="maximum files tracked in the snapshot",
    )
    return parser


def _handle_termination(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _handle_termination)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: folder not found: {root}", file=sys.stderr)
        return 2

    policy = None
    if args.policy:
        from policy.gate import PolicyError, evaluate_gate, load_policy

        try:
            policy = load_policy(args.policy)
        except (PolicyError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    options = PipelineOptions(
        offline=not args.online,
        do_explain=args.explain,
        llm=args.llm,
        ollama_model=args.ollama_model or DEFAULT_OLLAMA_MODEL,
        code_root=root,
        do_reachability=not args.no_reachability,
        do_exposure=not args.no_exposure,
        symbol_level=args.symbol_level,
    )

    def scan_once() -> WatchScanResult:
        findings = scan_and_run(
            str(root), options, trivy_bin=args.trivy_bin,
            progress=lambda message: print(f"  {message}", flush=True),
        )
        gate = evaluate_gate(findings, policy).to_dict() if policy else None
        return WatchScanResult(findings=findings, policy=gate)

    watch_dir = root / WATCH_DIR
    try:
        service = WatchService(
            root,
            scan_once,
            interval=args.interval,
            history_path=Path(args.history) if args.history else watch_dir / "history.db",
            state_path=Path(args.state) if args.state else watch_dir / "state.json",
            notifier=make_notifier(args.notify),
            max_files=args.max_files,
        )

        print("Void Watch — continuous security scanning")
        print(f"Folder:   {root}")
        print(f"Cadence:  every {args.interval:g}s")
        print(f"Mode:     {'online' if args.online else 'offline'}; explanations {'on' if args.explain else 'off'}")
        print(f"State:    {service.state_path}")
        print("Press Ctrl+C to stop.\n")

        return service.run(once=args.once, max_runs=args.max_runs)
    except KeyboardInterrupt:
        print("\nVoid Watch stopped.")
        return 0
    except (WatchError, OSError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
