"""Deterministic tests for continuous filesystem watching and local alerts."""

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common.finding import Finding
from continuous.watcher import (
    DEFAULT_IGNORES,
    DEFAULT_INTERVAL,
    Changes,
    FileStamp,
    WatchError,
    WatchScanResult,
    WatchService,
    _handle_termination,
    alert_for,
    build_parser,
    diff_snapshots,
    main,
    make_notifier,
    snapshot_digest,
    snapshot_tree,
)
from history.store import DeltaEntry, DeltaReport, HistoryStore, RunRecord


def _finding(cve="CVE-2020-14343", package="pyyaml", version="5.1",
             priority=3.9, **kwargs) -> Finding:
    return Finding(
        cve_id=cve,
        package=package,
        version=version,
        severity=kwargs.pop("severity", "CRITICAL"),
        priority_score=priority,
        **kwargs,
    )


def _write(root: Path, relative: str, content: str = "x") -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class TestSnapshots(unittest.TestCase):
    def test_detects_added_modified_and_deleted_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            modified = _write(root, "src/app.py", "before")
            deleted = _write(root, "old.txt")
            before = snapshot_tree(root)

            modified.write_text("after and longer", encoding="utf-8")
            deleted.unlink()
            _write(root, "src/new.py")
            changes = diff_snapshots(before, snapshot_tree(root))

            self.assertEqual(changes.added, ["src/new.py"])
            self.assertEqual(changes.modified, ["src/app.py"])
            self.assertEqual(changes.deleted, ["old.txt"])
            self.assertEqual(changes.count, 3)
            self.assertEqual(
                changes.paths,
                ["old.txt", "src/app.py", "src/new.py"],
            )
            self.assertIn("+1 added, 1 modified, 1 deleted", changes.summary())

    def test_ignores_generated_directories_and_custom_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "app.py")
            for name in DEFAULT_IGNORES:
                _write(root, f"nested/{name}/ignored.txt")
            _write(root, "custom/ignored.txt")
            snapshot = snapshot_tree(root, ignored_dirs=DEFAULT_IGNORES | {"custom"})
            self.assertEqual(set(snapshot), {"app.py"})

    def test_excludes_explicit_state_and_history_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = _write(root, "metadata/state.json")
            temporary = _write(root, "metadata/state.json.tmp")
            history = _write(root, "metadata/history.db")
            _write(root, "app.py")
            snapshot = snapshot_tree(
                root, excluded_paths=(state, temporary, history)
            )
            self.assertEqual(set(snapshot), {"app.py"})

    def test_does_not_follow_file_or_directory_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root.parent / f"{root.name}-outside"
            outside.mkdir()
            try:
                _write(outside, "secret.txt")
                _write(root, "visible.txt")
                try:
                    (root / "linked-file").symlink_to(outside / "secret.txt")
                    (root / "linked-dir").symlink_to(outside, target_is_directory=True)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"symlink creation unavailable: {exc}")
                snapshot = snapshot_tree(root)
                self.assertEqual(set(snapshot), {"visible.txt"})
            finally:
                for path in outside.iterdir():
                    path.unlink()
                outside.rmdir()

    def test_file_limit_allows_exact_limit_and_rejects_overflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "a.txt")
            _write(root, "b.txt")
            self.assertEqual(len(snapshot_tree(root, max_files=2)), 2)
            with self.assertRaisesRegex(WatchError, "exceeds 1 files"):
                snapshot_tree(root, max_files=1)

    def test_snapshot_requires_existing_folder_and_positive_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(WatchError, "folder not found"):
                snapshot_tree(root / "missing")
            with self.assertRaisesRegex(WatchError, "at least 1"):
                snapshot_tree(root, max_files=0)

    def test_digest_is_stable_and_changes_with_metadata(self):
        first = {"b.py": FileStamp(10, 200), "a.py": FileStamp(5, 100)}
        reordered = {"a.py": FileStamp(5, 100), "b.py": FileStamp(10, 200)}
        changed = {"a.py": FileStamp(5, 100), "b.py": FileStamp(11, 200)}
        self.assertEqual(snapshot_digest(first), snapshot_digest(reordered))
        self.assertNotEqual(snapshot_digest(first), snapshot_digest(changed))
        self.assertEqual(len(snapshot_digest(first)), 64)


class TestAlerts(unittest.TestCase):
    def _delta(self, **groups):
        run = RunRecord(
            id=2,
            started_at="2026-11-24T00:00:00Z",
            target="project",
            mode="watch",
            finding_count=1,
        )
        return DeltaReport(
            current_run=run,
            previous_run=run,
            **{name: list(entries) for name, entries in groups.items()},
        )

    def test_no_alert_for_unchanged_or_clean_scan(self):
        self.assertIsNone(alert_for(self._delta(), None))
        self.assertIsNone(alert_for(self._delta(), {"passed": True}))

    def test_new_reopened_and_escalated_findings_are_urgent(self):
        entry = DeltaEntry("CVE-1", "requests", "2.0", priority_score=8.0)
        escalated = DeltaEntry(
            "CVE-2", "pyyaml", "5.1", priority_score=9.0,
            previous_priority=3.0,
        )
        cases = (
            (self._delta(new=[entry]), "1 new or escalated"),
            (self._delta(reopened=[entry]), "1 new or escalated"),
            (self._delta(persisting=[escalated]), "1 new or escalated"),
        )
        for delta, expected in cases:
            with self.subTest(expected=expected):
                title, message, level = alert_for(delta, None)
                self.assertIn(expected, title)
                self.assertEqual(level, "warning")
                self.assertIn("CVE-", message)

    def test_fixed_findings_are_informational(self):
        delta = self._delta(fixed=[DeltaEntry("CVE-1", "requests", "2.0")])
        title, message, level = alert_for(delta, None)
        self.assertIn("1 issue(s) fixed", title)
        self.assertIn("-1 fixed", message)
        self.assertEqual(level, "info")

    def test_policy_failure_takes_precedence(self):
        delta = self._delta(new=[DeltaEntry("CVE-1", "requests", "2.0")])
        policy = {"passed": False, "violations": [{"cve": "CVE-1"}]}
        title, message, level = alert_for(delta, policy)
        self.assertIn("policy gate failed", title)
        self.assertIn("1 policy violation(s)", message)
        self.assertEqual(level, "error")


class TestNotifier(unittest.TestCase):
    def test_none_mode_is_silent(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
             patch("continuous.watcher._desktop_notify") as desktop:
            make_notifier("none")("Title", "Message", "error")
        self.assertEqual(output.getvalue(), "")
        desktop.assert_not_called()

    def test_console_mode_prints_and_bells_without_desktop(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
             patch("continuous.watcher._desktop_notify") as desktop:
            make_notifier("console")("Title", "Message", "warning")
        self.assertIn("[WARNING] Title: Message", output.getvalue())
        self.assertIn("\a", output.getvalue())
        desktop.assert_not_called()

    def test_auto_mode_attempts_desktop_notification(self):
        with patch("continuous.watcher._desktop_notify") as desktop, \
             contextlib.redirect_stdout(io.StringIO()):
            make_notifier("auto")("Title", "Message", "info")
        desktop.assert_called_once_with("Title", "Message")


class TestWatchService(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        _write(self.root, "app.py", "import requests\n")
        self.clock = FakeClock()
        self.alerts = []

    def tearDown(self):
        self.temporary.cleanup()

    def _service(self, scanner, **kwargs):
        options = {
            "clock": self.clock,
            "sleeper": self.clock.sleep,
            "notifier": lambda *args: self.alerts.append(args),
        }
        options.update(kwargs)
        return WatchService(self.root, scanner, **options)

    def _run_quietly(self, service, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            return service.run(**kwargs)

    def test_once_runs_immediately_and_persists_state_and_history(self):
        service = self._service(lambda: [_finding()])
        self.assertEqual(self._run_quietly(service, once=True), 0)
        self.assertEqual(self.clock.sleeps, [])

        state = json.loads(service.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "ok")
        self.assertEqual(state["scans"], 1)
        self.assertEqual(state["finding_count"], 1)
        self.assertEqual(state["file_count"], 1)
        self.assertFalse(service.state_path.with_name("state.json.tmp").exists())
        self.assertIn("snapshot_digest", state)

        with HistoryStore(service.history_path) as history:
            self.assertEqual(len(history.runs()), 1)
            self.assertEqual(history.latest_run().mode, "watch")
        self.assertEqual(self.alerts[0][2], "warning")

    def test_scheduled_scan_waits_for_cadence_and_detects_changes(self):
        calls = []

        def scanner():
            calls.append(self.clock())
            if len(calls) == 1:
                _write(self.root, "new.py")
                _write(self.root, "app.py", "import yaml\n")
            return []

        service = self._service(scanner, interval=120)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(service.run(max_runs=2), 0)

        self.assertEqual(calls, [0.0, 120.0])
        self.assertEqual(sum(self.clock.sleeps), 120.0)
        self.assertIn("+1 added, 1 modified, 0 deleted", output.getvalue())
        self.assertEqual(len(self.alerts), 0)

    def test_long_scan_leaves_a_minimum_one_second_gap(self):
        calls = []

        def scanner():
            calls.append(self.clock())
            if len(calls) == 1:
                self.clock.now += 130
            return []

        service = self._service(scanner, interval=120)
        self.assertEqual(self._run_quietly(service, max_runs=2), 0)
        self.assertEqual(calls, [0.0, 131.0])
        self.assertEqual(self.clock.sleeps, [1.0])

    def test_max_runs_counts_only_this_session(self):
        service = self._service(lambda: [])
        self.assertEqual(self._run_quietly(service, once=True), 0)
        self.assertEqual(self._run_quietly(service, max_runs=2), 0)
        state = json.loads(service.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["scans"], 3)

    def test_restart_resumes_persisted_scan_counter(self):
        first = self._service(lambda: [])
        self.assertEqual(self._run_quietly(first, once=True), 0)

        restarted = WatchService(
            self.root,
            lambda: [],
            history_path=first.history_path,
            state_path=first.state_path,
            clock=self.clock,
            sleeper=self.clock.sleep,
            notifier=lambda *args: None,
        )
        self.assertEqual(restarted.scans, 1)
        self.assertEqual(self._run_quietly(restarted, once=True), 0)
        state = json.loads(restarted.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["scans"], 2)

    def test_stop_event_interrupts_wait_without_another_scan(self):
        calls = []
        stop = threading.Event()

        def scanner():
            calls.append(self.clock())
            return []

        service = self._service(scanner, stop_event=stop)

        def stop_during_wait(seconds):
            self.clock.sleep(seconds)
            stop.set()

        service.sleeper = stop_during_wait
        self.assertEqual(self._run_quietly(service), 0)
        self.assertEqual(len(calls), 1)

    def test_failed_scan_keeps_last_successful_count_and_returns_two(self):
        calls = []

        def scanner():
            calls.append(self.clock())
            if len(calls) == 1:
                return [_finding()]
            raise RuntimeError("scanner unavailable")

        service = self._service(scanner)
        self.assertEqual(self._run_quietly(service, max_runs=2), 2)
        state = json.loads(service.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "error")
        self.assertEqual(state["scans"], 2)
        self.assertEqual(state["finding_count"], 1)
        self.assertEqual(state["last_error"], "scanner unavailable")
        self.assertEqual(self.alerts[-1][0], "Void watch: scan failed")
        with HistoryStore(service.history_path) as history:
            self.assertEqual(len(history.runs()), 1)

    def test_duplicate_findings_are_recorded_once(self):
        finding = _finding()
        service = self._service(lambda: [finding, finding])
        self.assertEqual(self._run_quietly(service, once=True), 0)
        state = json.loads(service.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["finding_count"], 1)
        with HistoryStore(service.history_path) as history:
            self.assertEqual(len(history.findings_for_run(history.latest_run().id)), 1)

    def test_history_pruning_keeps_configured_runs(self):
        service = self._service(lambda: [], history_keep=2)
        self.assertEqual(self._run_quietly(service, max_runs=4), 0)
        with HistoryStore(service.history_path) as history:
            self.assertEqual(len(history.runs()), 2)

    def test_watch_result_can_include_policy_failure(self):
        result = WatchScanResult(
            findings=[_finding()],
            policy={"passed": False, "violations": [{"cve": "CVE-1"}]},
        )
        service = self._service(lambda: result)
        self.assertEqual(self._run_quietly(service, once=True), 0)
        state = json.loads(service.state_path.read_text(encoding="utf-8"))
        self.assertFalse(state["policy_passed"])
        self.assertIn("policy gate failed", self.alerts[-1][0])

    def test_corrupt_state_is_ignored(self):
        state_path = self.root / ".devsecops-watch" / "state.json"
        state_path.parent.mkdir()
        state_path.write_text("not json", encoding="utf-8")
        service = self._service(lambda: [])
        self.assertEqual(self._run_quietly(service, once=True), 0)
        self.assertEqual(service.scans, 1)

    def test_invalid_configuration_fails_early(self):
        with self.assertRaisesRegex(WatchError, "at least 1 second"):
            self._service(lambda: [], interval=0)
        with self.assertRaisesRegex(WatchError, "at least 1 second"):
            self._service(lambda: [], interval=float("nan"))
        with self.assertRaisesRegex(WatchError, "at least 1"):
            self._service(lambda: [], max_files=0)
        with self.assertRaisesRegex(WatchError, "at least 1"):
            self._service(lambda: [], history_keep=0)
        with self.assertRaisesRegex(WatchError, "folder not found"):
            WatchService(self.root / "missing", lambda: [])
        with self.assertRaisesRegex(WatchError, "must be different"):
            WatchService(self.root, lambda: [], state_path=self.root / "same",
                         history_path=self.root / "same")

    def test_invalid_max_runs_fails_before_scanning(self):
        calls = []
        service = self._service(lambda: calls.append(1))
        with self.assertRaisesRegex(WatchError, "at least 1"):
            service.run(max_runs=0)
        self.assertEqual(calls, [])


class TestWatcherCLI(unittest.TestCase):
    def test_sigterm_uses_graceful_shutdown_path(self):
        with self.assertRaises(KeyboardInterrupt):
            _handle_termination(15, None)

    def test_parser_defaults_match_two_minute_secure_watch(self):
        args = build_parser().parse_args([])
        self.assertEqual(args.path, ".")
        self.assertEqual(args.interval, DEFAULT_INTERVAL)
        self.assertFalse(args.online)
        self.assertFalse(args.explain)
        self.assertEqual(args.llm, "stub")
        self.assertTrue(args.symbol_level is False)

    def test_parser_rejects_invalid_numbers(self):
        for arguments in (["--interval", "0"], ["--interval", "nan"],
                          ["--max-runs", "0"], ["--max-files", "0"]):
            with self.subTest(arguments=arguments), \
                 contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit):
                build_parser().parse_args(arguments)

    def test_once_cli_wires_pipeline_options_and_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "requirements.txt", "requests==2.6.0\n")
            policy_path = _write(
                root,
                "policy.json",
                json.dumps({
                    "version": 1,
                    "defaults": {"fail_on_severity": "CRITICAL"},
                }),
            )
            finding = _finding()
            with patch("continuous.watcher.scan_and_run", return_value=[finding]) as scan:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([
                        str(root), "--once", "--online", "--explain",
                        "--llm", "ollama", "--ollama-model", "custom-model",
                        "--symbol-level", "--no-exposure",
                        "--policy", str(policy_path), "--notify", "none",
                    ])

            self.assertEqual(code, 0)
            args, kwargs = scan.call_args
            self.assertEqual(args[0], str(root.resolve()))
            options = args[1]
            self.assertFalse(options.offline)
            self.assertTrue(options.do_explain)
            self.assertEqual(options.llm, "ollama")
            self.assertEqual(options.ollama_model, "custom-model")
            self.assertEqual(options.code_root, root.resolve())
            self.assertFalse(options.do_exposure)
            self.assertTrue(options.symbol_level)
            self.assertEqual(kwargs["trivy_bin"], "trivy")
            self.assertIn("Policy gate: FAIL", output.getvalue())

            state = json.loads(
                (root / ".devsecops-watch" / "state.json").read_text(encoding="utf-8")
            )
            self.assertFalse(state["policy_passed"])

    def test_cli_reports_missing_folder_and_invalid_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(root / "missing"), "--once"]), 2)
                bad_policy = _write(root, "bad.json", "{}")
                self.assertEqual(main([str(root), "--once", "--policy", str(bad_policy)]), 2)

    def test_cli_returns_two_when_scan_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("continuous.watcher.scan_and_run", side_effect=RuntimeError("boom")), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(root), "--once", "--notify", "none"]), 2)


if __name__ == "__main__":
    unittest.main()
