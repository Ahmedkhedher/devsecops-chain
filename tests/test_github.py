"""Offline tests for validated GitHub repository scans."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scanner.github import RepositoryError, clone_repository, normalize_github_repository


class TestGitHubURLValidation(unittest.TestCase):
    def test_normalizes_supported_repository_urls(self):
        for value in [
            "https://github.com/owner/repo",
            "https://github.com/owner/repo.git",
            "https://github.com/owner/repo/",
            "  HTTPS://GitHub.COM/Owner/Repo  ",
        ]:
            with self.subTest(value=value):
                self.assertEqual(
                    normalize_github_repository(value),
                    "https://github.com/owner/repo.git",
                )

    def test_rejects_untrusted_or_ambiguous_urls(self):
        values = [
            "",
            "owner/repo",
            "http://github.com/owner/repo",
            "https://gitlab.com/owner/repo",
            "https://github.com.evil.example/owner/repo",
            "https://user:token@github.com/owner/repo",
            "https://github.com:8443/owner/repo",
            "https://github.com/owner/repo/tree/main",
            "https://github.com/owner/repo?tab=readme",
            "https://github.com/owner/repo#readme",
            "https://github.com/owner",
            "https://github.com/owner/repo/extra",
            "https://github.com/owner/repo%2Fextra",
            "https://github.com/owner/re\npo",
            "https://github.com/owner/" + "r" * 101,
            "x" * 501,
        ]
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_github_repository(value)


class TestGitHubClone(unittest.TestCase):
    def test_clone_is_shallow_noninteractive_and_shell_free(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "repo"
            completed = subprocess.CompletedProcess([], 0, "", "")

            def fake_run(command, **kwargs):
                destination.mkdir()
                return completed

            with patch("scanner.github.shutil.which", return_value="/usr/bin/git"), \
                 patch("scanner.github.subprocess.run", side_effect=fake_run) as run:
                result = clone_repository("https://github.com/owner/repo", destination)

            self.assertEqual(result, destination)
            command = run.call_args.args[0]
            self.assertEqual(command[:2], ["/usr/bin/git", "clone"])
            self.assertIn("--depth", command)
            self.assertIn("--single-branch", command)
            self.assertIn("--no-tags", command)
            self.assertIn("--", command)
            self.assertIn("https://github.com/owner/repo.git", command)
            self.assertNotIn("shell", run.call_args.kwargs)
            environment = run.call_args.kwargs["env"]
            self.assertEqual(environment["GIT_TERMINAL_PROMPT"], "0")
            self.assertEqual(environment["GCM_INTERACTIVE"], "Never")
            self.assertEqual(environment["GIT_LFS_SKIP_SMUDGE"], "1")

    def test_missing_git_has_a_clear_error(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("scanner.github.shutil.which", return_value=None):
            with self.assertRaisesRegex(RepositoryError, "Git is not installed"):
                clone_repository("https://github.com/owner/repo", Path(directory) / "repo")

    def test_clone_failure_is_bounded(self):
        completed = subprocess.CompletedProcess([], 128, "", "x" * 800)
        with tempfile.TemporaryDirectory() as directory, \
             patch("scanner.github.shutil.which", return_value="git"), \
             patch("scanner.github.subprocess.run", return_value=completed):
            with self.assertRaises(RepositoryError) as raised:
                clone_repository("https://github.com/owner/repo", Path(directory) / "repo")
        self.assertIn("GitHub clone failed", str(raised.exception))
        self.assertLess(len(str(raised.exception)), 600)

    def test_clone_timeout_is_reported(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("scanner.github.shutil.which", return_value="git"), \
             patch("scanner.github.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("git", 1)):
            with self.assertRaisesRegex(RepositoryError, "timed out"):
                clone_repository("https://github.com/owner/repo", Path(directory) / "repo")


if __name__ == "__main__":
    unittest.main()
