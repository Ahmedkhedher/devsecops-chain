"""Validated, read-only GitHub repository checkout for filesystem scans."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

MAX_REPOSITORY_URL = 500
CLONE_TIMEOUT = 180
_OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}")


class RepositoryError(RuntimeError):
    pass


def normalize_github_repository(raw: object) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("a GitHub repository URL is required")
    value = raw.strip()
    if len(value) > MAX_REPOSITORY_URL:
        raise ValueError("GitHub repository URL is too long")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("GitHub repository URL contains invalid characters")

    parsed = urlparse(value)
    if parsed.scheme.lower() != "https" or parsed.hostname != "github.com":
        raise ValueError("only HTTPS github.com repository URLs are supported")
    if parsed.username is not None or parsed.password is not None or parsed.port is not None:
        raise ValueError("GitHub repository URLs must not contain credentials or ports")
    if parsed.query or parsed.fragment:
        raise ValueError("GitHub repository URLs must not contain query strings or fragments")

    parts = parsed.path.strip("/").split("/")
    if len(parts) != 2:
        raise ValueError("use a repository URL such as https://github.com/owner/repo")
    owner, repository = parts
    if repository.lower().endswith(".git"):
        repository = repository[:-4]
    if not _OWNER_RE.fullmatch(owner) or not _REPOSITORY_RE.fullmatch(repository):
        raise ValueError("invalid GitHub owner or repository name")
    if repository in {".", ".."} or ".." in repository:
        raise ValueError("invalid GitHub repository name")
    return f"https://github.com/{owner.lower()}/{repository.lower()}.git"


def clone_repository(raw: object, destination: Path,
                     timeout: int = CLONE_TIMEOUT) -> Path:
    repository = normalize_github_repository(raw)
    git = shutil.which("git")
    if not git:
        raise RepositoryError("Git is not installed or not available on PATH")

    command = [
        git, "clone", "--depth", "1", "--single-branch", "--no-tags",
        "--", repository, str(destination),
    ]
    environment = os.environ.copy()
    environment.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GCM_INTERACTIVE": "Never",
        "GIT_LFS_SKIP_SMUDGE": "1",
    })
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            env=environment, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RepositoryError(
            f"GitHub clone timed out after {timeout} seconds"
        ) from exc
    except OSError as exc:
        raise RepositoryError(f"could not start Git: {exc}") from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "unknown Git error").strip()
        raise RepositoryError(f"GitHub clone failed: {detail[:500]}")
    if not destination.is_dir():
        raise RepositoryError("GitHub clone finished without creating a repository folder")
    return destination
