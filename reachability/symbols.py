"""Phase 5c -- symbol-level reachability inputs.

Import-level reachability answers "is this dependency used at all?". The next
question a reviewer asks is sharper: *is the vulnerable function ever called?*
`ast_checker.symbol_reachable` already supports that, but it needs a
package -> symbols map. This module derives candidate vulnerable symbols from
the advisory text we
already fetch (NVD description, scanner title) plus a small curated map for
well-known CVEs. Extraction is deliberately high-precision: backticked
identifiers, dotted Python paths, and `name()` call mentions only. Prose like
"an attacker can execute code" yields nothing, which is correct -- better to
fall back to import-level than to invent a symbol and wrongly demote a finding.

Every derived candidate is recorded in `finding.extra["candidate_symbols"]` so
the UI can show *why* a finding was demoted. This is a heuristic over public
advisory language, not a claim about the patched source; it is opt-in via
`--symbol-level` / `PipelineOptions.symbol_level`.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

from common.finding import Finding

# Vulnerable entry points named by the public advisories themselves. Kept small
# and explicit: an entry here is an assertion a human checked, not a guess.
ADVISORY_SYMBOLS: dict[str, tuple[str, tuple[str, ...]]] = {
    # PyYAML full_load/full_load_all bypass the CVE-2020-1747 fix via
    # python/object/new; unsafe_load/load are the same execution sink family.
    "CVE-2020-14343": (
        "pyyaml",
        ("full_load", "full_load_all", "unsafe_load", "unsafe_load_all", "load", "load_all"),
    ),
    # requests leaks Proxy-Authorization on redirect when rebuilding proxies.
    "CVE-2023-32681": ("requests", ("rebuild_proxies",)),
    # Werkzeug multipart form parsing is the resource-exhaustion sink.
    "CVE-2023-25577": ("werkzeug", ("parse_form_data",)),
    # urllib3 authority-component ReDoS lives in URL parsing.
    "CVE-2021-33503": ("urllib3", ("parse_url",)),
}

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_BACKTICK = re.compile(r"`([^`\n]{1,120})`")
_CALL = re.compile(rf"\b({_IDENT}(?:\.{_IDENT})*)\s*\(\s*\)")
_DOTTED = re.compile(rf"\b({_IDENT}\.{_IDENT}(?:\.{_IDENT})*)\b")
_NAMED_KIND = re.compile(
    rf"\b({_IDENT})\s+(?:function|method|constructor|decorator)\b"
)

# Words that look like identifiers in advisory prose but are never the
# vulnerable symbol. Keeps extraction honest instead of merely busy.
_STOPWORDS = {
    "com", "org", "net", "http", "https", "www", "cve", "cwe", "nvd", "api",
    "url", "uri", "id", "py", "txt", "json", "xml", "yaml", "html", "tls",
    "ssl", "ssh", "tcp", "udp", "ip", "os", "io", "cpu", "dos", "xss", "csrf",
    "the", "and", "for", "with", "from", "into", "when", "via", "this", "that",
    "user", "users", "file", "files", "code", "data", "input", "output",
    "attacker", "remote", "local", "server", "client", "request", "response",
    "version", "versions", "python", "package", "library", "module", "issue",
    "vulnerability", "vulnerable", "fixed", "fix", "patch", "upgrade",
    "true", "false", "none", "null", "self", "cls", "args", "kwargs",
}


def _accept(name: str) -> bool:
    if len(name) < 3 or len(name) > 60:
        return False
    lowered = name.lower()
    if lowered in _STOPWORDS:
        return False
    if name.isupper() or name.isdigit():
        return False
    if lowered.startswith(("cve", "cwe", "ghsa")):
        return False
    # Version-ish fragments ("2", "v2", "rc1") and Windows paths are noise.
    if re.fullmatch(r"v?\d+[a-z]*", lowered):
        return False
    if re.fullmatch(r"(?:rc|alpha|beta|dev)\d*", lowered):
        return False
    return True


def _split_path(token: str) -> Iterable[str]:
    """Yield candidate symbol names from one advisory token."""
    token = token.strip().strip("`").strip()
    if not token or " " in token and "(" not in token:
        return
    for match in _CALL.finditer(token):
        yield match.group(1).rsplit(".", 1)[-1]
    for match in _DOTTED.finditer(token):
        yield match.group(1).rsplit(".", 1)[-1]
    if re.fullmatch(rf"{_IDENT}\(\)?", token):
        yield token.rstrip("()")
    elif re.fullmatch(_IDENT, token):
        yield token


def extract_symbols(text: Optional[str]) -> set[str]:
    """High-precision candidate function names from advisory prose."""
    if not text:
        return set()
    found: set[str] = set()

    for chunk in _BACKTICK.findall(text):
        for name in _split_path(chunk):
            if _accept(name):
                found.add(name)

    # Outside backticks only call-shaped and explicitly named functions count;
    # bare words in prose are far too ambiguous to demote a finding on.
    for match in _CALL.finditer(text):
        name = match.group(1).rsplit(".", 1)[-1]
        if _accept(name):
            found.add(name)
    for match in _NAMED_KIND.finditer(text):
        name = match.group(1)
        if _accept(name):
            found.add(name)

    return found


def curated_symbols(cve_id: str, package: Optional[str] = None) -> set[str]:
    entry = ADVISORY_SYMBOLS.get(cve_id)
    if not entry:
        return set()
    pkg, symbols = entry
    if package and pkg != package:
        return set()
    return set(symbols)


def symbols_for_finding(
    finding: Finding,
    description: Optional[str] = None,
) -> set[str]:
    """Candidates for one finding: curated advisory + description + title."""
    symbols = curated_symbols(finding.cve_id, finding.package)
    symbols |= extract_symbols(description or finding.extra.get("nvd_description"))
    symbols |= extract_symbols(finding.title)
    return symbols


def derive_package_symbols(
    findings: list[Finding],
    nvd_client=None,
    max_per_package: int = 24,
) -> dict[str, list[str]]:
    """Build the `package_symbols` map consumed by reachability/exposure.

    Packages with no credible candidates are simply absent, which makes the
    downstream analysis fall back to import-level for them rather than
    guessing. NVD lookups go through the caller's client (disk-cached), so
    offline runs pass `nvd_client=None` and use only local text.
    """
    by_package: dict[str, set[str]] = {}

    for finding in findings:
        description = finding.extra.get("nvd_description")
        if description is None and nvd_client is not None:
            context = nvd_client.context(finding.cve_id)
            if context is not None:
                description = context.description

        symbols = symbols_for_finding(finding, description)
        if not symbols:
            continue
        symbols = set(sorted(symbols)[:max_per_package])
        finding.extra["candidate_symbols"] = sorted(symbols)
        by_package.setdefault(finding.package, set()).update(symbols)

    return {
        package: sorted(symbols)[:max_per_package]
        for package, symbols in by_package.items()
    }
