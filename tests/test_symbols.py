from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from common.finding import Finding
from explanation.cve_context import CVEContext
from pipeline import PipelineOptions, main, run_pipeline
from reachability.symbols import (
    curated_symbols,
    derive_package_symbols,
    extract_symbols,
    symbols_for_finding,
)


class TestSymbolExtraction(unittest.TestCase):
    def test_backticks_and_calls_are_symbols(self):
        text = (
            "The `yaml.full_load()` function and `full_load_all` are affected. "
            "The parse_url() method performs regex matching."
        )
        self.assertEqual(
            extract_symbols(text),
            {"full_load", "full_load_all", "parse_url"},
        )

    def test_named_function_without_parens_is_found(self):
        self.assertEqual(
            extract_symbols("The unsafe_load function allows object construction."),
            {"unsafe_load"},
        )

    def test_prose_and_acronyms_do_not_produce_symbols(self):
        text = (
            "An attacker can execute code over HTTP using the API and SSL. "
            "A remote user sends a request to the server."
        )
        self.assertEqual(extract_symbols(text), set())

    def test_cve_numbers_and_versions_are_ignored(self):
        text = "Fixed in 2.31.0 for CVE-2023-32681. `v2` and `rc1` are labels."
        self.assertEqual(extract_symbols(text), set())


class TestCuratedSymbols(unittest.TestCase):
    def test_curated_advisory_is_package_scoped(self):
        self.assertIn("full_load", curated_symbols("CVE-2020-14343", "pyyaml"))
        self.assertEqual(curated_symbols("CVE-2020-14343", "urllib3"), set())
        self.assertEqual(curated_symbols("CVE-9999-0000", "pyyaml"), set())

    def test_title_backtick_symbol_is_kept(self):
        finding = Finding(
            cve_id="CVE-9999-0000", package="demo", version="1",
            title="Demo: flaw in `dangerous_call`",
        )
        self.assertEqual(symbols_for_finding(finding), {"dangerous_call"})


class TestDerivePackageSymbols(unittest.TestCase):
    def test_offline_derivation_uses_local_text_only(self):
        finding = Finding(
            cve_id="CVE-9999-0000", package="demo", version="1",
            title="Demo", extra={"nvd_description": "The `do_thing()` API is affected."},
        )
        mapping = derive_package_symbols([finding])
        self.assertEqual(mapping, {"demo": ["do_thing"]})
        self.assertEqual(finding.extra["candidate_symbols"], ["do_thing"])

    def test_nvd_description_enriches_a_finding(self):
        calls: list[str] = []

        class Client:
            def context(self, cve_id):
                calls.append(cve_id)
                return CVEContext(
                    cve_id=cve_id,
                    description="The widget.load() function mishandles input.",
                )

        finding = Finding(cve_id="CVE-9999-0000", package="widget", version="1")
        mapping = derive_package_symbols([finding], nvd_client=Client())
        self.assertEqual(mapping, {"widget": ["load"]})
        self.assertEqual(calls, ["CVE-9999-0000"])

    def test_package_without_candidates_is_absent(self):
        finding = Finding(cve_id="CVE-9999-0000", package="pip", version="9")
        self.assertEqual(derive_package_symbols([finding]), {})

    def test_multiple_findings_merge_and_cap_symbols(self):
        findings = [
            Finding(cve_id=f"CVE-9999-{index:04d}", package="demo", version="1",
                    title=f"Flaw in `symbol_{index}`")
            for index in range(30)
        ]
        mapping = derive_package_symbols(findings, max_per_package=10)
        self.assertEqual(len(mapping["demo"]), 10)


class TestSymbolLevelPipeline(unittest.TestCase):
    def _run(self, source: str, symbol_level: bool):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(source, encoding="utf-8")
            finding = Finding(
                cve_id="CVE-2020-14343", package="pyyaml", version="5.1",
                title="PyYAML: arbitrary code execution via untrusted YAML",
                cvss=9.8, severity="CRITICAL",
            )
            run_pipeline(
                [finding],
                PipelineOptions(
                    offline=True,
                    code_root=root,
                    symbol_level=symbol_level,
                    do_explain=False,
                    do_exposure=False,
                ),
            )
            return finding

    def test_safe_load_does_not_reach_the_vulnerable_loader(self):
        finding = self._run("import yaml\nyaml.safe_load('a: 1')\n", symbol_level=True)
        self.assertIs(finding.reachable, False)
        self.assertTrue(finding.extra["package_imported"])
        self.assertIn("full_load", finding.extra["candidate_symbols"])

    def test_full_load_is_reachable(self):
        finding = self._run("import yaml\nyaml.full_load('a: 1')\n", symbol_level=True)
        self.assertIs(finding.reachable, True)
        self.assertIn("full_load", finding.extra["reachable_symbols"])

    def test_default_mode_remains_import_level(self):
        finding = self._run("import yaml\nyaml.safe_load('a: 1')\n", symbol_level=False)
        self.assertIs(finding.reachable, True)

    def test_cli_flag_demotes_the_seeded_pyyaml_finding(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = main([
                "--from-json", "tests/fixtures/trivy_report.json",
                "--offline", "--code-root", "testproject",
                "--no-explain", "--no-exposure", "--symbol-level",
            ])
        self.assertEqual(status, 0)
        text = out.getvalue()
        self.assertIn("symbol-checked", text)
        self.assertIn("CVE-2020-14343", text)
        self.assertIn("UNUSED", text)


if __name__ == "__main__":
    unittest.main()
