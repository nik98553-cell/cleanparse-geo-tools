"""Offline unit tests for scripts/github_action_entry.py and action.yml (no network access).

Run: python -B -m unittest discover -s overseas_v1/github_public_starter/tests -v
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import socket
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
ACTION_YML = ROOT / "action.yml"
ENTRY_PATH = ROOT / "scripts" / "github_action_entry.py"

_spec = importlib.util.spec_from_file_location("github_action_entry", ENTRY_PATH)
ga = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ga)


def _no_network(*_a, **_k):
    raise AssertionError("unit tests must not touch the network")


class NoNetworkTestCase(unittest.TestCase):
    def setUp(self):
        patches = [
            mock.patch.object(socket, "getaddrinfo", _no_network),
            mock.patch.object(socket, "create_connection", _no_network),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


def _sample_report(
    *,
    oai_allowed: bool = True,
    claude_allowed: bool = True,
    pplx_allowed: bool = True,
    gptbot_allowed: bool = False,
    claudebot_allowed: bool = False,
    visible_words: int = 240,
    verdict: str = "server_rendered",
    empty_mounts: list[str] | None = None,
    http_status: int = 200,
) -> dict:
    return {
        "tool": "cleanparse-geo-tools",
        "version": ga.cl.__version__,
        "url": "https://example.com/",
        "robots": {
            "source": "https://example.com/robots.txt",
            "path": "/",
            "groups_found": 2,
            "search_crawlers": {
                "OAI-SearchBot": {"allowed": oai_allowed, "group": "OAI-SearchBot", "matched_rule": "Allow: /" if oai_allowed else "Disallow: /"},
                "Claude-SearchBot": {"allowed": claude_allowed, "group": "Claude-SearchBot", "matched_rule": "Allow: /" if claude_allowed else "Disallow: /"},
                "PerplexityBot": {"allowed": pplx_allowed, "group": "PerplexityBot", "matched_rule": "Allow: /" if pplx_allowed else "Disallow: /"},
            },
            "training_crawlers": {
                "GPTBot": {"allowed": gptbot_allowed, "group": "GPTBot", "matched_rule": "Allow: /" if gptbot_allowed else "Disallow: /"},
                "ClaudeBot": {"allowed": claudebot_allowed, "group": "ClaudeBot", "matched_rule": "Allow: /" if claudebot_allowed else "Disallow: /"},
            },
            "policy": "search_allowed_training_blocked",
            "notes": [],
        },
        "html": {
            "source": "https://example.com/",
            "http_status": http_status,
            "visible_words": visible_words,
            "verdict": verdict,
            "empty_mount_nodes": empty_mounts or [],
        },
        "more": ga.CHECKER_URL,
    }


class ActionManifestTests(NoNetworkTestCase):
    def test_action_yml_exists_and_avoids_script_injection(self):
        text = ACTION_YML.read_text(encoding="utf-8")
        self.assertIn("name: 'CleanParse AI Crawler Check'", text)
        self.assertIn("using: 'composite'", text)
        self.assertIn("scripts/github_action_entry.py", text)
        self.assertIn("-B", text)
        # Ensure inputs are passed via env:, never interpolated directly inside run:
        run_block = text.split("run: |", 1)[1]
        self.assertNotIn("${{ inputs.", run_block)
        # Ensure python-bin is validated against a strict allowlist regex
        self.assertIn("^python3?(\\.[0-9]+)?$", run_block)


class ParserHelperTests(NoNetworkTestCase):
    def test_parse_url_list_newlines_commas_comments_dedupe(self):
        raw = """
        # Homepages to check
        https://example.com/
        https://example.com/pricing, https://example.com/docs

        https://example.com/
        """
        urls, dropped = ga.parse_url_list(raw)
        self.assertEqual(urls, [
            "https://example.com/",
            "https://example.com/pricing",
            "https://example.com/docs",
        ])
        self.assertEqual(dropped, 0)

    def test_parse_url_list_enforces_max_cap(self):
        raw = "\n".join(f"https://example.com/p{i}" for i in range(10))
        urls, dropped = ga.parse_url_list(raw, max_urls=4)
        self.assertEqual(len(urls), 4)
        self.assertEqual(dropped, 6)

    def test_parse_bool(self):
        self.assertTrue(ga.parse_bool("true"))
        self.assertTrue(ga.parse_bool("YES"))
        self.assertFalse(ga.parse_bool("false"))
        self.assertFalse(ga.parse_bool("0"))
        self.assertTrue(ga.parse_bool(None, default=True))
        with self.assertRaises(ValueError):
            ga.parse_bool("maybe")


class EvaluateReportTests(NoNetworkTestCase):
    def test_passes_when_search_allowed_and_ssr_even_if_training_blocked(self):
        row = ga.evaluate_report("https://example.com/", _sample_report())
        self.assertTrue(row["passed"])
        self.assertEqual(row["failures"], [])
        self.assertEqual(row["opted_out_training"], ["GPTBot", "ClaudeBot"])

    def test_fails_when_oai_searchbot_blocked(self):
        row = ga.evaluate_report(
            "https://example.com/",
            _sample_report(oai_allowed=False),
            fail_on_search_block=True,
        )
        self.assertFalse(row["passed"])
        self.assertEqual(row["blocked_search"], ["OAI-SearchBot"])
        self.assertTrue(any("OAI-SearchBot" in f for f in row["failures"]))

    def test_can_disable_search_block_failure(self):
        row = ga.evaluate_report(
            "https://example.com/",
            _sample_report(oai_allowed=False, pplx_allowed=False),
            fail_on_search_block=False,
        )
        self.assertTrue(row["passed"])
        self.assertEqual(row["blocked_search"], ["OAI-SearchBot", "PerplexityBot"])

    def test_fails_on_csr_shell_regression(self):
        row = ga.evaluate_report(
            "https://example.com/",
            _sample_report(visible_words=4, verdict="likely_csr_shell", empty_mounts=["root"]),
            min_words=50,
            fail_on_csr_shell=True,
        )
        self.assertFalse(row["passed"])
        self.assertTrue(any("empty SPA/CSR shell" in f and "root" in f for f in row["failures"]))

    def test_fails_when_thin_content_below_min_words(self):
        row = ga.evaluate_report(
            "https://example.com/",
            _sample_report(visible_words=30, verdict="thin_content"),
            min_words=50,
            fail_on_csr_shell=True,
        )
        self.assertFalse(row["passed"])
        self.assertTrue(any("30 < min-words 50" in f for f in row["failures"]))

    def test_passes_thin_content_at_or_above_min_words(self):
        row = ga.evaluate_report(
            "https://example.com/",
            _sample_report(visible_words=60, verdict="thin_content"),
            min_words=50,
            fail_on_csr_shell=True,
        )
        self.assertTrue(row["passed"])

    def test_fetch_failed_respects_flag(self):
        rep = _sample_report(visible_words=0, verdict="fetch_failed", http_status=503)
        self.assertFalse(ga.evaluate_report("https://example.com/", rep, fail_on_fetch_error=True)["passed"])
        # When fail_on_csr_shell=True, an unfetched page still cannot pass the HTML check
        self.assertFalse(ga.evaluate_report("https://example.com/", rep, fail_on_fetch_error=False, fail_on_csr_shell=True)["passed"])
        self.assertTrue(ga.evaluate_report("https://example.com/", rep, fail_on_fetch_error=False, fail_on_csr_shell=False)["passed"])

    def test_unsupported_content_and_unknown_fail_when_html_expected(self):
        for bad_verdict in ("unsupported_content", "unknown"):
            rep = _sample_report(visible_words=0, verdict=bad_verdict)
            self.assertFalse(ga.evaluate_report("https://example.com/", rep, fail_on_csr_shell=True, expect_html=True)["passed"])
            self.assertTrue(ga.evaluate_report("https://example.com/", rep, fail_on_csr_shell=False, expect_html=True)["passed"])
            self.assertTrue(ga.evaluate_report("https://example.com/", rep, fail_on_csr_shell=True, expect_html=False)["passed"])

    def test_transport_error_fails_when_other_gates_enabled(self):
        with mock.patch.object(ga.cl, "run", side_effect=OSError("connection reset")):
            row = ga.audit_single_url(
                "https://example.com/",
                fail_on_fetch_error=False,
                fail_on_search_block=True,
                fail_on_csr_shell=True,
            )
            self.assertFalse(row["passed"])
            self.assertTrue(any("unable to evaluate" in f for f in row["failures"]))

            row_all_off = ga.audit_single_url(
                "https://example.com/",
                fail_on_fetch_error=False,
                fail_on_search_block=False,
                fail_on_csr_shell=False,
            )
            self.assertTrue(row_all_off["passed"])

    def test_optional_llms_txt_fetch_error_does_not_abort_url_audit(self):
        ns = ga.argparse.Namespace(url="https://example.com/", robots_file=None, llms_file=None, html_file=None, path=None)
        fake_page = {
            "status": 200,
            "text": "<html><body><main><h1>Hello</h1><p>" + ("word " * 150) + "</p></main></body></html>",
            "content_type": "text/html",
            "visited": ["https://example.com/"],
        }
        with (
            mock.patch.object(ga.cl, "_fetch_url_details", return_value=fake_page),
            mock.patch.object(ga.cl, "_fetch_robots_text", return_value=(200, "User-agent: *\nAllow: /\n")),
            mock.patch.object(ga.cl, "fetch_text", side_effect=OSError("llms timeout")),
        ):
            report = ga.cl.run(ns)
        self.assertEqual(report["html"]["verdict"], "server_rendered")
        self.assertTrue(report["robots"]["search_crawlers"]["OAI-SearchBot"]["allowed"])
        self.assertFalse(report["llms"]["valid"])
        self.assertIn("llms timeout", report["llms"]["errors"][0])


class StepSummaryAndCliTests(NoNetworkTestCase):
    def test_render_step_summary_contains_table_and_cleanparse_link(self):
        rows = [
            ga.evaluate_report("https://good.example/", _sample_report()),
            ga.evaluate_report(
                "https://spa.example/?a=1|2",
                _sample_report(oai_allowed=False, visible_words=0, verdict="likely_csr_shell", empty_mounts=["root"]),
            ),
        ]
        md = ga.render_step_summary(rows, min_words=50, dropped_urls=2)
        self.assertIn("## CleanParse AI Crawler Check", md)
        self.assertIn("`FAIL` (1/2 URLs passed", md)
        self.assertIn("https://cleanparse.com/ai-search-visibility-checker", md)
        self.assertIn("https://spa.example/?a=1\\|2", md)
        self.assertIn("2 extra URL(s) skipped", md)

    def test_audit_single_url_handles_ssrf_and_network_errors(self):
        with mock.patch.object(ga.cl, "run", side_effect=ga.cl.UnsafeURLError("private IP")):
            row = ga.audit_single_url("http://127.0.0.1/")
        self.assertFalse(row["passed"])
        self.assertEqual(row["html_verdict"], "error")
        self.assertIn("private IP", row["error"])

    def test_main_writes_summary_and_outputs_for_env_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = os.path.join(tmp, "summary.md")
            output_path = os.path.join(tmp, "outputs.txt")
            env = {
                "INPUT_URLS": "https://good.example/\nhttps://bad.example/",
                "INPUT_MIN_WORDS": "50",
                "INPUT_FAIL_ON_SEARCH_BLOCK": "true",
                "INPUT_FAIL_ON_CSR_SHELL": "true",
                "INPUT_FAIL_ON_FETCH_ERROR": "true",
                "GITHUB_STEP_SUMMARY": summary_path,
                "GITHUB_OUTPUT": output_path,
                "GITHUB_ACTIONS": "true",
            }

            def fake_run(ns):
                if "bad.example" in ns.url:
                    return _sample_report(visible_words=0, verdict="likely_csr_shell", empty_mounts=["root"])
                return _sample_report(visible_words=320, verdict="server_rendered")

            buf = io.StringIO()
            with mock.patch.object(ga.cl, "run", side_effect=fake_run), redirect_stdout(buf):
                rc = ga.main([], env=env)

            self.assertEqual(rc, 1)
            stdout_text = buf.getvalue()
            self.assertIn("::error::https://bad.example/", stdout_text)
            summary_text = Path(summary_path).read_text(encoding="utf-8")
            self.assertIn("1/2 URLs passed", summary_text)
            self.assertIn(ga.CHECKER_URL, summary_text)
            outputs_text = Path(output_path).read_text(encoding="utf-8")
            self.assertIn("passed=false", outputs_text)
            self.assertIn("failed-count=1", outputs_text)
            self.assertIn("checked-count=2", outputs_text)

    def test_main_offline_fixture_mode_catches_csr_shell(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ga.main([
                "--robots-file", str(EXAMPLES / "sample_robots.txt"),
                "--html-file", str(EXAMPLES / "csr_vs_ssr_sample.html"),
                "--json",
            ], env={})
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["passed"])
        self.assertEqual(data["failed_count"], 1)
        self.assertEqual(data["results"][0]["html_verdict"], "likely_csr_shell")
        self.assertEqual(data["results"][0]["search_status"]["OAI-SearchBot"], "ALLOW")

    def test_main_returns_2_on_missing_urls(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = ga.main([], env={})
        self.assertEqual(rc, 2)
        self.assertIn("provide at least one URL", err.getvalue())

    def test_main_rejects_more_than_max_urls_with_exit_2(self):
        many = "\n".join(f"https://example.com/p{i}" for i in range(ga.MAX_URLS_PER_RUN + 1))
        err = io.StringIO()
        with redirect_stderr(err):
            rc = ga.main(["--urls", many], env={})
        self.assertEqual(rc, 2)
        self.assertIn("exceeding maximum", err.getvalue())

    def test_github_actions_stdout_neutralizes_workflow_commands_and_hides_markdown_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = os.path.join(tmp, "summary.md")
            env = {
                "INPUT_URLS": "https://evil.example/",
                "GITHUB_STEP_SUMMARY": summary_path,
                "GITHUB_ACTIONS": "true",
            }
            injected = "bad host ::add-mask::secret ::warning::spoofed"
            buf = io.StringIO()
            with mock.patch.object(ga.cl, "run", side_effect=OSError(injected)), redirect_stdout(buf):
                rc = ga.main([], env=env)
            self.assertEqual(rc, 1)
            stdout_text = buf.getvalue()
            # Markdown table must NOT be echoed to stdout in GitHub Actions mode
            self.assertNotIn("| URL | Status |", stdout_text)
            self.assertIn("CleanParse AI Crawler Check: FAIL (0/1 URLs passed", stdout_text)
            # Untrusted ::workflow-command:: tokens must be neutralized on stdout
            self.assertNotIn("::add-mask::", stdout_text)
            self.assertNotIn("::warning::", stdout_text)
            # Summary file still gets the Markdown table
            summary_text = Path(summary_path).read_text(encoding="utf-8")
            self.assertIn("| URL | Status |", summary_text)


if __name__ == "__main__":
    unittest.main()
