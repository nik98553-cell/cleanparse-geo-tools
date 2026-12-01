#!/usr/bin/env python3
"""github_action_entry.py - Zero-dependency GitHub Action runner for CleanParse AI Crawler Check.

Reuses scripts/check_llms_and_robots.py (Python 3.12 stdlib only) to audit one or more
deployed public URLs on every push or pull request for:
  1. AI search crawler robots.txt blocks (OAI-SearchBot, Claude-SearchBot, PerplexityBot).
  2. Accidental empty-SPA / client-side-rendering regressions (raw HTML word count below
     threshold or empty mount container).

Writes a clean Markdown table to GITHUB_STEP_SUMMARY (when set) and sets outputs
(`passed`, `failed-count`, `checked-count`) in GITHUB_OUTPUT (when set).
"""
from __future__ import annotations

import argparse
import http.client
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

CHECKER_URL = "https://cleanparse.com/ai-search-visibility-checker"
DEFAULT_MIN_WORDS = 50
MAX_URLS_PER_RUN = 50


def _load_checker_module():
    script_path = Path(__file__).resolve().parent / "check_llms_and_robots.py"
    spec = importlib.util.spec_from_file_location("check_llms_and_robots", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cl = _load_checker_module()


def parse_bool(raw: str | bool | None, default: bool = True) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    val = str(raw).strip().lower()
    if val in ("1", "true", "yes", "on", "y"):
        return True
    if val in ("0", "false", "no", "off", "n"):
        return False
    raise ValueError(f"Invalid boolean value: {raw!r}")


def parse_url_list(raw: str, max_urls: int = MAX_URLS_PER_RUN) -> tuple[list[str], int]:
    """Parse newline- and/or comma-separated URLs, preserving order and deduplicating.

    Blank lines and lines starting with '#' are ignored.
    Returns (urls[:max_urls], dropped_count).
    """
    seen: set[str] = set()
    urls: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for token in stripped.split(","):
            item = token.strip()
            if not item or item in seen:
                continue
            seen.add(item)
            urls.append(item)
    if max_urls > 0 and len(urls) > max_urls:
        return urls[:max_urls], len(urls) - max_urls
    return urls, 0


def _md_escape(text: str, max_len: int = 160) -> str:
    cleaned = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned.replace("|", "\\|").replace("`", "'")


def _ga_escape(text: str) -> str:
    escaped = (
        str(text)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )
    while "::" in escaped:
        escaped = escaped.replace("::", ": :")
    return escaped


def evaluate_report(
    target: str,
    report: dict[str, Any],
    *,
    min_words: int = DEFAULT_MIN_WORDS,
    fail_on_search_block: bool = True,
    fail_on_csr_shell: bool = True,
    fail_on_fetch_error: bool = True,
    expect_html: bool = True,
    expect_robots: bool = True,
) -> dict[str, Any]:
    """Evaluate a check_llms_and_robots report against CI thresholds."""
    robots = report.get("robots") or {}
    search_crawlers = robots.get("search_crawlers") or {}
    training_crawlers = robots.get("training_crawlers") or {}
    html = report.get("html") or {}

    search_status: dict[str, str] = {}
    blocked_search: list[str] = []
    missing_search = False
    for bot in cl.SEARCH_CRAWLERS:
        info = search_crawlers.get(bot)
        if info is None:
            search_status[bot] = "N/A"
            missing_search = True
        elif info.get("allowed"):
            search_status[bot] = "ALLOW"
        else:
            search_status[bot] = "BLOCK"
            blocked_search.append(bot)

    opted_out_training = [
        bot for bot in cl.TRAINING_CRAWLERS
        if training_crawlers.get(bot) and not training_crawlers[bot].get("allowed")
    ]

    verdict = str(html.get("verdict") or "unknown")
    visible_words = int(html.get("visible_words") or 0)
    http_status = html.get("http_status")
    empty_mounts = list(html.get("empty_mount_nodes") or [])

    failures: list[str] = []
    notes: list[str] = []

    if verdict == "fetch_failed":
        msg = f"HTTP {http_status}" if http_status is not None else "page fetch failed"
        notes.append(msg)
        if fail_on_fetch_error:
            failures.append(f"fetch failed ({msg})")
        elif expect_html and fail_on_csr_shell:
            failures.append(f"cannot evaluate HTML content due to fetch failure ({msg})")

    if blocked_search:
        msg = "robots.txt blocks " + ", ".join(blocked_search)
        notes.append(msg)
        if fail_on_search_block:
            failures.append(msg)
    elif expect_robots and missing_search and fail_on_search_block:
        msg = "robots.txt search crawler verdicts unavailable"
        notes.append(msg)
        failures.append(msg)

    if verdict == "likely_csr_shell":
        mount_note = f" (empty mount: {', '.join(empty_mounts)})" if empty_mounts else ""
        msg = f"empty SPA/CSR shell ({visible_words} raw words){mount_note}"
        notes.append(msg)
        if fail_on_csr_shell:
            failures.append(msg)
    elif verdict in ("unsupported_content", "unknown"):
        if expect_html:
            msg = f"HTML not evaluable ({verdict})"
            notes.append(msg)
            if fail_on_csr_shell:
                failures.append(msg)
    elif verdict != "fetch_failed" and visible_words < min_words:
        msg = f"raw words {visible_words} < min-words {min_words}"
        notes.append(msg)
        if fail_on_csr_shell:
            failures.append(msg)

    if opted_out_training:
        notes.append("training opted out: " + ", ".join(opted_out_training))

    return {
        "url": target,
        "final_url": report.get("final_url") or target,
        "passed": len(failures) == 0,
        "failures": failures,
        "notes": notes,
        "search_status": search_status,
        "blocked_search": blocked_search,
        "opted_out_training": opted_out_training,
        "visible_words": visible_words,
        "html_verdict": verdict,
        "http_status": http_status,
        "empty_mounts": empty_mounts,
        "error": None,
    }


def audit_single_url(
    url: str,
    *,
    min_words: int = DEFAULT_MIN_WORDS,
    fail_on_search_block: bool = True,
    fail_on_csr_shell: bool = True,
    fail_on_fetch_error: bool = True,
) -> dict[str, Any]:
    """Audit one public URL using check_llms_and_robots.run and return a row dict."""
    ns = argparse.Namespace(
        url=url,
        robots_file=None,
        llms_file=None,
        html_file=None,
        path=None,
    )
    try:
        report = cl.run(ns)
    except (cl.UnsafeURLError, ValueError, OSError, http.client.HTTPException) as exc:
        err_text = str(exc) or exc.__class__.__name__
        failures: list[str] = []
        if fail_on_fetch_error:
            failures.append(f"error: {err_text}")
        else:
            unverified: list[str] = []
            if fail_on_search_block:
                unverified.append("search-block")
            if fail_on_csr_shell:
                unverified.append("csr-shell")
            if unverified:
                failures.append(
                    f"unable to evaluate enabled gate(s) [{', '.join(unverified)}] due to error: {err_text}"
                )
        return {
            "url": url,
            "final_url": url,
            "passed": len(failures) == 0,
            "failures": failures,
            "notes": [err_text],
            "search_status": {bot: "ERR" for bot in cl.SEARCH_CRAWLERS},
            "blocked_search": [],
            "opted_out_training": [],
            "visible_words": 0,
            "html_verdict": "error",
            "http_status": None,
            "empty_mounts": [],
            "error": err_text,
        }
    return evaluate_report(
        url,
        report,
        min_words=min_words,
        fail_on_search_block=fail_on_search_block,
        fail_on_csr_shell=fail_on_csr_shell,
        fail_on_fetch_error=fail_on_fetch_error,
        expect_html=True,
        expect_robots=True,
    )


def render_step_summary(
    rows: list[dict[str, Any]],
    *,
    min_words: int = DEFAULT_MIN_WORDS,
    dropped_urls: int = 0,
) -> str:
    """Render a clean GitHub Step Summary Markdown report."""
    total = len(rows)
    failed = sum(1 for r in rows if not r["passed"])
    passed_count = total - failed
    overall = "PASS" if failed == 0 else "FAIL"

    lines = [
        "## CleanParse AI Crawler Check",
        "",
        f"**Result:** `{overall}` ({passed_count}/{total} URLs passed, `min-words={min_words}`)",
        "",
        "| URL | Status | OAI-SearchBot | Claude-SearchBot | PerplexityBot | Raw Words | HTML Verdict | Notes |",
        "| --- | --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for row in rows:
        status_cell = "PASS" if row["passed"] else "FAIL"
        url_cell = f"`{_md_escape(row['url'], 100)}`"
        oai = row["search_status"].get("OAI-SearchBot", "N/A")
        claude = row["search_status"].get("Claude-SearchBot", "N/A")
        pplx = row["search_status"].get("PerplexityBot", "N/A")
        words = "-" if row["html_verdict"] in ("error", "fetch_failed") else str(row["visible_words"])
        verdict = f"`{_md_escape(row['html_verdict'], 40)}`"
        note_text = "; ".join(row["notes"]) if row["notes"] else "OK"
        lines.append(
            f"| {url_cell} | **{status_cell}** | {oai} | {claude} | {pplx} | {words} | {verdict} | {_md_escape(note_text, 140)} |"
        )

    if dropped_urls > 0:
        lines.extend([
            "",
            f"> Note: {dropped_urls} extra URL(s) skipped because the per-run cap is {MAX_URLS_PER_RUN} URLs.",
        ])

    lines.extend([
        "",
        "Need an interactive crawler view, LLM Markdown preview, or whole-site sitemap audit? "
        f"Inspect live at [cleanparse.com/ai-search-visibility-checker]({CHECKER_URL}).",
        "",
    ])
    return "\n".join(lines)


def _append_file(path: str, text: str) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="GitHub Action entrypoint for CleanParse AI Crawler Check (stdlib only)."
    )
    p.add_argument(
        "--urls",
        default=None,
        help="Newline- or comma-separated public http(s) URLs (defaults to INPUT_URLS env var).",
    )
    p.add_argument(
        "--min-words",
        type=int,
        default=None,
        help="Minimum visible raw HTML word count (defaults to INPUT_MIN_WORDS or 50).",
    )
    p.add_argument(
        "--fail-on-search-block",
        default=None,
        help="true/false: fail if an AI search crawler is blocked by robots.txt.",
    )
    p.add_argument(
        "--fail-on-csr-shell",
        default=None,
        help="true/false: fail if raw HTML looks like an empty SPA shell or < min-words.",
    )
    p.add_argument(
        "--fail-on-fetch-error",
        default=None,
        help="true/false: fail if a URL cannot be fetched or returns non-2xx.",
    )
    p.add_argument(
        "--robots-file",
        default=None,
        help="Offline mode: local robots.txt path (combined with --html-file for CI dry runs).",
    )
    p.add_argument(
        "--html-file",
        default=None,
        help="Offline mode: local HTML file path (combined with --robots-file for CI dry runs).",
    )
    p.add_argument(
        "--path",
        default="/",
        help="Path evaluated against --robots-file in offline mode (default: /).",
    )
    p.add_argument(
        "--summary-file",
        default=None,
        help="Path to append Markdown summary (defaults to GITHUB_STEP_SUMMARY env var).",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON output to stdout instead of Markdown.",
    )
    return p


def main(argv: list[str] | None = None, env: dict[str, str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    env_map = os.environ if env is None else env

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        min_words = (
            args.min_words
            if args.min_words is not None
            else int(str(env_map.get("INPUT_MIN_WORDS", DEFAULT_MIN_WORDS)).strip() or DEFAULT_MIN_WORDS)
        )
        if min_words < 0:
            raise ValueError("min-words must be >= 0")
        fail_on_search_block = parse_bool(
            args.fail_on_search_block if args.fail_on_search_block is not None else env_map.get("INPUT_FAIL_ON_SEARCH_BLOCK"),
            default=True,
        )
        fail_on_csr_shell = parse_bool(
            args.fail_on_csr_shell if args.fail_on_csr_shell is not None else env_map.get("INPUT_FAIL_ON_CSR_SHELL"),
            default=True,
        )
        fail_on_fetch_error = parse_bool(
            args.fail_on_fetch_error if args.fail_on_fetch_error is not None else env_map.get("INPUT_FAIL_ON_FETCH_ERROR"),
            default=True,
        )
    except ValueError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    rows: list[dict[str, Any]] = []
    dropped_urls = 0

    if args.robots_file or args.html_file:
        ns = argparse.Namespace(
            url=None,
            robots_file=args.robots_file,
            llms_file=None,
            html_file=args.html_file,
            path=args.path,
        )
        try:
            report = cl.run(ns)
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        label = args.html_file or args.robots_file or "offline"
        rows.append(
            evaluate_report(
                label,
                report,
                min_words=min_words,
                fail_on_search_block=fail_on_search_block,
                fail_on_csr_shell=fail_on_csr_shell,
                fail_on_fetch_error=fail_on_fetch_error,
                expect_html=bool(args.html_file),
                expect_robots=bool(args.robots_file),
            )
        )
    else:
        raw_urls = args.urls if args.urls is not None else env_map.get("INPUT_URLS", "")
        urls, dropped_urls = parse_url_list(raw_urls, max_urls=MAX_URLS_PER_RUN)
        if not urls:
            print("configuration error: provide at least one URL via 'urls' input or --urls.", file=sys.stderr)
            return 2
        if dropped_urls > 0:
            total_supplied = len(urls) + dropped_urls
            print(
                f"configuration error: {total_supplied} unique URLs supplied, exceeding maximum of {MAX_URLS_PER_RUN} URLs per run.",
                file=sys.stderr,
            )
            return 2
        for url in urls:
            rows.append(
                audit_single_url(
                    url,
                    min_words=min_words,
                    fail_on_search_block=fail_on_search_block,
                    fail_on_csr_shell=fail_on_csr_shell,
                    fail_on_fetch_error=fail_on_fetch_error,
                )
            )

    failed_count = sum(1 for r in rows if not r["passed"])
    passed_all = failed_count == 0
    summary_md = render_step_summary(rows, min_words=min_words, dropped_urls=dropped_urls)

    summary_file = args.summary_file or env_map.get("GITHUB_STEP_SUMMARY", "")
    if summary_file:
        _append_file(summary_file, summary_md)

    github_output = env_map.get("GITHUB_OUTPUT", "")
    if github_output:
        _append_file(
            github_output,
            f"passed={'true' if passed_all else 'false'}\n"
            f"failed-count={failed_count}\n"
            f"checked-count={len(rows)}\n",
        )

    is_gh_actions = env_map.get("GITHUB_ACTIONS", "").lower() == "true"
    if is_gh_actions:
        for row in rows:
            if not row["passed"]:
                msg = f"{row['url']}: {'; '.join(row['failures'])}"
                print(f"::error::{_ga_escape(msg)}")

    if args.json:
        payload = {
            "passed": passed_all,
            "failed_count": failed_count,
            "checked_count": len(rows),
            "min_words": min_words,
            "results": rows,
            "more": CHECKER_URL,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif is_gh_actions:
        status_word = "PASS" if passed_all else "FAIL"
        print(
            f"CleanParse AI Crawler Check: {status_word} "
            f"({len(rows) - failed_count}/{len(rows)} URLs passed, failed={failed_count}, min-words={min_words})"
        )
    else:
        print(summary_md)

    return 0 if passed_all else 1


if __name__ == "__main__":
    sys.exit(main())
