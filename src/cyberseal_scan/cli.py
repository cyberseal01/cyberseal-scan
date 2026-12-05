"""Command-line interface: `cyberseal-scan example.com`."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .checks import FAIL, INFO, PASS, WARN
from .scanner import scan

HOMEPAGE = "https://www.thecyberseal.com"

ICONS = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL", INFO: "INFO"}
COLORS = {PASS: "\033[32m", WARN: "\033[33m", FAIL: "\033[31m", INFO: "\033[36m"}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"


def _use_color(stream) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def _c(text: str, code: str, on: bool) -> str:
    return f"{code}{text}{RESET}" if on else text


def render(result, show_fixes: str | None, color: bool) -> str:
    lines = []
    grade_color = COLORS[PASS] if result.grade.startswith("A") else COLORS[WARN] if result.grade in ("B", "C") else COLORS[FAIL]
    lines.append("")
    lines.append(_c(f"  cyberseal-scan {__version__}", BOLD, color) + f"  {result.final_url}")
    if len(result.redirect_chain) > 1:
        hops = " -> ".join(f"{u} [{s}]" for s, u in result.redirect_chain)
        lines.append(_c(f"  redirects: {hops}", DIM, color))
    lines.append("")
    lines.append("  Grade: " + _c(f" {result.grade} ", BOLD + grade_color, color) + f"   Score: {result.score}/100")
    lines.append("")
    width = max(len(f.check) for f in result.findings)
    for f in result.findings:
        tag = _c(f"[{ICONS[f.status]}]", COLORS[f.status], color)
        lines.append(f"  {tag} {f.check.ljust(width)}  {f.message}")
        if show_fixes and f.fix and f.status in (FAIL, WARN):
            snippet = f.fix.get(show_fixes) or f.fix.get("generic")
            if show_fixes == "all":
                for server, snip in f.fix.items():
                    lines.append(_c(f"         {server}: ", DIM, color) + snip.replace("\n", "\n" + " " * 17))
            elif snippet:
                lines.append(_c("         fix: ", DIM, color) + snippet.replace("\n", "\n" + " " * 14))
    lines.append("")
    lines.append(_c(f"  Free tool by Cyber Seal Infosec Solutions. Need a full assessment? {HOMEPAGE}", DIM, color))
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cyberseal-scan",
        description="Check a website's security headers, TLS certificate, cookies and HTTPS redirect.",
        epilog=f"Made by Cyber Seal Infosec Solutions - {HOMEPAGE}",
    )
    p.add_argument("targets", nargs="+", help="domain or URL, e.g. example.com or https://example.com/login")
    p.add_argument("--json", action="store_true", help="output machine-readable JSON")
    p.add_argument("--fix", metavar="SERVER", nargs="?", const="nginx",
                   choices=["nginx", "apache", "iis", "nextjs", "all"],
                   help="show config fixes for failing checks (nginx, apache, iis, nextjs, all; default nginx)")
    p.add_argument("--fail-under", type=int, metavar="SCORE",
                   help="exit with code 1 if any score is below SCORE (useful in CI)")
    p.add_argument("--timeout", type=float, default=10, help="network timeout in seconds (default 10)")
    p.add_argument("--no-tls", action="store_true", help="skip the TLS certificate check")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    color = _use_color(sys.stdout) and not args.json
    results, errors, below = [], 0, False
    for target in args.targets:
        try:
            r = scan(target, timeout=args.timeout, check_tls=not args.no_tls)
        except Exception as exc:  # noqa: BLE001 - report and continue with next target
            errors += 1
            msg = f"{target}: {type(exc).__name__}: {exc}"
            if args.json:
                results.append({"target": target, "error": msg})
            else:
                print(_c(f"  error  {msg}", COLORS[FAIL], color), file=sys.stderr)
            continue
        if args.fail_under is not None and r.score < args.fail_under:
            below = True
        if args.json:
            results.append(r.to_dict())
        else:
            print(render(r, args.fix, color))
    if args.json:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2))
    if errors:
        return 2
    return 1 if below else 0


if __name__ == "__main__":
    raise SystemExit(main())
