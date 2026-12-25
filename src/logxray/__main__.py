"""logxray command line interface."""
from __future__ import annotations

import argparse

from . import audit_file, passes, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="logxray", description="log redaction forensics")
    p.add_argument("--log", required=True, help="sample log file")
    p.add_argument("--policy", help="optional JSON with custom redaction patterns")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low", "info"), default="high")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = audit_file(args.log, args.policy)
    print(render_json(report) if args.format == "json" else render_text(report))
    if report.errors:
        return 2
    return 0 if passes(report, args.fail_on) else 1


if __name__ == "__main__":
    raise SystemExit(main())
