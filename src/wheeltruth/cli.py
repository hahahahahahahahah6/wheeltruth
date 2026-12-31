"""wheeltruth: does your built wheel/sdist actually contain what it should?"""

from __future__ import annotations

import argparse
import json
import sys

from . import check as _check

__version__ = "0.3.0"


def _exit_code(reports):
    for rep in reports:
        for f in rep.findings:
            if f.severity in ("warning", "error"):
                return 1
    # Operational failures (unreadable artifacts) are errors too, but they
    # already surface as error findings above. Exit 2 is reserved for CLI
    # usage errors, which argparse handles itself.
    return 0


def cmd_check(args):
    reports = _check.check_artifacts(args.artifacts, project=args.project, smoke=args.smoke)
    if args.report == "json":
        sys.stdout.write(json.dumps([{"path": r.path, "kind": r.kind, "findings": [{"severity": f.severity, "code": f.code, "message": f.message, "detail": f.detail} for f in r.findings]} for r in reports]) + "\n")
    elif args.report == "md" and not args.quiet:
        sys.stdout.write(_check.render_markdown(reports))
    elif not args.quiet:
        sys.stdout.write(_check.render_text(reports))
    return _exit_code(reports)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="wheeltruth",
        description="Check that your built wheel/sdist actually contains "
                    "everything the package needs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="check built artifacts for missing content")
    p.add_argument("artifacts", nargs="+", help="artifact files or directories to check")
    p.add_argument("--project", default=None,
                   help="project directory with pyproject.toml/setup.cfg/setup.py "
                        "to derive expected packages from")
    p.add_argument("--smoke", action="store_true",
                   help="install the wheel into a throwaway venv and import "
                        "top-level modules")
    p.add_argument("--report", choices=["text", "md", "json"], default="text",
                   help="output format (default: text)")
    p.add_argument("--quiet", "-q", action="store_true",
                   help="suppress text and markdown output; JSON still prints")
    p.set_defaults(func=cmd_check)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
