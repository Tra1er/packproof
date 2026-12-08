from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import scan_folder
from .server import run_ui


def main() -> int:
    parser = argparse.ArgumentParser(description="PackProof — inspect and package file deliveries locally")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")
    ui = sub.add_parser("ui", help="Open the local browser interface")
    ui.add_argument("--no-browser", action="store_true")
    scan = sub.add_parser("scan", help="Inspect a folder and print a JSON report")
    scan.add_argument("folder")
    scan.add_argument("--required", action="append", default=[], help="Relative file or folder expected in the delivery; may be repeated")
    args = parser.parse_args()
    if args.command == "scan":
        try:
            print(json.dumps(scan_folder(args.folder, args.required), indent=2, ensure_ascii=False))
            return 0
        except (ValueError, OSError) as exc:
            print(f"PackProof: {exc}", file=sys.stderr)
            return 2
    return run_ui(getattr(args, "no_browser", False))


if __name__ == "__main__":
    raise SystemExit(main())
