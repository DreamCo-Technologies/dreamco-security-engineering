from __future__ import annotations
import argparse
import json
from dataclasses import asdict
from .audit import audit_python_sources
from .scanner import build_file_inventory, scan_tree

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["audit", "scan", "inventory"])
    parser.add_argument("root", nargs="?", default=".")
    args = parser.parse_args()
    if args.command == "audit":
        findings = audit_python_sources(args.root)
        print(json.dumps(findings, indent=2))
        return 1 if findings else 0
    if args.command == "scan":
        report = scan_tree(args.root)
        print(json.dumps({**asdict(report), "findings": [asdict(item) for item in report.findings]}, indent=2))
        return 0 if report.passed else 1
    print(json.dumps(build_file_inventory(args.root), indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
