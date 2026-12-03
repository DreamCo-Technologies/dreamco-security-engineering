from __future__ import annotations
import argparse,json
from dataclasses import asdict
from .scanner import scan_tree,build_file_inventory
def main()->int:
    p=argparse.ArgumentParser();p.add_argument("command",choices=["scan","inventory"]);p.add_argument("root",nargs="?",default=".");a=p.parse_args()
    if a.command=="scan":
        report=scan_tree(a.root);print(json.dumps({**asdict(report),"findings":[asdict(x) for x in report.findings]},indent=2));return 0 if report.passed else 1
    print(json.dumps(build_file_inventory(a.root),indent=2));return 0
if __name__=="__main__":raise SystemExit(main())
