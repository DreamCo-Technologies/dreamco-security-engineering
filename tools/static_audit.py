#!/usr/bin/env python3
"""Run conservative, local-only static checks against this repository's Python source."""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dreamco_security.audit import audit_python_sources

findings = audit_python_sources(ROOT / "src")
if findings:
    print(json.dumps(findings, indent=2))
    raise SystemExit(1)
print("static audit passed: no configured unsafe-code patterns found")
