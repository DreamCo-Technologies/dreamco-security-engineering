from pathlib import Path
import re

RULES = {
    "dynamic-eval": re.compile(r"\b(eval|exec)\s*\("),
    "shell-true": re.compile(r"shell\s*=\s*True"),
    "unsafe-pickle": re.compile(r"pickle\.loads?\s*\("),
}

def audit_python_sources(root):
    findings = []
    for path in sorted(Path(root).rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for rule, pattern in RULES.items():
            for match in pattern.finditer(source):
                line = source.count("\n", 0, match.start()) + 1
                findings.append({"path": str(path), "line": line, "rule": rule})
    return findings
