"""Conservative, local-only Python AST audit; findings never include source values."""
from __future__ import annotations
import ast
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "target", ".build", "__pycache__", ".pytest_cache", "coverage", ".next"}
MAX_FILE_BYTES = 2_000_000

@dataclass(frozen=True)
class AuditFinding:
    rule: str
    path: str
    line: int
    severity: str

def _call_name(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))

class _AuditVisitor(ast.NodeVisitor):
    def __init__(self, relative_path: str):
        self.relative_path = relative_path
        self.findings: list[AuditFinding] = []

    def add(self, rule: str, node: ast.AST, severity: str = "high") -> None:
        self.findings.append(AuditFinding(rule, self.relative_path, getattr(node, "lineno", 1), severity))

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "__import__"}:
            self.add("dynamic-code-execution", node)
        elif name in {"os.system", "os.popen", "os.execv", "os.execve", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output"}:
            self.add("process-execution-review-required", node, "medium")
        elif name in {"pickle.load", "pickle.loads", "marshal.loads", "shelve.open", "yaml.load"}:
            self.add("unsafe-deserialization-review-required", node)
        elif name == "ssl._create_unverified_context":
            self.add("tls-verification-disabled", node)
        for keyword in node.keywords:
            if keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                self.add("tls-verification-disabled", keyword)
        self.generic_visit(node)

def audit_python_sources(root: str | Path) -> list[dict[str, object]]:
    base = Path(root).resolve()
    if not base.is_dir():
        raise ValueError("audit root must be an existing directory")
    findings: list[AuditFinding] = []
    for path in sorted(base.rglob("*.py")):
        relative = path.relative_to(base)
        if path.is_symlink() or any(part in SKIP_DIRS for part in relative.parts):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES or not path.resolve().is_relative_to(base):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        except (OSError, UnicodeDecodeError):
            continue
        except SyntaxError:
            findings.append(AuditFinding("python-parse-error", relative.as_posix(), 1, "medium"))
            continue
        visitor = _AuditVisitor(relative.as_posix())
        visitor.visit(tree)
        findings.extend(visitor.findings)
    findings.sort(key=lambda item: (item.path, item.line, item.rule))
    return [asdict(item) for item in findings]
