"""Defensive secret-pattern scanner and hash-based source inventory."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib, hmac, json, re
from pathlib import Path
from typing import Any
SCHEMA="dreamco.buddy_envelope.v1"
SKIP={".git",".venv","venv","node_modules","dist","build","target",".build","__pycache__"}
PATTERNS=(("private-key",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
("aws-access-key",re.compile(r"AKIA[0-9A-Z]{16}")),
("github-token",re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
("slack-token",re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}")),
("generic-api-key",re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9_./+=-]{24,}['\"]")))
@dataclass(frozen=True)
class Finding:
    rule_id:str
    path:str
    line:int
    severity:str="high"
    value_redacted:bool=True
@dataclass(frozen=True)
class ScanReport:
    schema:str
    files_scanned:int
    findings:tuple[Finding,...]
    passed:bool
@dataclass(frozen=True)
class BuddyEnvelope:
    task_id:str; target_repository:str; objective:str; issued_at:str; inputs:dict[str,Any]; signature:str=""; schema:str=SCHEMA
def _canonical(e:BuddyEnvelope)->bytes:
    d=asdict(e);d.pop("signature",None);return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sign_envelope(e:BuddyEnvelope,key:bytes)->BuddyEnvelope:
    if not key:raise ValueError("HMAC key is required")
    return BuddyEnvelope(**{**asdict(e),"signature":hmac.new(key,_canonical(e),hashlib.sha256).hexdigest()})
def verify_envelope(e:BuddyEnvelope,key:bytes,repo:str)->bool:
    if not key or e.schema!=SCHEMA or e.target_repository!=repo:return False
    return hmac.compare_digest(hmac.new(key,_canonical(e),hashlib.sha256).hexdigest(),e.signature)
def _files(root:Path):
    for p in root.rglob("*"):
        if not p.is_file() or any(part in SKIP for part in p.parts):continue
        try:
            if p.stat().st_size>2_000_000:continue
            p.read_text(encoding="utf-8")
        except (OSError,UnicodeDecodeError):continue
        yield p
def scan_tree(root:str|Path)->ScanReport:
    base=Path(root).resolve(); findings=[]; count=0
    for path in _files(base):
        count+=1
        try: lines=path.read_text(encoding="utf-8").splitlines()
        except (OSError,UnicodeDecodeError):continue
        for number,line in enumerate(lines,1):
            for rule,pattern in PATTERNS:
                if pattern.search(line):findings.append(Finding(rule,path.relative_to(base).as_posix(),number))
    return ScanReport("dreamco.security_scan.v1",count,tuple(findings),not findings)
def build_file_inventory(root:str|Path)->dict[str,Any]:
    base=Path(root).resolve();items=[]
    for path in _files(base):
        raw=path.read_bytes();items.append({"path":path.relative_to(base).as_posix(),"sha256":hashlib.sha256(raw).hexdigest(),"size_bytes":len(raw)})
    return {"schema":"dreamco.source_file_inventory.v1","files":sorted(items,key=lambda x:x["path"]),"file_count":len(items),"dependency_graph":"NOT_INCLUDED"}
