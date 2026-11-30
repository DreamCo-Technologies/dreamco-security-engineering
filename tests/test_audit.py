import tempfile
import unittest
from pathlib import Path
from dreamco_security.audit import audit_python_sources
class StaticAuditTests(unittest.TestCase):
    def test_detects_dynamic_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            source=Path(folder)/"bad.py"; source.write_text("value = eval('1 + 1')",encoding="utf-8")
            self.assertEqual(audit_python_sources(folder)[0]["rule"],"dynamic-eval")
    def test_clean_source_has_no_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder)/"clean.py").write_text("answer = 42",encoding="utf-8")
            self.assertEqual(audit_python_sources(folder),[])
if __name__=="__main__":unittest.main()
