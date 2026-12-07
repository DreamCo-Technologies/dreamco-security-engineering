import tempfile,unittest
from pathlib import Path
from dreamco_security_engineering.scanner import scan_tree,build_file_inventory,BuddyEnvelope,sign_envelope,verify_envelope
class SecurityEngineeringTests(unittest.TestCase):
    def test_detects_secret_without_returning_value(self):
        with tempfile.TemporaryDirectory() as d:
            secret="ghp_"+"a"*36;Path(d,"sample.txt").write_text("token="+secret)
            r=scan_tree(d);self.assertFalse(r.passed);self.assertEqual(r.findings[0].rule_id,"github-token")
            self.assertTrue(r.findings[0].value_redacted);self.assertFalse(hasattr(r.findings[0],"value"))
    def test_clean_tree_passes_and_inventory_hashes_files(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,"safe.txt").write_text("no credentials")
            self.assertTrue(scan_tree(d).passed);inv=build_file_inventory(d)
            self.assertEqual(inv["file_count"],1);self.assertEqual(len(inv["files"][0]["sha256"]),64)
    def test_buddy_envelope_signature(self):
        e=BuddyEnvelope("t","DreamCo-Technologies/dreamco-security-engineering","scan","2026-12-03T00:00:00Z",{})
        s=sign_envelope(e,b"key");self.assertTrue(verify_envelope(s,b"key","DreamCo-Technologies/dreamco-security-engineering"))
        self.assertFalse(verify_envelope(s,b"bad","DreamCo-Technologies/dreamco-security-engineering"))
if __name__=="__main__":unittest.main()
