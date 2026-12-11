import tempfile
import unittest
from pathlib import Path
from dreamco_security_engineering.audit import audit_python_sources
from dreamco_security_engineering.policy import redact_secrets, require_https

class AuditTests(unittest.TestCase):
    def test_detects_dynamic_execution_and_unsafe_deserialization(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "unsafe.py").write_text("eval('1')\npickle.loads(blob)\nsubprocess.run(['echo','x'])", encoding="utf-8")
            findings = audit_python_sources(folder)
            self.assertEqual({item["rule"] for item in findings}, {"dynamic-code-execution", "unsafe-deserialization-review-required", "process-execution-review-required"})
    def test_clean_source_and_skipped_build_folders(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "safe.py").write_text("answer = 42", encoding="utf-8")
            (Path(folder) / "build").mkdir()
            (Path(folder) / "build" / "unsafe.py").write_text("eval('bad')", encoding="utf-8")
            self.assertEqual(audit_python_sources(folder), [])
    def test_missing_root_is_rejected(self):
        with self.assertRaises(ValueError):
            audit_python_sources("/path/that/does/not/exist")

class PolicyTests(unittest.TestCase):
    def test_redacts_secrets(self):
        secret = "ghp_" + "a" * 36
        redacted = redact_secrets("token=" + secret + " api_key='long-secret-value'")
        self.assertNotIn(secret, redacted)
        self.assertIn("[REDACTED]", redacted)
        self.assertTrue(redacted.endswith("'"))
    def test_https_policy_rejects_plaintext_and_local_targets(self):
        self.assertTrue(require_https("https://example.com/path"))
        for url in ("http://example.com", "https://localhost", "https://127.0.0.1", "https://user:pass@example.com"):
            with self.subTest(url=url):
                self.assertFalse(require_https(url))

if __name__ == "__main__":
    unittest.main()
