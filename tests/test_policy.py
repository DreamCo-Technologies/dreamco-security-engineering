import unittest
from dreamco_security.policy import redact_secrets,require_https
class SecurityTests(unittest.TestCase):
 def test_redacts(self):self.assertIn("[REDACTED]",redact_secrets("api_key=abc123"))
 def test_https(self):self.assertTrue(require_https("https://example.com"));self.assertFalse(require_https("http://example.com"))
if __name__=="__main__":unittest.main()
