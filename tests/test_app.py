
import unittest
from app import analyze_url


class TestPhishGuard(unittest.TestCase):

    def test_https_url(self):
        result = analyze_url("https://example.com")
        self.assertEqual(result["risk_level"], "LOW")

    def test_http_url(self):
        result = analyze_url("http://example.com")
        self.assertEqual(result["risk_score"], 15)

    def test_ip_address(self):
        result = analyze_url("http://192.168.1.1")
        self.assertIn("HIGH", result["risk_level"])

    def test_suspicious_keyword(self):
        result = analyze_url(
            "https://example.com/login"
        )
        self.assertGreater(result["risk_score"], 0)

    def test_empty_url(self):
        with self.assertRaises(ValueError):
            analyze_url("")


if __name__ == "__main__":
    unittest.main()
