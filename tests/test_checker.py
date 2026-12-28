"""Tests for the Phish Link Checker."""

import unittest

from checker import analyse_url, levenshtein, registered_domain


class TestLevenshtein(unittest.TestCase):
    def test_identical_is_zero(self):
        self.assertEqual(levenshtein("paypal", "paypal"), 0)

    def test_one_substitution(self):
        self.assertEqual(levenshtein("paypal", "paypa1"), 1)

    def test_empty_string(self):
        self.assertEqual(levenshtein("", "abc"), 3)
        self.assertEqual(levenshtein("abc", ""), 3)


class TestRegisteredDomain(unittest.TestCase):
    def test_strips_subdomains(self):
        self.assertEqual(registered_domain("mail.google.com"), "google.com")

    def test_bare_domain(self):
        self.assertEqual(registered_domain("example.org"), "example.org")


class TestSafeUrls(unittest.TestCase):
    def test_google_is_safe(self):
        report = analyse_url("https://www.google.com")
        self.assertEqual(report.verdict, "SAFE")
        self.assertEqual(report.score, 0)

    def test_https_bank_is_safe(self):
        report = analyse_url("https://www.accessbankplc.com")
        self.assertEqual(report.verdict, "SAFE")


class TestPhishingUrls(unittest.TestCase):
    def test_typosquat_paypal(self):
        report = analyse_url("https://paypa1-secure-login.xyz/verify")
        self.assertEqual(report.verdict, "LIKELY PHISHING")
        checks = {f.check for f in report.findings}
        self.assertIn("typosquat_brand", checks)
        self.assertIn("suspicious_tld", checks)

    def test_ip_literal_host(self):
        report = analyse_url("http://192.168.0.10/login")
        self.assertIn("ip_literal_host",
                      {f.check for f in report.findings})

    def test_url_shortener(self):
        report = analyse_url("https://bit.ly/3example")
        self.assertIn("url_shortener", {f.check for f in report.findings})
        self.assertEqual(report.verdict, "SUSPICIOUS")

    def test_at_sign_trick(self):
        report = analyse_url("https://google.com@evil.example/login")
        self.assertIn("at_sign_trick", {f.check for f in report.findings})

    def test_punycode(self):
        report = analyse_url("https://xn--pple-43d.com")
        self.assertIn("punycode_homograph",
                      {f.check for f in report.findings})

    def test_brand_in_subdomain(self):
        report = analyse_url("https://paypal.com.verify-account.xyz/login")
        self.assertIn("brand_in_subdomain",
                      {f.check for f in report.findings})

    def test_mismatched_display_text(self):
        report = analyse_url("https://evil.example/login",
                             display_text="paypal.com")
        self.assertIn("mismatched_display_text",
                      {f.check for f in report.findings})
        self.assertEqual(report.verdict, "LIKELY PHISHING")

    def test_http_is_flagged_but_not_fatal(self):
        report = analyse_url("http://example.com")
        self.assertIn("no_https", {f.check for f in report.findings})
        self.assertEqual(report.verdict, "SAFE")

    def test_bare_domain_gets_a_scheme(self):
        report = analyse_url("google.com")
        self.assertEqual(report.verdict, "SAFE")

    def test_empty_url_does_not_crash(self):
        report = analyse_url("")
        self.assertEqual(report.score, 0)


if __name__ == "__main__":
    unittest.main()
