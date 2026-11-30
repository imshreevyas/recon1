import unittest

from recondeck.scope import in_scope, normalize_scope, url_in_scope


class ScopeTests(unittest.TestCase):
    def test_exact_domain_scope_includes_only_the_apex(self):
        scope = normalize_scope("Example.COM.", "root_domain")
        self.assertEqual(scope["value"], "example.com")
        self.assertFalse(in_scope("api.example.com", scope))
        self.assertTrue(in_scope("example.com", scope))
        self.assertFalse(in_scope("example.com.attacker.test", scope))

    def test_explicit_wildcard_matches_subdomains_but_not_apex_or_unrelated_suffixes(self):
        scope = {**normalize_scope("*.Example.COM.", "wildcard"), "coverage": "wildcard", "coverage_reviewed": True}
        self.assertTrue(in_scope("api.example.com", scope))
        self.assertTrue(in_scope("a.b.example.com", scope))
        self.assertFalse(in_scope("example.com", scope))
        self.assertFalse(in_scope("example.com.attacker.test", scope))

    def test_legacy_root_domain_string_and_record_are_fail_closed_for_subdomains(self):
        self.assertFalse(in_scope("api.example.com", "example.com"))
        self.assertFalse(in_scope("api.example.com", {"type": "root_domain", "value": "example.com"}))

    def test_wildcard_requires_explicit_syntax_and_domain_name(self):
        with self.assertRaises(ValueError):
            normalize_scope("example.com", "wildcard")
        with self.assertRaises(ValueError):
            normalize_scope("*.192.0.2.1", "wildcard")

    def test_hostname_is_exact(self):
        scope = normalize_scope("API.Example.com.", "hostname")
        self.assertTrue(in_scope("api.example.com", scope))
        self.assertFalse(in_scope("child.api.example.com", scope))

    def test_url_scope_constrains_host_and_path(self):
        scope = normalize_scope("https://example.com/app/", "url")
        self.assertEqual(scope["value"], "https://example.com/app/")
        self.assertTrue(url_in_scope("https://example.com/app/settings", scope))
        self.assertFalse(url_in_scope("https://example.com/admin", scope))
        self.assertFalse(url_in_scope("https://child.example.com/app/", scope))
        self.assertFalse(url_in_scope("http://example.com/app/settings", scope))

    def test_url_scope_keeps_its_port(self):
        scope = normalize_scope("https://example.com:8443/app", "url")
        self.assertTrue(url_in_scope("https://example.com:8443/app/item", scope))
        self.assertFalse(url_in_scope("https://example.com/app/item", scope))

    def test_rejects_credentialed_and_bad_scope_values(self):
        with self.assertRaises(ValueError):
            normalize_scope("https://user:pass@example.com/", "url")
        with self.assertRaises(ValueError):
            normalize_scope("https://example.com/path", "hostname")


if __name__ == "__main__":
    unittest.main()
