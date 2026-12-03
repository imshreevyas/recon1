import io
import unittest
from email.message import Message
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from recondeck.scanner import _http_snapshot, _scoped_http_request


def response(status=200, location=None):
    headers = Message()
    headers["Content-Type"] = "text/plain"
    if location is not None:
        headers["Location"] = location
    item = Mock(status=status, code=status, headers=headers)
    item.read.return_value = b"ok"
    item.close.return_value = None
    return item


def redirect(url, status=301, location=None):
    headers = Message()
    if location is not None:
        headers["Location"] = location
    return HTTPError(url, status, "redirect", headers, io.BytesIO(b""))


class ScannerHttpTests(unittest.TestCase):
    def run_request(self, responses, allowed=lambda url: "example.test" in url):
        opener = Mock()
        opener.open.side_effect = responses
        with patch("recondeck.scanner.build_opener", return_value=opener):
            result = _scoped_http_request("https://example.test/", allowed)
        return result, opener

    def test_same_scope_redirects_are_captured_then_followed(self):
        result, opener = self.run_request([redirect("https://example.test/", 302, "/home"), response()])
        self.assertEqual(opener.open.call_count, 2)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["final_url"], "https://example.test/home")
        self.assertTrue(result["redirect_followed"])

    def test_unauthorized_redirect_is_evidence_and_never_followed(self):
        result, opener = self.run_request([redirect("https://example.test/", 301, "https://elsewhere.invalid/")])
        self.assertEqual(opener.open.call_count, 1)
        self.assertEqual(result["status"], 301)
        self.assertEqual(result["headers"]["Location"], "https://elsewhere.invalid/")
        self.assertEqual(result["redirect_reason"], "unauthorized_destination")

    def test_redirect_loop_missing_malformed_and_transport_errors_are_distinct(self):
        result, _ = self.run_request([redirect("https://example.test/", 307, "/next"), redirect("https://example.test/next", 308, "/")])
        self.assertEqual(result["redirect_reason"], "loop")
        result, _ = self.run_request([redirect("https://example.test/", 301)])
        self.assertEqual(result["redirect_reason"], "missing_location")
        result, _ = self.run_request([redirect("https://example.test/", 302, "http:///bad")])
        self.assertEqual(result["redirect_reason"], "malformed_location")
        result, _ = self.run_request([OSError("connection refused")])
        self.assertIsNone(result["status"])
        self.assertEqual(result["redirect_reason"], "transport_failure")

    def test_http_redirect_status_codes_and_ordinary_response_are_preserved(self):
        for status in (301, 302, 307, 308):
            result, _ = self.run_request([redirect("https://example.test/", status, "https://outside.invalid/")])
            self.assertEqual(result["status"], status)
        result, _ = self.run_request([response(204)])
        self.assertEqual(result["status"], 204)
        self.assertNotIn("redirect_reason", result)

    def test_http_snapshot_preserves_unauthorized_redirect_headers_and_location(self):
        opener = Mock()
        opener.open.side_effect = redirect("https://example.test/", 301, "https://outside.invalid/path")
        with patch("recondeck.scanner.build_opener", return_value=opener):
            result = _http_snapshot("example.test")
        self.assertEqual(result["status"], 301)
        self.assertEqual(result["headers"]["Location"], "https://outside.invalid/path")
        self.assertEqual(result["redirect_reason"], "unauthorized_destination")
        self.assertEqual(opener.open.call_count, 1)


if __name__ == "__main__":
    unittest.main()
