import ipaddress
import unittest
from email.message import Message
from unittest.mock import patch

from recondeck import program_import
from recondeck.program_import import import_program


class FakeResponse:
    def __init__(self, body=b"", status=200, content_type="text/html", headers=None):
        self.body = body
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        for key, value in (headers or {}).items():
            self.headers[key] = value
        self.read_sizes = []

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.body[:size]


class FakeConnection:
    def __init__(self, response): self.response = response
    def close(self): pass


def dns_row(address):
    family = 2 if ":" not in address else 10
    sockaddr = (address, 443) if family == 2 else (address, 443, 0, 0)
    return (family, 1, 6, "", sockaddr)


class ProgramImportTests(unittest.TestCase):
    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_extracts_unverified_candidates_from_public_html(self, dns, open_pinned):
        html = b"<html><title>Example Security</title><body><h2>In scope assets</h2><ul><li>api.example.com</li></ul><h2>Out of scope assets</h2><li>old.example.com</li><p>Disclosure policy applies to all reports.</p></body></html>"
        response = FakeResponse(html)
        open_pinned.return_value = (FakeConnection(response), response)
        result = import_program("https://example.com/security")
        self.assertEqual(result["status"], "review_required")
        self.assertEqual(result["program_name"], "Example Security")
        self.assertIn("api.example.com", result["in_scope_candidates"])
        self.assertIn("old.example.com", result["out_of_scope_candidates"])
        self.assertIn("Disclosure policy", result["policy_text"])
        self.assertIn("unverified", result["notes"])
        open_pinned.assert_called_once()
        self.assertEqual(open_pinned.call_args.args[3], [ipaddress.ip_address("93.184.216.34")])
        dns.assert_called_once()

    def test_rejects_unsupported_schemes_credentials_and_nonstandard_ports(self):
        for url in ("file:///etc/passwd", "ftp://example.com/file", "https://user:pass@example.com/",
                    "https://example.com:8443/policy", "http://example.com:8080/policy", "http://example.com:0/policy"):
            with self.subTest(url=url):
                result = import_program(url)
                self.assertEqual(result["status"], "unsupported")

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34"), dns_row("fd00::8")])
    def test_rejects_mixed_public_and_private_dns_answers_before_connect(self, _dns, open_pinned):
        result = import_program("https://mixed.example/policy")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("only to public", result["notes"])
        open_pinned.assert_not_called()

    def test_rejects_ipv4_ipv6_and_mapped_address_edge_cases(self):
        unsafe = ("127.0.0.1", "10.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "240.0.0.1",
                  "::1", "fc00::1", "fe80::1", "ff02::1", "::", "::ffff:93.184.216.34")
        for text in unsafe:
            with self.subTest(address=text):
                self.assertFalse(program_import._public_address(ipaddress.ip_address(text)))
        self.assertTrue(program_import._public_address(ipaddress.ip_address("93.184.216.34")))
        self.assertTrue(program_import._public_address(ipaddress.ip_address("2606:4700:4700::1111")))

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_dns_rebinding_after_validation_cannot_change_the_pinned_destination(self, dns, open_pinned):
        response = FakeResponse(b"<title>Policy</title>")
        open_pinned.return_value = (FakeConnection(response), response)
        result = import_program("https://rebind.example/policy")
        self.assertEqual(result["status"], "uncertain")
        self.assertEqual(open_pinned.call_args.args[3], [ipaddress.ip_address("93.184.216.34")])
        # The connection receives the validated numeric address and performs no hostname lookup.
        dns.assert_called_once()

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_unsafe_redirect_is_rejected_without_a_second_connection(self, _dns, open_pinned):
        response = FakeResponse(status=302, headers={"Location": "http://127.0.0.1/private"})
        open_pinned.return_value = (FakeConnection(response), response)
        result = import_program("https://example.com/policy")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("Redirect destination was rejected", result["notes"])
        open_pinned.assert_called_once()

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_redirect_count_is_capped(self, _dns, open_pinned):
        responses = [FakeResponse(status=302, headers={"Location": f"https://r{n}.example/policy"}) for n in range(1, 5)]
        open_pinned.side_effect = [(FakeConnection(response), response) for response in responses]
        result = import_program("https://example.com/policy")
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(open_pinned.call_count, program_import.MAX_REDIRECTS + 1)

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_oversized_response_is_rejected_with_bounded_read(self, _dns, open_pinned):
        response = FakeResponse(b"x" * (program_import.MAX_BYTES + 2))
        open_pinned.return_value = (FakeConnection(response), response)
        result = import_program("https://example.com/policy")
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(response.read_sizes, [program_import.MAX_BYTES + 1])

    @patch("recondeck.program_import._connect_address")
    def test_https_uses_original_hostname_for_sni_and_numeric_ip_for_socket(self, connect):
        class FakeSocket:
            def settimeout(self, _timeout): pass
            def close(self): pass
        class FakeContext:
            def __init__(self): self.server_name = None
            def wrap_socket(self, sock, server_hostname):
                self.server_name = server_hostname
                return sock
        address = ipaddress.ip_address("93.184.216.34")
        fake_socket = FakeSocket()
        connect.return_value = fake_socket
        context = FakeContext()
        connection = program_import._PinnedHTTPSConnection("policy.example", address, 443, 8, context)
        connection.connect()
        self.assertEqual(context.server_name, "policy.example")
        connect.assert_called_once_with(address, 443, 8)
        connection.close()

    @patch("recondeck.program_import.socket.socket")
    def test_numeric_socket_connect_does_not_resolve_the_hostname_again(self, socket_factory):
        fake_socket = socket_factory.return_value
        address = ipaddress.ip_address("93.184.216.34")
        program_import._connect_address(address, 443, 8)
        socket_factory.assert_called_once_with(program_import.socket.AF_INET, program_import.socket.SOCK_STREAM)
        fake_socket.connect.assert_called_once_with(("93.184.216.34", 443))

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_timeout_and_http_block_have_distinct_status(self, _dns, open_pinned):
        open_pinned.side_effect = TimeoutError("slow response")
        timeout = import_program("https://example.com/program")
        self.assertEqual(timeout["status"], "timeout")
        response = FakeResponse(status=403)
        open_pinned.side_effect = [(FakeConnection(response), response)]
        blocked = import_program("https://example.com/program")
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("403", blocked["notes"])

    @patch("recondeck.program_import._open_pinned")
    @patch("recondeck.program_import.socket.getaddrinfo", return_value=[dns_row("93.184.216.34")])
    def test_javascript_shell_is_uncertain_without_candidates(self, _dns, open_pinned):
        shell = b"<html><title>HackerOne</title><body>It looks like your JavaScript is disabled. To use HackerOne, enable JavaScript in your browser and refresh this page.</body></html>"
        response = FakeResponse(shell)
        open_pinned.return_value = (FakeConnection(response), response)
        result = import_program("https://example.com/public/policy")
        self.assertEqual(result["status"], "uncertain")
        self.assertEqual(result["in_scope_candidates"], [])
        self.assertIn("JavaScript-required placeholder", result["notes"])


if __name__ == "__main__":
    unittest.main()
