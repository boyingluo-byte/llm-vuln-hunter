import threading
import os
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from llm_vuln_hunter import dast


class _DemoHandler(BaseHTTPRequestHandler):
    server_version = "DemoServer/1.2"
    sys_version = ""

    def do_GET(self):
        if self.path.startswith("/openapi.json"):
            body = (
                '{"openapi":"3.0.0","servers":[{"url":"http://internal.test"}],'
                '"components":{"securitySchemes":{"key":{"type":"apiKey","in":"query"}}},'
                '"paths":{"/public":{"get":{}},"/admin":{"get":{"security":[{"key":[]}]}}}}'
            ).encode()
            content_type = "application/json"
        elif self.path.startswith("/reflect"):
            body = (
                "<html><title>Reflect</title>"
                f"<p>{self.path}</p></html>"
            ).encode()
            content_type = "text/html; charset=utf-8"
        elif self.path.startswith("/directory"):
            body = b"<html><title>Index of /</title></html>"
            content_type = "text/html; charset=utf-8"
        else:
            body = (
                '<html><a href="/reflect">reflect</a>'
                '<a href="/directory">directory</a>'
                '<form action="/reflect" method="POST"></form></html>'
            ).encode()
            content_type = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Set-Cookie", "sid=demo")
        self.send_header("X-Powered-By", "Demo/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class DastTests(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _DemoHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def test_same_origin_scan_finds_dynamic_signals(self):
        findings, stats = dast.scan(
            self.url, max_pages=5, max_requests=20, reflection=True)
        rule_ids = {
            finding["rule_id"]
            for findings_for_url in findings.values()
            for finding in findings_for_url
        }
        self.assertGreaterEqual(stats["pages_scanned"], 3)
        self.assertIn("dast-reflected-input", rule_ids)
        self.assertIn("dast-cookie-httponly", rule_ids)
        self.assertIn("dast-missing-csp", rule_ids)
        self.assertIn("dast-directory-listing", rule_ids)
        self.assertIn("dast-csrf-form", rule_ids)
        self.assertIn("dast-openapi-http-server", rule_ids)
        self.assertIn("dast-openapi-api-key-query", rule_ids)

    def test_post_template_defaults_to_dry_run_and_writes_audit_log(self):
        fd, template_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        audit_path = template_path + ".audit"
        try:
            with open(template_path, "w", encoding="utf-8") as handle:
                handle.write(
                    '{"method":"POST","url":"'
                    + self.url
                    + 'submit","body":{"value":"{{canary}}"}}'
                )
            findings, stats = dast.scan(
                self.url,
                max_pages=1,
                max_requests=8,
                rate_limit=0,
                reflection=False,
                post_templates=[template_path],
                audit_log=audit_path,
            )
            rule_ids = {
                finding["rule_id"]
                for findings_for_url in findings.values()
                for finding in findings_for_url
            }
            self.assertIn("dast-post-dry-run", rule_ids)
            self.assertEqual(stats["post_requests"], 0)
            self.assertTrue(os.path.exists(audit_path))
        finally:
            for path in (template_path, audit_path):
                if os.path.exists(path):
                    os.remove(path)

    def test_invalid_target_is_rejected(self):
        with self.assertRaises(ValueError):
            dast.scan("not-a-url")


if __name__ == "__main__":
    unittest.main()
