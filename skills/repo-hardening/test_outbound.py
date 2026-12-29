"""Run: python3 skills/repo-hardening/test_outbound.py

Tests the outbound request template against a local server, including what it must refuse.
"""

import http.server
import importlib.util
import pathlib
import threading
import unittest
import urllib.error

spec = importlib.util.spec_from_file_location("outbound", pathlib.Path(__file__).resolve().parent / "templates" / "outbound.py")
outbound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(outbound)

LOCAL = {"127.0.0.1"}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        targets = {"/inside": "/ok", "/outside": "https://evil.example/", "/plain": "http://api.example.com/"}
        if self.path in targets:
            self.send_response(302)
            self.send_header("Location", targets[self.path])
        else:
            self.send_response(200 if self.path.startswith("/ok") else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class CheckUrl(unittest.TestCase):
    def refused(self, url, allowed=("api.example.com",)):
        with self.assertRaises(outbound.BlockedRequest):
            outbound.check_url(url, allowed)

    def test_allowed(self):
        outbound.check_url("https://api.example.com/v1?q=1", {"api.example.com"})
        outbound.check_url("https://API.example.com/", {"api.example.com"})
        outbound.check_url("http://localhost:8000/", {"localhost"})
        outbound.check_url("http://[::1]/", {"::1"})

    def test_refused(self):
        self.refused("https://evil.example/")
        self.refused("https://api.example.com.evil.example/")
        self.refused("https://evilapi.example.com/")
        self.refused("https://api.example.com@evil.example/")
        self.refused("https://user:pass@api.example.com/")
        self.refused("http://api.example.com/")
        self.refused("ftp://api.example.com/")
        self.refused("file:///etc/passwd")
        self.refused("/relative/path")
        self.refused("http://localhost/")  # not listed
        self.refused("http://169.254.169.254/latest/meta-data/", {"169.254.169.254"})

    def test_default_list_is_used(self):
        self.refused("https://evil.example/", None)


class SafeRequest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_logs_request_and_response_without_query_or_secrets(self):
        with self.assertLogs(outbound.log, "INFO") as logs:
            with outbound.safe_request(
                "GET", f"{self.base}/ok/user-42?token=abc", allowed=LOCAL,
                headers={"Authorization": "Bearer xyz"}, secrets=["user-42"], log_fields={"page": 2},
            ) as response:
                self.assertEqual(response.status, 200)
        text = "\n".join(logs.output)
        self.assertRegex(text, r"\[[0-9a-f]{8}\] -> GET 127\.0\.0\.1/ok/\[REDACTED\] headers=\['Authorization'\] fields=\{'page': 2\}")
        self.assertRegex(text, r"\[[0-9a-f]{8}\] <- 200 OK")
        for leaked in ("user-42", "token", "abc", "xyz"):
            self.assertNotIn(leaked, text)

    def test_follows_allowed_redirect(self):
        with outbound.safe_request("GET", f"{self.base}/inside", allowed=LOCAL) as response:
            self.assertEqual(response.status, 200)

    def test_refuses_redirect_to_other_host_or_http(self):
        allowed = LOCAL | {"api.example.com"}
        for path in ("/outside", "/plain"):  # evil.example, then http://api.example.com
            with self.assertLogs(outbound.log, "WARNING") as logs, self.assertRaises(outbound.BlockedRequest):
                outbound.safe_request("GET", self.base + path, allowed=allowed)
            self.assertIn("blocked redirect", logs.output[-1])

    def test_refuses_before_sending(self):
        with self.assertLogs(outbound.log, "WARNING") as logs, self.assertRaises(outbound.BlockedRequest):
            outbound.safe_request("GET", f"{self.base}/ok", allowed={"api.example.com"})
        self.assertIn("blocked GET", logs.output[0])

    def test_error_status_is_logged_and_raised(self):
        with self.assertLogs(outbound.log, "INFO") as logs, self.assertRaises(urllib.error.HTTPError):
            outbound.safe_request("GET", f"{self.base}/missing", allowed=LOCAL)
        self.assertRegex(logs.output[-1], r"<- 404 Not Found")


if __name__ == "__main__":
    unittest.main()
