import http.client
import threading
import unittest
from http.server import ThreadingHTTPServer

from demo_site.server import DemoHandler


class DemoServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def request(self, method, path):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request(method, path)
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        connection.close()
        return result

    def test_root_serves_console_with_restrictive_security_headers(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"AI Security Operations", body)
        self.assertIn(b"INTERACTIVE DEMO", body)
        self.assertIn(b'src="./app.js"', body)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("connect-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_interactive_client_is_served_as_static_javascript(self):
        status, headers, body = self.request("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("text/javascript", headers["Content-Type"])
        self.assertIn(b"runAuthorization", body)
        self.assertIn(b"runDlp", body)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("connect-src 'none'", headers["Content-Security-Policy"])

    def test_head_supports_the_static_client(self):
        status, headers, body = self.request("HEAD", "/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertIn("text/javascript", headers["Content-Type"])

    def test_health_endpoint(self):
        status, _, body = self.request("GET", "/healthz")
        self.assertEqual((status, body), (200, b"ok"))

    def test_unknown_paths_do_not_expose_directory_contents(self):
        for path in ("/secret.txt", "/demo_site/app.js", "/../server.py"):
            with self.subTest(path=path):
                status, _, body = self.request("GET", path)
                self.assertEqual((status, body), (404, b"Not found"))

    def test_post_is_rejected(self):
        status, _, body = self.request("POST", "/")
        self.assertEqual((status, body), (405, b"Method not allowed"))


if __name__ == "__main__":
    unittest.main()
