import json
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from server import check_blocklist, create_server, normalize_domain


class DomainNormalizationTests(unittest.TestCase):
    def test_normalizes_case_trailing_dot_and_idn(self):
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        self.assertEqual(normalize_domain("bücher.example"), "xn--bcher-kva.example")

    def test_normalizes_ip_addresses(self):
        self.assertEqual(normalize_domain("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(normalize_domain("192.0.2.10"), "192.0.2.10")

    def test_rejects_urls_and_incomplete_domains(self):
        for value in ("https://example.com", "localhost", "999.1.1.1", ""):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_domain(value)


class BlocklistTests(unittest.TestCase):
    def test_matches_exact_domain_and_subdomains_only(self):
        self.assertEqual(check_blocklist("phishing-demo.test"), "phishing-demo.test")
        self.assertEqual(
            check_blocklist("login.phishing-demo.test"),
            "phishing-demo.test",
        )
        self.assertIsNone(check_blocklist("notphishing-demo.test"))
        self.assertIsNone(check_blocklist("example.com"))


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(port=0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = "http://127.0.0.1:" + str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def post_json(self, path, payload):
        request = Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as error:
            return error.code, json.loads(error.read())

    def test_check_endpoint_reports_matches_and_non_matches(self):
        status, blocked = self.post_json("/api/check", {"domain": "login.phishing-demo.test"})
        self.assertEqual(status, 200)
        self.assertTrue(blocked["blocked"])
        self.assertEqual(blocked["match"], "phishing-demo.test")

        status, clear = self.post_json("/api/check", {"domain": "example.com"})
        self.assertEqual(status, 200)
        self.assertFalse(clear["blocked"])

    def test_check_endpoint_validates_input(self):
        status, response = self.post_json("/api/check", {"domain": "https://example.com"})
        self.assertEqual(status, 400)
        self.assertIn("error", response)

    def test_static_server_does_not_expose_blocklist_file(self):
        try:
            urlopen(self.base_url + "/blocklist.txt", timeout=3)
        except HTTPError as error:
            self.assertEqual(error.code, 404)
        else:
            self.fail("The blocklist must not be served as a static file.")

    def test_seo_assets_are_served(self):
        for path, expected in (
            ("/robots.txt", "Sitemap: https://linkguardgh.netlify.app/sitemap.xml"),
            ("/sitemap.xml", "<loc>https://linkguardgh.netlify.app/</loc>"),
            ("/favicon.svg", "<svg"),
            ("/", 'property="og:title"'),
            ("/", "<title>LinkGuardGH - Check if a link is safe in Ghana</title>"),
            ("/", '<h1 id="page-title">LinkGuardGH -<br><span>Check if a link is safe in Ghana</span></h1>'),
        ):
            with self.subTest(path=path):
                with urlopen(self.base_url + path, timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertIn(expected, response.read().decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
