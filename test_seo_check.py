import unittest
import seo_check as sc


class TestSSRFGuards(unittest.TestCase):
    def bad(self, url):
        with self.assertRaises(sc.CheckError):
            sc.analyze(url)

    def test_blocks_internal_targets(self):
        for u in ["http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/latest/meta-data/",
                  "http://10.0.0.5/", "http://192.168.1.1/", "http://[::1]/", "http://0.0.0.0/",
                  "http://localtest.me/", "ftp://example.com/", "file:///etc/passwd",
                  "http://user:pw@example.com/", "http://example.com:8080/", "gopher://example.com/"]:
            with self.subTest(u=u):
                self.bad(u)

    def test_public_ip_classifier(self):
        self.assertFalse(sc._public_ip("100.64.1.1"))
        self.assertFalse(sc._public_ip("::ffff:127.0.0.1"))
        self.assertFalse(sc._public_ip("fd00::1"))
        self.assertTrue(sc._public_ip("8.8.8.8"))

    def test_normalize(self):
        self.assertEqual(sc.normalize_url("example.com"), "https://example.com")
        self.bad("")
        self.bad("notadomain")

    def test_rate_limit(self):
        ip = "203.0.113.9"
        self.assertTrue(all(sc.allow(ip) for _ in range(6)))
        self.assertFalse(sc.allow(ip))


if __name__ == "__main__":
    unittest.main()
