import http.client, os, sys, tempfile, threading, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["SCANHUB_HOME"] = tempfile.mkdtemp()
import scanhub as sh


class ListenTests(unittest.TestCase):
    def test_listen_host(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SCANHUB_HOST", None)
            with mock.patch.dict(sh.CFG, {"lan": "1"}), mock.patch.object(sys, "argv", ["scanhub.py"]):
                self.assertEqual(sh.listen_host(), "0.0.0.0")
            with mock.patch.dict(sh.CFG, {"lan": "0"}), mock.patch.object(sys, "argv", ["scanhub.py"]):
                self.assertEqual(sh.listen_host(), "127.0.0.1")
            with mock.patch.dict(sh.CFG, {"lan": "1"}), mock.patch.object(sys, "argv", ["scanhub.py", "--local"]):
                self.assertEqual(sh.listen_host(), "127.0.0.1")
        with mock.patch.dict(os.environ, {"SCANHUB_HOST": "10.0.0.5"}):
            self.assertEqual(sh.listen_host(), "10.0.0.5")

    def test_lan_ips_skip_loopback(self):
        for ip in sh.lan_ips():
            self.assertFalse(ip.startswith("127."), ip)


class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sh.LISTEN[0] = "0.0.0.0"
        cls.srv = sh.Server(("127.0.0.1", 0), sh.H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        sh.LISTEN[0] = "127.0.0.1"

    def get(self, path, host=None, method="GET", body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=body, headers={"Host": host or f"127.0.0.1:{self.port}", **(headers or {})})
        r = c.getresponse()
        return r.status, r.read()

    def test_local_needs_no_key_and_sees_version(self):
        self.assertEqual(self.get("/")[0], 200)
        self.assertEqual(self.get("/version")[0], 200)

    def test_foreign_host_needs_key(self):  # DNS-rebinding page or tunnel domain: login page, no data
        st, body = self.get("/", host="evil.example")
        self.assertEqual(st, 200)
        self.assertIn(b"access key", body)
        self.assertEqual(self.get("/api/projects", host="evil.example")[0], 401)
        self.assertEqual(self.get("/version", host="evil.example")[0], 401)

    def test_tunnel_needs_key_then_works(self):  # cloudflared connects from 127.0.0.1 with the public Host
        tun = {"Cf-Connecting-Ip": "203.0.113.9", "Cf-Visitor": '{"scheme":"https"}'}
        self.assertEqual(self.get("/api/projects", host="scan.example.com", headers=tun)[0], 401)
        self.assertEqual(self.get("/api/projects", headers=tun)[0], 401)  # proxy header with localhost Host
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", "/login", body="key=" + sh.lan_key(),
                  headers={"Host": "scan.example.com", "Content-Type": "application/x-www-form-urlencoded", **tun})
        r = c.getresponse(); r.read()
        self.assertEqual(r.status, 303)
        cookie = r.getheader("Set-Cookie")
        self.assertIn("Secure", cookie)
        ck = {"Cookie": cookie.split(";")[0], **tun}
        self.assertEqual(self.get("/api/projects", host="scan.example.com", headers=ck)[0], 200)
        st, body = self.get("/api/config", host="scan.example.com", headers=ck)
        self.assertEqual(st, 200)
        self.assertIn(b'"lan_key": ""', body)  # key never shown through the tunnel
        self.assertEqual(self.get("/version", host="scan.example.com", headers=ck)[0], 404)

    def test_key_cannot_be_set_over_api(self):
        old = sh.lan_key()
        st, _ = self.get("/api/config", method="POST", body='{"lan_key":"x"}',
                         headers={"X-ScanHub": "1", "Content-Type": "application/json"})
        self.assertEqual(st, 200)
        self.assertEqual(sh.CFG["lan_key"], old)


if __name__ == "__main__":
    unittest.main()
