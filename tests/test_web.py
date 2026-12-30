import json
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from diag_tool import webapp  # noqa: E402
from test_core import FAKE_VIN, make_trace, write_cdd  # noqa: E402


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.app = webapp.App(base / "sessions")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), webapp.make_handler(cls.app))
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        data = base / "data"
        data.mkdir()
        write_cdd(data, "ECU_CAN", 1, 0, req=0x60B, resp=0x58B)
        cls.ic_cdd = write_cdd(data, "ECU_ETH", 1, 1, req=0x641, resp=0x5C1, la=0x1161)
        cls.ref_dir = data
        cls.blf = make_trace()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def req(self, path, body=None, raw=None, token=True, host=None, method=None):
        headers = {}
        if token:
            headers["X-Token"] = self.app.token
        if host:
            headers["Host"] = host
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(self.url + path, data=data, headers=headers, method=method or ("POST" if data is not None else "GET"))
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                b = resp.read()
                return resp.status, (json.loads(b) if "json" in resp.headers.get("Content-Type", "") else b)
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_flow(self):
        code, html = self.req("/", token=False)
        self.assertEqual(code, 200)
        text = html.decode()
        self.assertIn(self.app.token, text)
        self.assertIn("参考诊断数据", text)
        self.assertIn("Reference diagnostic data", text)
        self.assertIn('id="guide"', text)
        self.assertIn("工具简介与使用说明", text)
        self.assertIn("About & Quick Start Guide", text)
        self.assertIn('data-side="ref"', text)
        self.assertIsNone(re.search(r"(?<!\+ )(?<!\")\bMB\b(?!\")", text))
        self.assertIn("Only VINs in DoIP vehicle announcements", text)
        _, s = self.req("/api/session", body={})
        sid = s["sid"]
        # Reference side by local path, tester side by upload
        code, files = self.req(f"/api/addpath?sid={sid}", body={"side": "ref", "path": str(self.ref_dir)})
        self.assertEqual(code, 200)
        self.assertEqual(files["ref"][0]["kind"], "folder")
        code, _ = self.req(f"/api/upload?sid={sid}&side=tester&path=logs/trace.blf", raw=self.blf)
        self.assertEqual(code, 200)
        code, v = self.req(f"/api/analyze?sid={sid}", body={})
        self.assertEqual(code, 200, v)
        codes = {e["ecu"]: e["codes"] for e in v["ecus"]}
        self.assertEqual(codes["ECU_ETH"], ["OK"])
        self.assertEqual(codes["ECU_CAN"], ["NO_CAN_CHANNEL"])
        self.assertEqual(v["summary"]["announced"], ["0x1161"])
        self.assertTrue(v["timeline"]["logs"][0]["events"])
        self.assertEqual(v["causes"]["en"][0]["r"], "R1")
        # notes update (fast path) with a console time -> alignment
        notes = v["notes"]
        notes["tested_ecus"] = ["ECU_ETH", "ECU_CAN"]
        notes["screenshots"] = {"x.png": {"ecu": "ECU_CAN", "console_times": ["09:00:01"]}}
        code, v2 = self.req(f"/api/notes?sid={sid}", body={"notes": notes})
        self.assertEqual(code, 200)
        self.assertEqual([e["ecu"] for e in v2["ecus"]], ["ECU_ETH", "ECU_CAN"])
        self.assertEqual(v2["timeline"]["console"][0]["log"], "trace.blf")
        # reports / exports, VIN never visible
        for lang in ("en", "cn"):
            code, rep = self.req(f"/api/report?sid={sid}&lang={lang}&token={self.app.token}", token=False)
            self.assertEqual(code, 200)
            self.assertNotIn(FAKE_VIN.decode(), rep.decode())
        code, exp = self.req(f"/api/export?sid={sid}&what=notes")
        self.assertEqual(code, 200)
        out = Path(self.tmp.name) / "saved"
        code, r = self.req(f"/api/save?sid={sid}", body={"dir": str(out)})
        self.assertEqual(code, 200)
        self.assertTrue((out / "report_CN.html").exists())
        self.assertNotIn(FAKE_VIN.decode(), json.dumps(v2))

    def test_security(self):
        _, s = self.req("/api/session", body={})
        sid = s["sid"]
        self.assertEqual(self.req(f"/api/files?sid={sid}", token=False)[0], 403)
        self.assertEqual(self.req("/", token=False, host="evil.example.com")[0], 403)
        code, r = self.req(f"/api/upload?sid={sid}&side=tester&path=../../../evil.txt", raw=b"x")
        self.assertEqual(code, 200)  # stored, but inside the session folder
        self.assertFalse((Path(self.tmp.name) / "evil.txt").exists())
        self.assertTrue((self.app.base / sid / "tester" / "evil.txt").exists())
        self.assertEqual(self.req(f"/api/upload?sid={sid}&side=other&path=a.blf", raw=b"x")[0], 400)
        self.assertEqual(self.req("/api/files?sid=../../x")[0], 400)
        self.assertEqual(self.req(f"/api/image?sid={sid}&name=x")[0], 409)


if __name__ == "__main__":
    unittest.main()
