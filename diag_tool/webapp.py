"""Local web UI (stdlib http.server). Listens on 127.0.0.1 only; every API call needs the per-start token.

Two input areas: reference diagnostic data (CDD/PDX/Excel) and tester data (BLF/PCAP logs, zip, docx, images).
Files can be uploaded from the browser or registered by local path (no copy). The analysis view, the
notes editor (screenshot captions / console times / results) and the HTML reports are served from here.
"""
import json
import mimetypes
import os
import secrets
import shutil
import threading
import traceback
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__, analyze, pipeline, report, report_pcap
from .util import hx, match_ecu

UI_FILE = Path(__file__).with_name("webui.html")
MAX_UPLOAD = 2 * 1024 ** 3


def _jsonable(o):
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    if isinstance(o, datetime):
        return o.isoformat()
    if isinstance(o, (set, tuple)):
        return [_jsonable(x) for x in o]
    if isinstance(o, dict):
        return {str(k): _jsonable(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_jsonable(x) for x in o]
    return o


def default_base() -> Path:
    root = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(root) / "diag-readout-analyzer" / "sessions"


class Session:
    def __init__(self, sid: str, base: Path):
        self.sid = sid
        self.dir = base / sid
        self.paths = {"ref": [], "tester": []}  # registered local paths (not copied)
        self.notes: dict = {}
        self.result: dict | None = None
        self.messages: list[str] = []
        self.lock = threading.Lock()
        for side in ("ref", "tester"):
            (self.dir / side).mkdir(parents=True, exist_ok=True)

    def upload_dir(self, side: str) -> Path:
        return self.dir / side

    def inputs(self, side: str) -> list:
        up = self.upload_dir(side)
        items = [up] if any(up.rglob("*")) else []
        return items + [Path(p) for p in self.paths[side]]

    def files(self) -> dict:
        out = {}
        for side in ("ref", "tester"):
            lst = []
            up = self.upload_dir(side)
            for f in sorted(x for x in up.rglob("*") if x.is_file()):
                lst.append({"name": str(f.relative_to(up)).replace("\\", "/"), "size": f.stat().st_size, "origin": "upload",
                            "kind": pipeline.KINDS.get(f.suffix.lower(), "other")})
            for p in self.paths[side]:
                pp = Path(p)
                if pp.is_dir():
                    kinds = {}
                    for f in pp.rglob("*"):
                        k = pipeline.KINDS.get(f.suffix.lower())
                        if f.is_file() and k:
                            kinds[k] = kinds.get(k, 0) + 1
                    lst.append({"name": str(pp), "size": None, "origin": "path", "kind": "folder", "contents": kinds})
                else:
                    lst.append({"name": str(pp), "size": pp.stat().st_size if pp.exists() else None, "origin": "path",
                                "kind": pipeline.KINDS.get(pp.suffix.lower(), "other")})
            out[side] = lst
        return out


class App:
    def __init__(self, base: Path | None = None):
        self.base = base or default_base()
        self.base.mkdir(parents=True, exist_ok=True)
        self.token = secrets.token_urlsafe(24)
        self.sessions: dict[str, Session] = {}

    def session(self, sid: str) -> Session:
        if sid not in self.sessions:
            if not sid or not sid.isalnum() or len(sid) > 40:
                raise KeyError("invalid session")
            self.sessions[sid] = Session(sid, self.base)
        return self.sessions[sid]

    # ------------------------------------------------------------------ analysis
    def run(self, s: Session, reparse: bool = True) -> dict:
        with s.lock:
            s.messages = []
            if reparse or s.result is None:
                out = s.dir / "out"
                if out.exists():
                    shutil.rmtree(out, ignore_errors=True)
                s.result = pipeline.run(s.inputs("ref"), s.inputs("tester"), out, s.notes, log=s.messages.append)
                if not s.notes:
                    s.notes = self.notes_template(s.result)
            else:
                cat = s.result["catalog"]
                for sh in s.result["screenshots"]:
                    sh["ecu"] = match_ecu(sh["label"], list(cat), s.notes.get("aliases", {})) or sh.get("ecu")
                s.result["analysis"] = analyze.analyze(cat, s.result["logs"], s.notes)
            return self.view(s)

    @staticmethod
    def notes_template(result: dict) -> dict:
        shots, cat = result["screenshots"], result["catalog"]
        tested = list(dict.fromkeys(s["ecu"] for s in shots if s.get("ecu"))) or sorted(cat)
        return {"title_en": "", "title_cn": "", "tested_ecus": tested,
                "aliases": {s["label"]: s["ecu"] for s in shots if s.get("ecu") and s["label"] != s["ecu"]},
                "results": {}, "window_s": 2.0,
                "screenshots": {s["name"]: {"ecu": s.get("ecu") or "", "console_times": [], "caption_en": "", "caption_cn": ""}
                                for s in shots},
                "footnotes": {}, "suggestions_en": [], "suggestions_cn": []}

    def view(self, s: Session) -> dict:
        r = s.result
        res, cat = r["analysis"], r["catalog"]
        ev = report.evidence_ids(res, r["screenshots"])
        ecus = []
        rows = {x["ecu"]: x for x in report.summary_rows(res, s.notes, "en")}
        rows_cn = {x["ecu"]: x for x in report.summary_rows(res, s.notes, "cn")}
        for x in res["results"]:
            e = cat.get(x["ecu"]) or {}
            txs = []
            for kind in ("positive", "negative"):
                for p in x[kind]:
                    tx = p["tx"]
                    txs.append({"log": p["log"], "via": p["via"], "result": tx["result"], "pending": tx["pending"],
                                "t_req": tx["req"]["ts"], "req": tx["req"]["uds"].hex(" "),
                                "req_desc": report.describe(tx["req"]["uds"]),
                                "t_resp": tx["final"]["ts"] if tx.get("final") else None,
                                "resp": tx["final"]["uds"].hex(" ") if tx.get("final") else None,
                                "resp_desc": report.describe(tx["final"]["uds"]) if tx.get("final") else None,
                                "ascii": report.ascii_preview(tx["final"]["uds"][3:]) if tx.get("final") else ""})
            ecus.append({"ecu": x["ecu"], "access": x["access"], "codes": x["codes"],
                         "row_en": rows[x["ecu"]], "row_cn": rows_cn[x["ecu"]],
                         "can": e.get("can"), "doip": e.get("doip"), "cdd": e.get("cdd"), "pdx": e.get("pdx"),
                         "files": e.get("files", []), "conflicts": e.get("conflicts", []), "transactions": txs,
                         "versions": x.get("versions", {}),
                         "alignment": [a for a in res["alignment"] if a["ecu"] == x["ecu"]]})
        logs = [{k: li[k] for k in ("name", "start", "end", "duration_s", "application", "application_variant", "configuration",
                                    "channels", "can_channel_configured", "eth_channel_configured", "bus_counts", "object_counts",
                                    "eth_status", "eth_link_down", "tcp_by_ip", "header_nacks", "announcements", "testers", "tls",
                                    "has_metadata", "doip_message_count", "can_ecus", "unknown_can_tx", "stats")} for li in res["logs"]]
        catalog_view = [{"ecu": n, "access": e["access"], "files": e["files"], "can": e.get("can"), "doip": e.get("doip"),
                         "cdd": {k: v for k, v in (e.get("cdd") or {}).items() if k != "interfaces"} if e.get("cdd") else None,
                         "cdd_interfaces": [{k: i[k] for k in ("name", "label", "kind", "supported", "obd", "params")}
                                            for i in (e.get("cdd") or {}).get("interfaces", []) if i["supported"]],
                         "pdx": e.get("pdx"), "conflicts": e.get("conflicts", [])} for n, e in sorted(cat.items())]
        shots = [{"name": sh["name"], "label": sh["label"], "ecu": sh.get("ecu"),
                  "url": f"/api/image?sid={s.sid}&name={sh['name']}&token={self.token}"} for sh in r["screenshots"]]
        return _jsonable({
            "version": __version__, "sid": s.sid, "messages": s.messages, "inputs": r["inputs"], "files": s.files(),
            "summary": {"tested": len(res["results"]), "ok": sum(1 for x in res["results"] if analyze.OK in x["codes"]),
                        "nok": sum(1 for x in res["results"] if analyze.OK not in x["codes"]),
                        "can_configured": res["can_configured"], "eth_configured": res["eth_configured"],
                        "eth_channel_configured": res.get("eth_channel_configured", False),
                        "any_metadata": res["any_metadata"], "total_can_frames": res["total_can_frames"],
                        "total_eth_frames": res.get("total_eth_frames", 0),
                        "announced": [hx(a, 4) for a in res["announced"]], "logs": len(res["logs"]),
                        "unknown_can_count": len(res.get("unknown_can_targets", [])),
                        "unknown_doip_count": len(res.get("unknown_targets", [])),
                        "evidence": dict(ev)},
            "causes": {"en": report.root_causes(res, "en", ev), "cn": report.root_causes(res, "cn", ev)},
            "ecus": ecus, "logs": logs, "catalog": catalog_view, "comparison": r["comparison"],
            "unknown_targets": res.get("unknown_targets", []), "unknown_can_targets": res.get("unknown_can_targets", []),
            "timeline": pipeline.timeline(r), "screenshots": shots, "notes": s.notes,
            "all_ecus": sorted(cat),
            "pcap": ({"en": report_pcap.rows(res, cat, "en"), "cn": report_pcap.rows(res, cat, "cn"),
                      "unknown": res.get("unknown_targets", [])}
                     if any(l.get("source") == "pcap" for l in r["logs"]) else None),
        })


def make_handler(app: App):
    class H(BaseHTTPRequestHandler):
        server_version = "diag-readout-analyzer"

        def log_message(self, fmt, *args):  # keep the console quiet
            pass

        # ---------------------------------------------------------- helpers
        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _err(self, code, msg):
            self._json({"error": msg}, code)

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")

        def _auth(self, q) -> bool:
            tok = self.headers.get("X-Token") or (q.get("token") or [""])[0]
            return self._host_ok() and secrets.compare_digest(tok, app.token)

        def _body_json(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}") if n else {}

        # ---------------------------------------------------------- GET
        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if not self._host_ok():
                return self._err(403, "forbidden host")
            if u.path in ("/", "/index.html"):
                html = UI_FILE.read_text(encoding="utf-8").replace("__TOKEN__", app.token).replace("__VERSION__", __version__)
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": "default-src 'self' 'unsafe-inline' data: blob:"})
            if not self._auth(q):
                return self._err(403, "invalid token")
            try:
                s = app.session((q.get("sid") or [""])[0])
            except KeyError as e:
                return self._err(400, str(e))
            if u.path == "/api/files":
                return self._json(s.files())
            if s.result is None:
                return self._err(409, "run the analysis first")
            if u.path == "/api/view":
                return self._json(app.view(s))
            if u.path == "/api/image":
                name = (q.get("name") or [""])[0]
                sh = next((x for x in s.result["screenshots"] if x["name"] == name), None)
                if not sh:
                    return self._err(404, "no such image")
                p = Path(sh["file"])
                return self._send(200, p.read_bytes(), mimetypes.guess_type(p.name)[0] or "application/octet-stream")
            if u.path == "/api/report":
                lang = (q.get("lang") or ["en"])[0]
                if lang not in report.T:
                    return self._err(400, "lang")
                if (q.get("kind") or [""])[0] == "pcap":
                    if (q.get("format") or [""])[0] == "doc":
                        return self._send(200, report_pcap.render_word(s.result["analysis"], s.result["catalog"], lang), "application/msword",
                                          {"Content-Disposition": f'attachment; filename="pcap_report_{lang.upper()}.doc"'})
                    html = report_pcap.render(s.result["analysis"], s.result["catalog"], lang)
                    extra = {"Content-Disposition": f'attachment; filename="pcap_report_{lang.upper()}.html"'} if q.get("download") else {}
                    return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", extra)
                if (q.get("format") or [""])[0] == "doc":
                    doc = report.render_word(s.result["analysis"], s.result["catalog"], s.notes, lang, s.result["screenshots"])
                    return self._send(200, doc, "application/msword",
                                      {"Content-Disposition": f'attachment; filename="report_{lang.upper()}.doc"'})
                html = report.render(s.result["analysis"], s.result["catalog"], s.notes, lang, True, s.result["screenshots"])
                extra = {"Content-Disposition": f'attachment; filename="report_{lang.upper()}.html"'} if q.get("download") else {}
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", extra)
            if u.path == "/api/export":
                what = (q.get("what") or ["analysis"])[0]
                if what == "notes":
                    body = json.dumps(s.notes, indent=2, ensure_ascii=False)
                else:
                    body = json.dumps(_jsonable({"version": __version__, "catalog": s.result["catalog"], "analysis": s.result["analysis"],
                                                 "comparison": s.result["comparison"], "inputs": s.result["inputs"]}), indent=1, ensure_ascii=False)
                return self._send(200, body.encode("utf-8"), "application/json; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{what}.json"'})
            return self._err(404, "not found")

        # ---------------------------------------------------------- POST
        def do_POST(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if not self._auth(q):
                return self._err(403, "invalid token")
            try:
                if u.path == "/api/session":
                    sid = secrets.token_hex(8)
                    app.session(sid)
                    return self._json({"sid": sid})
                s = app.session((q.get("sid") or [""])[0])
                if u.path == "/api/upload":
                    side = (q.get("side") or [""])[0]
                    rel = unquote((q.get("path") or [""])[0])
                    if side not in ("ref", "tester"):
                        return self._err(400, "side")
                    parts = [x for x in PurePosixPath(rel.replace("\\", "/")).parts if x not in ("", ".", "..", "/") and ":" not in x]
                    if not parts:
                        return self._err(400, "path")
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > MAX_UPLOAD:
                        return self._err(413, "file too large")
                    dest = s.upload_dir(side).joinpath(*parts)
                    if s.upload_dir(side).resolve() not in dest.resolve().parents:
                        return self._err(400, "path")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with open(dest, "wb") as fh:
                        left = n
                        while left > 0:
                            chunk = self.rfile.read(min(1 << 20, left))
                            if not chunk:
                                break
                            fh.write(chunk)
                            left -= len(chunk)
                    return self._json({"ok": True, "name": "/".join(parts)})
                body = self._body_json()
                if u.path == "/api/addpath":
                    side, p = body.get("side"), (body.get("path") or "").strip().strip('"')
                    if side not in ("ref", "tester") or not p:
                        return self._err(400, "side/path")
                    if not Path(p).exists():
                        return self._err(404, f"path not found: {p}")
                    if p not in s.paths[side]:
                        s.paths[side].append(p)
                    return self._json(s.files())
                if u.path == "/api/remove":
                    side, name, origin = body.get("side"), body.get("name"), body.get("origin")
                    if side not in ("ref", "tester"):
                        return self._err(400, "side")
                    if origin == "path":
                        s.paths[side] = [x for x in s.paths[side] if x != name]
                    else:
                        f = s.upload_dir(side).joinpath(*PurePosixPath(name).parts)
                        if s.upload_dir(side).resolve() in f.resolve().parents and f.is_file():
                            f.unlink()
                    return self._json(s.files())
                if u.path == "/api/analyze":
                    if body.get("notes") is not None:
                        s.notes = body["notes"]
                    return self._json(app.run(s, reparse=True))
                if u.path == "/api/notes":
                    s.notes = body.get("notes") or {}
                    if s.result is None:
                        return self._err(409, "run the analysis first")
                    return self._json(app.run(s, reparse=False))
                if u.path == "/api/save":
                    if s.result is None:
                        return self._err(409, "run the analysis first")
                    target = Path((body.get("dir") or "").strip().strip('"') or (s.dir / "out" / "report"))
                    target.mkdir(parents=True, exist_ok=True)
                    for lg in ("en", "cn"):
                        (target / f"report_{lg.upper()}.html").write_text(
                            report.render(s.result["analysis"], s.result["catalog"], s.notes, lg, True, s.result["screenshots"]), encoding="utf-8")
                        (target / f"report_{lg.upper()}.doc").write_bytes(
                            report.render_word(s.result["analysis"], s.result["catalog"], s.notes, lg, s.result["screenshots"]))
                    if any(l.get("source") == "pcap" for l in s.result["logs"]):
                        for lg in ("en", "cn"):
                            (target / f"pcap_report_{lg.upper()}.html").write_text(report_pcap.render(s.result["analysis"], s.result["catalog"], lg), encoding="utf-8")
                            (target / f"pcap_report_{lg.upper()}.doc").write_bytes(report_pcap.render_word(s.result["analysis"], s.result["catalog"], lg))
                    (target / "notes.json").write_text(json.dumps(s.notes, indent=2, ensure_ascii=False), encoding="utf-8")
                    (target / "analysis.json").write_text(json.dumps(_jsonable({"catalog": s.result["catalog"], "analysis": s.result["analysis"],
                                                                                "comparison": s.result["comparison"]}), indent=1, ensure_ascii=False), encoding="utf-8")
                    return self._json({"ok": True, "dir": str(target.resolve())})
                return self._err(404, "not found")
            except FileNotFoundError as e:
                return self._err(404, f"not found: {e}")
            except Exception as e:  # report to the UI, details only on the local console
                traceback.print_exc()
                return self._err(500, f"{type(e).__name__}: {e}")
    return H


def serve(port: int = 0, open_browser: bool = True, base: Path | None = None):
    app = App(base)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"Diag readout analyzer {__version__} - web UI: {url}")
    print("Only reachable from this computer. Close this window (or Ctrl+C) to stop.")
    print(f"Session data: {app.base}")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return app
