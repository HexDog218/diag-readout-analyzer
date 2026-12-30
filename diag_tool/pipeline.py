"""Shared pipeline for the CLI and the web UI: collect inputs -> catalog -> logs -> analysis -> view data."""
import hashlib
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

from . import analyze, blf, catalog, docx, pcap, uds, xlsx
from .util import ascii_preview, hexbytes, hx, match_ecu, norm_name

KINDS = {".cdd": "cdd", ".pdx": "pdx", ".blf": "blf", ".docx": "docx", ".zip": "zip", ".mf4": "mf4",
         ".png": "image", ".jpg": "image", ".jpeg": "image", ".bmp": "image",
         ".pcap": "pcap", ".pcapng": "pcap", ".cap": "pcap", ".xlsx": "xlsx", ".xlsm": "xlsx"}


def extract_zip(z: Path, dest: Path) -> Path:
    target = dest / z.stem
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(z) as zf:
        for info in zf.infolist():
            name = info.filename
            if not info.flag_bits & 0x800:
                try:
                    name = name.encode("cp437").decode("gbk")
                except (UnicodeEncodeError, UnicodeDecodeError):
                    pass
            if name.endswith("/"):
                continue
            out = (target / name).resolve()
            if target.resolve() not in out.parents:
                continue  # zip slip protection
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(zf.read(info))
    return target


def collect(paths, work: Path, seen: set | None = None) -> dict:
    """Find input files (recursively, zips extracted). Identical files (same content) are used once."""
    found = {k: [] for k in set(KINDS.values())}
    queue = [Path(p) for p in paths]
    seen = seen if seen is not None else set()
    work_r = work.resolve()
    while queue:
        p = queue.pop(0)
        if not p.exists():
            raise FileNotFoundError(str(p))
        items = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        inside_work = p.resolve() == work_r or work_r in p.resolve().parents
        for f in items:
            k = KINDS.get(f.suffix.lower())
            if not k or f.name.startswith("~$"):
                continue
            if p.is_dir() and not inside_work and work_r in f.resolve().parents:
                continue  # do not re-read our own output folder
            digest = (f.suffix.lower(), f.stat().st_size, hashlib.sha1(f.read_bytes()).hexdigest())
            if digest in seen:
                continue
            seen.add(digest)
            if k == "zip":
                queue.append(extract_zip(f, work / "_extracted"))
            found[k].append(f)
    return found


def screenshots(found: dict, out: Path, catalog_names, notes: dict) -> list:
    shots, hashes = [], set()
    for d in found["docx"]:
        for it in docx.extract_images(d, out / "screenshots" / d.stem):
            it["ecu"] = match_ecu(it["label"], catalog_names, notes.get("aliases", {}))
            hashes.add(hashlib.sha1(Path(it["file"]).read_bytes()).hexdigest())
            shots.append(it)
    for f in found.get("image", []):
        h = hashlib.sha1(f.read_bytes()).hexdigest()
        if h in hashes:
            continue  # same picture already taken from a docx
        hashes.add(h)
        name = f.name if not any(s["name"] == f.name for s in shots) else f"{f.parent.name}_{f.name}"
        shots.append({"index": len(shots) + 1, "file": str(f), "name": name, "label": f.stem,
                      "ecu": match_ecu(f.stem, catalog_names, notes.get("aliases", {})), "source": f.name})
    return shots


def compare_catalogs(ref: dict, other: dict) -> list:
    """Differences between the reference catalog and a second catalog (e.g. files found on the tester side)."""
    rows = []
    for name in sorted(set(ref) | set(other)):
        a, b = ref.get(name), other.get(name)
        if not a or not b:
            rows.append({"ecu": name, "param": "presence", "ref": bool(a), "other": bool(b), "equal": False})
            continue
        for part in ("can", "doip"):
            for k in catalog.COMPARE_KEYS:
                va, vb = (a.get(part) or {}).get(k), (b.get(part) or {}).get(k)
                if va is None and vb is None:
                    continue
                rows.append({"ecu": name, "param": f"{part}.{k}", "ref": va, "other": vb, "equal": va == vb})
        ra = (a.get("cdd") or {}).get("dtdvers"), sorted(a["files"])
        rb = (b.get("cdd") or {}).get("dtdvers"), sorted(b["files"])
        rows.append({"ecu": name, "param": "files", "ref": ", ".join(ra[1]), "other": ", ".join(rb[1]), "equal": ra[1] == rb[1]})
    return rows


def merge_excel(cat: dict, xcat: dict) -> dict:
    """Excel ECU list first (in Excel order); an Excel row is matched to a CDD/PDX ECU by name or hardware model.

    Matched: the CDD/PDX entry is kept (with the Excel info attached, address differences listed as conflicts).
    Not matched: the Excel entry is used as it is.
    """
    by_norm = {norm_name(n): n for n in cat}
    out, used = {}, set()
    for xid, x in xcat.items():
        hit = next((by_norm[norm_name(a)] for a in x["aliases"] if norm_name(a) in by_norm), None)
        if hit and hit not in used:
            e = dict(cat[hit])
            used.add(hit)
            ex = x["excel"]
            e["excel"] = ex
            e["files"] = e["files"] + x["files"]
            e["conflicts"] = list(e.get("conflicts", []))
            if ex["kind"] == "DoIP" and (e.get("doip") or {}).get("doip_ecu") != ex["address"]:
                e["conflicts"].append({"param": "doip_ecu", "interface": "excel", "cdd": (e.get("doip") or {}).get("doip_ecu"), "pdx": ex["address"]})
            if ex["kind"] == "CAN" and (e.get("can") or {}).get("req_id") != ex["address"]:
                e["conflicts"].append({"param": "req_id", "interface": "excel", "cdd": (e.get("can") or {}).get("req_id"), "pdx": ex["address"]})
            out[hit] = e
        else:
            out[xid] = x
    for n, e in cat.items():
        if n not in used:
            out[n] = e
    return out


def run(ref_inputs: list, tester_inputs: list, out: Path, notes: dict | None = None, log=print) -> dict:
    """Run the complete analysis using reference inputs for the ECU interfaces."""
    notes = notes or {}
    out.mkdir(parents=True, exist_ok=True)
    seen: set = set()
    ref = collect(ref_inputs, out / "_ref", seen) if ref_inputs else {k: [] for k in set(KINDS.values())}
    te = collect(tester_inputs, out / "_tester", seen) if tester_inputs else {k: [] for k in set(KINDS.values())}
    log(f"Reference side: {len(ref['cdd'])} CDD, {len(ref['pdx'])} PDX, {len(ref['xlsx'])} Excel")
    log(f"Tester side:    {len(te['blf'])} BLF, {len(te['pcap'])} PCAP, {len(te['docx'])} DOCX, {len(te['image'])} images, "
        f"{len(te['cdd'])} CDD, {len(te['pdx'])} PDX" + (f", {len(te['mf4'])} MF4 (not decoded)" if te["mf4"] else ""))
    ref_files = ref["cdd"] + ref["pdx"]
    te_files = te["cdd"] + te["pdx"]
    cat = catalog.build(ref_files or te_files, log=lambda m: log(m))
    excel = ref["xlsx"] or te["xlsx"]
    for f in excel:
        log(f"  XLSX {f.name}")
        cat = merge_excel(cat, xlsx.to_catalog(f))
    comparison = compare_catalogs(cat, catalog.build(te_files, log=lambda *_: None)) if ref_files and te_files else []
    logs = []
    for f in ref["blf"] + te["blf"]:
        log(f"  BLF  {f.name}")
        logs.append(blf.load(f))
    for f in ref["pcap"] + te["pcap"]:
        log(f"  PCAP {f.name}")
        logs.append(pcap.load(f))
    # Disambiguate logs that share the same file name (e.g. trace.blf vs CANFD/trace.blf)
    name_counts = {}
    for lg in logs:
        name_counts[lg["name"]] = name_counts.get(lg["name"], 0) + 1
    if any(v > 1 for v in name_counts.values()):
        used_names = set()
        for lg in logs:
            if name_counts[lg["name"]] > 1:
                p = Path(lg["file"])
                cand = f"{p.parent.name}/{p.name}"
                if cand in used_names:
                    cand = f"{p.parent.parent.name}/{p.parent.name}/{p.name}"
                lg["name"] = cand
            used_names.add(lg["name"])
    found_all = {k: ref[k] + te[k] for k in ref}
    shots = screenshots(found_all, out, list(cat), notes)
    res = analyze.analyze(cat, logs, notes)
    return {"catalog": cat, "logs": logs, "analysis": res, "screenshots": shots, "comparison": comparison,
            "inputs": {"reference": [str(x) for x in ref_files + excel],
                       "tester": [str(x) for x in te["blf"] + te["pcap"] + te["docx"] + te["image"] + te_files],
                       "mf4": [str(x) for x in found_all["mf4"]]}}


def timeline(result: dict, max_can_points: int = 3000) -> list:
    """Per log: time window and events (absolute times) for the visual timeline."""
    out = []
    res = result["analysis"]
    la_name = {e["doip"]["doip_ecu"]: n for n, e in result["catalog"].items() if e.get("doip") and e["doip"].get("doip_ecu")}
    can_name = {}
    for n, e in result["catalog"].items():
        c = e.get("can") or {}
        if c.get("req_id"):
            can_name[c["req_id"]] = f"{n} req"
        if c.get("resp_id"):
            can_name[c["resp_id"]] = f"{n} resp"

    def iso(log, ts):
        return (log["start"] + timedelta(seconds=ts)).isoformat() if log.get("start") else None

    for log, li in zip(result["logs"], res["logs"]):
        ev = []
        for v in li["vir"]:
            ev.append({"t": iso(log, v["ts"]), "rel": v["ts"], "lane": "DoIP discovery", "kind": "vir",
                       "label": "Vehicle Identification Request", "detail": v["raw"]})
        for a in li["announcements"]:
            ev.append({"t": iso(log, a["first_ts"]), "rel": a["first_ts"], "lane": "DoIP discovery", "kind": "ann",
                       "label": f"Announcement LA {hx(a['la'], 4)} ({la_name.get(a['la'], '?')}) x{a['count']}", "detail": a["ip"]})
        for r in li["routing"]:
            ev.append({"t": iso(log, r["ts"]), "rel": r["ts"], "lane": "Routing activation", "kind": "ok" if r["code"] == 0x10 else "bad",
                       "label": f"Routing activation -> {r['entity_ip']}: {r['code_text']}", "detail": r["raw_req"]})
        for ta, t in li["targets"].items():
            lane = f"DoIP {hx(ta, 4)} {la_name.get(ta, '')}".strip()
            for rq in t["requests"]:
                tp = uds.is_tester_present(rq["uds"])
                ev.append({"t": iso(log, rq["ts"]), "rel": rq["ts"], "lane": lane, "kind": "tp" if tp else "req",
                           "label": ("TesterPresent" if tp else f"Request {hexbytes(rq['uds'], 8)} ({uds.describe(rq['uds'])})"),
                           "detail": hexbytes(rq["raw"], 40)})
            for rs in t["responses"]:
                if uds.is_tester_present(rs["uds"]):
                    continue
                pos = rs["uds"][:1] != b"\x7f"
                asc = ascii_preview(rs["uds"][3:])
                ev.append({"t": iso(log, rs["ts"]), "rel": rs["ts"], "lane": lane, "kind": "pos" if pos else "neg",
                           "label": f"Response {hexbytes(rs['uds'], 8)} ({uds.describe(rs['uds'])})" + (f' "{asc[:30]}"' if asc else ""),
                           "detail": hexbytes(rs["raw"], 60)})
            for n_ in t["nacks"]:
                ev.append({"t": iso(log, n_["ts"]), "rel": n_["ts"], "lane": lane, "kind": "bad", "label": f"NACK {n_['code_text']}", "detail": n_["raw"]})
        for hn in li.get("header_nacks", []):
            ev.append({"t": iso(log, hn["ts"]), "rel": hn["ts"], "lane": "DoIP discovery", "kind": "bad",
                       "label": f"Header NACK {hn['code_text']}", "detail": hn["raw"]})
        # Decoded CAN diagnostic transactions (never thinned out by background CAN traffic)
        diag_can_ids = set()
        for ecu, ce in li["can_ecus"].items():
            diag_can_ids.add(ce["req_id"])
            if ce.get("resp_id"):
                diag_can_ids.add(ce["resp_id"])
            lane = f"CAN {hx(ce['req_id'])} {ecu}"
            for tx in ce["transactions"]:
                rq = tx["req"]
                ev.append({"t": iso(log, rq["ts"]), "rel": rq["ts"], "lane": lane, "kind": "req",
                           "label": f"CAN Request {hexbytes(rq['uds'], 8)} ({uds.describe(rq['uds'])})",
                           "detail": f"ID {hx(ce['req_id'])}" + (f" ext={hx(ce['ext_addr'], 2)}" if ce.get("ext_addr") is not None else "")})
                if tx.get("final"):
                    fn = tx["final"]
                    pos = fn["uds"][:1] != b"\x7f"
                    asc = ascii_preview(fn["uds"][3:])
                    ev.append({"t": iso(log, fn["ts"]), "rel": fn["ts"], "lane": lane, "kind": "pos" if pos else "neg",
                               "label": f"CAN Response {hexbytes(fn['uds'], 8)} ({uds.describe(fn['uds'])})" + (f' "{asc[:30]}"' if asc else ""),
                               "detail": f"ID {hx(ce.get('resp_id'))} {hexbytes(fn['uds'], 40)}"})
        for cid, u in li.get("unknown_can_tx", {}).items():
            diag_can_ids.add(cid)
            lane = f"CAN {hx(cid)} (Tx)"
            for rq in u["requests"]:
                ev.append({"t": iso(log, rq["ts"]), "rel": rq["ts"], "lane": lane, "kind": "req",
                           "label": f"CAN Tx {hexbytes(rq['uds'], 8)} ({uds.describe(rq['uds'])})",
                           "detail": f"ID {hx(cid)}" + (f" ext={hx(u['ext_addr'], 2)}" if u.get("ext_addr") is not None else "")})
        # Background CAN frames, thinned per ID if very many
        by_id = {}
        for f in log["can"]:
            if f["id"] not in diag_can_ids:
                by_id.setdefault(f["id"], []).append(f)
        budget = max(50, max_can_points // max(1, len(by_id)))
        for cid, frames in sorted(by_id.items()):
            step = max(1, len(frames) // budget)
            for f in frames[::step]:
                ev.append({"t": iso(log, f["ts"]), "rel": f["ts"], "lane": f"CAN {hx(cid)} {can_name.get(cid, '')}".strip(),
                           "kind": "can", "label": f"CAN {hx(cid)} {f['dir']} {hexbytes(f['data'])}", "detail": f"channel {f['channel']}"})
        out.append({"log": li["name"], "start": log["start"].isoformat() if log.get("start") else None,
                    "end": log["end"].isoformat() if log.get("end") else None, "duration": log["duration_s"],
                    "events": sorted(ev, key=lambda e: e["rel"])})
    # console times (screenshots) as their own track, with absolute times
    day = next((l["start"] for l in result["logs"] if l.get("start")), None)
    console = []
    for a in res["alignment"]:
        t = analyze._parse_time(a["console_time"], day) if day else None
        console.append({"t": t.isoformat() if t else None, "ecu": a["ecu"], "image": a["image"], "console_time": a["console_time"],
                        "log": a["log"], "rel": a["rel_ts"], "near": a["near"]})
    return {"logs": out, "console": console}
