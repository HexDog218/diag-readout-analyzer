"""Offline diagnostic readout evidence analyzer.

Reads CDD / PDX (what the ECUs support), BLF trace logs (what the tester actually did on the bus) and
optionally a .docx with tester screenshots, and writes an evidence report (HTML, EN + CN) plus analysis.json.

Usage:
  python diag_analyzer.py analyze <files or folders ...> [--out DIR] [--notes notes.json] [--lang en,cn] [--no-embed]
  python diag_analyzer.py analyze --reference <CDD/PDX ...> --tester <tester logs/zip/docx ...> [...]
  python diag_gui.py                                   (visual web UI in the browser)
  python diag_analyzer.py init-notes <files or folders ...> [--out notes.json]
  python diag_analyzer.py cdd  <file.cdd ...>
  python diag_analyzer.py pdx  <file.pdx ...>
  python diag_analyzer.py blf  <file.blf ...> [--dump]
  python diag_analyzer.py docx <file.docx> [--out DIR]
  python diag_analyzer.py pcap <capture.pcapng ...> --reference <CDD/PDX/Excel ...> [--out DIR]   (Wireshark readout report)
  python diag_analyzer.py blf2pcap <file.blf ...> [--out DIR]                                     (BLF Ethernet -> pcapng)
Inputs may be folders and .zip files (searched recursively). Everything runs offline; nothing is sent anywhere.
"""
import argparse
import json
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

from diag_tool import __version__, blf, catalog, cdd, docx, net, pcap, pdx, pipeline, report, report_pcap, uds
from diag_tool.util import ascii_preview, hexbytes, hx


def jsonable(o):
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    if isinstance(o, datetime):
        return o.isoformat()
    if isinstance(o, (set, tuple)):
        return [jsonable(x) for x in o]
    if isinstance(o, dict):
        return {str(k): jsonable(v) for k, v in o.items()}
    if isinstance(o, list):
        return [jsonable(x) for x in o]
    return o


def write_outputs(result: dict, notes: dict, out: Path, langs: list, embed: bool = True) -> list:
    written = []
    for lg in langs:
        html = report.render(result["analysis"], result["catalog"], notes, lg, embed_images=embed, screenshots=result["screenshots"])
        p = out / f"report_{lg.upper()}.html"
        p.write_text(html, encoding="utf-8")
        written.append(p)
        w = out / f"report_{lg.upper()}.doc"
        w.write_bytes(report.render_word(result["analysis"], result["catalog"], notes, lg, result["screenshots"]))
        written.append(w)
        if any(l.get("source") == "pcap" for l in result["logs"]):
            p = out / f"pcap_report_{lg.upper()}.html"
            p.write_text(report_pcap.render(result["analysis"], result["catalog"], lg), encoding="utf-8")
            (out / f"pcap_report_{lg.upper()}.doc").write_bytes(report_pcap.render_word(result["analysis"], result["catalog"], lg))
            written += [p, out / f"pcap_report_{lg.upper()}.doc"]
    data = {"version": __version__, "catalog": result["catalog"], "analysis": result["analysis"],
            "screenshots": result["screenshots"], "comparison": result["comparison"], "inputs": result["inputs"]}
    (out / "analysis.json").write_text(json.dumps(jsonable(data), indent=1, ensure_ascii=False), encoding="utf-8")
    return written


def cmd_analyze(a):
    out = Path(a.out or f"diag_report_{datetime.now():%Y%m%d_%H%M%S}")
    notes = json.loads(Path(a.notes).read_text(encoding="utf-8")) if a.notes else {}
    ref = list(a.inputs) + list(a.reference or [])
    try:
        result = pipeline.run(ref, list(a.tester or []), out, notes)
    except FileNotFoundError as e:
        raise SystemExit(f"not found: {e}")
    if not result["logs"]:
        print("WARNING: no BLF / PCAP log found - the report will only contain the CDD/PDX interface evidence.")
    written = write_outputs(result, notes, out, [x.strip() for x in a.lang.split(",") if x.strip()], not a.no_embed)
    print_summary(result["analysis"])
    for p in written:
        print(f"Report: {p.resolve()}")
    print(f"Data:   {(out / 'analysis.json').resolve()}")
    if not a.no_open and written:
        webbrowser.open(written[0].resolve().as_uri())


def print_summary(res):
    print("\nResult per ECU:")
    for r in res["results"]:
        ver = []
        for did, info in sorted((r.get("versions") or {}).items()):
            vals = info.get("values")
            if vals:
                ver.append(f"{did}={','.join(vals)}")
        extra = f"  [{'; '.join(ver)}]" if ver else ""
        print(f"  {r['ecu']:<12} {r['access']:<10} {', '.join(r['codes'])}{extra}")
    print(f"DoIP entities announced: {', '.join(hx(x, 4) for x in res['announced']) or 'none'}")
    print(f"CAN channel in setup: {res['can_configured']} | CAN frames: {res['total_can_frames']} | "
          f"Ethernet channel in setup: {res.get('eth_channel_configured')} | Ethernet frames: {res.get('total_eth_frames', 0)}")
    for u in res.get("unknown_targets", []):
        print(f"  unknown DoIP target {hx(u['address'], 4)}: {u['requests']} request(s)")
    for u in res.get("unknown_can_targets", []):
        ext_s = f" ext={hx(u['ext_addr'], 2)}" if u.get("ext_addr") is not None else ""
        rqs = ", ".join(dict.fromkeys(x["desc"] for x in u["requests"][:4])) or "-"
        print(f"  unknown CAN Tx {hx(u['req_id'])}{ext_s}: {u['frames']} frame(s) ({rqs})")
    for a in res["alignment"]:
        where = f"{a['log']} t={a['rel_ts']:.1f}s" if a["log"] else "NOT covered by any log"
        print(f"  console {a['console_time']} ({a['ecu']}): {where}")


def notes_template(result: dict) -> dict:
    shots, cat = result["screenshots"], result["catalog"]
    return {
        "title": "", "tested_ecus": list(dict.fromkeys(s["ecu"] or s["label"] for s in shots)) or sorted(cat),
        "aliases": {s["label"]: s["ecu"] for s in shots if s["ecu"] and s["label"] != s["ecu"]},
        "results": {(s["ecu"] or s["label"]): "OK/NOK" for s in shots},
        "window_s": 2.0,
        "screenshots": {s["name"]: {"ecu": s["ecu"] or s["label"], "label_in_docx": s["label"], "console_times": [],
                                    "caption_en": "", "caption_cn": ""} for s in shots},
        "footnotes": {}, "suggestions_en": [], "suggestions_cn": [],
    }


def cmd_init_notes(a):
    out = Path(a.out or "notes.json")
    work = out.parent / "_notes_work"
    result = pipeline.run(list(a.inputs), [], work, {}, log=lambda *_: None)
    out.write_text(json.dumps(notes_template(result), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Notes template written: {out.resolve()}  (screenshots extracted to {work.resolve()})")
    print("Fill in: results (tester result per ECU), console_times (HH:MM:SS from each screenshot), captions.")


def cmd_cdd(a):
    for f in a.files:
        c = cdd.parse_cdd(f)
        print(f"\n== {Path(f).name}  ECU={c['ecu']}  CANdela dtdvers={c['dtdvers']}")
        for i in c["interfaces"]:
            if not i["supported"]:
                continue
            p = i["params"]
            det = ", ".join(f"{k}={hx(v) if isinstance(v, int) and k not in ('baud', 'fd_baud') else v}" for k, v in p.items())
            print(f"  [{i['kind']:<7}] {i['name']:<20} {'OBD' if i['obd'] else '   '}  {det}")
        if c["hw_flags"]:
            print(f"  hardware flags: {c['hw_flags']}")
        if c["variant_overrides"]:
            print(f"  variant overrides: {c['variant_overrides']}")


def cmd_pdx(a):
    for f in a.files:
        p = pdx.parse_pdx(f)
        print(f"\n== {Path(f).name}  ECU={p['ecu']}  ODX {p['odx_version']}  variants={len(p['ecu_variants'])}  vehicle-info={p['has_vehicle_info']}")
        for pr in p["protocols"]:
            det = ", ".join(f"{k}={hx(v) if isinstance(v, int) and k != 'baud' else v}" for k, v in pr["params"].items())
            print(f"  [{pr['kind']:<4}] {pr['name']:<26} {det}")


def cmd_blf(a):
    for f in a.files:
        log = blf.load(f)
        m = log["metadata"]
        print(f"\n== {log['name']}  start={log['start']}  end={log['end']}  objects={sum(log['counts'].values())}")
        print(f"  application: {m['application']} {m['application_variant'] or ''}  configuration: {m['configuration']}")
        for ch in m["channels"]:
            print(f"  channel {ch['number']}: {ch['type']} network={ch['network']} ports={ch['ports']}")
        print(f"  bus counts: {log['bus_counts']} (CAN classic={log['stats'].get('can_classic_frames', 0)}, CAN FD={log['stats'].get('can_fd_frames', 0)})")
        print(f"  object types: {log['counts']}")
        for s in log["eth_status"]:
            print(f"  eth status t={s['ts']:.3f} hw={s['hw_channel']} {s['link']} {s['bitrate_kbit'] or ''} kbit/s")
        ext = net.extract(log["eth"])
        if ext["tls"]:
            print(f"  WARNING: {len(ext['tls'])} TLS DoIP packet(s) on port 3496 (encrypted)")
        for msg in ext["messages"]:
            if msg["ptype"] == 0x8001 and uds.is_tester_present(msg.get("uds", b"")) and not a.dump:
                continue
            if msg["ptype"] == 0x8002 and not a.dump:
                continue
            raw = net.mask_vin(msg["raw"], msg)
            extra = ""
            if msg["ptype"] == 0x0004:
                extra = f" LA={hx(msg['la'], 4)}"
            elif msg["ptype"] == 0x0006:
                extra = f" entity={hx(msg['entity'], 4)} {msg['code_text']}"
            elif msg["ptype"] in (0x8001, 0x8003):
                extra = f" {hx(msg['sa'], 4)}->{hx(msg['ta'], 4)} " + (uds.describe(msg["uds"]) if "uds" in msg else msg.get("code_text", ""))
                asc = ascii_preview(msg.get("uds", b"")[3:])
                extra += f' "{asc[:30]}"' if asc else ""
            elif msg["ptype"] == 0x0000:
                extra = f" {msg.get('code_text', '')}"
            print(f"  {msg['ts']:9.3f} {msg['transport']} {msg['src']}->{msg['dst']} {msg['ptype_name']}{extra}\n            {hexbytes(raw, 40)}")
        # CAN Tx diagnostic frames & decoded UDS requests
        tx_by_id = {}
        for c in log["can"]:
            if c.get("dir") == "Tx":
                tx_by_id.setdefault(c["id"], []).append(c)
        if tx_by_id:
            print("  CAN Tx diagnostic frames:")
            for cid, frames in sorted(tx_by_id.items()):
                msgs_u, det_ext = uds.isotp_auto(frames)
                ext_s = f" ext={hx(det_ext, 2)}" if det_ext is not None else ""
                fd_n = sum(1 for x in frames if x.get("fd"))
                print(f"    ID {hx(cid)}{ext_s}  frames={len(frames)} (FD={fd_n})")
                for m_ in msgs_u:
                    if m_.get("fc") or (uds.is_tester_present(m_["data"]) and not a.dump):
                        continue
                    print(f"      {m_['ts']:9.3f} Tx {hexbytes(m_['data'], 24)}  ({uds.describe(m_['data'])})")
        ids = {}
        for c in log["can"]:
            ids[c["id"]] = ids.get(c["id"], 0) + 1
        if ids:
            print(f"  CAN IDs ({len(ids)} unique): " + ", ".join(f"{hx(k)}x{v}" for k, v in sorted(ids.items())[:30])
                  + (f" ... (+{len(ids) - 30})" if len(ids) > 30 else ""))


def cmd_pcap(a):
    """Shortcut: ECU list (CDD/PDX/Excel) + Wireshark capture(s) -> PCAP readout report."""
    out = Path(a.out or f"pcap_report_{datetime.now():%Y%m%d_%H%M%S}")
    try:
        result = pipeline.run(list(a.reference), list(a.captures), out, {})
    except FileNotFoundError as e:
        raise SystemExit(f"not found: {e}")
    if not any(l.get("source") == "pcap" for l in result["logs"]):
        raise SystemExit("no .pcap / .pcapng file found in the capture inputs")
    res, cat = result["analysis"], result["catalog"]
    written = []
    for lg in [x.strip() for x in a.lang.split(",") if x.strip()]:
        p = out / f"pcap_report_{lg.upper()}.html"
        p.write_text(report_pcap.render(res, cat, lg), encoding="utf-8")
        w = out / f"pcap_report_{lg.upper()}.doc"
        w.write_bytes(report_pcap.render_word(res, cat, lg))
        written += [p, w]
    (out / "analysis.json").write_text(json.dumps(jsonable({"version": __version__, "catalog": cat, "analysis": res}), indent=1,
                                                  ensure_ascii=False), encoding="utf-8")
    print("\nECU                 address    in capture       Read DIDs (0x22)")
    for x in report_pcap.rows(res, cat, "en"):
        dids_txt = "; ".join(f"{d['did']}={','.join(d['values'])}" for d in x["dids"] if d["values"]) or "-"
        print(f"  {x['ecu']:<18} {x['addr']:<10} {x['in']:<16} {dids_txt}")
    for u in res["unknown_targets"]:
        print(f"  unknown address {hx(u['address'], 4)}: {u['requests']} request(s)")
    for p in written:
        print(f"Report: {p.resolve()}")
    if not a.no_open:
        webbrowser.open(written[0].resolve().as_uri())


def cmd_blf2pcap(a):
    """Export the Ethernet frames of BLF logs as pcapng (open in Wireshark)."""
    for f in a.files:
        log = blf.load(f)
        target = Path(a.out) / (Path(f).stem + ".pcapng") if a.out else Path(f).with_suffix(".pcapng")
        target.parent.mkdir(parents=True, exist_ok=True)
        n = pcap.write_pcapng(target, log["eth"], log["start"])
        print(f"{Path(f).name}: {n} Ethernet frames -> {target}" + (f"  ({len(log['can'])} CAN frames not exported)" if log["can"] else ""))


def cmd_docx(a):
    items = docx.extract_images(a.file, a.out or "docx_images")
    for it in items:
        print(f"  {it['name']}  label='{it['label']}'  -> {it['file']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=f"Offline diagnostic readout evidence analyzer {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("analyze", help="full analysis + HTML reports")
    p.add_argument("inputs", nargs="*", help="files/folders (mixed)")
    p.add_argument("--reference", "--ref", dest="reference", nargs="+", help="reference diagnostic data (CDD/PDX/Excel) for the ECU interfaces")
    p.add_argument("--tester", nargs="+", help="tester data (BLF, PCAP, zip, docx, images; CDD/PDX found here are compared with the reference)")
    p.add_argument("--out")
    p.add_argument("--notes")
    p.add_argument("--lang", default="en,cn")
    p.add_argument("--no-embed", action="store_true", help="link screenshots instead of embedding them")
    p.add_argument("--no-open", action="store_true", help="do not open the report in the browser")
    p.set_defaults(fn=cmd_analyze)
    p = sub.add_parser("init-notes", help="create a notes.json template from the inputs")
    p.add_argument("inputs", nargs="+")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_init_notes)
    for name, fn in (("cdd", cmd_cdd), ("pdx", cmd_pdx), ("blf", cmd_blf)):
        p = sub.add_parser(name)
        p.add_argument("files", nargs="+")
        if name == "blf":
            p.add_argument("--dump", action="store_true", help="also show tester present and ACK messages")
        p.set_defaults(fn=fn)
    p = sub.add_parser("pcap", help="ECU list (CDD/PDX/Excel) + Wireshark capture -> addresses and read DIDs (0x22) per ECU")
    p.add_argument("captures", nargs="+", help=".pcap / .pcapng files or folders")
    p.add_argument("--reference", "--ref", dest="reference", nargs="+", required=True, help="ECU list: CDD / PDX files, folders or the Excel address list")
    p.add_argument("--out")
    p.add_argument("--lang", default="en,cn")
    p.add_argument("--no-open", action="store_true")
    p.set_defaults(fn=cmd_pcap)
    p = sub.add_parser("blf2pcap", help="export the Ethernet frames of BLF logs as pcapng")
    p.add_argument("files", nargs="+")
    p.add_argument("--out", help="output folder (default: next to the BLF)")
    p.set_defaults(fn=cmd_blf2pcap)
    p = sub.add_parser("docx")
    p.add_argument("file")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_docx)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
