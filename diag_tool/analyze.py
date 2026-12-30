"""Correlate the ECU catalog (CDD/PDX) with trace logs (BLF) and derive evidence-based verdicts per ECU.

Every verdict is derived only from facts found in the inputs:
  - measurement setup recorded in the log (channels),
  - frames / DoIP messages present or absent in the log,
  - diagnostic interfaces defined in the delivered CDD/PDX files,
  - (optional) console timestamps of the tester screenshots, aligned with the log time base.
"""
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from . import blf as blfmod
from . import net, uds, versions
from .util import ascii_preview, hexbytes, hx, match_ecu

# verdict codes (also used as i18n keys in report.py)
OK = "OK"
NO_CAN_CHANNEL = "NO_CAN_CHANNEL"
NO_CAN_TRAFFIC = "NO_CAN_TRAFFIC"
CAN_NOT_SENT = "CAN_NOT_SENT"
CAN_NO_RESPONSE = "CAN_NO_RESPONSE"
NEGATIVE = "NEGATIVE"
DOIP_ENTITY_MISSING = "DOIP_ENTITY_MISSING"
DOIP_ROUTING_DENIED = "DOIP_ROUTING_DENIED"
DOIP_NACK = "DOIP_NACK"
DOIP_NO_RESPONSE = "DOIP_NO_RESPONSE"
DOIP_NOT_SENT = "DOIP_NOT_SENT"
DOIP_TCP_FAILED = "DOIP_TCP_FAILED"
DOIP_TLS_ENCRYPTED = "DOIP_TLS_ENCRYPTED"
ETH_LINK_DOWN = "ETH_LINK_DOWN"
NO_ETH_CHANNEL = "NO_ETH_CHANNEL"
NO_DIAG_DATA = "NO_DIAG_DATA"
NO_OBD_INTERFACE = "NO_OBD_INTERFACE"
NOT_CAPTURABLE = "NOT_CAPTURABLE"  # CAN-only ECU, input is an Ethernet capture (pcap): cannot appear by design


def _infer_doip_testers(diag: list[dict], testers: set[int]) -> set[int]:
    """Infer DoIP tester logical addresses when no routing activation / CDD tester address is present."""
    out = set(testers)
    for m in diag:
        sa, ta = m.get("sa"), m.get("ta")
        if sa is None or ta is None:
            continue
        if sa in out or ta in out:
            continue
        if m.get("dport") == net.DOIP_PORT and m.get("sport") != net.DOIP_PORT:
            out.add(sa)
        elif m.get("sport") == net.DOIP_PORT and m.get("dport") != net.DOIP_PORT:
            out.add(ta)
        elif 0x0E00 <= sa <= 0x0FFF and not (0x0E00 <= ta <= 0x0FFF):
            out.add(sa)
        elif 0x0E00 <= ta <= 0x0FFF and not (0x0E00 <= sa <= 0x0FFF):
            out.add(ta)
    return out


def _reassemble_can_by_channel(frames: list[dict], ext_addr: int | None = None) -> tuple[list[dict], int | None]:
    """Reassemble ISO-TP per CAN channel so frames from different channels with the same ID never mix."""
    by_ch = defaultdict(list)
    for f in frames:
        by_ch[f.get("channel", 0)].append(f)
    msgs, detected_ext = [], ext_addr
    for _ch, ch_frames in sorted(by_ch.items()):
        if ext_addr is not None:
            part = uds.isotp_reassemble(ch_frames, ext_addr=ext_addr)
        else:
            part, auto_ext = uds.isotp_auto(ch_frames)
            if auto_ext is not None and detected_ext is None:
                detected_ext = auto_ext
        msgs.extend(part)
    msgs.sort(key=lambda m: m["ts"])
    return msgs, detected_ext


def _analyze_log(log: dict, catalog: dict, testers: set) -> dict:
    ext = net.extract(log["eth"])
    msgs = ext["messages"]
    ann = {}
    for m in msgs:
        if m["ptype"] == 0x0004 and "la" in m:
            k = (m["la"], m["src"])
            a = ann.setdefault(k, {"la": m["la"], "ip": m["src"], "eid": m["eid"].hex(), "gid": m["gid"].hex(),
                                   "count": 0, "first_ts": m["ts"], "raw_masked": hexbytes(net.mask_vin(m["raw"], m)),
                                   "vin_present": any(m["vin"])})
            a["count"] += 1
    vir = [{"ts": m["ts"], "src": m["src"], "dst": m["dst"], "raw": hexbytes(m["raw"])} for m in msgs if m["ptype"] in (1, 2, 3)]
    hdr_nacks = [{"ts": m["ts"], "src": m["src"], "dst": m["dst"], "code": m.get("code"),
                  "code_text": m.get("code_text"), "raw": hexbytes(m["raw"])} for m in msgs if m["ptype"] == 0x0000]
    ra_req = [m for m in msgs if m["ptype"] == 0x0005]
    ra_resp = [m for m in msgs if m["ptype"] == 0x0006]
    testers = set(testers) | {m["sa"] for m in ra_req if "sa" in m} | {m["tester"] for m in ra_resp if "tester" in m}
    ra = []
    for rq in ra_req:
        rs = next((r for r in ra_resp if r["ts"] >= rq["ts"] and r["src"] == rq["dst"] and r.get("tester") == rq.get("sa")), None)
        ra.append({"ts": rq["ts"], "tester": rq.get("sa"), "entity_ip": rq["dst"], "entity": rs.get("entity") if rs else None,
                   "code": rs.get("code") if rs else None, "code_text": rs.get("code_text") if rs else "no response",
                   "raw_req": hexbytes(rq["raw"]), "raw_resp": hexbytes(rs["raw"]) if rs else None,
                   "resp_ts": rs["ts"] if rs else None})
    diag = [m for m in msgs if m["ptype"] == 0x8001]
    testers = _infer_doip_testers(diag, testers)
    acks = [m for m in msgs if m["ptype"] in (0x8002, 0x8003)]
    targets: dict[int, dict] = {}
    for m in diag:
        if m["sa"] in testers:
            t = targets.setdefault(m["ta"], {"requests": [], "responses": [], "acks": [], "nacks": [], "ip": m["dst"]})
            t["requests"].append({"ts": m["ts"], "uds": m["uds"], "raw": m["raw"], "sa": m["sa"]})
        elif m["ta"] in testers:
            t = targets.setdefault(m["sa"], {"requests": [], "responses": [], "acks": [], "nacks": [], "ip": m["src"]})
            t["responses"].append({"ts": m["ts"], "uds": m["uds"], "raw": m["raw"]})
    for m in acks:
        if m["ta"] in testers and m["sa"] in targets:
            targets[m["sa"]]["acks" if m["ptype"] == 0x8002 else "nacks"].append(
                {"ts": m["ts"], "code": m.get("code"), "code_text": m.get("code_text"), "raw": hexbytes(m["raw"])})
    for ta, t in targets.items():
        reqs = [r for r in t["requests"] if not uds.is_tester_present(r["uds"])]
        resps = [r for r in t["responses"] if not uds.is_tester_present(r["uds"])]
        t["transactions"] = uds.pair(reqs, resps)
        t["tester_present"] = len(t["requests"]) - len(reqs)

    # TCP handshake summary per target IP (DoIP port 13400)
    tcp_by_ip: dict[str, dict] = {}
    for c in ext["connections"]:
        if c["event"] == "SYN" and c["dport"] == net.DOIP_PORT:
            s = tcp_by_ip.setdefault(c["dst"], {"ip": c["dst"], "syn": 0, "syn_ack": 0, "rst": 0, "fin": 0})
            s["syn"] += 1
        elif c["event"] == "SYN-ACK" and c["sport"] == net.DOIP_PORT:
            s = tcp_by_ip.setdefault(c["src"], {"ip": c["src"], "syn": 0, "syn_ack": 0, "rst": 0, "fin": 0})
            s["syn_ack"] += 1
        elif c["event"] in ("RST", "FIN"):
            ip = c["src"] if c["sport"] == net.DOIP_PORT else c["dst"]
            s = tcp_by_ip.setdefault(ip, {"ip": ip, "syn": 0, "syn_ack": 0, "rst": 0, "fin": 0})
            s[c["event"].lower()] += 1
    eth_link_up = any(s.get("link") == "link up" for s in log["eth_status"])
    eth_link_down = bool(log["eth_status"]) and not eth_link_up

    # CAN (per-channel ISO-TP reassembly + extended addressing support)
    by_id = defaultdict(list)
    tx_by_id = defaultdict(list)
    for f in log["can"]:
        by_id[f["id"]].append(f)
        if f.get("dir") == "Tx":
            tx_by_id[f["id"]].append(f)
    can_ecus = {}
    known_can_req_ids = set()
    for name, e in catalog.items():
        c = e.get("can")
        if not c or not c.get("req_id"):
            continue
        known_can_req_ids.add(c["req_id"])
        rq_frames, rs_frames = by_id.get(c["req_id"], []), by_id.get(c.get("resp_id"), [])
        if not rq_frames and not rs_frames:
            continue
        req_ext = c.get("ext_addr")
        resp_ext = c.get("resp_ext_addr", req_ext)
        rq_all, det_req_ext = _reassemble_can_by_channel(rq_frames, ext_addr=req_ext)
        rs_all, det_resp_ext = _reassemble_can_by_channel(rs_frames, ext_addr=resp_ext)
        rq = [m for m in rq_all if not m.get("fc")]
        rs = [m for m in rs_all if not m.get("fc")]
        rqu = [{"ts": m["ts"], "uds": m["data"]} for m in rq if not uds.is_tester_present(m["data"])]
        rsu = [{"ts": m["ts"], "uds": m["data"]} for m in rs if not uds.is_tester_present(m["data"])]
        can_ecus[name] = {
            "req_id": c["req_id"], "resp_id": c.get("resp_id"),
            "req_frames": len(rq_frames), "resp_frames": len(rs_frames),
            "tx_frames": sum(1 for f in rq_frames if f.get("dir") == "Tx"),
            "fd_frames": sum(1 for f in rq_frames + rs_frames if f.get("fd")),
            "ext_addr": det_req_ext if det_req_ext is not None else det_resp_ext,
            "tester_present": len(rq) - len(rqu),
            "transactions": uds.pair(rqu, rsu),
            "channels": sorted({f["channel"] for f in rq_frames + rs_frames}),
        }

    # Unknown CAN Tx diagnostic requests (any Tx CAN ID not matched to catalog req_id that decodes as ISO-TP UDS)
    unknown_can_tx: dict[int, dict] = {}
    for cid, frames in sorted(tx_by_id.items()):
        if cid in known_can_req_ids:
            continue
        msgs_u, det_ext = _reassemble_can_by_channel(frames, ext_addr=None)
        u_reqs = [{"ts": m["ts"], "uds": m["data"]} for m in msgs_u if not m.get("fc") and not uds.is_tester_present(m["data"])]
        if u_reqs or any(not m.get("fc") for m in msgs_u):
            unknown_can_tx[cid] = {
                "req_id": cid, "frames": len(frames), "fd_frames": sum(1 for f in frames if f.get("fd")),
                "ext_addr": det_ext, "channels": sorted({f["channel"] for f in frames}),
                "requests": u_reqs, "tester_present": sum(1 for m in msgs_u if not m.get("fc") and uds.is_tester_present(m["data"])),
            }

    meta = log["metadata"]
    return {
        "name": log["name"], "start": log["start"], "end": log["end"], "duration_s": log["duration_s"],
        "source": log.get("source", "blf"), "format": (log.get("header") or {}).get("format", "blf"),
        "application": meta["application"], "application_variant": meta["application_variant"],
        "configuration": meta["configuration"], "channels": meta["channels"],
        "metadata_xml": [blfmod.redact_metadata(x) for x in meta["raw"]],
        "has_metadata": bool(meta["channels"]),
        "can_channel_configured": any("CAN" in (c["type"] or "").upper() for c in meta["channels"]),
        "eth_channel_configured": any("ETH" in (c["type"] or "").upper() for c in meta["channels"]),
        "bus_counts": log["bus_counts"], "object_counts": log["counts"], "eth_status": log["eth_status"],
        "eth_link_down": eth_link_down, "tcp_by_ip": tcp_by_ip, "header_nacks": hdr_nacks,
        "announcements": sorted(ann.values(), key=lambda a: a["first_ts"]), "vir": vir, "routing": ra,
        "targets": targets, "testers": sorted(testers), "connections": ext["connections"], "tls": ext["tls"],
        "can_ids": dict(Counter(f["id"] for f in log["can"])), "can_ecus": can_ecus,
        "can_tx_ids": {cid: len(fs) for cid, fs in tx_by_id.items()}, "unknown_can_tx": unknown_can_tx,
        "doip_message_count": len(msgs), "stats": log["stats"],
    }


def _parse_time(s: str, day: datetime):
    for fmt in ("%H:%M:%S.%f", "%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            t = datetime.strptime(s, fmt)
            return t if fmt.startswith("%Y") else day.replace(hour=t.hour, minute=t.minute, second=t.second, microsecond=t.microsecond)
        except ValueError:
            continue
    return None


def _events_near(log: dict, li: dict, ts: float, window: float) -> dict:
    """Everything the log recorded within +/- window seconds around ts (both Ethernet/DoIP and CAN)."""
    can = sum(1 for f in log["can"] if abs(f["ts"] - ts) <= window)
    eth = sum(1 for f in log["eth"] if abs(f["ts"] - ts) <= window)
    items = []
    for a in li["vir"]:
        if abs(a["ts"] - ts) <= window:
            items.append(("VIR", a["ts"], "Vehicle Identification Request"))
    for r in li["routing"]:
        if abs(r["ts"] - ts) <= window:
            items.append(("RA", r["ts"], f"Routing Activation -> {r['entity_ip']} ({r['code_text']})"))
    for ta, t in li["targets"].items():
        for rq in t["requests"]:
            if abs(rq["ts"] - ts) <= window and not uds.is_tester_present(rq["uds"]):
                items.append(("DIAG", rq["ts"], f"DoIP diag request to {hx(ta, 4)}: {hexbytes(rq['uds'], 8)}"))
    can_diag = []
    for ecu, ce in li["can_ecus"].items():
        for tx in ce["transactions"]:
            if abs(tx["req"]["ts"] - ts) <= window:
                can_diag.append(("CAN_REQ", tx["req"]["ts"],
                                 f"CAN {hx(ce['req_id'])} ({ecu}): {hexbytes(tx['req']['uds'], 8)} -> {tx['result']}"))
    for cid, u in li["unknown_can_tx"].items():
        for rq in u["requests"]:
            if abs(rq["ts"] - ts) <= window:
                can_diag.append(("CAN_REQ", rq["ts"], f"CAN {hx(cid)}: {hexbytes(rq['uds'], 8)}"))
    return {"can_frames": can, "eth_frames": eth, "doip": sorted(items, key=lambda x: x[1]),
            "can_diag": sorted(can_diag, key=lambda x: x[1])}


def analyze(catalog: dict, logs: list[dict], notes: dict | None = None) -> dict:
    notes = notes or {}
    aliases = notes.get("aliases", {})
    testers = {e["doip"]["doip_tester"] for e in catalog.values() if e.get("doip") and e["doip"].get("doip_tester")}
    infos = [_analyze_log(l, catalog, testers) for l in logs]

    # tested ECU list
    tested = []
    for n in notes.get("tested_ecus", []):
        m = match_ecu(n, list(catalog), aliases) or n
        if m not in tested:
            tested.append(m)
    if not tested:
        for s in notes.get("screenshots", {}).values():
            m = s.get("ecu") and (match_ecu(s["ecu"], list(catalog), aliases) or s["ecu"])
            if m and m not in tested:
                tested.append(m)
    if not tested:
        tested = list(catalog) if any(e.get("excel") for e in catalog.values()) else sorted(catalog)

    capture_only = bool(logs) and all(l.get("source") == "pcap" for l in logs)  # Wireshark etc.: Ethernet only
    ip_entity = {}
    entity_ip = {}
    for li in infos:
        for a in li["announcements"]:
            ip_entity[a["ip"]] = a["la"]
            entity_ip[a["la"]] = a["ip"]
        for ra in li["routing"]:
            if ra.get("entity") is not None:
                ip_entity.setdefault(ra["entity_ip"], ra["entity"])
                entity_ip.setdefault(ra["entity"], ra["entity_ip"])

    any_meta = any(i["has_metadata"] for i in infos)
    can_configured = any(i["can_channel_configured"] for i in infos)
    eth_channel_configured = any(i["eth_channel_configured"] for i in infos)
    total_can = sum(i["bus_counts"]["CAN"] for i in infos)
    total_eth = sum(i["bus_counts"]["Ethernet"] for i in infos)
    eth_configured = eth_channel_configured or total_eth > 0
    any_tls = any(i["tls"] for i in infos)
    all_eth_link_down = bool(infos) and any(i["eth_status"] for i in infos) and all(i["eth_link_down"] or not i["eth_status"] for i in infos) and total_eth == 0
    announced = {a["la"] for i in infos for a in i["announcements"]}

    results = []
    for name in tested:
        e = catalog.get(name)
        r = {"ecu": name, "access": e["access"] if e else "unknown", "can": e.get("can") if e else None,
             "doip": e.get("doip") if e else None, "evidence": [], "codes": [], "positive": [], "negative": []}
        if not e:
            r["codes"] = [NO_DIAG_DATA]
            results.append(r)
            continue
        # positive / negative evidence over all logs
        for li in infos:
            if e.get("doip") and e["doip"].get("doip_ecu") in li["targets"]:
                t = li["targets"][e["doip"]["doip_ecu"]]
                for tx in t["transactions"]:
                    item = {"log": li["name"], "via": "DoIP", "ta": e["doip"]["doip_ecu"], "tx": tx, "ip": t["ip"]}
                    (r["positive"] if tx["result"] == "positive" else r["negative"]).append(item)
            if name in li["can_ecus"]:
                for tx in li["can_ecus"][name]["transactions"]:
                    item = {"log": li["name"], "via": "CAN", "tx": tx}
                    (r["positive"] if tx["result"] == "positive" else r["negative"]).append(item)
        doip_items = [x for x in r["positive"] + r["negative"] if x["via"] == "DoIP"]
        if doip_items:
            ent = ip_entity.get(doip_items[0]["ip"])
            r["route"] = {"ip": doip_items[0]["ip"], "entity": ent, "routed": ent is not None and ent != doip_items[0]["ta"]}
        r["versions"] = versions.from_transactions(r["positive"])
        if r["positive"]:
            # If only session control (0x10) succeeded while data-read (0x22) returned NRC, flag NEGATIVE as well
            pos_sids = {x["tx"]["req"]["uds"][0] for x in r["positive"] if x["tx"]["req"]["uds"]}
            neg_reads = [x for x in r["negative"] if x["tx"]["result"] == "negative" and x["tx"]["req"]["uds"][:1] == b"\x22"]
            if pos_sids <= {0x10} and neg_reads:
                r["codes"] = [NEGATIVE]
                r["partial_ok"] = True
            else:
                r["codes"] = [OK]
            results.append(r)
            continue
        codes = []
        if not e.get("can") and not e.get("doip"):
            codes.append(NO_OBD_INTERFACE)
        if e.get("can") and not e.get("doip") and capture_only and total_can == 0:
            codes.append(NOT_CAPTURABLE)  # CAN-only ECU: cannot appear in an Ethernet capture
        elif e.get("can"):
            sent = sum(li["can_ecus"].get(name, {}).get("req_frames", 0) for li in infos)
            answered = sum(li["can_ecus"].get(name, {}).get("resp_frames", 0) for li in infos)
            if capture_only and total_can == 0:
                pass  # ECU also has DoIP; its CAN path is not visible in an Ethernet capture
            elif total_can == 0 and any_meta and not can_configured:
                codes.append(NO_CAN_CHANNEL)
            elif total_can == 0:
                codes.append(NO_CAN_TRAFFIC)
            elif sent == 0:
                codes.append(CAN_NOT_SENT)
            elif answered == 0:
                codes.append(CAN_NO_RESPONSE)
            elif any(x["via"] == "CAN" and x["tx"]["result"] == "negative" for x in r["negative"]):
                codes.append(NEGATIVE)
            else:
                codes.append(CAN_NO_RESPONSE)
        if e.get("doip"):
            d = e["doip"]
            ecu_la, gw = d.get("doip_ecu"), d.get("doip_gw") or d.get("doip_ecu")
            sent = [li["targets"][ecu_la] for li in infos if ecu_la in li["targets"]]
            gw_ip = entity_ip.get(gw)
            gw_ras = [ra for li in infos for ra in li["routing"] if ra["entity"] == gw or (gw_ip and ra["entity_ip"] == gw_ip)]
            gw_ra_ok = any(ra["code"] in (0x10, 0x11) for ra in gw_ras)
            gw_ra_fail = bool(gw_ras) and not gw_ra_ok
            gw_tcp = [li["tcp_by_ip"][gw_ip] for li in infos if gw_ip and gw_ip in li["tcp_by_ip"]]
            gw_tcp_failed = bool(gw_tcp) and all(t["syn"] > 0 and (t["syn_ack"] == 0 or t["rst"] > 0) for t in gw_tcp) and not gw_ras
            if not eth_configured:
                codes.append(NO_ETH_CHANNEL)
            elif all_eth_link_down:
                codes.append(ETH_LINK_DOWN)
            elif sent:
                if any(t["nacks"] for t in sent):
                    codes.append(DOIP_NACK)
                elif any(x["via"] == "DoIP" and x["tx"]["result"] == "negative" for x in r["negative"]):
                    codes.append(NEGATIVE)
                else:
                    codes.append(DOIP_NO_RESPONSE)
            elif any_tls and not announced:
                codes.append(DOIP_TLS_ENCRYPTED)
            elif d.get("gw_known", True) and gw not in announced:
                codes.append(DOIP_ENTITY_MISSING)
            elif gw_tcp_failed:
                codes.append(DOIP_TCP_FAILED)
            elif gw_ra_fail:
                codes.append(DOIP_ROUTING_DENIED)
            else:
                codes.append(DOIP_NOT_SENT)
        r["codes"] = codes
        results.append(r)

    # console time alignment (screenshots)
    alignment = []
    for img, s in notes.get("screenshots", {}).items():
        ecu = s.get("ecu") and (match_ecu(s["ecu"], list(catalog), aliases) or s["ecu"])
        for ct in s.get("console_times", []):
            row = {"image": img, "ecu": ecu, "console_time": ct, "log": None, "rel_ts": None, "near": None}
            for log, li in zip(logs, infos):
                if not log.get("start"):
                    continue
                t = _parse_time(ct, log["start"])
                if t is None:
                    continue
                rel = (t - log["start"]).total_seconds()
                if -1.0 <= rel <= log["duration_s"] + 1.0:
                    row.update(log=li["name"], rel_ts=rel, near=_events_near(log, li, rel, notes.get("window_s", 2.0)))
                    break
            alignment.append(row)

    # DoIP target addresses seen in the logs that are not in the ECU list
    known = {e["doip"]["doip_ecu"] for e in catalog.values() if e.get("doip") and e["doip"].get("doip_ecu") is not None}
    known |= {a for a in testers}
    unknown = {}
    for li in infos:
        for ta, t in li["targets"].items():
            if ta in known or ta in li["testers"]:
                continue
            u = unknown.setdefault(ta, {"address": ta, "logs": [], "positive": [], "negative": [], "requests": 0, "ip": t["ip"]})
            u["logs"].append(li["name"])
            u["requests"] += len([x for x in t["requests"] if not uds.is_tester_present(x["uds"])])
            for tx in t["transactions"]:
                (u["positive"] if tx["result"] == "positive" else u["negative"]).append({"log": li["name"], "via": "DoIP", "ta": ta, "tx": tx, "ip": t["ip"]})
    for u in unknown.values():
        u["versions"] = versions.from_transactions(u["positive"])
        ent = ip_entity.get(u["ip"])
        u["route"] = {"ip": u["ip"], "entity": ent, "routed": ent is not None and ent != u["address"]}

    # Unknown CAN Tx diagnostic IDs seen across logs (not matched to any catalog ECU's req_id)
    unknown_can = {}
    for li in infos:
        for cid, u in li["unknown_can_tx"].items():
            uc = unknown_can.setdefault(cid, {"req_id": cid, "logs": [], "frames": 0, "requests": [], "ext_addr": u["ext_addr"]})
            uc["logs"].append(li["name"])
            uc["frames"] += u["frames"]
            if uc["ext_addr"] is None and u["ext_addr"] is not None:
                uc["ext_addr"] = u["ext_addr"]
            for rq in u["requests"]:
                uc["requests"].append({"log": li["name"], "ts": rq["ts"], "uds": rq["uds"], "desc": uds.describe(rq["uds"])})

    return {"logs": infos, "results": results, "alignment": alignment, "announced": sorted(announced),
            "can_configured": can_configured, "eth_channel_configured": eth_channel_configured,
            "any_metadata": any_meta, "total_can_frames": total_can, "total_eth_frames": total_eth,
            "eth_configured": eth_configured, "tested": tested, "capture_only": capture_only,
            "unknown_targets": sorted(unknown.values(), key=lambda u: u["address"]),
            "unknown_can_targets": sorted(unknown_can.values(), key=lambda u: u["req_id"])}
