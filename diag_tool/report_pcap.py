"""PCAP readout report: which DoIP ECUs (direct or routed) appear in the capture, their address and F121 / F151.

Structure: summary -> ECU table -> ECUs not in the capture -> unknown addresses -> evidence (capture, DoIP
entities, response payloads, address sources). EN / CN, HTML (editable) and Word.
"""
from . import analyze as A
from .report import CSS, EDIT_BAR, T as RT, mhtml
from .util import esc, hexbytes, hx

T = {
    "en": {
        "lang": "en", "title": "Diagnostic Readout from Ethernet Capture – ECU Addresses and Versions",
        "sources": "Sources: capture file(s) {caps}; ECU list {files}. VINs in DoIP vehicle announcements are masked; review all other data before sharing. F121/F151 decoding assumes a particular format and must be checked against the applicable diagnostic specification.",
        "k_list": "ECUs in the list", "k_doip": "DoIP ECUs (direct or routed)", "k_seen": "seen with positive response",
        "k_warn": "seen, no positive response", "k_miss": "DoIP ECUs not in the capture", "k_can": "CAN only (not capturable)",
        "k_unk": "unknown addresses", "summary": "Summary", "table": "ECUs, addresses and versions",
        "h_ecu": "ECU", "h_addr": "Diagnostic address", "h_path": "Path", "h_in": "In capture", "h_f121": "F121 SW part number",
        "h_f151": "F151 SW version (YY/WW/PP)", "h_rem": "Remark",
        "p_direct": "DoIP direct", "p_via": "DoIP via {gw}", "p_doip": "DoIP", "p_can": "CAN only",
        "in_yes": "yes", "in_warn": "yes – no positive response", "in_no": "no", "in_na": "–",
        "rem_not_sent": "no diagnostic message to {la} in the capture",
        "rem_can": "CAN only: cannot appear in an Ethernet capture", "rem_seen_no_did": "F121 / F151 not requested in the capture",
        "missing": "ECUs that do not appear in the capture", "miss_doip": "DoIP ECUs (expected in an Ethernet capture)",
        "miss_can": "CAN-only ECUs (cannot appear in an Ethernet capture)", "none": "none",
        "unknown": "DoIP addresses in the capture that are not in the ECU list", "h_reqs": "Requests",
        "evidence": "Evidence", "e_cap": "Capture files", "h_file": "File", "h_fmt": "Format / tool", "h_ifs": "Interfaces",
        "h_time": "Time range", "h_pk": "Packets (Ethernet / CAN)", "h_trunc": "Truncated packets",
        "e_ent": "DoIP entities that answer the vehicle identification (VIN masked)", "e_ent_none": "No DoIP vehicle announcement in the capture.",
        "e_pay": "Response payloads F121 / F151", "e_src": "Source of the diagnostic addresses",
        "tls": "TLS-encrypted DoIP traffic (port 3496) found in {f}: {n} packets – content not readable.",
        "trunc": "Some packets are truncated (capture snaplen) – long responses may be incomplete.",
        "conflict": "Excel / CDD-PDX mismatch",
    },
    "cn": {
        "lang": "zh-CN", "title": "以太网抓包诊断读取结果 – ECU 地址与版本",
        "sources": "数据来源：抓包文件 {caps}；ECU 清单 {files}。DoIP 车辆声明中的 VIN 已遮盖；分享前请审查其他数据。F121/F151 按特定格式解码，请与适用的诊断规范核对。",
        "k_list": "清单中的 ECU", "k_doip": "DoIP ECU（直连或经网关）", "k_seen": "已出现且有正响应",
        "k_warn": "已出现但无正响应", "k_miss": "未出现的 DoIP ECU", "k_can": "仅 CAN（抓包中不可能出现）",
        "k_unk": "未知地址", "summary": "总览", "table": "ECU、地址与版本",
        "h_ecu": "ECU", "h_addr": "诊断地址", "h_path": "路径", "h_in": "抓包中出现", "h_f121": "F121 软件零件号",
        "h_f151": "F151 软件版本（年/周/补丁）", "h_rem": "备注",
        "p_direct": "DoIP 直连", "p_via": "DoIP 经 {gw} 转发", "p_doip": "DoIP", "p_can": "仅 CAN",
        "in_yes": "是", "in_warn": "是 – 无正响应", "in_no": "否", "in_na": "–",
        "rem_not_sent": "抓包中没有发往 {la} 的诊断报文",
        "rem_can": "仅 CAN：以太网抓包中不可能出现", "rem_seen_no_did": "抓包中没有读取 F121 / F151",
        "missing": "抓包中没有出现的 ECU", "miss_doip": "DoIP ECU（应能在以太网抓包中出现）",
        "miss_can": "仅 CAN 的 ECU（以太网抓包中不可能出现）", "none": "无",
        "unknown": "抓包中出现、但不在 ECU 清单中的 DoIP 地址", "h_reqs": "请求数",
        "evidence": "证据", "e_cap": "抓包文件", "h_file": "文件", "h_fmt": "格式 / 工具", "h_ifs": "网卡接口",
        "h_time": "时间范围", "h_pk": "报文数（以太网 / CAN）", "h_trunc": "被截断的报文",
        "e_ent": "回应车辆识别的 DoIP 设备（VIN 已遮盖）", "e_ent_none": "抓包中没有 DoIP 车辆声明。",
        "e_pay": "F121 / F151 响应报文", "e_src": "诊断地址的来源",
        "tls": "{f} 中有 TLS 加密的 DoIP 报文（3496 端口）：{n} 个，内容无法读取。",
        "trunc": "部分报文被截断（抓包长度限制），长响应可能不完整。",
        "conflict": "Excel 与 CDD/PDX 不一致",
    },
}


def _addr(e: dict) -> tuple[str, str]:
    """(address text, source text) of a catalog entry."""
    d, c = e.get("doip") or {}, e.get("can") or {}
    if d.get("doip_ecu") is not None:
        return hx(d["doip_ecu"], 4), ", ".join(sorted(set(d.get("sources", {}).get("doip_ecu", "").split(" | ")))) or "–"
    if c.get("req_id") is not None:
        return f"CAN {hx(c['req_id'])}" + (f" / {hx(c['resp_id'])}" if c.get("resp_id") else ""), c.get("sources", {}).get("req_id", "–")
    return "–", "–"


def rows(analysis: dict, catalog: dict, lang: str) -> list[dict]:
    L = T[lang]
    out = []
    for r in analysis["results"]:
        e = catalog.get(r["ecu"]) or {}
        d = e.get("doip") or {}
        addr, src = _addr(e)
        route = r.get("route") or {}
        if d:
            if route.get("routed"):
                path = L["p_via"].format(gw=hx(route["entity"], 4))
            elif route:
                path = L["p_direct"]
            elif d.get("doip_gw") and d.get("doip_gw") != d.get("doip_ecu"):
                path = L["p_via"].format(gw=hx(d["doip_gw"], 4))
            elif d.get("gw_known", True) and d.get("doip_gw"):
                path = L["p_direct"]
            else:
                path = L["p_doip"]
        else:
            path = L["p_can"]
        v = r.get("versions") or {}
        if A.OK in r["codes"]:
            state, cls = "yes", "ok"
        elif route:
            state, cls = "warn", "warn"
        elif d:
            state, cls = "no", "nok"
        else:
            state, cls = "na", ""
        rem = ""
        if state == "na":
            rem = L["rem_can"]
        elif state == "yes" and not v:
            rem = L["rem_seen_no_did"]
        elif state == "no" and A.DOIP_NOT_SENT in r["codes"]:
            rem = L["rem_not_sent"].format(la=hx(d.get("doip_ecu"), 4))
        elif state in ("no", "warn"):
            rem = "; ".join(RT[lang]["ev_" + c].format(req="–", resp="–", nrc=_nrc(r), gw=hx(d.get("doip_gw") or d.get("doip_ecu"), 4),
                                                       la=hx(d.get("doip_ecu"), 4), nack="–") for c in r["codes"] if c != A.OK)
        out.append({"ecu": r["ecu"], "model": (e.get("excel") or {}).get("model", ""), "addr": addr, "src": src, "path": path,
                    "state": state, "cls": cls, "in": L["in_" + state], "f121": (v.get("F121") or {}).get("values", []),
                    "f151": (v.get("F151") or {}).get("values", []), "remark": rem, "doip": bool(d), "versions": v,
                    "conflicts": e.get("conflicts", [])})
    return out


def _nrc(r):
    return ", ".join(sorted({f"0x{x['tx']['final']['uds'][2]:02X}" for x in r["negative"] if x["tx"].get("final")})) or "–"


def render(analysis: dict, catalog: dict, lang: str, editable: bool = True) -> str:
    L = T[lang]
    caps = [i["name"] for i in analysis["logs"]]
    files = sorted({f for e in catalog.values() for f in e.get("files", [])})
    rs = rows(analysis, catalog, lang)
    o = [f"<!DOCTYPE html>\n<html lang=\"{L['lang']}\"><head><meta charset=\"utf-8\"><title>{esc(L['title'])}</title>{CSS}"
         "<style>.warn{color:#b7791f;font-weight:bold}.kp{display:inline-block;border:1px solid #ccd;border-radius:6px;padding:4px 10px;margin:2px}"
         " td ul{margin:0;padding-left:16px}</style></head><body>", f"<h1>{esc(L['title'])}</h1>",
         "<p class='src'>" + L["sources"].format(caps=", ".join(f"<code>{esc(c)}</code>" for c in caps) or "–",
                                                 files=", ".join(f"<code>{esc(f)}</code>" for f in files) or "–") + "</p>"]
    n_doip = sum(1 for x in rs if x["doip"])
    k = [(L["k_list"], len(rs), ""), (L["k_doip"], n_doip, ""), (L["k_seen"], sum(x["state"] == "yes" for x in rs), "ok"),
         (L["k_warn"], sum(x["state"] == "warn" for x in rs), "warn"), (L["k_miss"], sum(x["state"] == "no" for x in rs), "nok"),
         (L["k_can"], sum(x["state"] == "na" for x in rs), ""), (L["k_unk"], len(analysis.get("unknown_targets", [])), "")]
    o.append(f"<h2>{L['summary']}</h2><p>" + "".join(f"<span class='kp'>{esc(a)}: <b class='{c}'>{b}</b></span>" for a, b, c in k) + "</p>")
    for i in analysis["logs"]:
        if i["tls"]:
            o.append(f"<p class='nok'>{esc(L['tls'].format(f=i['name'], n=len(i['tls'])))}</p>")
    if any((i.get("stats") or {}).get("truncated") for i in analysis["logs"]):
        o.append(f"<p class='nok'>{L['trunc']}</p>")

    def lst(vals):
        return "<ul>" + "".join(f"<li><code>{esc(v)}</code></li>" for v in vals) + "</ul>" if vals else "–"

    o.append(f"<h2>{L['table']}</h2><table><tr><th>{L['h_ecu']}</th><th>{L['h_addr']}</th><th>{L['h_path']}</th><th>{L['h_in']}</th>"
             f"<th>{L['h_f121']}</th><th>{L['h_f151']}</th><th>{L['h_rem']}</th></tr>")
    for x in rs:
        name = esc(x["ecu"]) + (f"<br><span class='src'>{esc(x['model'])}</span>" if x["model"] and x["model"] != x["ecu"] else "")
        rem = esc(x["remark"]) + ("<br><span class='nok'>" + esc(L["conflict"]) + ": " + esc("; ".join(
            f"{c['param']} {c['cdd'] if not isinstance(c['cdd'], int) else hx(c['cdd'], 3)} / {hx(c['pdx'], 3) if isinstance(c['pdx'], int) else c['pdx']}"
            for c in x["conflicts"])) + "</span>" if x["conflicts"] else "")
        o.append(f"<tr><td>{name}</td><td>{esc(x['addr'])}</td><td>{esc(x['path'])}</td><td class='{x['cls']}'>{esc(x['in'])}</td>"
                 f"<td>{lst(x['f121'])}</td><td>{lst(x['f151'])}</td><td>{rem}</td></tr>")
    o.append("</table>")

    o.append(f"<h2>{L['missing']}</h2>")
    miss = [x for x in rs if x["state"] == "no"]
    o.append(f"<h3>{L['miss_doip']} ({len(miss)})</h3>" + ("<ul>" + "".join(
        f"<li>{esc(x['ecu'])} {esc(x['addr'])} – {esc(x['remark'])}</li>" for x in miss) + "</ul>" if miss else f"<p>{L['none']}</p>"))
    cano = [x for x in rs if x["state"] == "na"]
    o.append(f"<h3>{L['miss_can']} ({len(cano)})</h3><p>" + (", ".join(f"{esc(x['ecu'])} ({esc(x['addr'])})" for x in cano) or L["none"]) + "</p>")

    unk = analysis.get("unknown_targets", [])
    o.append(f"<h2>{L['unknown']} ({len(unk)})</h2>")
    if unk:
        o.append(f"<table><tr><th>{L['h_addr']}</th><th>{L['h_path']}</th><th>{L['h_reqs']}</th><th>{L['h_f121']}</th><th>{L['h_f151']}</th></tr>")
        for u in unk:
            rt = u["route"]
            path = L["p_via"].format(gw=hx(rt["entity"], 4)) if rt.get("routed") else L["p_direct"] if rt.get("entity") is not None else L["p_doip"]
            v = u["versions"]
            o.append(f"<tr><td>{hx(u['address'], 4)}</td><td>{esc(path)}</td><td>{u['requests']}</td>"
                     f"<td>{lst((v.get('F121') or {}).get('values', []))}</td><td>{lst((v.get('F151') or {}).get('values', []))}</td></tr>")
        o.append("</table>")
    else:
        o.append(f"<p>{L['none']}</p>")

    # ---------------- evidence
    o.append(f"<h2>{L['evidence']}</h2><h3>E1 – {L['e_cap']}</h3><table><tr><th>{L['h_file']}</th><th>{L['h_fmt']}</th><th>{L['h_ifs']}</th>"
             f"<th>{L['h_time']}</th><th>{L['h_pk']}</th><th>{L['h_trunc']}</th></tr>")
    for i in analysis["logs"]:
        ifs = ", ".join(f"{c['type']} ({c['network']})" for c in i["channels"]) or "–"
        tr = f"{i['start']:%Y-%m-%d %H:%M:%S} – {i['end']:%H:%M:%S}" if i["start"] and i["end"] else "–"
        fmt = " / ".join(x for x in [i.get("format"), i["application"]] if x) or "–"
        o.append(f"<tr><td>{esc(i['name'])}</td><td>{esc(fmt)}</td><td>{esc(ifs)}</td><td>{tr}</td>"
                 f"<td>{i['bus_counts']['Ethernet']} / {i['bus_counts']['CAN']}</td><td>{(i.get('stats') or {}).get('truncated', 0)}</td></tr>")
    o.append("</table>")
    o.append(f"<h3>E2 – {L['e_ent']}</h3>")
    anns = [(i["name"], a) for i in analysis["logs"] for a in i["announcements"]]
    if anns:
        o.append("<pre>" + "\n".join(f"{esc(n)}  {a['first_ts']:9.3f}  {esc(a['ip']):>15}  LA {hx(a['la'], 4)}  x{a['count']}\n"
                                     f"   {esc(a['raw_masked']).replace('23 ' * 17, '&lt;VIN masked&gt; ')}" for n, a in anns) + "</pre>")
    else:
        o.append(f"<p>{L['e_ent_none']}</p>")
    o.append(f"<h3>E3 – {L['e_pay']}</h3><pre>")
    items = [(x["ecu"], x["versions"]) for x in rs if x["versions"]] + [(hx(u["address"], 4), u["versions"]) for u in unk if u["versions"]]
    for name, v in items:
        for did, d in v.items():
            o.append(f"{esc(name):<14} {did}  {esc(d['log'])} t={d['ts']:.3f}\n   {esc(d['raw'])}\n   = {esc(', '.join(d['values']))}")
    if not items:
        o.append("–")
    o.append("</pre>")
    o.append(f"<h3>E4 – {L['e_src']}</h3><p class='src'>" + "<br>".join(f"{esc(x['ecu'])} {esc(x['addr'])}: {esc(x['src'])}" for x in rs) + "</p>")
    if editable:
        R = RT[lang]
        o.append(EDIT_BAR.replace("__EDIT__", R["ed_edit"]).replace("__DONE__", R["ed_done"]).replace("__SAVE__", R["ed_save"])
                 .replace("__HINT__", R["ed_hint"]).replace("__SAVED__", R["ed_saved"]))
    o.append("</body></html>")
    return "\n".join(o)


def render_word(analysis: dict, catalog: dict, lang: str) -> bytes:
    return mhtml(render(analysis, catalog, lang, editable=False), [])
