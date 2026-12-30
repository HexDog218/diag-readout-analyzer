"""PDX (ODX 2.x container) parser: protocols of the ECU and resolved communication parameters.

ODX inheritance: PROTOCOL (PT) <- FUNCTIONAL-GROUP (FG) <- BASE-VARIANT (BV) <- ECU-VARIANT (EV).
Communication parameters (COMPARAM-REF) are taken from the most specific layer; a COMPARAM-REF with a
PROTOCOL-SNREF only applies to that protocol. Complex values (CP_UniqueRespIdTable) are decoded with the
member names from the COMPARAM-SUBSET (.odx-cs) files.
"""
import re
import zipfile
from pathlib import Path

LAYER_TAGS = ("PROTOCOL", "FUNCTIONAL-GROUP", "BASE-VARIANT", "ECU-VARIANT", "ECU-SHARED-DATA")
LAYER_RE = re.compile(r'<(PROTOCOL|FUNCTIONAL-GROUP|BASE-VARIANT|ECU-VARIANT|ECU-SHARED-DATA)\s[^>]*\bID="([^"]+)"[^>]*>')
CPREF_RE = re.compile(r'<COMPARAM-REF\s[^>]*ID-REF="([^"]+)"[^>]*>(.*?)</COMPARAM-REF>', re.S)


def _cs_info(texts: dict[str, str]) -> tuple[dict, dict]:
    """From .odx-cs: complex comparam member names, and simple comparam physical defaults."""
    members, defaults = {}, {}
    for t in texts.values():
        for m in re.finditer(r"<COMPLEX-COMPARAM[^>]*>\s*<SHORT-NAME>([^<]+)</SHORT-NAME>(.*?)</COMPLEX-COMPARAM>", t, re.S):
            members.setdefault(m.group(1), re.findall(r"<COMPARAM\s[^>]*>\s*<SHORT-NAME>([^<]+)</SHORT-NAME>", m.group(2)))
        for m in re.finditer(r"<COMPARAM\s[^>]*>\s*<SHORT-NAME>([^<]+)</SHORT-NAME>(.*?)</COMPARAM>", t, re.S):
            d = re.search(r"<PHYSICAL-DEFAULT-VALUE>([^<]*)</PHYSICAL-DEFAULT-VALUE>", m.group(2))
            if d:
                defaults.setdefault(m.group(1), d.group(1))
    return members, defaults


def _layers(text: str) -> list[dict]:
    out = []
    for m in LAYER_RE.finditer(text):
        tag, lid = m.group(1), m.group(2)
        end = text.find(f"</{tag}>", m.end())
        body = text[m.end():end if end > 0 else None]
        sn = re.match(r"\s*<SHORT-NAME>([^<]+)</SHORT-NAME>", body)
        # layer-level COMPARAM-REFS only: drop service definitions that may carry their own COMPARAM-REFS
        lvl = re.sub(r"<DIAG-COMMS>.*?</DIAG-COMMS>", "", body, flags=re.S)
        lvl = re.sub(r"<DIAG-DATA-DICTIONARY-SPEC>.*?</DIAG-DATA-DICTIONARY-SPEC>", "", lvl, flags=re.S)
        refs = []
        for c in CPREF_RE.finditer(lvl):
            vals = re.findall(r"<SIMPLE-VALUE>([^<]*)</SIMPLE-VALUE>", c.group(2))
            prot = re.search(r'<PROTOCOL-SNREF\s+SHORT-NAME="([^"]+)"', c.group(2))
            subset, _, name = c.group(1).rpartition(".")
            refs.append({"name": name, "subset": subset, "values": vals, "complex": "<COMPLEX-VALUE" in c.group(2),
                         "protocol": prot.group(1) if prot else None})
        parents = re.findall(r'<PARENT-REF\s[^>]*ID-REF="([^"]+)"', lvl)
        out.append({"tag": tag, "id": lid, "short_name": sn.group(1) if sn else lid, "parents": parents, "comparams": refs})
    return out


def _subset_kind(subset: str) -> str:
    if subset.startswith(("ISO_15765", "ISO_11898", "SAE_J2411")):
        return "CAN"
    if subset.startswith(("ISO_13400", "ISO_14229_5", "ISO_IEEE_802")):
        return "DoIP"
    return "any"


def _protocol_kind(name: str) -> str:
    return "DoIP" if ("DoIP" in name or "Ethernet" in name) else "CAN" if "CAN" in name else "other"


def _num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


def parse_pdx(path) -> dict:
    path = Path(path)
    z = zipfile.ZipFile(path)
    names = z.namelist()
    texts = {n: z.read(n).decode("utf-8", "ignore") for n in names if n.lower().endswith((".odx-d", ".odx-c", ".odx-cs", ".odx-v"))}
    members, defaults = _cs_info({n: t for n, t in texts.items() if n.lower().endswith(".odx-cs")})
    layers = {}
    odx_version = None
    for n, t in texts.items():
        if n.lower().endswith(".odx-d"):
            mv = re.search(r'MODEL-VERSION="([^"]+)"', t[:4000])
            odx_version = odx_version or (mv.group(1) if mv else None)
            for lay in _layers(t):
                lay["file"] = n
                layers[lay["id"]] = lay

    bvs = [l for l in layers.values() if l["tag"] == "BASE-VARIANT"]
    stem = path.stem.split("_")[0].upper()
    bv = next((b for b in bvs if b["short_name"].upper() == stem), bvs[0] if bvs else None)
    evs = [l for l in layers.values() if l["tag"] == "ECU-VARIANT" and any(p == (bv or {}).get("id") for p in l["parents"])]

    def ancestry(layer, seen=None):
        seen = seen if seen is not None else set()
        out = []
        for p in layer["parents"]:
            if p in layers and p not in seen:
                seen.add(p)
                out.extend(ancestry(layers[p], seen))
                out.append(layers[p])
        return out

    protocols = []
    if bv:
        chain = ancestry(bv)
        pts = [l for l in chain if l["tag"] == "PROTOCOL"]
        for pt in pts:
            pname = pt["short_name"]
            pkind = _protocol_kind(pname)
            fgs = [l for l in chain if l["tag"] == "FUNCTIONAL-GROUP" and pt["id"] in [x["id"] for x in ancestry(l)]]
            order = [pt] + fgs + [bv]
            vals, srcs = {}, {}
            for lay in order:
                for c in lay["comparams"]:
                    if c["protocol"] not in (None, pname):
                        continue
                    sk = _subset_kind(c["subset"])
                    if c["protocol"] is None and sk not in ("any", pkind):
                        continue
                    vals[c["name"]] = c
                    srcs[c["name"]] = f'{lay["short_name"]} ({lay["tag"]})'
            params, psrc = {}, {}
            u = vals.get("CP_UniqueRespIdTable")
            if u:
                mem = members.get("CP_UniqueRespIdTable", [])
                table = dict(zip(mem, u["values"])) if mem and len(mem) == len(u["values"]) else {}
                if pkind == "CAN":
                    req = _num(table.get("CP_CanPhysReqId", u["values"][2] if len(u["values"]) > 5 else None))
                    resp = _num(table.get("CP_CanRespUSDTId", u["values"][5] if len(u["values"]) > 5 else None))
                    req_fmt = str(table.get("CP_CanPhysReqFormat", u["values"][1] if len(u["values"]) > 1 else ""))
                    resp_fmt = str(table.get("CP_CanRespUSDTFormat", u["values"][4] if len(u["values"]) > 4 else ""))
                    if req:
                        params["req_id"], psrc["req_id"] = req, f"CP_UniqueRespIdTable.CP_CanPhysReqId @ {srcs['CP_UniqueRespIdTable']}"
                    if resp:
                        params["resp_id"], psrc["resp_id"] = resp, f"CP_UniqueRespIdTable.CP_CanRespUSDTId @ {srcs['CP_UniqueRespIdTable']}"
                    if "extended" in req_fmt.lower() or "extended" in resp_fmt.lower():
                        ext = _num(table.get("CP_CanPhysReqExtAddr", u["values"][0] if u["values"] else None))
                        resp_ext = _num(table.get("CP_CanRespUSDTExtAddr", u["values"][3] if len(u["values"]) > 3 else None))
                        params["addr_mode"] = "AM_EXTENDED"
                        psrc["addr_mode"] = f"CP_UniqueRespIdTable.CP_CanPhysReqFormat @ {srcs['CP_UniqueRespIdTable']}"
                        if isinstance(ext, int):
                            params["ext_addr"] = ext
                            psrc["ext_addr"] = f"CP_UniqueRespIdTable.CP_CanPhysReqExtAddr @ {srcs['CP_UniqueRespIdTable']}"
                        if isinstance(resp_ext, int) and resp_ext != ext:
                            params["resp_ext_addr"] = resp_ext
                            psrc["resp_ext_addr"] = f"CP_UniqueRespIdTable.CP_CanRespUSDTExtAddr @ {srcs['CP_UniqueRespIdTable']}"
                elif pkind == "DoIP":
                    la = _num(table.get("CP_DoIPLogicalEcuAddress", u["values"][0] if u["values"] else None))
                    if la and la != 1:
                        params["doip_ecu"], psrc["doip_ecu"] = la, f"CP_UniqueRespIdTable.CP_DoIPLogicalEcuAddress @ {srcs['CP_UniqueRespIdTable']}"
            simple = {"CP_CanFuncReqId": "func_id", "CP_Baudrate": "baud", "CP_DoIPLogicalGatewayAddress": "doip_gw",
                      "CP_DoIPLogicalTesterAddress": "doip_tester", "CP_DoIPLogicalFunctionalAddress": "doip_func"}
            for cp, key in simple.items():
                if cp in vals and vals[cp]["values"]:
                    params[key], psrc[key] = _num(vals[cp]["values"][0]), f"{cp} @ {srcs[cp]}"
            if pkind == "CAN" and "baud" not in params and "CP_Baudrate" in defaults:
                params["baud"], psrc["baud"] = _num(defaults["CP_Baudrate"]), "CP_Baudrate (COMPARAM-SUBSET default)"
            protocols.append({"name": pname, "kind": pkind, "params": params, "param_sources": psrc})

    return {"file": str(path), "format": "PDX", "odx_version": odx_version, "ecu": bv["short_name"] if bv else path.stem,
            "base_variant": bv["id"] if bv else None, "ecu_variants": [e["short_name"] for e in evs],
            "protocols": protocols, "files": names, "has_vehicle_info": any(n.lower().endswith(".odx-v") for n in names)}
