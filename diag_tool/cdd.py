"""CANdelaStudio CDD parser: ECU name and diagnostic interfaces (CAN IDs, baud rate, DoIP addresses).

A CDD stores ECU-level settings as attribute definitions (<ENUMDEF>/<UNSDEF>... with a QUAL such as
'CAN_D.CP_REQUEST_CANIDENTIFIER' and a default value v=) plus attribute instances (<UNS attrref=.. v=../>)
inside the <ECU> element. The ECU-level value is the instance if present, otherwise the definition default.
Variants (<VAR>) may override some attributes; those overrides are reported separately.
"""
import re
from pathlib import Path

DEF_RE = re.compile(r"<(\w+DEF)\s([^>]*)>(.*?)</\1>", re.S)
INST_RE = re.compile(r"<(\w+)\s[^>]*?\battrref='([^']+)'[^>]*?\bv='([^']*)'")

PARAM_KEYS = {
    "CP_REQUEST_CANIDENTIFIER": "req_id", "CP_CanPhysReqId": "req_id",
    "CP_RESPONSE_CANIDENTIFIER": "resp_id", "CP_CanRespUSDTId": "resp_id",
    "CP_FUNCTIONAL_REQUEST_CANIDENTIFIER": "func_id", "CP_CanFuncReqId": "func_id",
    "CP_BAUDRATE": "baud", "CP_Baudrate": "baud", "CanFdDataBaudrate": "fd_baud",
    "CP_IDENTIFIER_LENGTH": "id_length", "CanIdType": "id_type",
    "CP_ADDRESSMODE": "addr_mode", "CP_ADDRESSEXTENSION": "ext_addr",
    "CP_CanPhysReqExtAddr": "ext_addr",
    "CP_DoIPLogicalEcuAddress": "doip_ecu", "CP_DoIPLogicalGatewayAddress": "doip_gw",
    "CP_DoIPLogicalTesterAddress": "doip_tester", "CP_DoIPLogicalFunctionalAddress": "doip_func",
    "EcuAddress": "ecu_address",
}
OBD_CAN = {"CAN_D", "CAN_EXT", "D_CAN_Normal_Fixed"}
OBD_DOIP = {"Ethernet_DoIP", "Ethernet_DoIP_2"}


def _attr(tag_attrs: str, name: str):
    m = re.search(rf"\b{name}='([^']*)'", tag_attrs)
    return m.group(1) if m else None


def _tuv(body: str, tag: str) -> str:
    m = re.search(rf"<{tag}>\s*<TUV[^>]*>(.*?)</TUV>", body, re.S)
    return re.sub(r"<[^>]+>", "", m.group(1)).strip() if m else ""


def interface_kind(name: str) -> str:
    if "DoIP" in name:
        return "DoIP"
    if name.startswith(("CAN", "D_CAN")) or "_CAN" in name:
        return "CAN"
    if name.startswith("FlexRay"):
        return "FlexRay"
    if name.startswith("LIN"):
        return "LIN"
    if name.startswith("Ethernet"):
        return "Ethernet"
    return "other"


def _value(defn: dict, raw: str):
    if defn["etags"]:
        text = defn["etags"].get(raw, raw)
        return int(text) if re.fullmatch(r"\d+", text) else text
    return int(raw) if re.fullmatch(r"-?\d+", raw) else raw


def parse_cdd(path) -> dict:
    path = Path(path)
    t = path.read_text(encoding="utf-8", errors="ignore")
    dtd = re.search(r"<CANDELA[^>]*dtdvers='([^']+)'", t)
    defs: dict[str, dict] = {}
    for m in DEF_RE.finditer(t):
        did = _attr(m.group(2), "id")
        body = m.group(3)
        q = re.search(r"<QUAL>([^<]*)</QUAL>", body)
        if not did or not q:
            continue
        etags = {v: re.sub(r"<[^>]+>", "", x).strip() for v, x in re.findall(r"<ETAG v='([^']*)'>\s*<TUV[^>]*>(.*?)</TUV>", body, re.S)}
        defs[did] = {"qual": q.group(1), "name": _tuv(body, "NAME"), "desc": _tuv(body, "DESC"),
                     "default": _attr(m.group(2), "v"), "etags": etags}
    by_qual = {d["qual"]: (k, d) for k, d in defs.items()}

    ecu_start = t.find("<ECU ")
    first_var = t.find("<VAR ", ecu_start) if ecu_start >= 0 else -1
    ecu_seg = t[ecu_start:first_var if first_var > 0 else None] if ecu_start >= 0 else ""
    ecu_name = _tuv(ecu_seg, "QUAL") or _tuv(ecu_seg, "NAME") or path.stem
    inst = {m.group(2): m.group(3) for m in INST_RE.finditer(ecu_seg)}

    def resolved(qual: str):
        if qual not in by_qual:
            return None, None
        did, d = by_qual[qual]
        if did in inst:
            return _value(d, inst[did]), "ECU"
        if d["default"] is not None:
            return _value(d, d["default"]), "default"
        return None, None

    interfaces = []
    for qual, (did, d) in by_qual.items():
        if "." in qual or not any(v in ("supported", "not supported") for v in d["etags"].values()):
            continue
        val, src = resolved(qual)
        kind = interface_kind(qual)
        params, sources = {}, {}
        for pq, (pdid, pd) in by_qual.items():
            if not pq.startswith(qual + "."):
                continue
            key = PARAM_KEYS.get(pq[len(qual) + 1:])
            if not key:
                continue
            pv, psrc = resolved(pq)
            if isinstance(pv, int) and (pv == 0 or (key.startswith("doip") and pv == 1)) and key not in ("id_length", "id_type", "ext_addr"):
                pv = None  # template placeholder = not set
            if pv is not None:
                params[key] = pv
                sources[key] = f"{pq} ({psrc})"
        if params.get("addr_mode") != "AM_EXTENDED":
            if params.get("ext_addr") == 0:
                params.pop("ext_addr", None)
                sources.pop("ext_addr", None)
            params.pop("addr_mode", None)
            sources.pop("addr_mode", None)
        interfaces.append({"name": qual, "label": d["name"], "desc": d["desc"], "supported": val == "supported",
                           "source": src, "kind": kind, "obd": qual in OBD_CAN or qual in OBD_DOIP,
                           "params": params, "param_sources": sources})
    interfaces.sort(key=lambda i: (not i["supported"], i["kind"], i["name"]))

    hw = {}
    if "Ethernet" in by_qual and not any(i["name"] == "Ethernet" for i in interfaces):
        v, _ = resolved("Ethernet")
        hw["Ethernet"] = v

    var_overrides: dict[str, set] = {}
    iface_ids = {by_qual[i["name"]][0]: i["name"] for i in interfaces}
    if "Ethernet" in hw:
        iface_ids[by_qual["Ethernet"][0]] = "Ethernet"
    for vm in re.finditer(r"<VAR\s.*?</VAR>", t[first_var:] if first_var > 0 else "", re.S):
        for m in INST_RE.finditer(vm.group(0)):
            q = iface_ids.get(m.group(2))
            if q:
                var_overrides.setdefault(q, set()).add(str(_value(defs[m.group(2)], m.group(3))))
    return {"file": str(path), "format": "CDD", "dtdvers": dtd.group(1) if dtd else None, "ecu": ecu_name,
            "interfaces": interfaces, "hw_flags": hw,
            "variant_overrides": {k: sorted(v) for k, v in var_overrides.items()}}


def summarize(c: dict) -> dict:
    """Reduce to the OBD-relevant view: OBD CAN interface and OBD DoIP interface."""
    can = next((i for i in c["interfaces"] if i["kind"] == "CAN" and i["obd"] and i["supported"]), None)
    doip = next((i for i in c["interfaces"] if i["kind"] == "DoIP" and i["obd"] and i["supported"]), None)
    return {"ecu": c["ecu"], "can": can, "doip": doip,
            "other_supported": [i["name"] for i in c["interfaces"] if i["supported"] and i not in (can, doip)]}
