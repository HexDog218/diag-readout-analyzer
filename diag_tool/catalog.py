"""Merge CDD and PDX information into one ECU catalog with the OBD-relevant access paths."""
from pathlib import Path

from . import cdd as cddmod
from . import pdx as pdxmod

COMPARE_KEYS = ("req_id", "resp_id", "func_id", "baud", "ext_addr", "doip_ecu", "doip_gw")


def find_files(paths) -> tuple[list[Path], list[Path]]:
    cdds, pdxs = [], []
    for p in paths:
        p = Path(p)
        items = sorted(p.rglob("*")) if p.is_dir() else [p]
        for f in items:
            if f.suffix.lower() == ".cdd":
                cdds.append(f)
            elif f.suffix.lower() == ".pdx":
                pdxs.append(f)
    return cdds, pdxs


def build(paths, log=print) -> dict:
    cdds, pdxs = find_files(paths)
    ecus: dict[str, dict] = {}

    def entry(name: str) -> dict:
        return ecus.setdefault(name, {"name": name, "files": [], "can": None, "doip": None, "other": [],
                                      "cdd": None, "pdx": None, "conflicts": []})

    for f in cdds:
        log(f"  CDD  {f.name}")
        c = cddmod.parse_cdd(f)
        s = cddmod.summarize(c)
        e = entry(c["ecu"])
        e["files"].append(f.name)
        e["cdd"] = {"file": f.name, "dtdvers": c["dtdvers"], "interfaces": c["interfaces"], "hw_flags": c["hw_flags"],
                    "variant_overrides": c["variant_overrides"]}
        if s["can"]:
            e["can"] = {"interface": s["can"]["name"], "label": s["can"]["label"], **s["can"]["params"],
                        "sources": {k: f"{f.name}: {v}" for k, v in s["can"]["param_sources"].items()}, "from": ["CDD"]}
        if s["doip"]:
            e["doip"] = {"interface": s["doip"]["name"], "label": s["doip"]["label"], **s["doip"]["params"],
                         "sources": {k: f"{f.name}: {v}" for k, v in s["doip"]["param_sources"].items()}, "from": ["CDD"]}
        e["other"] = s["other_supported"]
        e["cdd_flags"] = {i["name"]: i["supported"] for i in c["interfaces"]}

    for f in pdxs:
        log(f"  PDX  {f.name}")
        p = pdxmod.parse_pdx(f)
        e = entry(p["ecu"])
        e["files"].append(f.name)
        e["pdx"] = {"file": f.name, "odx_version": p["odx_version"], "protocols": p["protocols"],
                    "ecu_variants": p["ecu_variants"], "has_vehicle_info": p["has_vehicle_info"]}
        for prot in p["protocols"]:
            kind = "can" if prot["kind"] == "CAN" else "doip" if prot["kind"] == "DoIP" else None
            if kind is None or prot["name"].endswith(("_DOBT", "_E", "_PTI")) and kind == "doip":
                continue
            if kind == "can" and not prot["name"].endswith("_D"):
                continue
            cur = e[kind]
            if cur is None:
                e[kind] = {"interface": prot["name"], "label": prot["name"], **prot["params"],
                           "sources": {k: f"{f.name}: {v}" for k, v in prot["param_sources"].items()}, "from": ["PDX"]}
                continue
            cur["from"] = sorted(set(cur["from"] + ["PDX"]))
            cur.setdefault("pdx_protocol", prot["name"])
            for k in COMPARE_KEYS:
                pv = prot["params"].get(k)
                if pv is None:
                    continue
                if cur.get(k) is None:
                    cur[k] = pv
                    cur["sources"][k] = f"{f.name}: {prot['param_sources'][k]}"
                elif cur[k] != pv:
                    e["conflicts"].append({"param": k, "interface": kind, "cdd": cur[k], "pdx": pv})
                else:
                    cur["sources"][k] += f" | {f.name}: {prot['param_sources'][k]}"
        e["pdx_protocols"] = [x["name"] for x in p["protocols"]]
    for e in ecus.values():
        e["access"] = ("CAN+DoIP" if e["can"] and e["doip"] else "CAN only" if e["can"] else
                       "DoIP only" if e["doip"] else "none (OBD)")
    return ecus
