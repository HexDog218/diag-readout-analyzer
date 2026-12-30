"""ECU address list from an Excel file (.xlsx / .xlsm) with automatic layout detection.

Automatically locates the header row and columns (ECU name, diagnostic/request address, optional response
address, protocol/bus type, hardware model/variant, DID) in each worksheet, regardless of which row or
column they appear in. Falls back to content-based column detection when no header row is present.

Addresses may be written as 0x1161, 1161h, 7E0, or "0x7E0 / 0x7E8" (request / response pair).
When no explicit protocol column is present, an address above 0x7FF is treated as a DoIP logical address
and <= 0x7FF as an 11-bit CAN request ID.
"""
import re
import zipfile
from collections import defaultdict
from pathlib import Path

HEX_PREFIX_RE = re.compile(r"^\s*(?:0[xX]([0-9A-Fa-f]{1,8})|([0-9A-Fa-f]{2,8})[hH])\s*$")
HEX_BARE_RE = re.compile(r"^\s*([0-9A-Fa-f]{3,4})\s*$")
HEX_PAIR_RE = re.compile(
    r"^\s*(?:0[xX])?([0-9A-Fa-f]{2,8})[hH]?\s*[/\\|,;:\-–—]+\s*(?:0[xX])?([0-9A-Fa-f]{2,8})[hH]?\s*$"
)

NAME_HINTS = (
    "ecu", "英文简称", "简称", "控制器", "节点", "模块", "node", "module",
    "shortname", "short name", "component", "device", "名称", "name",
)
ADDR_HINTS = (
    "诊断地址", "逻辑地址", "物理请求", "请求id", "请求地址", "diag addr", "diagnostic addr",
    "logical addr", "doip addr", "ecu addr", "req id", "request id", "phys req",
    "tx id", "can id", "canid", "address", "addr", "地址",
)
RESP_HINTS = ("响应", "resp", "response", "rx id", "rxid", "返回id", "应答")
GW_HINTS = ("gateway", "网关", "gw")
MODEL_HINTS = ("硬件", "型号", "model", "variant", "hw", "alias", "part", "变体", "零件")
PROTO_HINTS = ("协议", "总线", "接口", "protocol", "bus", "interface", "transport", "通信", "通讯", "通道", "类型")
DID_HINTS = ("did",)


def _col(ref: str) -> str:
    return re.match(r"[A-Z]+", ref).group(0)


def _col_index(col: str) -> int:
    n = 0
    for ch in col:
        n = n * 26 + (ord(ch) - ord("A") + 1)
    return n


def _norm_hdr(text: str) -> str:
    return re.sub(r"[\s_\-()（）\[\]【】.:：/]+", " ", text.strip().lower()).strip()


def _parse_addr(text: str, allow_bare: bool = False) -> tuple[int | None, int | None]:
    """Parse single hex address or 'req / resp' pair -> (req, resp_or_None)."""
    if not text:
        return None, None
    s = text.strip()
    m = HEX_PAIR_RE.match(s)
    if m:
        has_prefix = bool(re.search(r"0[xX]|[hH]\b", s))
        if has_prefix or allow_bare:
            return int(m.group(1), 16), int(m.group(2), 16)
    m = HEX_PREFIX_RE.match(s)
    if m:
        return int(m.group(1) or m.group(2), 16), None
    if allow_bare:
        m = HEX_BARE_RE.match(s)
        if m:
            v = int(m.group(1), 16)
            # Avoid mistaking common 4-digit years (e.g. 2025/2026) when bare hex is allowed
            if not (s.isdigit() and 1990 <= int(s) <= 2099):
                return v, None
    return None, None


def _kind_from_text(text: str) -> str | None:
    if not text:
        return None
    u = text.upper()
    if any(k in u for k in ("DOIP", "ETH", "以太网", "TCP", "IP")):
        return "DoIP"
    if "CAN" in u:
        return "CAN"
    return None


def _score_header(text: str, hints: tuple[str, ...]) -> int:
    h = _norm_hdr(text)
    if not h:
        return 0
    for idx, kw in enumerate(hints):
        if h == kw:
            return 100 - idx
        if kw in h:
            return 60 - idx
    return 0


def _detect_sheet_columns(rows: list[dict]) -> dict | None:
    """Detect column mapping for one sheet from its header row or cell value patterns."""
    if not rows:
        return None

    # 1) Try to locate a header row among the first 25 non-empty rows
    best_hdr = None
    best_score = 0
    for idx, r in enumerate(rows[:25]):
        cells = r["cells"]
        if len(cells) < 2:
            continue
        name_cands, addr_cands, resp_cands, model_cands, proto_cands, did_cands = [], [], [], [], [], []
        for col, val in cells.items():
            if len(val) > 60:
                continue
            h = _norm_hdr(val)
            ns = _score_header(val, NAME_HINTS)
            if ns and not any(k in h for k in ("地址", "addr", "id", "did")):
                name_cands.append((ns, -_col_index(col), col))
            rs = _score_header(val, RESP_HINTS)
            if rs:
                resp_cands.append((rs, -_col_index(col), col))
            ads = _score_header(val, ADDR_HINTS)
            if ads and not rs and not _score_header(val, GW_HINTS):
                addr_cands.append((ads, -_col_index(col), col))
            ms = _score_header(val, MODEL_HINTS)
            if ms:
                model_cands.append((ms, -_col_index(col), col))
            ps = _score_header(val, PROTO_HINTS)
            if ps:
                proto_cands.append((ps, -_col_index(col), col))
            ds = _score_header(val, DID_HINTS)
            if ds and h in ("did", "dids", "version did", "读取did", "did列表"):
                did_cands.append((ds, -_col_index(col), col))
        if addr_cands and name_cands:
            name_col = max(name_cands)[2]
            addr_col = max(addr_cands)[2]
            if name_col == addr_col:
                continue
            # Verify that data rows below this header actually contain parseable addresses in addr_col
            data_rows = rows[idx + 1:]
            hits = sum(1 for dr in data_rows if _parse_addr(dr["cells"].get(addr_col, ""), allow_bare=True)[0] is not None)
            if hits == 0:
                continue
            score = max(addr_cands)[0] + max(name_cands)[0] + min(hits, 50)
            if score > best_score:
                best_score = score
                best_hdr = {
                    "header_idx": idx,
                    "name_col": name_col,
                    "addr_col": addr_col,
                    "resp_col": max(resp_cands)[2] if resp_cands else None,
                    "model_col": max(model_cands)[2] if model_cands else None,
                    "proto_col": max(proto_cands)[2] if proto_cands else None,
                    "did_col": max(did_cands)[2] if did_cands else None,
                    "allow_bare": True,
                }
    if best_hdr:
        return best_hdr

    # 2) Fallback: no recognizable header row -> infer columns from cell values
    prefix_hits: dict[str, int] = defaultdict(int)
    bare_hits: dict[str, int] = defaultdict(int)
    for r in rows:
        for col, val in r["cells"].items():
            if _parse_addr(val, allow_bare=False)[0] is not None:
                prefix_hits[col] += 1
            elif _parse_addr(val, allow_bare=True)[0] is not None:
                bare_hits[col] += 1

    allow_bare = False
    if prefix_hits:
        addr_cols = sorted(prefix_hits, key=lambda c: (-prefix_hits[c], _col_index(c)))
        addr_col = addr_cols[0]
        resp_col = addr_cols[1] if len(addr_cols) > 1 and prefix_hits[addr_cols[1]] >= max(1, prefix_hits[addr_col] // 2) else None
    elif bare_hits:
        allow_bare = True
        addr_cols = sorted(bare_hits, key=lambda c: (-bare_hits[c], _col_index(c)))
        addr_col = addr_cols[0]
        resp_col = addr_cols[1] if len(addr_cols) > 1 and bare_hits[addr_cols[1]] >= max(1, bare_hits[addr_col] // 2) else None
    else:
        return None

    # Find the best ECU name column among rows that have an address in addr_col
    text_scores: dict[str, int] = defaultdict(int)
    for r in rows:
        if _parse_addr(r["cells"].get(addr_col, ""), allow_bare=allow_bare)[0] is None:
            continue
        for col, val in r["cells"].items():
            if col in (addr_col, resp_col):
                continue
            if _parse_addr(val, allow_bare=allow_bare)[0] is not None:
                continue
            if re.fullmatch(r"[\d.\s]+", val) or len(val) > 40:
                continue
            # Prefer short identifier-like strings (letters/digits/underscore/hyphen)
            bonus = 2 if re.fullmatch(r"[A-Za-z][A-Za-z0-9_\-/ ]{0,24}", val) else 1
            text_scores[col] += bonus

    if not text_scores:
        return None
    name_col = max(text_scores, key=lambda c: (text_scores[c], -_col_index(c)))
    return {
        "header_idx": -1,
        "name_col": name_col,
        "addr_col": addr_col,
        "resp_col": resp_col,
        "model_col": None,
        "proto_col": None,
        "did_col": None,
        "allow_bare": allow_bare,
    }


def read_rows(path) -> list[dict]:
    """All sheets -> list of {'sheet', 'row', 'cells': {col: text}}."""
    z = zipfile.ZipFile(path)
    names = z.namelist()
    shared = []
    if "xl/sharedStrings.xml" in names:
        x = z.read("xl/sharedStrings.xml").decode("utf-8", "ignore")
        shared = ["".join(re.findall(r"<t[^>]*>([^<]*)</t>", si)) for si in re.findall(r"<si>(.*?)</si>", x, re.S)]
    wb = z.read("xl/workbook.xml").decode("utf-8", "ignore")
    rels = z.read("xl/_rels/workbook.xml.rels").decode("utf-8", "ignore") if "xl/_rels/workbook.xml.rels" in names else ""
    target = {m.group(1): m.group(2) for m in re.finditer(r'<Relationship\s[^>]*Id="([^"]+)"[^>]*Target="([^"]+)"', rels)}
    sheets = []
    for m in re.finditer(r'<sheet\s[^>]*name="([^"]+)"[^>]*r:id="([^"]+)"', wb):
        t = target.get(m.group(2), "")
        t = t.lstrip("/")
        sheets.append((m.group(1), t if t.startswith("xl/") else "xl/" + t))
    out = []
    for sheet_name, member in sheets:
        if member not in names:
            continue
        x = z.read(member).decode("utf-8", "ignore")
        for rm in re.finditer(r'<row\s[^>]*r="(\d+)"[^>]*>(.*?)</row>', x, re.S):
            cells = {}
            for c in re.finditer(r'<c\s+r="([A-Z]+\d+)"([^>]*?)(?:/>|>(.*?)</c>)', rm.group(2), re.S):
                ref, attrs, inner = c.groups()
                inner = inner or ""
                v = re.search(r"<v>([^<]*)</v>", inner)
                if 't="s"' in attrs and v:
                    val = shared[int(v.group(1))] if int(v.group(1)) < len(shared) else ""
                elif v:
                    val = v.group(1)
                else:
                    val = "".join(re.findall(r"<t[^>]*>([^<]*)</t>", inner))
                if val != "":
                    cells[_col(ref)] = val.replace("\r", " ").replace("\n", " ").replace("\xa0", " ").strip()
            if cells:
                out.append({"sheet": sheet_name, "row": int(rm.group(1)), "cells": cells})
    return out


def read_ecu_list(
    path,
    name_col: str | None = None,
    addr_col: str | None = None,
    model_col: str | None = None,
    did_col: str | None = None,
    resp_col: str | None = None,
    proto_col: str | None = None,
) -> list[dict]:
    """-> [{'name', 'model', 'address', 'resp_address', 'kind' ('DoIP'|'CAN'), 'did', 'sheet', 'row'}], duplicates removed."""
    by_sheet: dict[str, list[dict]] = defaultdict(list)
    for r in read_rows(path):
        by_sheet[r["sheet"]].append(r)

    seen, out = set(), []
    for _sheet, srows in by_sheet.items():
        if name_col and addr_col:
            cfg = {
                "header_idx": -1,
                "name_col": name_col.upper(),
                "addr_col": addr_col.upper(),
                "resp_col": resp_col.upper() if resp_col else None,
                "model_col": model_col.upper() if model_col else None,
                "proto_col": proto_col.upper() if proto_col else None,
                "did_col": did_col.upper() if did_col else None,
                "allow_bare": True,
            }
        else:
            cfg = _detect_sheet_columns(srows)
            if not cfg:
                continue
            if name_col:
                cfg["name_col"] = name_col.upper()
            if addr_col:
                cfg["addr_col"] = addr_col.upper()
            if model_col:
                cfg["model_col"] = model_col.upper()
            if did_col:
                cfg["did_col"] = did_col.upper()
            if resp_col:
                cfg["resp_col"] = resp_col.upper()
            if proto_col:
                cfg["proto_col"] = proto_col.upper()

        start_idx = cfg["header_idx"] + 1 if cfg["header_idx"] >= 0 else 0
        for r in srows[start_idx:]:
            c = r["cells"]
            addr, pair_resp = _parse_addr(c.get(cfg["addr_col"], ""), allow_bare=cfg["allow_bare"])
            name = c.get(cfg["name_col"], "").strip()
            if addr is None or not name:
                continue
            resp_addr = pair_resp
            if resp_addr is None and cfg["resp_col"]:
                resp_addr, _ = _parse_addr(c.get(cfg["resp_col"], ""), allow_bare=True)
            model = c.get(cfg["model_col"], "").strip() if cfg["model_col"] else ""
            if not model:
                # If no explicit model column was found, preserve any extra short identifier column in the same row
                used_cols = {cfg["name_col"], cfg["addr_col"], cfg["resp_col"], cfg["proto_col"], cfg["did_col"]}
                for col, val in sorted(c.items(), key=lambda kv: _col_index(kv[0])):
                    if col in used_cols or _parse_addr(val, allow_bare=True)[0] is not None:
                        continue
                    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_\-/]{1,24}", val) and val.upper() != name.upper():
                        model = val
                        break
            proto = _kind_from_text(c.get(cfg["proto_col"], "")) if cfg["proto_col"] else None
            if proto is None:
                proto = "DoIP" if addr > 0x7FF else "CAN"
            key = (name, model, addr, resp_addr)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "name": name,
                "model": model,
                "address": addr,
                "resp_address": resp_addr,
                "kind": proto,
                "did": c.get(cfg["did_col"], "").strip() if cfg["did_col"] else "",
                "sheet": r["sheet"],
                "row": r["row"],
            })
    # make names unique: same short name with different addresses -> add the hardware model or address
    counts = {}
    for e in out:
        counts[e["name"]] = counts.get(e["name"], 0) + 1
    for e in out:
        e["id"] = e["name"] if counts[e["name"]] == 1 else f"{e['name']} ({e['model'] or hex(e['address'])})"
    return out


def to_catalog(path, **cols) -> dict:
    """Excel list -> catalog entries in the same shape as catalog.build()."""
    fname = Path(path).name
    cat = {}
    for e in read_ecu_list(path, **cols):
        src = f"{fname}: sheet '{e['sheet']}' row {e['row']}"
        entry = {"name": e["id"], "files": [fname], "can": None, "doip": None, "other": [], "cdd": None, "pdx": None,
                 "conflicts": [], "excel": e, "aliases": [x for x in re.split(r"[/ ]+", e["model"]) if x] + [e["name"]]}
        if e["kind"] == "DoIP":
            entry["doip"] = {"interface": "Excel", "label": "Excel", "doip_ecu": e["address"], "gw_known": False,
                             "sources": {"doip_ecu": src}, "from": ["Excel"]}
            entry["access"] = "DoIP (Excel)"
        else:
            can_entry = {"interface": "Excel", "label": "Excel", "req_id": e["address"],
                         "sources": {"req_id": src}, "from": ["Excel"]}
            if e.get("resp_address") is not None:
                can_entry["resp_id"] = e["resp_address"]
                can_entry["sources"]["resp_id"] = src
            entry["can"] = can_entry
            entry["access"] = "CAN (Excel)"
        cat[e["id"]] = entry
    return cat
