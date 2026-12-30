"""Extract and decode UDS ReadDataByIdentifier (0x22) responses.

Supports ISO 14229-1 standard identification DIDs (0xF180-0xF19F) as well as any manufacturer-specific
DID observed in positive 0x62 responses. VIN responses (0xF190) are automatically masked.
"""
from .util import hexbytes

STANDARD_DIDS = {
    0xF180: "Boot Software Identification",
    0xF181: "Application Software Identification",
    0xF182: "Application Data Identification",
    0xF186: "Active Diagnostic Session",
    0xF187: "Spare Part Number",
    0xF188: "ECU Software Number",
    0xF189: "ECU Software Version Number",
    0xF18A: "System Supplier Identifier",
    0xF18B: "ECU Manufacturing Date",
    0xF18C: "ECU Serial Number",
    0xF190: "VIN",
    0xF191: "ECU Hardware Number",
    0xF192: "System Supplier ECU Hardware Number",
    0xF193: "System Supplier ECU Hardware Version Number",
    0xF194: "System Supplier ECU Software Number",
    0xF195: "System Supplier ECU Software Version Number",
    0xF197: "System Name or Engine Type",
    0xF19E: "ASAM/ODX File Identifier",
}


def did_name(did: int) -> str:
    label = STANDARD_DIDS.get(did)
    return f"{did:04X} {label}" if label else f"DID {did:04X}"


def decode(did: int, data: bytes) -> list[str]:
    if did == 0xF190:
        return ["<VIN masked>"]
    if not data:
        return []
    stripped = data.strip(b"\x00 ")
    if stripped and all(32 <= b < 127 for b in stripped):
        s = stripped.decode("ascii")
        if len(s) >= 20 and len(s) % 10 == 0 and s.isalnum():
            return [s[i:i + 10] for i in range(0, len(s), 10)]
        return [s]
    if 0xF100 <= did <= 0xF1FF and len(data) >= 3 and len(data) % 3 == 0:
        triplets = [(data[i], data[i + 1], data[i + 2]) for i in range(0, len(data), 3)]
        if all(10 <= y <= 50 and 1 <= w <= 53 and 0 <= p <= 99 for y, w, p in triplets):
            return [f"{y:02d}/{w:02d}/{p:02d}" for y, w, p in triplets]
    return [hexbytes(data)]


def from_transactions(items: list[dict]) -> dict:
    """items: [{'log', 'via', 'tx'}] (positive transactions of one ECU) -> {did_hex: {...}} (last response wins)."""
    out = {}
    for it in items:
        tx = it["tx"]
        rq, fn = tx["req"]["uds"], (tx.get("final") or {}).get("uds", b"")
        if tx["result"] != "positive" or len(rq) < 3 or rq[0] != 0x22 or len(fn) < 3 or fn[0] != 0x62:
            continue
        did = rq[1] << 8 | rq[2]
        if (fn[1] << 8 | fn[2]) != did:
            continue
        raw = f"62 {fn[1]:02x} {fn[2]:02x} <VIN masked>" if did == 0xF190 else hexbytes(fn)
        out[f"{did:04X}"] = {"did": f"{did:04X}", "name": did_name(did), "values": decode(did, fn[3:]), "raw": raw,
                             "log": it["log"], "ts": tx["final"]["ts"], "via": it["via"]}
    return out
