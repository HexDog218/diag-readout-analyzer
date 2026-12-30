"""Decode version DIDs using an assumed, manufacturer-specific format.

F121 – software part number(s): ASCII, 10 characters per logical block.
F151 – software version information: 3 bytes per logical block = year / week / patch level (binary).
Confirm these assumptions against the applicable diagnostic specification.
"""
from .util import hexbytes

DIDS = (0xF121, 0xF151)
NAMES = {0xF121: "F121 SW part number", 0xF151: "F151 SW version (year/week/patch)"}


def decode(did: int, data: bytes) -> list[str]:
    if did == 0xF121:
        s = data.decode("ascii", "replace").strip("\x00 ")
        if s and len(s) % 10 == 0 and all(c.isalnum() for c in s):
            return [s[i:i + 10] for i in range(0, len(s), 10)]
        return [s] if s else []
    if did == 0xF151:
        if len(data) % 3:
            return [hexbytes(data)]
        return [f"{data[i]:02d}/{data[i + 1]:02d}/{data[i + 2]:02d}" for i in range(0, len(data), 3)]
    return [hexbytes(data)]


def from_transactions(items: list[dict]) -> dict:
    """items: [{'log', 'via', 'tx'}] (positive transactions of one ECU) -> {did_hex: {...}} (last response wins)."""
    out = {}
    for it in items:
        tx = it["tx"]
        rq, fn = tx["req"]["uds"], (tx.get("final") or {}).get("uds", b"")
        if tx["result"] != "positive" or len(rq) < 3 or rq[0] != 0x22 or len(fn) < 3:
            continue
        did = rq[1] << 8 | rq[2]
        if did not in DIDS or (fn[1] << 8 | fn[2]) != did:
            continue
        out[f"{did:04X}"] = {"did": f"{did:04X}", "name": NAMES[did], "values": decode(did, fn[3:]), "raw": hexbytes(fn),
                             "log": it["log"], "ts": tx["final"]["ts"], "via": it["via"]}
    return out
