"""PCAP / pcapng reader (Wireshark, dumpcap, tcpdump, CANoe export) -> the same log structure as blf.load().

Supported link types: Ethernet (1), Linux cooked SLL (113) / SLL2 (276), BSD loopback / null (0, 108),
raw IP (101, 228, 229) and SocketCAN (227). Non-Ethernet IP frames get a synthetic Ethernet header so that the
DoIP decoder can be reused unchanged.
"""
import struct
from datetime import datetime, timedelta
from pathlib import Path

LINKTYPES = {0: "NULL", 1: "Ethernet", 101: "Raw IP", 108: "Loopback", 113: "Linux SLL", 227: "SocketCAN",
             228: "IPv4", 229: "IPv6", 276: "Linux SLL2"}


class PcapError(Exception):
    pass


def _to_ethernet(linktype: int, data: bytes) -> bytes | None:
    fake = b"\x00" * 12
    if linktype == 1:
        return data
    if linktype in (101, 228, 229):
        if not data:
            return None
        et = b"\x08\x00" if data[0] >> 4 == 4 else b"\x86\xdd"
        return fake + et + data
    if linktype in (0, 108):  # 4-byte address family, host byte order
        if len(data) < 4:
            return None
        fam = struct.unpack("<I", data[:4])[0]
        if fam > 0xFFFF:
            fam = struct.unpack(">I", data[:4])[0]
        et = b"\x08\x00" if fam == 2 else b"\x86\xdd"
        return fake + et + data[4:]
    if linktype == 113 and len(data) >= 16:
        return fake + data[14:16] + data[16:]
    if linktype == 276 and len(data) >= 20:
        return fake + data[0:2] + data[20:]
    return None


def _socketcan(data: bytes) -> dict | None:
    if len(data) < 8:
        return None
    cid = struct.unpack(">I", data[:4])[0]
    ln = data[4]
    return {"id": cid & 0x1FFFFFFF, "ext": bool(cid & 0x80000000), "fd": ln > 8, "dir": "?", "channel": 0,
            "data": data[8:8 + ln]}


def _read_pcap(b: bytes):
    magic = b[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise PcapError("not a pcap file")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    _vmaj, _vmin, _tz, _sig, snaplen, linktype = struct.unpack(e + "HHiIII", b[4:24])
    info = {"format": "pcap", "interfaces": [{"linktype": linktype & 0xFFFF, "name": None, "description": None, "snaplen": snaplen}],
            "application": None, "os": None, "hardware": None}
    pos = 24
    packets = []
    while pos + 16 <= len(b):
        sec, frac, incl, orig = struct.unpack(e + "IIII", b[pos:pos + 16])
        pos += 16
        data = b[pos:pos + incl]
        pos += incl
        packets.append((sec + frac / (1e9 if nano else 1e6), 0, data, orig))
    return info, packets


def _options(body: bytes, e: str) -> dict:
    out, pos = {}, 0
    while pos + 4 <= len(body):
        code, ln = struct.unpack(e + "HH", body[pos:pos + 4])
        if code == 0:
            break
        out.setdefault(code, body[pos + 4:pos + 4 + ln])
        pos += 4 + ln + ((4 - ln % 4) % 4)
    return out


def _read_pcapng(b: bytes):
    info = {"format": "pcapng", "interfaces": [], "application": None, "os": None, "hardware": None}
    packets = []
    pos, e = 0, "<"
    ifaces = []
    while pos + 12 <= len(b):
        btype = struct.unpack(e + "I", b[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:  # section header: determines byte order
            bom = b[pos + 8:pos + 12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else e
            ifaces = []
        blen = struct.unpack(e + "I", b[pos + 4:pos + 8])[0]
        if blen < 12 or pos + blen > len(b):
            break
        body = b[pos + 8:pos + blen - 4]
        if btype == 0x0A0D0D0A:
            opts = _options(body[16:], e)
            dec = lambda k: opts[k].decode("utf-8", "replace") if k in opts else None  # noqa: E731
            info.update(hardware=dec(2), os=dec(3), application=dec(4))
        elif btype == 1:  # interface description
            linktype, _res, snaplen = struct.unpack(e + "HHI", body[:8])
            opts = _options(body[8:], e)
            res = 6
            if 9 in opts:
                v = opts[9][0]
                res = (v & 0x7F) if not v & 0x80 else None
                if res is None:
                    res = -(v & 0x7F)  # power of two
            iface = {"linktype": linktype, "snaplen": snaplen, "tsresol": res,
                     "name": opts[2].decode("utf-8", "replace") if 2 in opts else None,
                     "description": opts[3].decode("utf-8", "replace") if 3 in opts else None}
            ifaces.append(iface)
            info["interfaces"].append(iface)
        elif btype in (6, 3, 2):
            if btype == 6:
                iid, th, tl, cap, orig = struct.unpack(e + "IIIII", body[:20])
                data = body[20:20 + cap]
            elif btype == 2:
                iid, _drops, th, tl, cap, orig = struct.unpack(e + "HHIIII", body[:20])
                data = body[20:20 + cap]
            else:
                iid, th, tl = 0, 0, 0
                orig = struct.unpack(e + "I", body[:4])[0]
                data = body[4:4 + orig]
                cap = len(data)
            if iid < len(ifaces):
                res = ifaces[iid]["tsresol"]
                ticks = (th << 32) | tl
                ts = ticks / (10 ** res) if res >= 0 else ticks / (2 ** -res)
                packets.append((ts, len(info["interfaces"]) - len(ifaces) + iid, data, orig))
        pos += blen
    return info, packets


def load(path) -> dict:
    """Read a pcap / pcapng file into the log structure used by analyze.py (see blf.load)."""
    path = Path(path)
    b = path.read_bytes()
    if b[:4] == b"\x0a\x0d\x0d\x0a":
        info, packets = _read_pcapng(b)
    else:
        info, packets = _read_pcap(b)
    if not packets:
        t0 = 0.0
    else:
        t0 = min(p[0] for p in packets)
    eth, can = [], []
    counts: dict[str, int] = {}
    truncated = 0
    for ts, iid, data, orig in packets:
        lt = info["interfaces"][iid]["linktype"] if iid < len(info["interfaces"]) else 1
        counts[LINKTYPES.get(lt, f"linktype {lt}")] = counts.get(LINKTYPES.get(lt, f"linktype {lt}"), 0) + 1
        if orig > len(data):
            truncated += 1
        if lt == 227:
            c = _socketcan(data)
            if c:
                c["ts"] = ts - t0
                can.append(c)
            continue
        fr = _to_ethernet(lt, data)
        if fr is not None:
            eth.append({"ts": ts - t0, "channel": iid, "hw_channel": iid, "dir": "?", "frame": fr})
    start = datetime.fromtimestamp(t0) if packets else None  # local wall clock, like the tester console
    dur = (max(p[0] for p in packets) - t0) if packets else 0.0
    channels = [{"number": str(i + 1), "type": "CAN" if f["linktype"] == 227 else LINKTYPES.get(f["linktype"], str(f["linktype"])),
                 "network": f.get("name") or f.get("description") or f"interface {i}", "ports": [x for x in [f.get("description")] if x]}
                for i, f in enumerate(info["interfaces"])]
    meta = {"application": info.get("application"), "application_variant": info.get("os"), "configuration": None,
            "channels": channels, "raw": []}
    return {"file": str(path), "name": path.name, "source": "pcap", "header": {"format": info["format"], "hardware": info.get("hardware")},
            "start": start, "end": (start + timedelta(seconds=dur)) if start else None, "duration_s": dur,
            "metadata": meta, "counts": counts, "can": can, "eth": eth, "eth_status": [], "can_errors": [],
            "stats": {"packets": len(packets), "truncated": truncated},
            "bus_counts": {"CAN": len(can), "CAN errors": 0, "Ethernet": len(eth), "LIN": 0}}


def write_pcapng(path, eth_frames: list[dict], start: datetime | None, app: str = "diag-readout-analyzer") -> int:
    """Write Ethernet frames ({'ts' (s, relative), 'frame'}) as pcapng (e.g. to open BLF content in Wireshark)."""
    def opt(code, val: bytes):
        return struct.pack("<HH", code, len(val)) + val + b"\x00" * ((4 - len(val) % 4) % 4)

    def block(btype, body):
        ln = 12 + len(body)
        return struct.pack("<II", btype, ln) + body + struct.pack("<I", ln)

    t0 = start.timestamp() if start else 0.0
    out = [block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + opt(4, app.encode()) + opt(0, b"")),
           block(1, struct.pack("<HHI", 1, 0, 0) + opt(9, b"\x09") + opt(0, b""))]  # Ethernet, ns resolution
    n = 0
    for f in eth_frames:
        ticks = int(round((t0 + f["ts"]) * 1e9))
        data = f["frame"]
        out.append(block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data
                         + b"\x00" * ((4 - len(data) % 4) % 4)))
        n += 1
    Path(path).write_bytes(b"".join(out))
    return n
