"""Vector BLF reader (stdlib only).

Supports the file header (measurement start time), LOG_CONTAINER (zlib / uncompressed, objects may span
containers), object header v1/v2, and decodes the object types needed for diagnostic evidence:
CAN / CAN FD frames, CAN error frames, Ethernet frames, Ethernet status and APP_TEXT metadata
(CANoe writes the measurement setup - configuration file and channel list - as XML into APP_TEXT).
"""
import re
import struct
import zlib
from datetime import datetime, timedelta
from pathlib import Path

OBJ_NAMES = {
    1: "CAN_MESSAGE", 2: "CAN_ERROR", 3: "CAN_OVERLOAD", 4: "CAN_STATISTIC", 10: "LOG_CONTAINER",
    20: "LIN_MESSAGE", 57: "LIN_MESSAGE2", 65: "APP_TEXT", 71: "ETHERNET_FRAME", 73: "CAN_ERROR_EXT",
    86: "CAN_MESSAGE2", 100: "CAN_FD_MESSAGE", 101: "CAN_FD_MESSAGE_64", 103: "ETHERNET_STATUS",
    104: "CAN_FD_ERROR_64", 120: "ETHERNET_FRAME_EX", 121: "ETHERNET_FRAME_FORWARDED",
    122: "ETHERNET_ERROR_EX", 123: "ETHERNET_ERROR_FORWARDED",
}
CAN_FRAME_TYPES = {1, 86, 100, 101}
CAN_ERROR_TYPES = {2, 73, 104}
ETH_FRAME_TYPES = {71, 120, 121}
LIN_TYPES = {20, 57}
LINK_STATUS = {0: "unknown", 1: "link down", 2: "link up", 3: "negotiate", 4: "link error"}


class BlfError(Exception):
    pass


def _systemtime(b: bytes, off: int):
    y, mo, _dow, d, h, mi, s, ms = struct.unpack_from("<8H", b, off)
    if y == 0:
        return None
    try:
        return datetime(y, mo, d, h, mi, s, ms * 1000)
    except ValueError:
        return None


def read_header(data: bytes) -> dict:
    if data[:4] != b"LOGG":
        raise BlfError("not a BLF file (missing LOGG signature)")
    hsize = struct.unpack_from("<I", data, 4)[0]
    app_id, app_maj, app_min, app_build = data[8:12]
    file_size, uncompressed, obj_count = struct.unpack_from("<QQI", data, 16)
    return {"header_size": hsize, "application": {"id": app_id, "version": f"{app_maj}.{app_min}.{app_build}"},
            "file_size": file_size, "uncompressed_size": uncompressed, "object_count": obj_count,
            "start": _systemtime(data, 40), "last": _systemtime(data, 56)}


def _iter_raw(buf: bytes, pos: int, stats: dict):
    """Yield (obj_bytes) from buf starting at pos; returns leftover via StopIteration value."""
    n = len(buf)
    while pos + 16 <= n:
        if buf[pos:pos + 4] != b"LOBJ":
            nxt = buf.find(b"LOBJ", pos + 1)
            if nxt < 0:
                stats["resync_bytes"] += n - pos
                return n
            stats["resync_bytes"] += nxt - pos
            pos = nxt
            continue
        osize = struct.unpack_from("<I", buf, pos + 8)[0]
        if osize < 16:
            stats["bad_objects"] += 1
            pos += 4
            continue
        if pos + osize > n:
            return pos
        yield buf[pos:pos + osize]
        pos += osize
        if buf[pos:pos + 4] != b"LOBJ":
            pos += osize % 4  # BLF pads each object by (size % 4) bytes
    return pos


def iter_objects(data: bytes, stats: dict | None = None):
    """Yield dicts: type, name, ts (s, relative to measurement start), header_version, body (bytes)."""
    stats = stats if stats is not None else {}
    stats.setdefault("resync_bytes", 0)
    stats.setdefault("bad_objects", 0)
    stats.setdefault("containers", 0)
    hdr = read_header(data)
    stream = b""
    gen = _iter_raw(data, hdr["header_size"], stats)
    for raw in gen:
        otype = struct.unpack_from("<I", raw, 12)[0]
        if otype == 10:
            stats["containers"] += 1
            method = struct.unpack_from("<H", raw, 16)[0]
            payload = raw[32:]
            if method == 2:
                try:
                    payload = zlib.decompress(payload)
                except zlib.error:
                    stats["bad_objects"] += 1
                    continue
            elif method != 0:
                stats["bad_objects"] += 1
                continue
            stream += payload
            inner = _iter_raw(stream, 0, stats)
            while True:
                try:
                    obj = next(inner)
                except StopIteration as e:
                    stream = stream[e.value:]
                    break
                yield _decode_header(obj)
        else:
            yield _decode_header(raw)


def _decode_header(raw: bytes) -> dict:
    hsize, hver, osize, otype = struct.unpack_from("<HHII", raw, 4)
    flags = ts_raw = 0
    if hver == 1 and len(raw) >= 32:
        flags, _client, _over, ts_raw = struct.unpack_from("<IHHQ", raw, 16)
    elif hver == 2 and len(raw) >= 40:
        flags, _tss, _res, _over, ts_raw = struct.unpack_from("<IBBHQ", raw, 16)
    ts = ts_raw / 1e5 if flags & 0x1 else ts_raw / 1e9
    return {"type": otype, "name": OBJ_NAMES.get(otype, f"type {otype}"), "ts": ts, "header_version": hver,
            "body": raw[hsize:osize]}


def decode_can(o: dict) -> dict | None:
    b, t = o["body"], o["type"]
    try:
        if t in (1, 86):
            ch, fl, dlc, cid = struct.unpack_from("<HBBI", b, 0)
            data = b[8:8 + min(dlc, 8)]
            return {"channel": ch, "dir": "Tx" if fl & 1 else "Rx", "id": cid & 0x1FFFFFFF, "ext": bool(cid & 0x80000000),
                    "fd": False, "brs": False, "data": data}
        if t == 100:
            ch, fl, dlc, cid = struct.unpack_from("<HBBI", b, 0)
            valid, fd_flags = b[14], b[15]
            return {"channel": ch, "dir": "Tx" if fl & 1 else "Rx", "id": cid & 0x1FFFFFFF, "ext": bool(cid & 0x80000000),
                    "fd": bool(fd_flags & 0x01), "brs": bool(fd_flags & 0x02), "data": b[20:20 + valid]}
        if t == 101:
            ch, dlc, valid, _txc, cid = struct.unpack_from("<BBBBI", b, 0)
            fd_flags = struct.unpack_from("<I", b, 12)[0]
            direction = b[34]
            return {"channel": ch, "dir": "Tx" if direction == 1 else "Rx", "id": cid & 0x1FFFFFFF,
                    "ext": bool(cid & 0x80000000), "fd": bool(fd_flags & 0x1000), "brs": bool(fd_flags & 0x2000),
                    "data": b[40:40 + valid]}
    except struct.error:
        return None
    return None


def decode_eth(o: dict) -> dict | None:
    """Return {'channel','hw_channel','dir','frame'} where frame is the raw Ethernet II frame."""
    b, t = o["body"], o["type"]
    try:
        if t in (120, 121):
            _sl, _fl, ch, hwch = struct.unpack_from("<HHHH", b, 0)
            direction, flen = struct.unpack_from("<HH", b, 20)
            return {"channel": ch, "hw_channel": hwch, "dir": {0: "Rx", 1: "Tx", 2: "TxRq"}.get(direction, str(direction)),
                    "frame": b[32:32 + flen]}
        if t == 71:
            src, ch, dst = b[0:6], struct.unpack_from("<H", b, 6)[0], b[8:14]
            direction, etype, tpid, tci, plen = struct.unpack_from("<HHHHH", b, 14)
            for off in (24, 32):
                payload = b[off:off + plen]
                if etype != 0x0800 or (payload and payload[0] >> 4 == 4):
                    break
            vlan = struct.pack(">HH", tpid, tci) if tpid else b""
            return {"channel": ch, "hw_channel": None, "dir": {0: "Rx", 1: "Tx"}.get(direction, str(direction)),
                    "frame": dst + src + vlan + struct.pack(">H", etype) + payload}
    except struct.error:
        return None
    return None


def decode_eth_status(o: dict) -> dict | None:
    b = o["body"]
    if len(b) < 16:
        return None
    ch, flags, link, phy, duplex, mdi, conn, clock, pairs, hwch, bitrate = struct.unpack_from("<HHBBBBBBBBI", b, 0)
    return {"channel": ch, "hw_channel": hwch, "link": LINK_STATUS.get(link, str(link)),
            "bitrate_kbit": bitrate or None, "flags": flags}


def decode_app_text(o: dict) -> dict | None:
    b = o["body"]
    if len(b) < 16:
        return None
    source, reserved, tlen = struct.unpack_from("<III", b, 0)
    text = b[16:16 + tlen].decode("utf-8", "replace").rstrip("\x00")
    return {"source": source, "meta_kind": (reserved >> 24) & 0xFF, "text": text}


def parse_metadata(texts: list[str]) -> dict:
    """CANoe measurement metadata (XML in APP_TEXT): application, configuration file, channels."""
    out = {"application": None, "application_variant": None, "configuration": None, "channels": [], "raw": []}
    for t in texts:
        if "<?xml" not in t:
            continue
        out["raw"].append(t)
        m = re.search(r'<application\s+name="([^"]*)"\s+version="([^"]*)"[^>]*>([^<]*)</application>', t)
        if m:
            out["application"], out["application_variant"] = f"{m.group(1)} {m.group(2)}", m.group(3).strip()
        m = re.search(r'<configuration\s+file="([^"]*)"', t)
        if m:
            out["configuration"] = m.group(1)
        for c in re.finditer(r'<channel\s+number="([^"]*)"\s+type="([^"]*)"(?:\s+network="([^"]*)")?[^>]*>(.*?)</channel>', t, re.S):
            ports = re.findall(r'<eli name="port">([^<]*)</eli>', c.group(4))
            out["channels"].append({"number": c.group(1), "type": c.group(2), "network": c.group(3), "ports": ports})
    return out


def redact_metadata(xml: str) -> str:
    """Remove host-specific details (user, computer, local path) before showing metadata in a report."""
    xml = re.sub(r'\s+path="[^"]*"', ' path="..."', xml)
    xml = re.sub(r'<user\s[^>]*/>', '<user ... />', xml)
    return xml


def load(path) -> dict:
    """Read a BLF file completely: header, metadata, per-type counts and decoded frames."""
    path = Path(path)
    data = path.read_bytes()
    stats: dict = {}
    hdr = read_header(data)
    counts: dict[str, int] = {}
    can, eth, status, texts, errors = [], [], [], [], []
    last_ts = 0.0
    for o in iter_objects(data, stats):
        counts[o["name"]] = counts.get(o["name"], 0) + 1
        last_ts = max(last_ts, o["ts"])
        t = o["type"]
        if t in CAN_FRAME_TYPES:
            c = decode_can(o)
            if c:
                c["ts"] = o["ts"]
                can.append(c)
        elif t in CAN_ERROR_TYPES:
            errors.append({"ts": o["ts"], "type": o["name"]})
        elif t in ETH_FRAME_TYPES:
            e = decode_eth(o)
            if e:
                e["ts"] = o["ts"]
                eth.append(e)
        elif t == 103:
            s = decode_eth_status(o)
            if s:
                s["ts"] = o["ts"]
                status.append(s)
        elif t == 65:
            a = decode_app_text(o)
            if a:
                texts.append(a["text"])
    meta = parse_metadata(texts)
    start = hdr["start"]
    stats["can_fd_frames"] = sum(1 for c in can if c.get("fd"))
    stats["can_classic_frames"] = len(can) - stats["can_fd_frames"]
    return {"file": str(path), "name": path.name, "header": hdr, "start": start,
            "end": (start + timedelta(seconds=last_ts)) if start else None, "duration_s": last_ts,
            "metadata": meta, "counts": counts, "can": can, "eth": eth, "eth_status": status, "can_errors": errors,
            "stats": stats,
            "bus_counts": {"CAN": len(can), "CAN errors": len(errors), "Ethernet": len(eth),
                           "LIN": sum(counts.get(OBJ_NAMES[x], 0) for x in LIN_TYPES)}}


def abs_time(log: dict, ts: float):
    return log["start"] + timedelta(seconds=ts) if log.get("start") else None
