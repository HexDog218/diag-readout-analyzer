"""Ethernet / IPv4 / IPv6 / UDP / TCP decoding and DoIP (ISO 13400-2) message extraction.

TCP streams are reassembled per direction; the same frame captured twice (e.g. CANoe GlobalStack + the
real port) is de-duplicated by TCP sequence number. UDP duplicates are removed within a 50 ms window.
"""
import ipaddress
import struct

DOIP_PORT = 13400
DOIP_TLS_PORT = 3496

PAYLOAD_TYPES = {
    0x0000: "Generic DoIP header NACK", 0x0001: "Vehicle Identification Request",
    0x0002: "Vehicle Identification Request (EID)", 0x0003: "Vehicle Identification Request (VIN)",
    0x0004: "Vehicle Announcement / Identification Response", 0x0005: "Routing Activation Request",
    0x0006: "Routing Activation Response", 0x0007: "Alive Check Request", 0x0008: "Alive Check Response",
    0x4001: "Entity Status Request", 0x4002: "Entity Status Response",
    0x4003: "Diagnostic Power Mode Request", 0x4004: "Diagnostic Power Mode Response",
    0x8001: "Diagnostic Message", 0x8002: "Diagnostic Message ACK", 0x8003: "Diagnostic Message NACK",
}
RA_CODES = {
    0x00: "denied: unknown source address", 0x01: "denied: all sockets registered", 0x02: "denied: SA differs from socket",
    0x03: "denied: SA already active", 0x04: "denied: missing authentication", 0x05: "denied: rejected confirmation",
    0x06: "denied: unsupported activation type", 0x07: "denied: TLS required", 0x10: "success",
    0x11: "success, confirmation required",
}
DIAG_NACK = {
    0x02: "invalid source address", 0x03: "unknown target address", 0x04: "diagnostic message too large",
    0x05: "out of memory", 0x06: "target unreachable", 0x07: "unknown network", 0x08: "transport protocol error",
}
HDR_NACK = {0x00: "incorrect pattern", 0x01: "unknown payload type", 0x02: "message too large",
            0x03: "out of memory", 0x04: "invalid payload length"}


def parse_frame(frame: bytes) -> dict | None:
    """Ethernet II (+VLAN) -> IP -> UDP/TCP. Returns None for non-IP frames, dict with 'arp' for ARP."""
    if len(frame) < 14:
        return None
    etype = struct.unpack_from(">H", frame, 12)[0]
    off = 14
    while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
        etype = struct.unpack_from(">H", frame, off + 2)[0]
        off += 4
    p = frame[off:]
    if etype == 0x0806 and len(p) >= 28:
        return {"arp": True, "op": p[7], "sender_ip": str(ipaddress.IPv4Address(p[14:18])),
                "target_ip": str(ipaddress.IPv4Address(p[24:28]))}
    if etype == 0x0800 and len(p) >= 20:
        ihl = (p[0] & 0x0F) * 4
        total = struct.unpack_from(">H", p, 2)[0]
        proto, src, dst = p[9], str(ipaddress.IPv4Address(p[12:16])), str(ipaddress.IPv4Address(p[16:20]))
        l4 = p[ihl:total] if total >= ihl else p[ihl:]
    elif etype == 0x86DD and len(p) >= 40:
        plen = struct.unpack_from(">H", p, 4)[0]
        proto, src, dst = p[6], str(ipaddress.IPv6Address(p[8:24])), str(ipaddress.IPv6Address(p[24:40]))
        l4 = p[40:40 + plen]
    else:
        return None
    if proto == 17 and len(l4) >= 8:
        sp, dp, ulen = struct.unpack_from(">HHH", l4, 0)
        return {"proto": "UDP", "src": src, "dst": dst, "sport": sp, "dport": dp, "payload": l4[8:ulen] if ulen >= 8 else l4[8:]}
    if proto == 6 and len(l4) >= 20:
        sp, dp, seq, ack = struct.unpack_from(">HHII", l4, 0)
        doff = (l4[12] >> 4) * 4
        flags = l4[13]
        return {"proto": "TCP", "src": src, "dst": dst, "sport": sp, "dport": dp, "seq": seq, "ack": ack, "flags": flags,
                "payload": l4[doff:]}
    return None


def decode_doip(msg: bytes) -> dict:
    ver, inv, ptype, plen = struct.unpack_from(">BBHI", msg, 0)
    p = msg[8:8 + plen]
    d = {"version": ver, "ptype": ptype, "ptype_name": PAYLOAD_TYPES.get(ptype, f"0x{ptype:04X}"), "payload": p,
         "raw": msg[:8 + plen], "valid_header": (ver ^ 0xFF) == inv}
    if ptype == 0x0004 and len(p) >= 32:
        d.update(vin=p[0:17], la=struct.unpack_from(">H", p, 17)[0], eid=p[19:25], gid=p[25:31], far=p[31],
                 sync=p[32] if len(p) > 32 else None)
    elif ptype == 0x0005 and len(p) >= 7:
        d.update(sa=struct.unpack_from(">H", p, 0)[0], activation_type=p[2])
    elif ptype == 0x0006 and len(p) >= 9:
        tester, entity = struct.unpack_from(">HH", p, 0)
        d.update(tester=tester, entity=entity, code=p[4], code_text=RA_CODES.get(p[4], f"0x{p[4]:02X}"))
    elif ptype in (0x8001, 0x8002, 0x8003) and len(p) >= 4:
        sa, ta = struct.unpack_from(">HH", p, 0)
        d.update(sa=sa, ta=ta)
        if ptype == 0x8001:
            d["uds"] = p[4:]
        else:
            d["code"] = p[4] if len(p) > 4 else None
            d["prev"] = p[5:]
            if ptype == 0x8003 and d["code"] is not None:
                d["code_text"] = DIAG_NACK.get(d["code"], f"0x{d['code']:02X}")
    elif ptype == 0x0000 and p:
        d.update(code=p[0], code_text=HDR_NACK.get(p[0], f"0x{p[0]:02X}"))
    return d


def mask_vin(raw: bytes, d: dict) -> bytes:
    """Replace the VIN bytes of an announcement in the raw DoIP message with '#'."""
    if d.get("ptype") == 0x0004 and len(raw) >= 8 + 17:
        return raw[:8] + b"#" * 17 + raw[25:]
    return raw


def _drain_doip_buf(st: dict, ts: float, flow: tuple, msgs: list):
    src, sport, dst, dport = flow
    buf = st["buf"]
    while len(buf) >= 8:
        ver, inv, ptype, plen = struct.unpack_from(">BBHI", buf, 0)
        if (ver ^ 0xFF) != inv or plen > 0x400000 or ver not in (0x01, 0x02, 0x03, 0xFF):
            # Try to resync to the next valid DoIP header in buffer
            found = -1
            for i in range(1, len(buf) - 7):
                v, iv, pt, pl = struct.unpack_from(">BBHI", buf, i)
                if (v ^ 0xFF) == iv and v in (0x01, 0x02, 0x03, 0xFF) and pt in PAYLOAD_TYPES and pl <= 0x400000:
                    found = i
                    break
            if found < 0:
                buf = buf[-7:]  # keep tail bytes in case a header starts at the end
                break
            buf = buf[found:]
            continue
        if len(buf) < 8 + plen:
            break
        d = decode_doip(buf[:8 + plen])
        buf = buf[8 + plen:]
        msgs.append({"ts": ts, "transport": "TCP", "src": src, "dst": dst, "sport": sport, "dport": dport, **d})
    st["buf"] = buf


def _consume_ooo(st: dict, ts: float, flow: tuple, msgs: list):
    """Append any buffered out-of-order TCP segments that now connect to st['next']."""
    ooo = st["ooo"]
    progressed = True
    while progressed and ooo:
        progressed = False
        for seq in list(ooo):
            seg_ts, seg_data = ooo[seq]
            rel = (seq - st["next"]) & 0xFFFFFFFF
            if rel == 0:
                del ooo[seq]
                st["buf"] += seg_data
                st["next"] = (st["next"] + len(seg_data)) & 0xFFFFFFFF
                _drain_doip_buf(st, seg_ts, flow, msgs)
                progressed = True
            elif rel >= 0x80000000:
                del ooo[seq]
                overlap = (st["next"] - seq) & 0xFFFFFFFF
                if overlap < len(seg_data):
                    rem = seg_data[overlap:]
                    st["buf"] += rem
                    st["next"] = (st["next"] + len(rem)) & 0xFFFFFFFF
                    _drain_doip_buf(st, seg_ts, flow, msgs)
                    progressed = True


def _flush_ooo(st: dict, flow: tuple, msgs: list):
    """When a gap cannot be filled (end of stream / buffer cap), jump to the earliest OOO segment."""
    ooo = st["ooo"]
    while ooo:
        nxt_seq = min(ooo, key=lambda s: (s - st["next"]) & 0xFFFFFFFF)
        seg_ts, seg_data = ooo.pop(nxt_seq)
        st["buf"] = seg_data
        st["next"] = (nxt_seq + len(seg_data)) & 0xFFFFFFFF
        _drain_doip_buf(st, seg_ts, flow, msgs)
        _consume_ooo(st, seg_ts, flow, msgs)


def extract(eth_frames: list[dict]) -> dict:
    """From decoded BLF/PCAP Ethernet frames -> DoIP messages, TCP connection events, ARP, TLS hints."""
    msgs, conns, arps, tls, other_udp = [], [], [], [], []
    streams: dict[tuple, dict] = {}
    seen_udp: dict[tuple, float] = {}
    seen_syn: set = set()
    for f in eth_frames:
        pk = parse_frame(f["frame"])
        if not pk:
            continue
        ts = f["ts"]
        if pk.get("arp"):
            key = ("arp", pk["op"], pk["sender_ip"], pk["target_ip"])
            if ts - seen_udp.get(key, -1e9) > 0.05:
                arps.append({"ts": ts, **pk})
            seen_udp[key] = ts
            continue
        ports = (pk["sport"], pk["dport"])
        if DOIP_TLS_PORT in ports:
            tls.append({"ts": ts, "src": pk["src"], "dst": pk["dst"], "proto": pk["proto"]})
            continue
        if pk["proto"] == "UDP":
            if DOIP_PORT not in ports:
                other_udp.append({"ts": ts, "src": pk["src"], "dst": pk["dst"], "sport": pk["sport"], "dport": pk["dport"]})
                continue
            key = (pk["src"], pk["dst"], pk["sport"], pk["dport"], bytes(pk["payload"]))
            if ts - seen_udp.get(key, -1e9) <= 0.05:
                seen_udp[key] = ts
                continue
            seen_udp[key] = ts
            for d in _split_doip(pk["payload"]):
                msgs.append({"ts": ts, "transport": "UDP", "src": pk["src"], "dst": pk["dst"],
                             "sport": pk["sport"], "dport": pk["dport"], **d})
            continue
        if DOIP_PORT not in ports:
            continue
        flow = (pk["src"], pk["sport"], pk["dst"], pk["dport"])
        if pk["flags"] & 0x02:  # SYN
            k = (flow, pk["seq"], pk["flags"])
            if k not in seen_syn:
                seen_syn.add(k)
                conns.append({"ts": ts, "src": pk["src"], "dst": pk["dst"], "sport": pk["sport"], "dport": pk["dport"],
                              "event": "SYN-ACK" if pk["flags"] & 0x10 else "SYN"})
                if flow in streams and streams[flow]["ooo"]:
                    _flush_ooo(streams[flow], flow, msgs)
                streams[flow] = {"next": (pk["seq"] + 1) & 0xFFFFFFFF, "buf": b"", "ooo": {}}
            continue
        if pk["flags"] & 0x05:  # FIN / RST
            k = (flow, pk["seq"], pk["flags"])
            if k not in seen_syn:
                seen_syn.add(k)
                conns.append({"ts": ts, "src": pk["src"], "dst": pk["dst"], "sport": pk["sport"], "dport": pk["dport"],
                              "event": "RST" if pk["flags"] & 0x04 else "FIN"})
        data = pk["payload"]
        if not data:
            if (pk["flags"] & 0x05) and flow in streams and streams[flow]["ooo"]:
                _flush_ooo(streams[flow], flow, msgs)
            continue
        st = streams.setdefault(flow, {"next": pk["seq"], "buf": b"", "ooo": {}})
        rel = (pk["seq"] - st["next"]) & 0xFFFFFFFF
        if rel >= 0x80000000:  # retransmission / duplicate (seq before expected)
            overlap = (st["next"] - pk["seq"]) & 0xFFFFFFFF
            if overlap >= len(data):
                continue
            data = data[overlap:]
            st["buf"] += data
            st["next"] = (st["next"] + len(data)) & 0xFFFFFFFF
            _drain_doip_buf(st, ts, flow, msgs)
            _consume_ooo(st, ts, flow, msgs)
        elif rel == 0:
            st["buf"] += data
            st["next"] = (st["next"] + len(data)) & 0xFFFFFFFF
            _drain_doip_buf(st, ts, flow, msgs)
            _consume_ooo(st, ts, flow, msgs)
        elif rel < 0x100000:  # out-of-order future segment: buffer it
            prev = st["ooo"].get(pk["seq"])
            if prev is None or len(data) > len(prev[1]):
                st["ooo"][pk["seq"]] = (ts, data)
            if len(st["ooo"]) > 64:
                _flush_ooo(st, flow, msgs)
        else:  # large jump / unrecovered gap: resync
            _flush_ooo(st, flow, msgs)
            st["buf"] = data
            st["next"] = (pk["seq"] + len(data)) & 0xFFFFFFFF
            _drain_doip_buf(st, ts, flow, msgs)
        if (pk["flags"] & 0x05) and st["ooo"]:
            _flush_ooo(st, flow, msgs)
    for flow, st in streams.items():
        if st["ooo"]:
            _flush_ooo(st, flow, msgs)
    msgs.sort(key=lambda m: m["ts"])
    return {"messages": msgs, "connections": conns, "arp": arps, "tls": tls, "other_udp": other_udp}


def _split_doip(p: bytes):
    pos = 0
    while pos + 8 <= len(p):
        plen = struct.unpack_from(">I", p, pos + 4)[0]
        if pos + 8 + plen > len(p):
            break
        yield decode_doip(p[pos:pos + 8 + plen])
        pos += 8 + plen
