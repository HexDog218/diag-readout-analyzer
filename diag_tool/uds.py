"""UDS (ISO 14229) naming, request/response pairing, and ISO-TP (ISO 15765-2) reassembly for CAN."""

SIDS = {
    0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x14: "ClearDiagnosticInformation", 0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier", 0x23: "ReadMemoryByAddress", 0x27: "SecurityAccess", 0x28: "CommunicationControl",
    0x29: "Authentication", 0x2E: "WriteDataByIdentifier", 0x2F: "InputOutputControlByIdentifier", 0x31: "RoutineControl",
    0x34: "RequestDownload", 0x36: "TransferData", 0x37: "RequestTransferExit", 0x3E: "TesterPresent",
    0x85: "ControlDTCSetting",
}
NRCS = {
    0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat", 0x14: "responseTooLong", 0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect", 0x24: "requestSequenceError", 0x25: "noResponseFromSubnetComponent",
    0x26: "failurePreventsExecutionOfRequestedAction", 0x31: "requestOutOfRange", 0x33: "securityAccessDenied",
    0x34: "authenticationRequired", 0x35: "invalidKey", 0x36: "exceededNumberOfAttempts", 0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted", 0x72: "generalProgrammingFailure", 0x78: "requestCorrectlyReceived-ResponsePending",
    0x7E: "subFunctionNotSupportedInActiveSession", 0x7F: "serviceNotSupportedInActiveSession",
}


def describe(data: bytes) -> str:
    if not data:
        return ""
    sid = data[0]
    if sid == 0x7F and len(data) >= 3:
        nrc_name = NRCS.get(data[2], "vehicleManufacturerSpecific" if 0xF0 <= data[2] <= 0xFE else "")
        return f"NRC 0x{data[2]:02X} {nrc_name} (for {SIDS.get(data[1], hex(data[1]))})"
    if sid in SIDS:
        s = SIDS[sid]
        if sid in (0x22, 0x2E) and len(data) >= 3:
            s += f" DID {data[1]:02X}{data[2]:02X}"
        return s
    if sid - 0x40 in SIDS:
        s = SIDS[sid - 0x40] + " +"
        if sid in (0x62, 0x6E) and len(data) >= 3:
            s += f" DID {data[1]:02X}{data[2]:02X}"
        return s
    return f"SID 0x{sid:02X}"


def is_tester_present(data: bytes) -> bool:
    return bool(data) and data[0] in (0x3E, 0x7E)


def classify_response(req: bytes, resp: bytes) -> str:
    """'positive' / 'pending' / 'negative' / 'unrelated'."""
    if not req or not resp:
        return "unrelated"
    if resp[0] == req[0] + 0x40:
        return "positive"
    if resp[0] == 0x7F and len(resp) >= 3 and resp[1] == req[0]:
        return "pending" if resp[2] == 0x78 else "negative"
    return "unrelated"


def pair(requests: list[dict], responses: list[dict], timeout: float = 10.0) -> list[dict]:
    """Pair UDS requests with responses (both lists of {'ts','uds'} sorted by ts, same address pair).

    Returns one transaction per request: result positive / negative (NRC) / no response.
    """
    out = []
    ri = 0
    resp_sorted = sorted(responses, key=lambda r: r["ts"])
    req_sorted = sorted(requests, key=lambda r: r["ts"])
    for i, rq in enumerate(req_sorted):
        nxt = req_sorted[i + 1]["ts"] if i + 1 < len(req_sorted) else float("inf")
        tx = {"req": rq, "final": None, "pending": 0, "result": "no response"}
        while ri < len(resp_sorted) and resp_sorted[ri]["ts"] < rq["ts"]:
            ri += 1
        j = ri
        while j < len(resp_sorted) and resp_sorted[j]["ts"] <= min(nxt, rq["ts"] + timeout) + 1e-6:
            c = classify_response(rq["uds"], resp_sorted[j]["uds"])
            if c == "pending":
                tx["pending"] += 1
            elif c in ("positive", "negative"):
                tx["final"], tx["result"] = resp_sorted[j], c
                break
            j += 1
        out.append(tx)
    return out


def isotp_reassemble(frames: list[dict], ext_addr: int | None = None) -> list[dict]:
    """frames: CAN frames of ONE CAN ID ({'ts','data',...}) -> list of complete ISO-TP messages.

    Flow-control frames are reported with 'fc': True. Supports classic, CAN FD (escape) lengths,
    and ISO 15765-2 extended addressing (ext_addr = N_TA byte in data[0]).
    """
    out, cur = [], None
    for f in frames:
        d = f["data"]
        if ext_addr is not None:
            if len(d) < 2 or d[0] != ext_addr:
                continue
            d = d[1:]
        if not d:
            continue
        pci = d[0] >> 4
        if pci == 0:
            ln, start = (d[0] & 0x0F, 1)
            if ln == 0 and len(d) > 1:
                ln, start = d[1], 2
            if ln == 0 or start + ln > len(d):
                continue
            out.append({"ts": f["ts"], "data": bytes(d[start:start + ln]), "frames": 1})
            cur = None
        elif pci == 1:
            ln, start = ((d[0] & 0x0F) << 8 | d[1], 2) if len(d) > 1 else (0, 2)
            if ln == 0 and len(d) >= 6:
                ln, start = int.from_bytes(d[2:6], "big"), 6
            if ln <= 0:
                continue
            cur = {"ts0": f["ts"], "len": ln, "data": bytearray(d[start:]), "sn": 1, "frames": 1}
        elif pci == 2 and cur is not None:
            if (d[0] & 0x0F) != cur["sn"] & 0x0F:
                cur = None
                continue
            cur["data"] += d[1:]
            cur["sn"] += 1
            cur["frames"] += 1
            if len(cur["data"]) >= cur["len"]:
                out.append({"ts": f["ts"], "data": bytes(cur["data"][:cur["len"]]), "frames": cur["frames"]})
                cur = None
        elif pci == 3:
            out.append({"ts": f["ts"], "data": bytes(d[:3]), "fc": True, "frames": 1})
    return out


def _looks_like_uds(data: bytes) -> bool:
    if not data:
        return False
    sid = data[0]
    if sid in SIDS or (sid - 0x40) in SIDS:
        return True
    return sid == 0x7F and len(data) >= 3 and data[1] in SIDS


def isotp_auto(frames: list[dict]) -> tuple[list[dict], int | None]:
    """Decode ISO-TP frames when addressing mode is unknown (normal vs extended N_TA in byte 0)."""
    norm = isotp_reassemble(frames)
    norm_u = [m for m in norm if not m.get("fc")]
    if norm_u and any(_looks_like_uds(m["data"]) for m in norm_u):
        return norm, None
    first_bytes = {f["data"][0] for f in frames if len(f.get("data", b"")) >= 2}
    if len(first_bytes) == 1:
        ea = next(iter(first_bytes))
        ext = isotp_reassemble(frames, ext_addr=ea)
        ext_u = [m for m in ext if not m.get("fc")]
        if ext_u and any(_looks_like_uds(m["data"]) for m in ext_u):
            return ext, ea
    return norm, None
