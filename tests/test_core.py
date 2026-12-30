import io
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import diag_analyzer  # noqa: E402
from diag_tool import analyze, blf, catalog, cdd, docx, net, pdx, pipeline, report, uds  # noqa: E402

FAKE_VIN = b"FAKEVIN0000000001"
TESTER_IP, IC_IP = bytes([169, 254, 160, 35]), bytes([169, 254, 17, 97])


# ---------------------------------------------------------------- builders
def blf_object(otype: int, ts_ns: int, body: bytes) -> bytes:
    hdr = struct.pack("<4sHHII", b"LOBJ", 32, 1, 32 + len(body), otype) + struct.pack("<IHHQ", 2, 0, 0, ts_ns)
    obj = hdr + body
    return obj + b"\x00" * (len(obj) % 4)


def blf_file(objects: list[bytes], start=datetime(2026, 12, 4, 9, 0, 0), split: int = 2) -> bytes:
    """Objects are packed into zlib LOG_CONTAINERs; the stream is split so that objects span containers."""
    stream = b"".join(objects)
    parts = [stream[i:i + max(1, len(stream) // split + 1)] for i in range(0, len(stream), max(1, len(stream) // split + 1))]
    body = b""
    for p in parts:
        comp = zlib.compress(p)
        c = struct.pack("<4sHHII", b"LOBJ", 16, 1, 32 + len(comp), 10) + struct.pack("<HHIII", 2, 0, 0, len(p), 0) + comp
        body += c + b"\x00" * (len(c) % 4)
    st = struct.pack("<8H", start.year, start.month, 0, start.day, start.hour, start.minute, start.second, 0)
    hdr = struct.pack("<4sI", b"LOGG", 144) + bytes([1, 17, 6, 5, 4, 2, 0, 0]) + struct.pack("<QQII", 144 + len(body), 0, len(objects), 0)
    hdr += st + st
    hdr += b"\x00" * (144 - len(hdr))
    return hdr + body


def app_text(xml: str) -> bytes:
    t = xml.encode()
    return struct.pack("<IIII", 2, (2 << 24) | len(t), len(t), 0) + t


def can_frame(cid: int, data: bytes, tx=False) -> bytes:
    return struct.pack("<HBBI", 1, 1 if tx else 0, len(data), cid) + data.ljust(8, b"\x00")


def eth_frame_ex(frame: bytes) -> bytes:
    return struct.pack("<HHHHQIHHII", 32, 0, 1, 2, 0, 0, 0, len(frame), 0, 0) + frame


def ip_udp(src, dst, sport, dport, payload) -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, src, dst)
    return b"\xff" * 6 + b"\x02" * 6 + b"\x08\x00" + ip + udp


def ip_tcp(src, dst, sport, dport, seq, payload, flags=0x18) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 1024, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, src, dst)
    return b"\x02" * 6 + b"\x03" * 6 + b"\x08\x00" + ip + tcp


def doip(ptype: int, payload: bytes) -> bytes:
    return struct.pack(">BBHI", 2, 0xFD, ptype, len(payload)) + payload


SETUP_ETH_ONLY = ('<?xml version="1.0"?><general version="1"><general_properties><configuration file="Eth.cfg" path="C:\\secret\\"></configuration>'
                  '<user name="someone" computer="PC1" /><application name="CANoe" version="17.6.5">CANoe.CAN.LIN.Ethernet /pro</application>'
                  '</general_properties></general>')
CHANNELS_ETH_ONLY = ('<?xml version="1.0"?><channels version="1"><channel number="1" type="Ethernet" network="Ethernet1"><channel_properties>'
                     '<elist name="ports"><eli name="port">name=Port1;hwchannel=1;simulated=0</eli></elist></channel_properties></channel></channels>')


def make_trace() -> bytes:
    """DoIP: cluster (0x1161) announces, routing activation, 22 F1 21 with segmented response; duplicate frames; no CAN."""
    ann = doip(0x0004, FAKE_VIN + b"\x11\x61" + b"\x3c" * 6 + b"\x3c" * 6 + b"\x00")
    rq = doip(0x8001, b"\x0e\xf8\x11\x61" + bytes.fromhex("22f121"))
    rs = doip(0x8001, b"\x11\x61\x0e\xf8" + bytes.fromhex("62f121") + b"1111111111")
    ra_rq = doip(0x0005, b"\x0e\xf8\x00\x00\x00\x00\x00")
    ra_rs = doip(0x0006, b"\x0e\xf8\x11\x61\x10\x00\x00\x00\x00")
    objs = [
        blf_object(65, 0, app_text(SETUP_ETH_ONLY)), blf_object(65, 0, app_text(CHANNELS_ETH_ONLY)),
        blf_object(120, 1_000_000_000, eth_frame_ex(ip_udp(TESTER_IP, b"\xff" * 4, 50000, 13400, b"\xff\x00\x00\x01\x00\x00\x00\x00"))),
        blf_object(120, 1_100_000_000, eth_frame_ex(ip_udp(IC_IP, TESTER_IP, 13400, 50000, ann))),
        blf_object(120, 2_000_000_000, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 13400, 100, b"", flags=0x02))),
        blf_object(120, 2_000_100_000, eth_frame_ex(ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 500, b"", flags=0x12))),
        blf_object(120, 2_001_000_000, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 13400, 101, ra_rq))),
        blf_object(120, 2_002_000_000, eth_frame_ex(ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 501, ra_rs))),
        blf_object(120, 2_010_000_000, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 13400, 101 + len(ra_rq), rq))),
        # same request captured twice (mirrored port) -> must be de-duplicated
        blf_object(120, 2_010_000_500, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 13400, 101 + len(ra_rq), rq))),
        # response split over two TCP segments
        blf_object(120, 2_050_000_000, eth_frame_ex(ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 501 + len(ra_rs), rs[:10]))),
        blf_object(120, 2_051_000_000, eth_frame_ex(ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 511 + len(ra_rs), rs[10:]))),
    ]
    return blf_file(objs)


CDD_TEMPLATE = """<?xml version='1.0' encoding='utf-8'?><CANDELA dtdvers='20.0.10'>
<ENUMDEF id='_1' v='{can}'><NAME><TUV xml:lang='en-US'>Diagnostic CAN</TUV></NAME><QUAL>CAN_D</QUAL>
<ETAG v='0'><TUV xml:lang='en-US'>not supported</TUV></ETAG><ETAG v='1'><TUV xml:lang='en-US'>supported</TUV></ETAG></ENUMDEF>
<ENUMDEF id='_2' v='3'><NAME><TUV xml:lang='en-US'>CANBaudrate</TUV></NAME><QUAL>CAN_D.CP_BAUDRATE</QUAL>
<ETAG v='2'><TUV xml:lang='en-US'>250000</TUV></ETAG><ETAG v='3'><TUV xml:lang='en-US'>500000</TUV></ETAG></ENUMDEF>
<UNSDEF id='_3' v='0'><NAME><TUV xml:lang='en-US'>Req</TUV></NAME><QUAL>CAN_D.CP_REQUEST_CANIDENTIFIER</QUAL></UNSDEF>
<UNSDEF id='_4' v='0'><NAME><TUV xml:lang='en-US'>Resp</TUV></NAME><QUAL>CAN_D.CP_RESPONSE_CANIDENTIFIER</QUAL></UNSDEF>
<ENUMDEF id='_5' v='{doip}'><NAME><TUV xml:lang='en-US'>Ethernet DoIP</TUV></NAME><QUAL>Ethernet_DoIP</QUAL>
<ETAG v='0'><TUV xml:lang='en-US'>not supported</TUV></ETAG><ETAG v='1'><TUV xml:lang='en-US'>supported</TUV></ETAG></ENUMDEF>
<UNSDEF id='_6' v='1'><NAME><TUV xml:lang='en-US'>LA</TUV></NAME><QUAL>Ethernet_DoIP.CP_DoIPLogicalEcuAddress</QUAL></UNSDEF>
<UNSDEF id='_7' v='1'><NAME><TUV xml:lang='en-US'>GW</TUV></NAME><QUAL>Ethernet_DoIP.CP_DoIPLogicalGatewayAddress</QUAL></UNSDEF>
<UNSDEF id='_8' v='3832'><NAME><TUV xml:lang='en-US'>Tester</TUV></NAME><QUAL>Ethernet_DoIP.CP_DoIPLogicalTesterAddress</QUAL></UNSDEF>
<ECU id='_9'><NAME><TUV xml:lang='en-US'>{name}</TUV></NAME><QUAL>{name}</QUAL>
<UNS attrref='_3' v='{req}'/><UNS attrref='_4' v='{resp}'/><UNS attrref='_6' v='{la}'/><UNS attrref='_7' v='{la}'/>
<VAR id='_10'><QUAL>{name}_V1</QUAL></VAR></ECU></CANDELA>"""


def write_cdd(d: Path, name, can, doip_, req=0, resp=0, la=1) -> Path:
    p = d / f"{name}.cdd"
    p.write_text(CDD_TEMPLATE.format(name=name, can=can, doip=doip_, req=req, resp=resp, la=la), encoding="utf-8")
    return p


def write_pdx(d: Path) -> Path:
    cs = ('<COMPARAM-SUBSET><COMPLEX-COMPARAM ID="x" ALLOW-MULTIPLE-VALUES="true"><SHORT-NAME>CP_UniqueRespIdTable</SHORT-NAME>'
          + "".join(f'<COMPARAM ID="c{i}"><SHORT-NAME>{n}</SHORT-NAME></COMPARAM>' for i, n in enumerate(
              ["CP_CanPhysReqExtAddr", "CP_CanPhysReqFormat", "CP_CanPhysReqId", "CP_CanRespUSDTExtAddr", "CP_CanRespUSDTFormat",
               "CP_CanRespUSDTId", "CP_CanRespUUDTExtAddr", "CP_CanRespUUDTFormat", "CP_CanRespUUDTId", "CP_ECULayerShortName"]))
          + '</COMPLEX-COMPARAM><COMPARAM ID="b"><SHORT-NAME>CP_Baudrate</SHORT-NAME><PHYSICAL-DEFAULT-VALUE>500000</PHYSICAL-DEFAULT-VALUE></COMPARAM></COMPARAM-SUBSET>')
    pt = '<ODX MODEL-VERSION="2.2.0"><PROTOCOL ID="PT.UDS_CAN_D"><SHORT-NAME>UDS_CAN_D</SHORT-NAME></PROTOCOL></ODX>'
    fg = ('<ODX MODEL-VERSION="2.2.0"><FUNCTIONAL-GROUP ID="FG.FGL_UDS_CAN_D"><SHORT-NAME>FGL_UDS_CAN_D</SHORT-NAME>'
          '<PARENT-REFS><PARENT-REF ID-REF="PT.UDS_CAN_D"/></PARENT-REFS></FUNCTIONAL-GROUP></ODX>')
    vals = "".join(f"<SIMPLE-VALUE>{v}</SIMPLE-VALUE>" for v in ["0", "f", "1547", "0", "f", "1419", "0", "f", "4294967295", "ECU_CAN"])
    bv = ('<ODX MODEL-VERSION="2.2.0"><BASE-VARIANT ID="BV.ECU_CAN"><SHORT-NAME>ECU_CAN</SHORT-NAME>'
          '<COMPARAM-REFS><COMPARAM-REF ID-REF="ISO_15765_2.CP_UniqueRespIdTable"><COMPLEX-VALUE>' + vals +
          '</COMPLEX-VALUE><PROTOCOL-SNREF SHORT-NAME="UDS_CAN_D"/></COMPARAM-REF></COMPARAM-REFS>'
          '<PARENT-REFS><PARENT-REF ID-REF="FG.FGL_UDS_CAN_D"/></PARENT-REFS></BASE-VARIANT>'
          '<ECU-VARIANT ID="EV.ECU_CAN_1"><SHORT-NAME>ECU_CAN_1</SHORT-NAME><PARENT-REFS><PARENT-REF ID-REF="BV.ECU_CAN"/></PARENT-REFS></ECU-VARIANT></ODX>')
    p = d / "ECU_CAN_09.04.04.pdx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("ISO_15765_2.odx-cs", cs)
        z.writestr("UDS_CAN_D.odx-d", pt)
        z.writestr("FGL_UDS_CAN_D.odx-d", fg)
        z.writestr("ECU_CAN_09.04.04.odx-d", bv)
        z.writestr("index.xml", "<CATALOG/>")
    return p


# ---------------------------------------------------------------- tests
class ZipExtractionTest(unittest.TestCase):
    def test_sibling_prefix_cannot_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "input.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("inside/data.txt", "safe")
                z.writestr("../input_other/escaped.txt", "unsafe")
            target = pipeline.extract_zip(archive, root / "work")
            self.assertEqual((target / "inside" / "data.txt").read_text(), "safe")
            self.assertFalse((root / "work" / "input_other" / "escaped.txt").exists())


class CommandLineTest(unittest.TestCase):
    def test_reference_and_short_alias(self):
        for option in ("--reference", "--ref"):
            for command, handler, args in (("analyze", "cmd_analyze", []), ("pcap", "cmd_pcap", ["trace.pcap"])):
                with self.subTest(option=option, command=command), mock.patch.object(diag_analyzer, handler) as run:
                    diag_analyzer.main([command, *args, option, "ecu.cdd"])
                    self.assertEqual(run.call_args.args[0].reference, ["ecu.cdd"])


class BlfTest(unittest.TestCase):
    def test_objects_across_containers_and_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.blf"
            p.write_bytes(make_trace())
            log = blf.load(p)
        self.assertEqual(log["start"], datetime(2026, 12, 4, 9, 0, 0))
        self.assertEqual(log["bus_counts"]["CAN"], 0)
        self.assertEqual(log["bus_counts"]["Ethernet"], 10)
        self.assertEqual(log["stats"]["bad_objects"], 0)
        self.assertEqual(log["metadata"]["configuration"], "Eth.cfg")
        self.assertEqual([c["type"] for c in log["metadata"]["channels"]], ["Ethernet"])
        red = blf.redact_metadata(log["metadata"]["raw"][0])
        self.assertNotIn("secret", red)
        self.assertNotIn("someone", red)

    def test_can_frames(self):
        objs = [blf_object(1, 1_000_000, can_frame(0x60B, bytes.fromhex("0322f121")))]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.blf"
            p.write_bytes(blf_file(objs, split=1))
            log = blf.load(p)
        self.assertEqual(len(log["can"]), 1)
        self.assertEqual(log["can"][0]["id"], 0x60B)
        self.assertAlmostEqual(log["can"][0]["ts"], 0.001)


class NetTest(unittest.TestCase):
    def test_doip_reassembly_dedup_and_vin_mask(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.blf"
            p.write_bytes(make_trace())
            log = blf.load(p)
        ext = net.extract(log["eth"])
        types = [m["ptype"] for m in ext["messages"]]
        self.assertEqual(types.count(0x8001), 2, "duplicate request must be removed, split response reassembled")
        resp = [m for m in ext["messages"] if m["ptype"] == 0x8001 and m["sa"] == 0x1161][0]
        self.assertEqual(resp["uds"][:3], bytes.fromhex("62f121"))
        a = [m for m in ext["messages"] if m["ptype"] == 0x0004][0]
        self.assertEqual(a["la"], 0x1161)
        self.assertNotIn(FAKE_VIN, net.mask_vin(a["raw"], a))
        ra = [m for m in ext["messages"] if m["ptype"] == 0x0006][0]
        self.assertEqual(ra["code_text"], "success")

    def test_tcp_out_of_order_reassembly_and_dup_syn(self):
        """Out-of-order TCP segments must be reassembled; a duplicate mirrored SYN must not wipe the stream."""
        rs = doip(0x8001, b"\x11\x61\x0e\xf8" + bytes.fromhex("62f121") + b"11111111112222222222")
        eth = [
            {"ts": 1.000, "frame": ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 500, b"", flags=0x12)},
            {"ts": 1.001, "frame": ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 500, b"", flags=0x12)},  # mirrored dup SYN-ACK
            # Second half arrives BEFORE first half
            {"ts": 1.010, "frame": ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 513, rs[12:])},
            {"ts": 1.011, "frame": ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 501, rs[:12])},
        ]
        ext = net.extract(eth)
        msgs = [m for m in ext["messages"] if m["ptype"] == 0x8001]
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["uds"], bytes.fromhex("62f121") + b"11111111112222222222")

    def test_doip_without_routing_activation_infers_tester(self):
        """Mid-session capture with no Routing Activation and no CDD doip_tester must still decode requests/responses."""
        rq = doip(0x8001, b"\x0e\xf8\x11\x2e" + bytes.fromhex("22f121"))
        rs = doip(0x8001, b"\x11\x2e\x0e\xf8" + bytes.fromhex("62f121") + b"5555555555")
        objs = [
            blf_object(120, 1_000_000_000, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 13400, 100, rq))),
            blf_object(120, 1_050_000_000, eth_frame_ex(ip_tcp(IC_IP, TESTER_IP, 13400, 40000, 500, rs))),
        ]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mid.blf"
            p.write_bytes(blf_file(objs, split=1))
            log = blf.load(p)
        cat = {"DISPLAY_RL": {"name": "DISPLAY_RL", "files": ["Excel"], "can": None, "access": "DoIP (Excel)",
                              "doip": {"interface": "Excel", "doip_ecu": 0x112E, "gw_known": False, "sources": {}, "from": ["Excel"]}}}
        res = analyze.analyze(cat, [log], {})
        r = res["results"][0]
        self.assertEqual(r["codes"], [analyze.OK])
        self.assertEqual(r["versions"]["F121"]["values"], ["5555555555"])

    def test_ethernet_link_down_tcp_failed_and_tls(self):
        """Detect ETH_LINK_DOWN, DOIP_TCP_FAILED and DOIP_TLS_ENCRYPTED."""
        # 1) Link down
        eth_status_down = struct.pack("<HHBBBBBBBBI", 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0)
        objs_ld = [blf_object(65, 0, app_text(CHANNELS_ETH_ONLY)), blf_object(103, 1_000_000, eth_status_down)]
        # 2) Announced gateway, TCP SYN sent, no SYN-ACK
        ann = doip(0x0004, FAKE_VIN + b"\x11\x5b" + b"\x01" * 12 + b"\x00")
        objs_tcp = [
            blf_object(65, 0, app_text(CHANNELS_ETH_ONLY)),
            blf_object(120, 1_000_000_000, eth_frame_ex(ip_udp(IC_IP, TESTER_IP, 13400, 50000, ann))),
            blf_object(120, 2_000_000_000, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 13400, 100, b"", flags=0x02))),
        ]
        # 3) TLS port 3496 only
        objs_tls = [
            blf_object(65, 0, app_text(CHANNELS_ETH_ONLY)),
            blf_object(120, 1_000_000_000, eth_frame_ex(ip_tcp(TESTER_IP, IC_IP, 40000, 3496, 100, b"\x16\x03\x03\x00\x05hello"))),
        ]
        cat = {"GATEWAY_A": {"name": "GATEWAY_A", "files": ["GATEWAY_A.cdd"], "can": None, "access": "DoIP only",
                             "doip": {"interface": "Ethernet_DoIP", "doip_ecu": 0x115B, "doip_gw": 0x115B, "sources": {}, "from": ["CDD"]}}}
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for fname, objs, expected in [("ld.blf", objs_ld, analyze.ETH_LINK_DOWN),
                                          ("tcp.blf", objs_tcp, analyze.DOIP_TCP_FAILED),
                                          ("tls.blf", objs_tls, analyze.DOIP_TLS_ENCRYPTED)]:
                (d / fname).write_bytes(blf_file(objs, split=1))
                res = analyze.analyze(cat, [blf.load(d / fname)], {})
                self.assertEqual(res["results"][0]["codes"], [expected], fname)
                html = report.render(res, cat, {}, "cn")
                self.assertIn("R1", html)


class UdsTest(unittest.TestCase):
    def test_isotp_multiframe_and_pairing(self):
        frames = [{"ts": 1.0, "data": bytes.fromhex("100b62f1213131313131")},
                  {"ts": 1.01, "data": bytes.fromhex("2131313131")}]
        msgs = uds.isotp_reassemble(frames)
        self.assertEqual(msgs[0]["data"], bytes.fromhex("62f1213131313131") + bytes.fromhex("31313131")[:3])
        tx = uds.pair([{"ts": 0.9, "uds": bytes.fromhex("22f121")}],
                      [{"ts": 0.95, "uds": bytes.fromhex("7f2278")}, {"ts": 1.01, "uds": msgs[0]["data"]}])
        self.assertEqual(tx[0]["result"], "positive")
        self.assertEqual(tx[0]["pending"], 1)
        self.assertIn("NRC 0x33", uds.describe(bytes.fromhex("7f2233")))


class DescriptionTest(unittest.TestCase):
    def test_cdd_and_pdx(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            c = cdd.parse_cdd(write_cdd(d, "ECU_CAN", 1, 0, req=0x60B, resp=0x58B))
            s = cdd.summarize(c)
            self.assertEqual(s["can"]["params"]["req_id"], 0x60B)
            self.assertEqual(s["can"]["params"]["baud"], 500000)
            self.assertIsNone(s["doip"])
            p = pdx.parse_pdx(write_pdx(d))
            self.assertEqual(p["ecu"], "ECU_CAN")
            self.assertEqual(p["ecu_variants"], ["ECU_CAN_1"])
            prot = p["protocols"][0]
            self.assertEqual((prot["params"]["req_id"], prot["params"]["resp_id"], prot["params"]["baud"]), (0x60B, 0x58B, 500000))
            cat = catalog.build([d], log=lambda *_: None)
            self.assertEqual(cat["ECU_CAN"]["access"], "CAN only")
            self.assertEqual(cat["ECU_CAN"]["conflicts"], [])


class AnalysisTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        write_cdd(d, "ECU_CAN", 1, 0, req=0x60B, resp=0x58B)
        write_cdd(d, "ECU_ETH", 1, 1, req=0x641, resp=0x5C1, la=0x1161)
        write_cdd(d, "ADC", 0, 1, la=0x1001)
        (d / "trace.blf").write_bytes(make_trace())
        self.d = d
        self.cat = catalog.build([d], log=lambda *_: None)
        self.log = blf.load(d / "trace.blf")
        self.notes = {"tested_ecus": ["ECU_ETH", "ECU_CA", "ADC"], "results": {"ECU_CAN": "NOK"}, "screenshots": {
            "image1.png": {"ecu": "ECU_CAN", "console_times": ["09:00:01", "10:00:00"]}}}
        self.res = analyze.analyze(self.cat, [self.log], self.notes)

    def tearDown(self):
        self.tmp.cleanup()

    def test_verdicts(self):
        codes = {r["ecu"]: r["codes"] for r in self.res["results"]}
        self.assertEqual(codes["ECU_ETH"], [analyze.OK])
        self.assertEqual(codes["ECU_CAN"], [analyze.NO_CAN_CHANNEL])
        self.assertEqual(codes["ADC"], [analyze.DOIP_ENTITY_MISSING])
        self.assertEqual(self.res["announced"], [0x1161])

    def test_time_alignment(self):
        rows = self.res["alignment"]
        self.assertEqual(rows[0]["log"], "trace.blf")
        self.assertAlmostEqual(rows[0]["rel_ts"], 1.0)
        self.assertGreater(rows[0]["near"]["eth_frames"], 0)
        self.assertIsNone(rows[1]["log"], "10:00:00 is outside the log")

    def test_reports(self):
        for lang in ("en", "cn"):
            html = report.render(self.res, self.cat, self.notes, lang)
            self.assertNotIn(FAKE_VIN.decode(), html)
            self.assertIn("R1", html)
            self.assertIn("0x1001", html)
            self.assertLess(html.index("R1 –"), html.index("E1 –"), "root causes come before the evidence")
        en = report.render(self.res, self.cat, self.notes, "en")
        self.assertIn("VINs in DoIP vehicle announcements are masked", en)
        self.assertIn("review all other data before sharing", en)
        self.assertIn('id="edit-bar"', en)
        self.assertNotIn('id="edit-bar"', report.render(self.res, self.cat, self.notes, "en", editable=False))
        doc = report.render_word(self.res, self.cat, self.notes, "cn")
        self.assertTrue(doc.startswith(b"MIME-Version: 1.0"))
        self.assertNotIn(FAKE_VIN, doc)
        self.assertIn("no CAN channel", en)
        self.assertNotIn("secret", en)

    def test_cli_end_to_end(self):
        out = self.d / "out"
        diag_analyzer.main(["analyze", str(self.d), "--out", str(out), "--no-open", "--lang", "en"])
        self.assertTrue((out / "report_EN.html").exists())
        self.assertTrue((out / "analysis.json").exists())


class CanPathTest(unittest.TestCase):
    def _run(self, objs):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            write_cdd(d, "ECU_CAN", 1, 0, req=0x60B, resp=0x58B)
            (d / "can.blf").write_bytes(blf_file(objs))
            cat = catalog.build([d], log=lambda *_: None)
            res = analyze.analyze(cat, [blf.load(d / "can.blf")], {})
            return cat, res

    def test_positive_over_can_with_isotp(self):
        objs = [blf_object(1, 1_000_000_000, can_frame(0x60B, bytes.fromhex("0322f121"), tx=True)),
                blf_object(1, 1_010_000_000, can_frame(0x58B, bytes.fromhex("100d62f121333333"))),
                blf_object(1, 1_011_000_000, can_frame(0x60B, bytes.fromhex("300000"), tx=True)),
                blf_object(1, 1_012_000_000, can_frame(0x58B, bytes.fromhex("2133333333333333")))]
        cat, res = self._run(objs)
        r = res["results"][0]
        self.assertEqual(r["codes"], [analyze.OK])
        self.assertEqual(r["positive"][0]["via"], "CAN")
        self.assertEqual(r["positive"][0]["tx"]["final"]["uds"], bytes.fromhex("62f121") + b"3333333333")
        self.assertIn("Positive responses on CAN 0x58B", report.render(res, cat, {}, "en"))

    def test_request_without_response(self):
        cat, res = self._run([blf_object(1, 1_000_000_000, can_frame(0x60B, bytes.fromhex("0322f121"), tx=True))])
        self.assertEqual(res["results"][0]["codes"], [analyze.CAN_NO_RESPONSE])

    def test_can_extended_addressing_nrc_f1_and_unknown_tx(self):
        """Extended addressing (N_TA byte 0 = 0x0C) with manufacturer-specific NRC 0xF1 + unknown CAN Tx ID detection."""
        objs = [
            blf_object(1, 1_000_000_000, can_frame(0x6B2, bytes.fromhex("0c02100155555555"), tx=True)),
            blf_object(1, 1_005_000_000, can_frame(0x692, bytes.fromhex("0c037f10f1aaaaaa"), tx=False)),
            blf_object(1, 2_000_000_000, can_frame(0x6A6, bytes.fromhex("220322f151555555"), tx=True)),
        ]
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "ext.blf").write_bytes(blf_file(objs, split=1))
            log = blf.load(d / "ext.blf")
        cat = {"SUSP_ECU": {"name": "SUSP_ECU", "files": ["SUSP_ECU.cdd"], "doip": None, "access": "CAN only",
                            "can": {"interface": "CAN_D", "req_id": 0x6B2, "resp_id": 0x692, "ext_addr": 0x0C,
                                    "baud": 500000, "sources": {}, "from": ["CDD"]}}}
        res = analyze.analyze(cat, [log], {})
        r = res["results"][0]
        self.assertEqual(r["codes"], [analyze.NEGATIVE])
        self.assertIn("vehicleManufacturerSpecific", uds.describe(r["negative"][0]["tx"]["final"]["uds"]))
        self.assertEqual([u["req_id"] for u in res["unknown_can_targets"]], [0x6A6])
        self.assertEqual(res["unknown_can_targets"][0]["ext_addr"], 0x22)
        html = report.render(res, cat, {}, "cn")
        self.assertIn("0x6B2", html)
        self.assertIn("0x6A6", html)

    def test_partial_ok_session_only_with_read_nrc(self):
        """10 01 positive followed by 22 F1 21 negative NRC should not be hidden as OK."""
        objs = [
            blf_object(1, 1_000_000_000, can_frame(0x60B, bytes.fromhex("021001"), tx=True)),
            blf_object(1, 1_005_000_000, can_frame(0x58B, bytes.fromhex("025001"), tx=False)),
            blf_object(1, 1_020_000_000, can_frame(0x60B, bytes.fromhex("0322f121"), tx=True)),
            blf_object(1, 1_025_000_000, can_frame(0x58B, bytes.fromhex("037f2233"), tx=False)),
        ]
        _cat, res = self._run(objs)
        self.assertEqual(res["results"][0]["codes"], [analyze.NEGATIVE])
        self.assertTrue(res["results"][0].get("partial_ok"))


class DocxTest(unittest.TestCase):
    def test_images_in_order_with_labels(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            p = d / "s.docx"
            doc = ('<w:document xmlns:w="w" xmlns:r="r"><w:body>'
                   '<w:p><w:r><w:t>ECU_CA</w:t></w:r></w:p><w:p><w:r><w:drawing><a:blip r:embed="rId1"/></w:drawing></w:r></w:p>'
                   '<w:p><w:r><w:t>ECU_ETH-可读</w:t></w:r></w:p><w:p><w:r><w:drawing><a:blip r:embed="rId2"/></w:drawing></w:r></w:p>'
                   '</w:body></w:document>')
            rels = ('<Relationships><Relationship Id="rId1" Type="image" Target="media/image1.png"/>'
                    '<Relationship Id="rId2" Type="image" Target="media/image2.png"/></Relationships>')
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("word/document.xml", doc)
                z.writestr("word/_rels/document.xml.rels", rels)
                z.writestr("word/media/image1.png", b"png1")
                z.writestr("word/media/image2.png", b"png2")
            items = docx.extract_images(p, d / "img")
        self.assertEqual([(i["name"], i["label"]) for i in items], [("image1.png", "ECU_CA"), ("image2.png", "ECU_ETH-可读")])
        from diag_tool.util import match_ecu
        self.assertEqual(match_ecu("ECU_CA", ["ECU_CAN", "ECU_ETH"]), "ECU_CAN")
        self.assertEqual(match_ecu("ECU_ETH-可读", ["ECU_CAN", "ECU_ETH"]), "ECU_ETH")


if __name__ == "__main__":
    unittest.main()
