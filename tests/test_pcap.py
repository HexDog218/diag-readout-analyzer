import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from diag_tool import analyze, blf, pcap, pipeline, report_pcap, versions, xlsx  # noqa: E402
from test_core import FAKE_VIN, IC_IP, TESTER_IP, doip, ip_tcp, ip_udp, make_trace  # noqa: E402

GW_IP = bytes([169, 254, 17, 91])


def classic_pcap(frames, linktype=1, nano=False, big=False) -> bytes:
    e = ">" if big else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for ts, data in frames:
        frac = int((ts % 1) * (1e9 if nano else 1e6))
        out += struct.pack(e + "IIII", int(ts), frac, len(data), len(data)) + data
    return out


def routed_frames():
    """Tester -> gateway 0x115B (routing activation) -> diag to routed ECU 0x1102: F121 + F151 + NRC on F150."""
    ann = doip(0x0004, FAKE_VIN + b"\x11\x5b" + b"\x01" * 12 + b"\x00")
    ra_rq = doip(0x0005, b"\x0e\xf8\x00\x00\x00\x00\x00")
    ra_rs = doip(0x0006, b"\x0e\xf8\x11\x5b\x10\x00\x00\x00\x00")
    q1 = doip(0x8001, b"\x0e\xf8\x11\x02" + bytes.fromhex("22f121"))
    a1 = doip(0x8001, b"\x11\x02\x0e\xf8" + bytes.fromhex("62f121") + b"33333333334444444444")
    q2 = doip(0x8001, b"\x0e\xf8\x11\x02" + bytes.fromhex("22f151"))
    a2 = doip(0x8001, b"\x11\x02\x0e\xf8" + bytes.fromhex("62f151163201180701"))
    q3 = doip(0x8001, b"\x0e\xf8\x77\x77" + bytes.fromhex("22f121"))  # address not in the list
    a3 = doip(0x8001, b"\x77\x77\x0e\xf8" + bytes.fromhex("62f121") + b"1234567890")
    t0 = 1_780_000_000.0
    seq_c, seq_s = 1000, 5000
    fr = [(t0, ip_udp(GW_IP, TESTER_IP, 13400, 50000, ann))]
    t = t0 + 1
    for payload, from_tester in ((ra_rq, True), (ra_rs, False), (q1, True), (a1, False), (q2, True), (a2, False), (q3, True), (a3, False)):
        if from_tester:
            fr.append((t, ip_tcp(TESTER_IP, GW_IP, 40000, 13400, seq_c, payload)))
            seq_c += len(payload)
        else:
            fr.append((t, ip_tcp(GW_IP, TESTER_IP, 13400, 40000, seq_s, payload)))
            seq_s += len(payload)
        t += 0.01
    return fr


def minimal_xlsx(path: Path, rows):
    shared = []

    def s(v):
        shared.append(v)
        return len(shared) - 1
    sheet = ['<worksheet><sheetData>', f'<row r="1"><c r="D1" t="s"><v>{s("英文简称")}</v></c><c r="L1" t="s"><v>{s("诊断地址")}</v></c></row>']
    for i, (name, model, addr) in enumerate(rows, start=2):
        sheet.append(f'<row r="{i}"><c r="D{i}" t="s"><v>{s(name)}</v></c><c r="F{i}" t="s"><v>{s(model)}</v></c>'
                     f'<c r="L{i}" t="s"><v>{s(addr)}</v></c><c r="M{i}" t="s"><v>{s("F121")}</v></c></row>')
    sheet.append("</sheetData></worksheet>")
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="ECU" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="rId1" Type="ws" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", "".join(sheet))
        z.writestr("xl/sharedStrings.xml", "<sst>" + "".join(f"<si><t>{v}</t></si>" for v in shared) + "</sst>")


class PcapTest(unittest.TestCase):
    def test_formats_roundtrip(self):
        frames = routed_frames()
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for name, data in (("a.pcap", classic_pcap(frames)), ("b.pcap", classic_pcap(frames, nano=True, big=True))):
                (d / name).write_bytes(data)
                log = pcap.load(d / name)
                self.assertEqual(log["bus_counts"]["Ethernet"], len(frames), name)
                self.assertAlmostEqual(log["duration_s"], frames[-1][0] - frames[0][0], places=3)
            # raw IP link type (no Ethernet header)
            (d / "raw.pcap").write_bytes(classic_pcap([(ts, f[14:]) for ts, f in frames], linktype=101))
            self.assertEqual(pcap.load(d / "raw.pcap")["bus_counts"]["Ethernet"], len(frames))
            # pcapng written by us and read back
            log = pcap.load(d / "a.pcap")
            pcap.write_pcapng(d / "c.pcapng", log["eth"], log["start"])
            ng = pcap.load(d / "c.pcapng")
            self.assertEqual([f["frame"] for f in ng["eth"]], [f["frame"] for f in log["eth"]])
            self.assertAlmostEqual(ng["duration_s"], log["duration_s"], places=6)

    def test_blf_export_equals_blf(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "t.blf").write_bytes(make_trace())
            b = blf.load(d / "t.blf")
            pcap.write_pcapng(d / "t.pcapng", b["eth"], b["start"])
            p = pcap.load(d / "t.pcapng")
            self.assertEqual([f["frame"] for f in p["eth"]], [f["frame"] for f in b["eth"]])


class VersionTest(unittest.TestCase):
    def test_decode(self):
        # ISO 14229-1 standard DIDs + VIN masking
        self.assertEqual(versions.decode(0xF187, b"PART-9001-A\x00"), ["PART-9001-A"])
        self.assertEqual(versions.decode(0xF189, b"SW_02.04.01"), ["SW_02.04.01"])
        self.assertEqual(versions.decode(0xF190, FAKE_VIN), ["<VIN masked>"])
        # Multi-block 10-char alphanumeric & 3-byte YY/WW/PP binary compatibility
        self.assertEqual(versions.decode(0xF121, b"11111111112222222222"), ["1111111111", "2222222222"])
        self.assertEqual(versions.decode(0xF151, bytes.fromhex("193212160b1f")), ["25/50/18", "22/11/31"])
        # Arbitrary non-date binary falls back to hex
        self.assertEqual(versions.decode(0xF186, b"\x03"), ["03"])


class ExcelPcapAnalysisTest(unittest.TestCase):
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            minimal_xlsx(d / "list.xlsx", [("SND", "MODULE_A", "0x1102"), ("HU", "GATEWAY_A", "0x115B"), ("RSU", "MODULE_B", "0x11B8"),
                                          ("CU", "ECU_CAN", "0x060B"), ("CU", "ECU_CAN", "0x060B")])
            ecus = xlsx.read_ecu_list(d / "list.xlsx")
            self.assertEqual([(e["name"], e["kind"]) for e in ecus], [("SND", "DoIP"), ("HU", "DoIP"), ("RSU", "DoIP"), ("CU", "CAN")])
            cap = d / "cap"
            cap.mkdir()
            (cap / "readout.pcap").write_bytes(classic_pcap(routed_frames()))
            r = pipeline.run([d / "list.xlsx"], [cap], d / "out", {}, log=lambda *_: None)
            res = r["analysis"]
            self.assertTrue(res["capture_only"])
            codes = {x["ecu"]: x["codes"] for x in res["results"]}
            self.assertEqual(codes["SND"], [analyze.OK])
            self.assertEqual(codes["RSU"], [analyze.DOIP_NOT_SENT])
            self.assertEqual(codes["CU"], [analyze.NOT_CAPTURABLE])
            snd = next(x for x in res["results"] if x["ecu"] == "SND")
            self.assertTrue(snd["route"]["routed"])
            self.assertEqual(snd["route"]["entity"], 0x115B)
            self.assertEqual(snd["versions"]["F121"]["values"], ["3333333333", "4444444444"])
            self.assertEqual(snd["versions"]["F151"]["values"], ["22/50/01", "24/07/01"])
            self.assertEqual([u["address"] for u in res["unknown_targets"]], [0x7777])
            for lang in ("en", "cn"):
                html = report_pcap.render(res, r["catalog"], lang)
                self.assertNotIn(FAKE_VIN.decode(), html)
                self.assertIn("0x1102", html)
                self.assertIn("0x7777", html)
                self.assertIn("3333333333", html)
                self.assertTrue(report_pcap.render_word(res, r["catalog"], lang).startswith(b"MIME-Version"))
            self.assertIn("Read DIDs (0x22)", report_pcap.render(res, r["catalog"], "en"))
            rows = {x["ecu"]: x for x in report_pcap.rows(res, r["catalog"], "en")}
            self.assertEqual(rows["SND"]["path"], "DoIP via 0x115B")
            self.assertEqual(rows["HU"]["state"], "no")
            self.assertEqual(rows["CU"]["state"], "na")

    def test_xlsx_arbitrary_layout_and_headerless(self):
        def write_custom_xlsx(path: Path, grid: list[tuple[int, dict[str, str]]]):
            shared = []

            def s(v):
                shared.append(v)
                return len(shared) - 1
            rows_xml = ['<worksheet><sheetData>']
            for rnum, cells in grid:
                cxml = "".join(f'<c r="{col}{rnum}" t="s"><v>{s(val)}</v></c>' for col, val in cells.items())
                rows_xml.append(f'<row r="{rnum}">{cxml}</row>')
            rows_xml.append("</sheetData></worksheet>")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
                z.writestr("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="rId1" Type="ws" Target="worksheets/sheet1.xml"/></Relationships>')
                z.writestr("xl/worksheets/sheet1.xml", "".join(rows_xml))
                z.writestr("xl/sharedStrings.xml", "<sst>" + "".join(f"<si><t>{v}</t></si>" for v in shared) + "</sst>")

        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            # Case 1: header starts on row 4, arbitrary columns A/B/C/E, mixed hex formats + protocol column
            p1 = d / "custom_header.xlsx"
            write_custom_xlsx(p1, [
                (1, {"A": "Vehicle Diagnostic List"}),
                (4, {"A": "Node Name", "B": "Protocol", "C": "Request ID", "E": "Response ID"}),
                (5, {"A": "BCM", "B": "CAN FD", "C": "7E0", "E": "7E8"}),
                (6, {"A": "IVI", "B": "DoIP", "C": "115Bh"}),
                (7, {"A": "EPS", "B": "CAN", "C": "0x730 / 0x738"}),
            ])
            cat1 = xlsx.to_catalog(p1)
            self.assertEqual(cat1["BCM"]["can"]["req_id"], 0x7E0)
            self.assertEqual(cat1["BCM"]["can"]["resp_id"], 0x7E8)
            self.assertEqual(cat1["IVI"]["doip"]["doip_ecu"], 0x115B)
            self.assertEqual(cat1["EPS"]["can"]["req_id"], 0x730)
            self.assertEqual(cat1["EPS"]["can"]["resp_id"], 0x738)

            # Case 2: completely headerless sheet with arbitrary columns B and G
            p2 = d / "headerless.xlsx"
            write_custom_xlsx(p2, [
                (2, {"B": "GW_MAIN", "G": "0x1010"}),
                (3, {"B": "ADAS_CTRL", "G": "0x612"}),
            ])
            ecus2 = xlsx.read_ecu_list(p2)
            self.assertEqual([(e["name"], e["address"], e["kind"]) for e in ecus2], [
                ("GW_MAIN", 0x1010, "DoIP"),
                ("ADAS_CTRL", 0x612, "CAN"),
            ])


if __name__ == "__main__":
    unittest.main()
