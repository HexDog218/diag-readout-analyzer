"""HTML evidence report (EN / CN). Structure: summary -> root causes -> evidence -> suggestions.

Writing rules (agreed with the users of this tool):
  * state only what the inputs show; every root cause lists the evidence it is derived from,
  * conclusion first, neutral subject ("the CANoe configuration used for the test"), no party blamed by name,
  * VIN in DoIP vehicle announcements is masked; other data must be reviewed before sharing, no user / computer / local path from log metadata,
  * no to-dos for the file provider, no disclaimers; examples are labelled as examples.
"""
import base64
import mimetypes
from collections import OrderedDict
from pathlib import Path

from . import analyze as A
from .net import PAYLOAD_TYPES
from .uds import describe
from .util import ascii_preview, esc, hexbytes, hx

CSS = """<style>
body{font-family:Segoe UI,Arial,sans-serif;max-width:1000px;margin:28px auto;padding:0 16px;color:#222;line-height:1.45}
h1{font-size:21px;border-bottom:2px solid #333;padding-bottom:6px}
h2{font-size:16px;margin-top:28px;color:#1a3d6d;border-bottom:1px solid #ccd}
h3{font-size:14px;margin:14px 0 4px}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:6px 0}
th,td{border:1px solid #bbb;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#eef2f7}
.ok{color:#1a7f37;font-weight:bold}.nok{color:#c0392b;font-weight:bold}
.box{background:#f7f9fc;border-left:4px solid #1a3d6d;padding:10px 14px;margin:10px 0}
pre{background:#1e1e1e;color:#ddd;padding:10px;font-size:12px;overflow-x:auto;border-radius:4px;line-height:1.4}
.y{color:#ffcc66;font-weight:bold}.r{color:#ff7b72;font-weight:bold}.g{color:#7ee787}.c{color:#8b949e}
figure{margin:8px 0}figure img{width:100%;border:1px solid #bbb}figcaption{font-size:12.5px;color:#444}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
code{background:#f0f0f0;padding:1px 4px;border-radius:3px;font-size:12.5px}
.src{font-size:12px;color:#666}
</style>"""

T = {
    "en": {
        "lang": "en", "title": "Diagnostic Readout – Evidence Report",
        "sources": "Sources: {logs} trace log(s) ({lognames}){shots}, and the diagnostic description files {files}. VINs in DoIP vehicle announcements are masked; review all other data before sharing.",
        "shots": ", {n} tester screenshot(s)",
        "summary": "Summary", "h_ecu": "ECU", "h_result": "Tester result", "h_iface": "Interface in CDD/PDX",
        "h_trace": "Trace evidence", "h_cause": "Root cause",
        "root": "Root causes (evidence: see E1–E{n} below)", "evidence": "Evidence", "sugg": "Suggestions",
        "can_only": "<b>CAN only</b> ({ids})", "doip_only": "<b>DoIP only</b>, address {la}{gw}",
        "both": "DoIP {la}{gw} + CAN", "via": " via {gw}", "none_iface": "no OBD interface defined", "unknown": "no CDD/PDX",
        "pos_from": "Positive responses from {addr}", "pos_can": "Positive responses on CAN {id}",
        "ev_" + A.NO_CAN_CHANNEL: "0 CAN frames. No DoIP message to this ECU",
        "ev_" + A.NO_CAN_TRAFFIC: "0 CAN frames in all logs",
        "ev_" + A.CAN_NOT_SENT: "No frame on request ID {req}",
        "ev_" + A.CAN_NO_RESPONSE: "Requests on {req}, no frame on {resp}",
        "ev_" + A.NEGATIVE: "Negative response(s): {nrc}",
        "ev_" + A.DOIP_ENTITY_MISSING: "No DoIP entity {gw} announced. No message to {la}",
        "ev_" + A.DOIP_ROUTING_DENIED: "Routing activation at {gw} denied",
        "ev_" + A.DOIP_NACK: "DoIP NACK from {la}: {nack}",
        "ev_" + A.DOIP_NO_RESPONSE: "Request to {la} sent, no UDS response",
        "ev_" + A.DOIP_NOT_SENT: "Entity {gw} announced, no request to {la}",
        "ev_" + A.DOIP_TCP_FAILED: "TCP connection to {gw} (port 13400) failed / reset",
        "ev_" + A.DOIP_TLS_ENCRYPTED: "Only TLS-encrypted DoIP traffic (port 3496) observed",
        "ev_" + A.ETH_LINK_DOWN: "Ethernet channel configured, but physical link stayed down",
        "ev_" + A.NO_ETH_CHANNEL: "No Ethernet channel / frames",
        "ev_" + A.NOT_CAPTURABLE: "CAN only – not visible in an Ethernet capture",
        "cause_" + A.NOT_CAPTURABLE: "CAN-only ECUs cannot appear in an Ethernet (Wireshark) capture.",
        "because_" + A.NOT_CAPTURABLE: "{E4}: {ecus} are defined for CAN only. The input is an Ethernet capture without CAN frames ({E2}).",
        "concl_" + A.NOT_CAPTURABLE: "Not an error of the readout; these ECUs need a CAN trace (e.g. CANoe BLF) as evidence.",
        "ev_" + A.NO_DIAG_DATA: "–", "ev_" + A.NO_OBD_INTERFACE: "–",
        "cause_" + A.NO_CAN_CHANNEL: "The CANoe configuration used for the test has no CAN channel.",
        "cause_" + A.NO_CAN_TRAFFIC: "No CAN frame was recorded in any trace log.",
        "cause_" + A.CAN_NOT_SENT: "The request was not sent on the diagnostic CAN.",
        "cause_" + A.CAN_NO_RESPONSE: "The ECU did not answer on the diagnostic CAN.",
        "cause_" + A.NEGATIVE: "The ECU answered with a negative response.",
        "cause_" + A.DOIP_ENTITY_MISSING: "The DoIP target address is not present on the OBD Ethernet.",
        "cause_" + A.DOIP_ROUTING_DENIED: "DoIP routing activation was denied or got no response.",
        "cause_" + A.DOIP_NACK: "The DoIP entity rejected the diagnostic message (NACK).",
        "cause_" + A.DOIP_NO_RESPONSE: "The request was sent via DoIP but not answered.",
        "cause_" + A.DOIP_NOT_SENT: "The DoIP entity is present, but no request was sent to the ECU.",
        "cause_" + A.DOIP_TCP_FAILED: "TCP connection to the DoIP entity (port 13400) failed.",
        "cause_" + A.DOIP_TLS_ENCRYPTED: "DoIP traffic uses TLS (port 3496); diagnostic payloads are encrypted.",
        "cause_" + A.ETH_LINK_DOWN: "The Ethernet link did not come up.",
        "cause_" + A.NO_ETH_CHANNEL: "No Ethernet channel / traffic was recorded.",
        "cause_" + A.NO_DIAG_DATA: "No CDD/PDX available for this ECU.",
        "cause_" + A.NO_OBD_INTERFACE: "The CDD/PDX defines no OBD diagnostic interface for this ECU.",
        "because_" + A.NO_CAN_CHANNEL: "{E1}: the only channel(s) recorded: {chans}. {E2}: 0 CAN frames in all logs. {E4}: {ecus} are defined for diagnostic CAN only. {E3}: no frame for these ECUs appears in the trace.",
        "concl_" + A.NO_CAN_CHANNEL: "With this setup, no request for these ECUs can reach the vehicle.",
        "because_" + A.NO_CAN_TRAFFIC: "{E2}: 0 CAN frames in all logs. {E4}: {ecus} are defined for diagnostic CAN.",
        "concl_" + A.NO_CAN_TRAFFIC: "No CAN request for these ECUs is visible in the trace.",
        "because_" + A.CAN_NOT_SENT: "{E2}: CAN frames are present, but none on the request ID defined in {E4} ({ecus}).",
        "concl_" + A.CAN_NOT_SENT: "The tester did not send the request on the CAN ID defined in the CDD/PDX.",
        "because_" + A.CAN_NO_RESPONSE: "{E3}: requests on the request ID are visible, no frame on the response ID ({ecus}).",
        "concl_" + A.CAN_NO_RESPONSE: "The request reached the bus, but no response was recorded.",
        "because_" + A.NEGATIVE: "{E3}: the ECU answered with negative response code(s) ({ecus}).",
        "concl_" + A.NEGATIVE: "Communication works; the request itself was rejected by the ECU.",
        "because_" + A.DOIP_ENTITY_MISSING: "{E4}: {ecus} defined for DoIP with the address(es) listed. {E3}: the vehicle announces only {ann}. No message to these addresses appears.",
        "concl_" + A.DOIP_ENTITY_MISSING: "No DoIP entity with this address answers on the OBD Ethernet, so the request times out.",
        "because_" + A.DOIP_ROUTING_DENIED: "{E3}: routing activation did not return 'success' (0x10) ({ecus}).",
        "concl_" + A.DOIP_ROUTING_DENIED: "Without routing activation no diagnostic message is forwarded.",
        "because_" + A.DOIP_NACK: "{E3}: the DoIP entity answered with a diagnostic message NACK ({ecus}).",
        "concl_" + A.DOIP_NACK: "The message was rejected at DoIP level.",
        "because_" + A.DOIP_NO_RESPONSE: "{E3}: the request was sent to the DoIP address, no UDS response followed ({ecus}).",
        "concl_" + A.DOIP_NO_RESPONSE: "The request was transmitted but not answered.",
        "because_" + A.DOIP_NOT_SENT: "{E3}: the gateway entity is announced, but no request to the ECU address appears ({ecus}).",
        "concl_" + A.DOIP_NOT_SENT: "The tester did not send the request via DoIP.",
        "because_" + A.DOIP_TCP_FAILED: "{E3}: TCP SYN was sent to the DoIP entity on port 13400, but no handshake completed or it was reset ({ecus}).",
        "concl_" + A.DOIP_TCP_FAILED: "No DoIP TCP session could be established.",
        "because_" + A.DOIP_TLS_ENCRYPTED: "{E2}/{E3}: Ethernet packets on DoIP TLS port 3496 were observed, with no unencrypted DoIP traffic on port 13400 ({ecus}).",
        "concl_" + A.DOIP_TLS_ENCRYPTED: "Encrypted DoIP payloads cannot be decoded offline from the trace alone.",
        "because_" + A.ETH_LINK_DOWN: "{E1}/{E2}: Ethernet channel exists, but Ethernet link status never reached 'link up' and 0 Ethernet frames were recorded ({ecus}).",
        "concl_" + A.ETH_LINK_DOWN: "Without an active Ethernet link, no DoIP communication can take place.",
        "because_" + A.NO_ETH_CHANNEL: "{E1}/{E2}: no Ethernet channel and no Ethernet frame ({ecus}).",
        "concl_" + A.NO_ETH_CHANNEL: "With this setup, no DoIP communication was possible.",
        "because_" + A.NO_DIAG_DATA: "No CDD/PDX was provided for {ecus}.", "concl_" + A.NO_DIAG_DATA: "No conclusion possible.",
        "because_" + A.NO_OBD_INTERFACE: "{E4}: no OBD interface for {ecus}.", "concl_" + A.NO_OBD_INTERFACE: "–",
        "e_setup": "The measurement setup recorded in the trace log(s)",
        "e_setup_p": "This is the measurement metadata embedded in the trace log(s){same}. User, computer and local path are removed:",
        "same_all": " (identical in all {n} files)", "no_can_chan": "&lt;-- no CAN channel defined",
        "no_eth_chan": "&lt;-- no Ethernet channel defined",
        "no_meta": "No measurement metadata found in the log(s).",
        "e_counts": "Frames recorded per bus", "h_log": "Log file", "h_eth": "Ethernet frames (DoIP)", "h_can": "CAN frames (FD / errors)",
        "h_window": "Recorded time (log clock)",
        "e_doip": "Diagnostic trace payloads (DoIP &amp; CAN, decoded from the trace logs)",
        "e_ann": "DoIP entities that announce themselves: {list}",
        "e_ann_p": "Vehicle Identification Requests: {n}. Announcements received (VIN masked):",
        "e_ann_none": "No DoIP vehicle announcement in any log.",
        "e_eth_issues": "Ethernet / DoIP transport findings",
        "e_can_diag": "CAN diagnostic requests and responses in the logs",
        "e_can_unk": "Additional CAN Tx diagnostic IDs not in the ECU list",
        "h_can_id": "CAN ID (Req / Resp)", "h_frames": "Frames (Req / Resp)", "h_uds": "Decoded UDS transactions",
        "e_ex": "{ecu} ({addr}) – OK", "e_ex_can": "{ecu} (CAN {id}) – OK",
        "e_targets": "Target addresses of all DoIP diagnostic messages in the logs", "h_found": "Diagnostic message target addresses found",
        "h_notfound": "Tested ECUs without any DoIP message in this log", "nothing": "none",
        "e_iface": "Diagnostic interfaces defined in the CDD/PDX files", "h_file": "ECU / file", "h_cand": "OBD diagnostic CAN",
        "h_doipc": "OBD Ethernet DoIP", "h_addr": "Addresses", "supported": "supported", "not_supported": "not supported",
        "iface_src": "Source keys per value:", "conflict": "CDD / PDX mismatch: {p} ({k}) CDD {c} vs PDX {x}",
        "e_time": "Tester console times aligned with the log time base",
        "e_time_p": "Log time = measurement start (BLF file header) + object timestamp. Window: ±{w} s.",
        "h_img": "Screenshot", "h_ct": "Console time", "h_inlog": "Covered by log (t in log)", "h_near": "Recorded within the window",
        "not_covered": "not covered by any log", "near_none": "nothing recorded (0 frames)",
        "near_some": "{eth} Ethernet / {can} CAN frames; {doip}",
        "e_shots": "Tester screenshots", "shots_note": "Captions describe what is visible in each screenshot.",
        "sugg_" + A.NO_CAN_CHANNEL: "Review whether the CANoe project contains a CAN channel for the OBD diagnostic CAN. The delivered CDD/PDX files define it as {baud}, OBD pins 6/14.",
        "sugg_" + A.NO_ETH_CHANNEL: "Review whether the CANoe project contains an Ethernet / DoIP channel (OBD DoIP) and assign the DoIP ECUs to the Ethernet network ({doip_list}).",
        "sugg_" + A.ETH_LINK_DOWN: "Review the OBD Ethernet physical connection, activation line (pin 8) and Ethernet interface link state.",
        "sugg_" + A.DOIP_TCP_FAILED: "Review the DoIP TCP connection to port 13400 (IP subnet, firewall, activation line).",
        "sugg_" + A.DOIP_TLS_ENCRYPTED: "Port 3496 (DoIP over TLS) was observed; check whether unencrypted DoIP (port 13400) or tester-side UDS logging is available for inspection.",
        "sugg_ids": "The CAN IDs and the baud rate of each ECU are defined in the delivered CDD/PDX files. They are taken over when the ECU is assigned to the CAN network in CANoe.",
        "sugg_doip_seen": "The DoIP addresses observed in the trace are {list}.",
        "sugg_" + A.CAN_NO_RESPONSE: "Review the physical CAN connection (OBD pins 6/14), the baud rate ({baud}) and the ignition state.",
        "sugg_" + A.CAN_NOT_SENT: "Review the CAN IDs used by the tester against the CDD/PDX ({ids}).",
        "sugg_" + A.NEGATIVE: "Review the negative response codes listed in the evidence (e.g. session or security requirements).",
        "sugg_" + A.DOIP_ROUTING_DENIED: "Review the DoIP routing activation (tester address, activation type).",
        "foot_extra": "* {note}",
        "at_times": "{E}: at the console request times – {items}.",
        "t_none": "{ecu}: no frame recorded", "t_vir": "{ecu}: only a DoIP vehicle identification request",
        "t_other": "{ecu}: {n} frame(s), no request to this ECU",
        "t_out": "{E}: the console request times of {ecus} lie outside all trace logs.",
        "ed_edit": "Edit", "ed_done": "Finish editing", "ed_save": "Save copy", "ed_saved": "Saved:",
        "ed_hint": "Editing – click into the text to change it",
    },
    "cn": {
        "lang": "zh-CN", "title": "诊断读取问题 – 证据报告",
        "sources": "数据来源：{logs} 个 trace 日志（{lognames}）{shots}，以及诊断描述文件 {files}。DoIP 车辆声明中的 VIN 已遮盖；分享前请审查其他数据。",
        "shots": "、{n} 张测试截图",
        "summary": "总览", "h_ecu": "ECU", "h_result": "测试结果", "h_iface": "CDD/PDX 中的接口",
        "h_trace": "Trace 证据", "h_cause": "原因",
        "root": "原因（证据见下文 E1–E{n}）", "evidence": "证据", "sugg": "建议",
        "can_only": "<b>仅 CAN</b>（{ids}）", "doip_only": "<b>仅 DoIP</b>，地址 {la}{gw}",
        "both": "DoIP {la}{gw} + CAN", "via": "（经 {gw}）", "none_iface": "未定义 OBD 诊断接口", "unknown": "无 CDD/PDX",
        "pos_from": "{addr} 有正响应", "pos_can": "CAN {id} 有正响应",
        "ev_" + A.NO_CAN_CHANNEL: "CAN 帧 0；无发往该 ECU 的 DoIP 报文",
        "ev_" + A.NO_CAN_TRAFFIC: "所有日志 CAN 帧均为 0",
        "ev_" + A.CAN_NOT_SENT: "请求 ID {req} 上没有报文",
        "ev_" + A.CAN_NO_RESPONSE: "{req} 有请求，{resp} 无报文",
        "ev_" + A.NEGATIVE: "负响应：{nrc}",
        "ev_" + A.DOIP_ENTITY_MISSING: "没有 {gw} 的车辆声明；无发往 {la} 的报文",
        "ev_" + A.DOIP_ROUTING_DENIED: "{gw} 路由激活被拒绝",
        "ev_" + A.DOIP_NACK: "{la} 返回 DoIP NACK：{nack}",
        "ev_" + A.DOIP_NO_RESPONSE: "已向 {la} 发送请求，无 UDS 响应",
        "ev_" + A.DOIP_NOT_SENT: "{gw} 已声明，但没有发往 {la} 的请求",
        "ev_" + A.DOIP_TCP_FAILED: "发往 {gw}（13400 端口）的 TCP 连接失败或被重置",
        "ev_" + A.DOIP_TLS_ENCRYPTED: "仅观察到 TLS 加密 DoIP 流量（3496 端口）",
        "ev_" + A.ETH_LINK_DOWN: "已配置以太网通道，但物理链路未连通（link down）",
        "ev_" + A.NO_ETH_CHANNEL: "没有以太网通道 / 报文",
        "ev_" + A.NOT_CAPTURABLE: "仅 CAN，以太网抓包中不可能出现",
        "cause_" + A.NOT_CAPTURABLE: "仅支持 CAN 的 ECU 不可能出现在以太网（Wireshark）抓包中。",
        "because_" + A.NOT_CAPTURABLE: "{E4}：{ecus} 只定义了 CAN。输入是以太网抓包，没有 CAN 帧（{E2}）。",
        "concl_" + A.NOT_CAPTURABLE: "这不是读取失败；这些 ECU 需要用 CAN 日志（例如 CANoe BLF）作为证据。",
        "ev_" + A.NO_DIAG_DATA: "–", "ev_" + A.NO_OBD_INTERFACE: "–",
        "cause_" + A.NO_CAN_CHANNEL: "测试使用的 CANoe 配置中没有 CAN 通道。",
        "cause_" + A.NO_CAN_TRAFFIC: "所有 trace 日志中都没有记录到 CAN 帧。",
        "cause_" + A.CAN_NOT_SENT: "请求没有在诊断 CAN 上发出。",
        "cause_" + A.CAN_NO_RESPONSE: "ECU 在诊断 CAN 上没有响应。",
        "cause_" + A.NEGATIVE: "ECU 返回了负响应。",
        "cause_" + A.DOIP_ENTITY_MISSING: "OBD 以太网上不存在该 DoIP 目标地址。",
        "cause_" + A.DOIP_ROUTING_DENIED: "DoIP 路由激活被拒绝或无响应。",
        "cause_" + A.DOIP_NACK: "DoIP 设备拒绝了诊断报文（NACK）。",
        "cause_" + A.DOIP_NO_RESPONSE: "请求已通过 DoIP 发出，但没有响应。",
        "cause_" + A.DOIP_NOT_SENT: "DoIP 设备存在，但没有向该 ECU 发送请求。",
        "cause_" + A.DOIP_TCP_FAILED: "发往 DoIP 设备（13400 端口）的 TCP 连接未建立。",
        "cause_" + A.DOIP_TLS_ENCRYPTED: "DoIP 使用 TLS 加密（3496 端口），无法从抓包直接解码诊断报文。",
        "cause_" + A.ETH_LINK_DOWN: "以太网物理链路未连通（link down）。",
        "cause_" + A.NO_ETH_CHANNEL: "没有记录到以太网通道 / 报文。",
        "cause_" + A.NO_DIAG_DATA: "该 ECU 没有 CDD/PDX。",
        "cause_" + A.NO_OBD_INTERFACE: "CDD/PDX 中没有为该 ECU 定义 OBD 诊断接口。",
        "because_" + A.NO_CAN_CHANNEL: "{E1}：记录到的通道只有 {chans}。{E2}：所有日志的 CAN 帧数都是 0。{E4}：{ecus} 只定义了诊断 CAN。{E3}：trace 中没有任何发往这些 ECU 的报文。",
        "concl_" + A.NO_CAN_CHANNEL: "在这个配置下，发给这些 ECU 的请求无法到达车辆。",
        "because_" + A.NO_CAN_TRAFFIC: "{E2}：所有日志的 CAN 帧数都是 0。{E4}：{ecus} 定义了诊断 CAN。",
        "concl_" + A.NO_CAN_TRAFFIC: "trace 中看不到发往这些 ECU 的 CAN 请求。",
        "because_" + A.CAN_NOT_SENT: "{E2}：有 CAN 帧，但没有 {E4} 中定义的请求 ID 上的报文（{ecus}）。",
        "concl_" + A.CAN_NOT_SENT: "测试设备没有使用 CDD/PDX 中定义的 CAN ID 发送请求。",
        "because_" + A.CAN_NO_RESPONSE: "{E3}：请求 ID 上有请求，响应 ID 上没有报文（{ecus}）。",
        "concl_" + A.CAN_NO_RESPONSE: "请求已到达总线，但没有记录到响应。",
        "because_" + A.NEGATIVE: "{E3}：ECU 返回了负响应码（{ecus}）。",
        "concl_" + A.NEGATIVE: "通讯正常，是请求本身被 ECU 拒绝。",
        "because_" + A.DOIP_ENTITY_MISSING: "{E4}：{ecus} 定义为 DoIP，地址见上表。{E3}：车辆只声明了 {ann}，没有发往这些地址的报文。",
        "concl_" + A.DOIP_ENTITY_MISSING: "OBD 以太网上没有该地址的 DoIP 设备回应，所以请求超时。",
        "because_" + A.DOIP_ROUTING_DENIED: "{E3}：路由激活未返回“成功”（0x10）（{ecus}）。",
        "concl_" + A.DOIP_ROUTING_DENIED: "没有路由激活，诊断报文不会被转发。",
        "because_" + A.DOIP_NACK: "{E3}：DoIP 设备返回了诊断报文 NACK（{ecus}）。",
        "concl_" + A.DOIP_NACK: "报文在 DoIP 层被拒绝。",
        "because_" + A.DOIP_NO_RESPONSE: "{E3}：请求已发往 DoIP 地址，之后没有 UDS 响应（{ecus}）。",
        "concl_" + A.DOIP_NO_RESPONSE: "请求已发出，但没有得到响应。",
        "because_" + A.DOIP_NOT_SENT: "{E3}：网关已声明，但没有发往该 ECU 地址的请求（{ecus}）。",
        "concl_" + A.DOIP_NOT_SENT: "测试设备没有通过 DoIP 发送请求。",
        "because_" + A.DOIP_TCP_FAILED: "{E3}：已向 DoIP 设备的 13400 端口发送 TCP SYN，但握手未完成或被 RST 重置（{ecus}）。",
        "concl_" + A.DOIP_TCP_FAILED: "未能建立 DoIP TCP 会话。",
        "because_" + A.DOIP_TLS_ENCRYPTED: "{E2}/{E3}：观察到 3496 端口的 TLS 加密 DoIP 报文，13400 端口没有明文 DoIP 流量（{ecus}）。",
        "concl_" + A.DOIP_TLS_ENCRYPTED: "加密 DoIP 载荷无法仅凭抓包离线解码。",
        "because_" + A.ETH_LINK_DOWN: "{E1}/{E2}：存在以太网通道，但链路状态始终未达到 link up 且以太网帧数为 0（{ecus}）。",
        "concl_" + A.ETH_LINK_DOWN: "以太网物理链路未连通，无法进行 DoIP 通讯。",
        "because_" + A.NO_ETH_CHANNEL: "{E1}/{E2}：没有以太网通道和以太网报文（{ecus}）。",
        "concl_" + A.NO_ETH_CHANNEL: "在这个配置下，无法进行 DoIP 通讯。",
        "because_" + A.NO_DIAG_DATA: "没有提供 {ecus} 的 CDD/PDX。", "concl_" + A.NO_DIAG_DATA: "无法得出结论。",
        "because_" + A.NO_OBD_INTERFACE: "{E4}：{ecus} 没有 OBD 接口。", "concl_" + A.NO_OBD_INTERFACE: "–",
        "e_setup": "trace 日志中记录的测量配置",
        "e_setup_p": "以下是 trace 日志中内嵌的测量配置信息{same}。用户名、计算机名和本地路径已去除：",
        "same_all": "（{n} 个文件完全相同）", "no_can_chan": "&lt;-- 没有 CAN 通道",
        "no_eth_chan": "&lt;-- 没有以太网通道",
        "no_meta": "日志中没有测量配置信息。",
        "e_counts": "各总线记录到的帧数", "h_log": "日志文件", "h_eth": "以太网帧数（DoIP）", "h_can": "CAN 帧数（FD / 错误帧）",
        "h_window": "记录时间（日志时钟）",
        "e_doip": "诊断报文 payload（DoIP 与 CAN，从 trace 日志解码）",
        "e_ann": "声明自己的 DoIP 设备：{list}",
        "e_ann_p": "车辆识别请求：{n} 次。收到的车辆声明（VIN 已遮盖）：",
        "e_ann_none": "所有日志中都没有 DoIP 车辆声明。",
        "e_eth_issues": "以太网 / DoIP 传输层异常证据",
        "e_can_diag": "日志中的 CAN 诊断请求与响应",
        "e_can_unk": "日志中不在 ECU 清单内的 CAN Tx 诊断请求 ID",
        "h_can_id": "CAN ID（请求 / 响应）", "h_frames": "帧数（请求 / 响应）", "h_uds": "解码后的 UDS 交互",
        "e_ex": "{ecu}（{addr}）– OK", "e_ex_can": "{ecu}（CAN {id}）– OK",
        "e_targets": "日志中所有 DoIP 诊断报文的目标地址", "h_found": "出现的诊断报文目标地址",
        "h_notfound": "本日志中没有任何 DoIP 报文的被测 ECU", "nothing": "无",
        "e_iface": "CDD/PDX 文件中定义的诊断接口", "h_file": "ECU / 文件", "h_cand": "OBD 诊断 CAN",
        "h_doipc": "OBD 以太网 DoIP", "h_addr": "地址", "supported": "支持", "not_supported": "不支持",
        "iface_src": "各数值的来源字段：", "conflict": "CDD / PDX 不一致：{p}（{k}）CDD {c}，PDX {x}",
        "e_time": "测试截图中的控制台时间与日志时间对齐",
        "e_time_p": "日志时间 = 测量开始时间（BLF 文件头）+ 报文时间戳。时间窗口：±{w} 秒。",
        "h_img": "截图", "h_ct": "控制台时间", "h_inlog": "所在日志（日志内时间）", "h_near": "窗口内记录到的内容",
        "not_covered": "不在任何日志的记录范围内", "near_none": "没有任何记录（0 帧）",
        "near_some": "以太网 {eth} 帧 / CAN {can} 帧；{doip}",
        "e_shots": "测试截图", "shots_note": "说明文字描述的是截图中可以直接看到的内容。",
        "sugg_" + A.NO_CAN_CHANNEL: "建议检查 CANoe 工程中是否包含 OBD 诊断 CAN 的通道。提供的 CDD/PDX 中定义为 {baud}，OBD 6/14 脚。",
        "sugg_" + A.NO_ETH_CHANNEL: "建议检查 CANoe 工程中是否包含以太网 / DoIP 通道，并将支持 DoIP 的 ECU 分配到以太网网络（{doip_list}）。",
        "sugg_" + A.ETH_LINK_DOWN: "建议检查 OBD 以太网物理连接、激活线（OBD 8 脚）以及网卡链路状态。",
        "sugg_" + A.DOIP_TCP_FAILED: "建议检查到 DoIP 设备 13400 端口的 TCP 连接（IP 网段、防火墙或激活线）。",
        "sugg_" + A.DOIP_TLS_ENCRYPTED: "检测到 3496 端口（TLS DoIP）加密流量；建议确认是否可使用明文 13400 端口或诊断仪侧 UDS 日志进行核查。",
        "sugg_ids": "各 ECU 的 CAN ID 和波特率均已定义在提供的 CDD/PDX 中，在 CANoe 中将 ECU 分配到 CAN 网络后即可直接使用。",
        "sugg_doip_seen": "trace 中观察到的 DoIP 地址为 {list}。",
        "sugg_" + A.CAN_NO_RESPONSE: "建议检查 CAN 物理连接（OBD 6/14 脚）、波特率（{baud}）和点火状态。",
        "sugg_" + A.CAN_NOT_SENT: "建议核对测试设备使用的 CAN ID 与 CDD/PDX 是否一致（{ids}）。",
        "sugg_" + A.NEGATIVE: "建议查看证据中列出的负响应码（例如会话或安全访问要求）。",
        "sugg_" + A.DOIP_ROUTING_DENIED: "建议检查 DoIP 路由激活（测试仪地址、激活类型）。",
        "foot_extra": "* {note}",
        "at_times": "{E}：在截图中的请求时刻——{items}。",
        "t_none": "{ecu}：没有任何记录", "t_vir": "{ecu}：只有一次 DoIP 车辆识别请求",
        "t_other": "{ecu}：{n} 帧，没有发往该 ECU 的请求",
        "t_out": "{E}：{ecus} 的请求时刻不在任何 trace 日志的记录范围内。",
        "ed_edit": "编辑", "ed_done": "完成编辑", "ed_save": "保存副本", "ed_saved": "已保存：",
        "ed_hint": "编辑中：直接点击文字修改",
    },
}


def _baud(v) -> str:
    return f"{v // 1000} kbit/s" if isinstance(v, int) and v >= 1000 else str(v)


def _ids(c) -> str:
    if not c:
        return "–"
    s = f"{hx(c.get('req_id'))}/{hx(c.get('resp_id'))}"
    if c.get("ext_addr") is not None:
        s += f" (ext {hx(c['ext_addr'], 2)})"
    return s


def _iface_text(r, L) -> str:
    c, d = r.get("can"), r.get("doip")
    if r["access"] == "unknown":
        return L["unknown"]
    gw = d and d.get("doip_gw") and d.get("doip_gw") != d.get("doip_ecu")
    via = L["via"].format(gw=hx(d["doip_gw"], 4)) if gw else ""
    if c and d:
        return L["both"].format(la=hx(d.get("doip_ecu"), 4), gw=via)
    if c:
        return L["can_only"].format(ids=_ids(c))
    if d:
        return L["doip_only"].format(la=hx(d.get("doip_ecu"), 4), gw=via)
    return L["none_iface"]


def _img_src(path: Path, embed: bool) -> str:
    if not embed:
        return path.as_uri()
    mt = mimetypes.guess_type(path.name)[0] or "image/png"
    return f"data:{mt};base64," + base64.b64encode(path.read_bytes()).decode()


def _doip_line(ts, src, dst, raw: bytes, note: str = "", limit: int = 28) -> str:
    return f"{ts:8.3f} {esc(src):>15} -&gt; {esc(dst):<15} {esc(hexbytes(raw, limit))}" + (f"  <span class='c'>{esc(note)}</span>" if note else "")


def evidence_ids(analysis: dict, shots: list) -> "OrderedDict[str, str]":
    """Evidence numbering (only sections that exist)."""
    ev = OrderedDict([("setup", "E1"), ("counts", "E2"), ("doip", "E3"), ("iface", "E4")])
    n = 4
    if analysis["alignment"]:
        n += 1
        ev["time"] = f"E{n}"
    if shots:
        n += 1
        ev["shots"] = f"E{n}"
    return ev


def cause_groups(analysis: dict) -> "OrderedDict[str, list]":
    groups: "OrderedDict[str, list]" = OrderedDict()
    for r in analysis["results"]:
        for c in r["codes"]:
            if c != A.OK:
                groups.setdefault(c, []).append(r)
    return groups


def summary_rows(analysis: dict, notes: dict, lang: str) -> list[dict]:
    """One row per tested ECU: tester result, interface, trace evidence, root cause numbers."""
    L = T[lang]
    notes = notes or {}
    infos = analysis["logs"]
    results_note, footnotes = notes.get("results", {}), notes.get("footnotes", {})
    rnum = {c: f"R{i + 1}" for i, c in enumerate(cause_groups(analysis))}
    rows = []
    for r in analysis["results"]:
        ok = A.OK in r["codes"]
        tres = results_note.get(r["ecu"]) or ("OK" if ok else "NOK")
        if ok:
            p = r["positive"][0]
            trace = L["pos_from"].format(addr=hx(p["ta"], 4)) if p["via"] == "DoIP" else L["pos_can"].format(id=hx(r["can"]["resp_id"]))
        else:
            parts = []
            for c in r["codes"]:
                d, cc = r.get("doip") or {}, r.get("can") or {}
                nrc = ", ".join(sorted({f"0x{x['tx']['final']['uds'][2]:02X}" for x in r["negative"] if x["tx"].get("final")})) or "–"
                nack = ", ".join(sorted({n_["code_text"] or "" for li in infos for ta, t in li["targets"].items()
                                         if ta == d.get("doip_ecu") for n_ in t["nacks"]})) or "–"
                parts.append(L["ev_" + c].format(req=hx(cc.get("req_id")), resp=hx(cc.get("resp_id")), nrc=nrc,
                                                 gw=hx(d.get("doip_gw") or d.get("doip_ecu"), 4), la=hx(d.get("doip_ecu"), 4), nack=nack))
            trace = (". " if lang == "en" else "；").join(dict.fromkeys(parts))
        fn = footnotes.get(r["ecu"])
        if fn and fn.get("hide_trace"):
            trace = "–"
        rows.append({"ecu": r["ecu"], "footnote": bool(fn), "result": tres, "ok": tres.upper().startswith("OK"),
                     "iface_html": _iface_text(r, L), "trace": trace, "codes": r["codes"],
                     "causes": [rnum[c] for c in r["codes"] if c in rnum]})
    return rows


def root_causes(analysis: dict, lang: str, ev: dict) -> list[dict]:
    """R1, R2 ...: title, evidence chain ('because') and conclusion, with the ECUs concerned."""
    L = T[lang]
    infos = analysis["logs"]
    chans = sorted({f"{c['type']} ({c['network']})" for i in infos for c in i["channels"]}) or ["–"]
    ann = ", ".join(hx(x, 4) for x in analysis["announced"]) or "–"
    out = []
    for i, (c, rs) in enumerate(cause_groups(analysis).items()):
        if c.startswith("DOIP"):
            ecus = ", ".join(f"{r['ecu']} ({hx((r.get('doip') or {}).get('doip_ecu'), 4)})" for r in rs)
        else:
            ecus = ", ".join(r["ecu"] for r in rs)
        because = L["because_" + c].format(E1=ev["setup"], E2=ev["counts"], E3=ev["doip"], E4=ev["iface"],
                                           chans=", ".join(chans), ecus=ecus, ann=ann)
        if "time" in ev:
            items, outside = [], []
            for r in rs:
                rows = [a for a in analysis["alignment"] if a["ecu"] == r["ecu"]]
                cov = [a for a in rows if a["log"]]
                if rows and not cov:
                    outside.append(r["ecu"])
                elif cov:
                    if all(a["near"]["eth_frames"] == 0 and a["near"]["can_frames"] == 0 for a in cov):
                        items.append(L["t_none"].format(ecu=r["ecu"]))
                    elif all(all(x[0] == "VIR" for x in a["near"]["doip"]) for a in cov):
                        items.append(L["t_vir"].format(ecu=r["ecu"]))
                    else:
                        items.append(L["t_other"].format(ecu=r["ecu"], n=sum(a["near"]["eth_frames"] + a["near"]["can_frames"] for a in cov)))
            if items:
                because += " " + L["at_times"].format(E=ev["time"], items=("; " if lang == "en" else "；").join(items))
            if outside:
                because += " " + L["t_out"].format(E=ev["time"], ecus=", ".join(outside))
        out.append({"r": f"R{i + 1}", "code": c, "title": L["cause_" + c], "because": because, "concl": L["concl_" + c],
                    "ecus": [r["ecu"] for r in rs]})
    return out


def render(analysis: dict, catalog: dict, notes: dict, lang: str, embed_images: bool = True, screenshots: list | None = None,
           editable: bool = True, word: bool = False, img_src=None) -> str:
    L = T[lang]
    notes = notes or {}
    title = notes.get(f"title_{lang}") or notes.get("title") or L["title"]
    infos = analysis["logs"]
    res = analysis["results"]
    footnotes = notes.get("footnotes", {})
    shots = screenshots or []
    files = sorted({f for e in catalog.values() for f in e["files"]})
    ev = evidence_ids(analysis, shots)
    groups = cause_groups(analysis)
    ann = ", ".join(hx(x, 4) for x in analysis["announced"]) or "–"

    out = [f"<!DOCTYPE html>\n<html lang=\"{L['lang']}\"><head><meta charset=\"utf-8\"><title>{esc(title)}</title>{CSS}</head><body>",
           f"<h1>{esc(title)}</h1>"]
    out.append("<p class='src'>" + L["sources"].format(
        logs=len(infos), lognames=", ".join(esc(i["name"]) for i in infos),
        shots=L["shots"].format(n=len(shots)) if shots else "", files=", ".join(f"<code>{esc(f)}</code>" for f in files)) + "</p>")

    # ---------- summary
    out.append(f"<h2>{L['summary']}</h2><table><tr><th>{L['h_ecu']}</th><th>{L['h_result']}</th><th>{L['h_iface']}</th>"
               f"<th>{L['h_trace']}</th><th>{L['h_cause']}</th></tr>")
    for row in summary_rows(analysis, notes, lang):
        causes = ", ".join(row["causes"]) or "–"
        out.append(f"<tr><td>{esc(row['ecu'])}{' *' if row['footnote'] else ''}</td><td class='{'ok' if row['ok'] else 'nok'}'>{esc(row['result'])}</td>"
                   f"<td>{row['iface_html']}</td><td>{esc(row['trace'])}</td><td class='{'nok' if row['causes'] else ''}'>{causes}</td></tr>")
    out.append("</table>")
    foot = [L["foot_extra"].format(note=esc(f.get(lang) or f.get("en", ""))) for f in footnotes.values()]
    if foot:
        out.append("<p class='src'>" + "<br>".join(foot) + "</p>")

    # ---------- root causes
    last_e = int(list(ev.values())[-1][1:])
    out.append(f"<h2>{L['root'].format(n=last_e)}</h2>")
    for rc in root_causes(analysis, lang, ev):
        out.append(f"<div class='box'><b>{rc['r']} – {rc['title']}</b><br>{esc(rc['because'])}<br>&rArr; {rc['concl']}</div>")

    out.append(f"<h2>{L['evidence']}</h2>")
    # ---------- E1 setup
    out.append(f"<h2>{ev['setup']} – {L['e_setup']}</h2>")
    metas = [i for i in infos if i["has_metadata"]]
    need_can = any(r.get("can") for r in res)
    need_doip = any(r.get("doip") for r in res)
    if metas:
        uniq = {(i["application"], i["application_variant"], i["configuration"],
                 tuple((c["number"], c["type"], c["network"], tuple(c["ports"])) for c in i["channels"])) for i in metas}
        same = L["same_all"].format(n=len(metas)) if len(uniq) == 1 and len(metas) > 1 else ""
        out.append(f"<p>{L['e_setup_p'].format(same=same)}</p>")
        for i in (metas[:1] if same else metas):
            lines = []
            if i["application"]:
                lines.append(f"&lt;application&gt; <span class='y'>{esc(i['application'])}</span>  {esc(i['application_variant'] or '')}")
            if i["configuration"]:
                lines.append(f"&lt;configuration file=\"<span class='y'>{esc(i['configuration'])}</span>\" ... /&gt;")
            lines.append("&lt;channels&gt;")
            for ch in i["channels"]:
                lines.append(f"  &lt;channel number=\"{esc(ch['number'])}\" <span class='y'>type=\"{esc(ch['type'])}\" network=\"{esc(ch['network'])}\"</span>&gt;")
                for p in ch["ports"]:
                    lines.append(f"      port: {esc(p)}")
            missing_ch = []
            if not i["can_channel_configured"] and (need_can or not need_doip):
                missing_ch.append(L["no_can_chan"])
            if not i["eth_channel_configured"] and need_doip:
                missing_ch.append(L["no_eth_chan"])
            lines.append("&lt;/channels&gt;" + (f"   <span class='r'>{'  '.join(missing_ch)}</span>" if missing_ch else ""))
            out.append((f"<p class='src'>{esc(i['name'])}</p>" if not same else "") + "<pre>" + "\n".join(lines) + "</pre>")
    else:
        out.append(f"<p>{L['no_meta']}</p>")

    # ---------- E2 counts
    out.append(f"<h2>{ev['counts']} – {L['e_counts']}</h2><table><tr><th>{L['h_log']}</th><th>{L['h_window']}</th>"
               f"<th>{L['h_eth']}</th><th>{L['h_can']}</th></tr>")
    for i in infos:
        win = f"{i['start']:%H:%M:%S} – {i['end']:%H:%M:%S}" if i["start"] and i["end"] else "–"
        ec = i["bus_counts"]["Ethernet"]
        cc = i["bus_counts"]["CAN"]
        ce = i["bus_counts"].get("CAN errors", 0)
        cfd = (i.get("stats") or {}).get("can_fd_frames", 0)
        eth_note = [f"DoIP {i['doip_message_count']}"] if i.get("doip_message_count") else []
        if i.get("tls"):
            eth_note.append(f"TLS {len(i['tls'])}")
        if i.get("eth_link_down"):
            eth_note.append("link down")
        can_note = []
        if cc:
            can_note.append(f"FD {cfd}")
        if ce:
            can_note.append(f"err {ce}")
        eth_s = f"{ec}" + (f" <span class='src'>({', '.join(eth_note)})</span>" if eth_note else "")
        can_s = f"{cc}" + (f" <span class='src'>({', '.join(can_note)})</span>" if can_note else "")
        out.append(f"<tr><td>{esc(i['name'])}</td><td>{win}</td>"
                   f"<td class='{'nok' if ec == 0 and need_doip else ''}'>{eth_s}</td>"
                   f"<td class='{'nok' if cc == 0 and need_can else ''}'>{can_s}</td></tr>")
    out.append("</table>")

    # ---------- E3 DoIP & CAN payloads
    out.append(f"<h2>{ev['doip']} – {L['e_doip']}</h2>")
    anns = {}
    for i in infos:
        for a in i["announcements"]:
            anns.setdefault((a["la"], a["ip"]), {**a, "log": i["name"], "total": 0})
            anns[(a["la"], a["ip"])]["total"] += a["count"]
    k = 0
    if anns:
        k += 1
        out.append(f"<h3>{ev['doip']}.{k} {L['e_ann'].format(list=', '.join(hx(a['la'], 4) for a in anns.values()))}</h3>")
        out.append(f"<p>{L['e_ann_p'].format(n=sum(len(i['vir']) for i in infos))}</p><pre>")
        for a in anns.values():
            raw = esc(a["raw_masked"]).replace("23 " * 17, "&lt;VIN masked&gt; ")
            out.append(f"<span class='c'>{esc(a['log'])}</span>\n{a['first_ts']:8.3f} {esc(a['ip']):>15}  {raw}"
                       f"  <span class='y'>LA {hx(a['la'], 4)}</span> <span class='c'>x{a['total']}</span>")
        out.append("</pre>")
    elif need_doip or analysis["total_eth_frames"] > 0:
        out.append(f"<p>{L['e_ann_none']}</p>")

    # Ethernet / DoIP transport issues (TLS, link down, TCP handshake failures, Header NACKs, denied routing)
    eth_issues = []
    for i in infos:
        if i.get("eth_link_down"):
            eth_issues.append(f"{i['name']}: Ethernet link never reached 'link up' ({', '.join(s['link'] for s in i['eth_status'][:4])})")
        if i.get("tls"):
            eth_issues.append(f"{i['name']}: {len(i['tls'])} TLS packet(s) on DoIP TLS port 3496")
        for hn in i.get("header_nacks", []):
            eth_issues.append(f"{i['name']} t={hn['ts']:.3f}: DoIP Header NACK {hn['code_text']} ({hn['raw']})")
        for ip, tc in (i.get("tcp_by_ip") or {}).items():
            if tc["syn"] > 0 and (tc["syn_ack"] == 0 or tc["rst"] > 0):
                eth_issues.append(f"{i['name']}: TCP {ip}:13400 SYN={tc['syn']}, SYN-ACK={tc['syn_ack']}, RST={tc['rst']}")
        for ra in i["routing"]:
            if ra["code"] not in (0x10, 0x11):
                eth_issues.append(f"{i['name']} t={ra['ts']:.3f}: Routing Activation -> {ra['entity_ip']} {ra['code_text']}")
    if eth_issues:
        k += 1
        out.append(f"<h3>{ev['doip']}.{k} {L['e_eth_issues']}</h3><pre>" + "\n".join(esc(x) for x in eth_issues) + "</pre>")

    for r in res:
        if A.OK not in r["codes"]:
            continue
        p = r["positive"][0]
        k += 1
        if p["via"] == "DoIP":
            li = next(i for i in infos if i["name"] == p["log"])
            out.append(f"<h3>{ev['doip']}.{k} {L['e_ex'].format(ecu=esc(r['ecu']), addr=hx(p['ta'], 4))}</h3><pre><span class='c'>{esc(p['log'])}</span>")
            t = li["targets"][p["ta"]]
            ra = next((x for x in li["routing"] if x["entity_ip"] == t["ip"] and x["ts"] <= p["tx"]["req"]["ts"]), None)
            if ra:
                out.append(f"{ra['ts']:8.3f} tester -&gt; {esc(ra['entity_ip'])}  {esc(ra['raw_req'])}  <span class='c'>Routing Activation Request</span>")
                if ra["raw_resp"]:
                    out.append(f"{ra['resp_ts']:8.3f} {esc(ra['entity_ip'])} -&gt; tester  {esc(ra['raw_resp'])}  <span class='c'>code {ra['code']:#04x} = {esc(ra['code_text'])}</span>")
            shown = 0
            for tx in t["transactions"]:
                if tx["result"] != "positive" or shown >= 2:
                    continue
                shown += 1
                rq, fn = tx["req"], tx["final"]
                out.append(f"{rq['ts']:8.3f} tester -&gt; {hx(p['ta'], 4)}  <span class='y'>{esc(hexbytes(rq['raw'], 16))}</span>  <span class='c'>{esc(describe(rq['uds']))}</span>")
                asc = ascii_preview(fn["uds"][3:])
                asc_s = f' "{esc(asc[:24])}"' if asc else ""
                out.append(f"{fn['ts']:8.3f} {hx(p['ta'], 4)} -&gt; tester  <span class='g'>{esc(hexbytes(fn['raw'], 26))}</span>  <span class='c'>{esc(describe(fn['uds']))}{asc_s}</span>")
            out.append("</pre>")
        else:
            out.append(f"<h3>{ev['doip']}.{k} {L['e_ex_can'].format(ecu=esc(r['ecu']), id=hx(r['can']['req_id']))}</h3><pre>")
            tx = p["tx"]
            out.append(f"{tx['req']['ts']:8.3f} CAN {hx(r['can']['req_id'])}  {esc(hexbytes(tx['req']['uds'], 16))}  <span class='c'>{esc(describe(tx['req']['uds']))}</span>")
            out.append(f"{tx['final']['ts']:8.3f} CAN {hx(r['can']['resp_id'])}  <span class='g'>{esc(hexbytes(tx['final']['uds'], 24))}</span>  <span class='c'>{esc(describe(tx['final']['uds']))}</span></pre>")

    # CAN diagnostic summary table (requests, responses, NRCs, and no-response attempts)
    can_rows = [(i["name"], ecu, ce) for i in infos for ecu, ce in i["can_ecus"].items()]
    if can_rows:
        k += 1
        out.append(f"<h3>{ev['doip']}.{k} {L['e_can_diag']}</h3><table><tr><th>{L['h_log']}</th><th>{L['h_ecu']}</th>"
                   f"<th>{L['h_can_id']}</th><th>{L['h_frames']}</th><th>{L['h_uds']}</th></tr>")
        for lname, ecu, ce in can_rows:
            cid_s = f"{hx(ce['req_id'])} / {hx(ce.get('resp_id'))}" + (f" (ext {hx(ce['ext_addr'], 2)})" if ce.get("ext_addr") is not None else "")
            uds_parts = []
            for tx in ce["transactions"][:8]:
                req_d = f"{hexbytes(tx['req']['uds'], 6)} ({describe(tx['req']['uds'])})"
                if tx["result"] == "positive":
                    uds_parts.append(f"<span class='ok'>{esc(req_d)} -&gt; {esc(describe(tx['final']['uds']))}</span>")
                elif tx["result"] == "negative":
                    uds_parts.append(f"<span class='nok'>{esc(req_d)} -&gt; {esc(describe(tx['final']['uds']))}</span>")
                else:
                    uds_parts.append(f"<span class='nok'>{esc(req_d)} -&gt; no response</span>")
            if len(ce["transactions"]) > 8:
                uds_parts.append(f"... (+{len(ce['transactions']) - 8})")
            out.append(f"<tr><td>{esc(lname)}</td><td>{esc(ecu)}</td><td><code>{esc(cid_s)}</code></td>"
                       f"<td>{ce['req_frames']} / {ce['resp_frames']}</td><td>{'<br>'.join(uds_parts) or L['nothing']}</td></tr>")
        out.append("</table>")

    unk_can = analysis.get("unknown_can_targets") or []
    if unk_can:
        k += 1
        out.append(f"<h3>{ev['doip']}.{k} {L['e_can_unk']}</h3><table><tr><th>{L['h_can_id']}</th><th>{L['h_log']}</th>"
                   f"<th>{L['h_frames']}</th><th>{L['h_uds']}</th></tr>")
        for u in unk_can:
            cid_s = hx(u["req_id"]) + (f" (ext {hx(u['ext_addr'], 2)})" if u.get("ext_addr") is not None else "")
            samples = "; ".join(dict.fromkeys(f"{hexbytes(rq['uds'], 6)} ({rq['desc']})" for rq in u["requests"][:6])) or L["nothing"]
            out.append(f"<tr><td><code>{esc(cid_s)}</code></td><td>{esc(', '.join(u['logs']))}</td><td>{u['frames']}</td><td>{esc(samples)}</td></tr>")
        out.append("</table>")

    if need_doip or any(i["targets"] for i in infos) or analysis["total_eth_frames"] > 0:
        k += 1
        out.append(f"<h3>{ev['doip']}.{k} {L['e_targets']}</h3><table><tr><th>{L['h_log']}</th><th>{L['h_found']}</th><th>{L['h_notfound']}</th></tr>")
        name_by_la = {e["doip"]["doip_ecu"]: n_ for n_, e in catalog.items() if e.get("doip") and e["doip"].get("doip_ecu")}
        for i in infos:
            found = ", ".join(f"{hx(ta, 4)} ({name_by_la.get(ta, '?')})" for ta in i["targets"]) or L["nothing"]
            missing = []
            for r in res:
                d = r.get("doip") or {}
                if d.get("doip_ecu") in i["targets"] or A.OK in r["codes"] or footnotes.get(r["ecu"], {}).get("hide_trace"):
                    continue
                rows = [a for a in analysis["alignment"] if a["ecu"] == r["ecu"]]
                if analysis["alignment"] and not any(a["log"] == i["name"] for a in rows):
                    continue  # only ECUs whose console request times lie inside this log
                missing.append(r["ecu"] + (f" {hx(d['doip_ecu'], 4)}" if d.get("doip_ecu") else ""))
            out.append(f"<tr><td>{esc(i['name'])}</td><td>{esc(found)}</td><td class='nok'>{esc(', '.join(missing) or L['nothing'])}</td></tr>")
        out.append("</table>")

    # ---------- E4 interfaces
    out.append(f"<h2>{ev['iface']} – {L['e_iface']}</h2><table><tr><th>{L['h_file']}</th><th>{L['h_cand']}</th><th>{L['h_doipc']}</th><th>{L['h_addr']}</th></tr>")
    src_lines = []
    for r in res:
        e = catalog.get(r["ecu"])
        if not e:
            continue
        c, d = e.get("can"), e.get("doip")
        can_s = f"{L['supported']}, {_baud(c.get('baud'))} ({esc(c['interface'])})" if c else f"<span class='nok'>{L['not_supported']}</span>"
        doip_s = f"{L['supported']} ({esc(d['interface'])})" if d else f"<span class='nok'>{L['not_supported']}</span>"
        addr = []
        if c:
            addr.append(f"CAN {_ids(c)}")
        if d:
            addr.append(f"DoIP {hx(d.get('doip_ecu'), 4)}" + (f", gateway {hx(d.get('doip_gw'), 4)}" if d.get("doip_gw") else ""))
        out.append(f"<tr><td>{esc(r['ecu'])}<br><span class='src'>{esc(', '.join(e['files']))}</span></td><td>{can_s}</td><td>{doip_s}</td><td>{esc('. '.join(addr))}</td></tr>")
        for part in (c, d):
            if part:
                for kk, v in part.get("sources", {}).items():
                    src_lines.append(f"{esc(r['ecu'])} {kk}: <code>{esc(v)}</code>")
        for cf in e.get("conflicts", []):
            src_lines.append("<span class='nok'>" + esc(L["conflict"].format(p=cf["param"], k=cf["interface"], c=cf["cdd"], x=cf["pdx"])) + "</span>")
    out.append("</table>")
    if src_lines:
        out.append(f"<details><summary class='src'>{L['iface_src']}</summary><p class='src'>" + "<br>".join(src_lines) + "</p></details>")

    # ---------- time alignment
    if "time" in ev:
        w = notes.get("window_s", 2.0)
        out.append(f"<h2>{ev['time']} – {L['e_time']}</h2><p class='src'>{L['e_time_p'].format(w=w)}</p>"
                   f"<table><tr><th>{L['h_ecu']}</th><th>{L['h_img']}</th><th>{L['h_ct']}</th><th>{L['h_inlog']}</th><th>{L['h_near']}</th></tr>")
        for a in analysis["alignment"]:
            if not a["log"]:
                inlog, near = f"<span class='nok'>{L['not_covered']}</span>", "–"
            else:
                inlog = f"{esc(a['log'])} (t = {a['rel_ts']:.1f} s)"
                nr = a["near"]
                if nr["eth_frames"] == 0 and nr["can_frames"] == 0:
                    near = f"<span class='nok'>{L['near_none']}</span>"
                else:
                    evs = sorted(nr["doip"] + nr.get("can_diag", []), key=lambda x: x[1])
                    near = esc(L["near_some"].format(eth=nr["eth_frames"], can=nr["can_frames"],
                                                     doip="; ".join(f"{x[1]:.3f} {x[2]}" for x in evs) or "–"))
            out.append(f"<tr><td>{esc(a['ecu'] or '')}</td><td>{esc(a['image'])}</td><td>{esc(a['console_time'])}</td><td>{inlog}</td><td>{near}</td></tr>")
        out.append("</table>")

    # ---------- screenshots
    if shots:
        out.append(f"<h2>{ev['shots']} – {L['e_shots']}</h2><p class='src'>{L['shots_note']}</p><div class='grid'>")
        for s in shots:
            n_ = notes.get("screenshots", {}).get(s["name"], {})
            cap = n_.get(f"caption_{lang}") or n_.get("caption") or s.get("label", "")
            ecu = n_.get("ecu") or s.get("ecu") or ""
            src = img_src(s) if img_src else _img_src(Path(s["file"]), embed_images)
            width = " width=\"620\"" if word else ""
            out.append(f"<figure><img src=\"{src}\"{width}><figcaption><b>{esc(ecu)}</b>{': ' if ecu and cap else ''}{esc(cap)}</figcaption></figure>")
        out.append("</div>")

    # ---------- suggestions
    sugg = []
    can_bauds = sorted({_baud(r["can"].get("baud")) for c in groups for r in groups[c] if r.get("can") and r["can"].get("baud")})
    if A.NO_CAN_CHANNEL in groups or A.NO_CAN_TRAFFIC in groups:
        sugg.append(L["sugg_" + A.NO_CAN_CHANNEL].format(baud=" / ".join(can_bauds) or "–"))
        sugg.append(L["sugg_ids"])
    if A.NO_ETH_CHANNEL in groups:
        dlist = ", ".join(f"{r['ecu']} {hx(r['doip'].get('doip_ecu'), 4)}"
                          + (f" via {hx(r['doip'].get('doip_gw'), 4)}" if r['doip'].get('doip_gw') and r['doip'].get('doip_gw') != r['doip'].get('doip_ecu') else "")
                          for r in groups[A.NO_ETH_CHANNEL] if r.get("doip"))
        sugg.append(L["sugg_" + A.NO_ETH_CHANNEL].format(doip_list=dlist or "–"))
    for c in (A.ETH_LINK_DOWN, A.DOIP_TCP_FAILED, A.DOIP_TLS_ENCRYPTED):
        if c in groups:
            sugg.append(L["sugg_" + c])
    for c in (A.CAN_NO_RESPONSE, A.CAN_NOT_SENT, A.NEGATIVE, A.DOIP_ROUTING_DENIED):
        if c in groups:
            sugg.append(L["sugg_" + c].format(baud=" / ".join(can_bauds) or "–",
                                              ids=", ".join(f"{r['ecu']} {_ids(r['can'])}" for r in groups[c] if r.get("can"))))
    if analysis["announced"]:
        sugg.append(L["sugg_doip_seen"].format(list=ann))
    sugg += notes.get(f"suggestions_{lang}", [])
    if sugg:
        out.append(f"<h2>{L['sugg']}</h2><ul>" + "".join(f"<li>{esc(s)}</li>" for s in sugg) + "</ul>")
    if editable and not word:
        out.append(EDIT_BAR.replace("__EDIT__", L["ed_edit"]).replace("__DONE__", L["ed_done"]).replace("__SAVE__", L["ed_save"])
                   .replace("__HINT__", L["ed_hint"]).replace("__SAVED__", L["ed_saved"]))
    out.append("</body></html>")
    html = "\n".join(out)
    if word:
        html = html.replace(CSS, CSS + WORD_CSS)
    return html


# In-browser editing: the reader can switch the report into edit mode and save an edited copy (single HTML file).
EDIT_BAR = """<div id="edit-bar" contenteditable="false" style="position:fixed;top:10px;right:10px;background:#fff;border:1px solid #bbb;border-radius:8px;padding:6px 8px;box-shadow:0 2px 8px rgba(0,0,0,.15);font-size:13px;z-index:9">
<button id="eb-edit" type="button">__EDIT__</button> <button id="eb-save" type="button">__SAVE__</button> <span id="eb-msg" style="color:#1a7f37"></span></div>
<style>@media print{#edit-bar{display:none}} body[contenteditable=true]{outline:2px dashed #e0a800;outline-offset:8px}</style>
<script>
(function(){
  var on=false, b=document.body, bar=document.getElementById('edit-bar'), msg=document.getElementById('eb-msg'), btn=document.getElementById('eb-edit');
  btn.onclick=function(){ on=!on; b.contentEditable=on?'true':'false'; bar.contentEditable='false'; btn.textContent=on?'__DONE__':'__EDIT__'; msg.textContent=on?'__HINT__':''; };
  document.getElementById('eb-save').onclick=function(){
    var d=document.documentElement.cloneNode(true), body=d.querySelector('body');
    body.removeAttribute('contenteditable'); d.querySelector('#eb-edit').textContent='__EDIT__'; d.querySelector('#eb-msg').textContent='';
    var blob=new Blob(['<!DOCTYPE html>\\n'+d.outerHTML],{type:'text/html'}), a=document.createElement('a');
    var name=(location.pathname.split('/').pop()||'report.html').replace(/(_edited)?\\.html?$/i,'')+'_edited.html';
    a.href=URL.createObjectURL(blob); a.download=name; document.body.appendChild(a); a.click(); a.remove();
    msg.textContent='__SAVED__ '+name;
  };
})();
</script>"""

# Word renders HTML with a limited CSS subset: light code blocks, no CSS grid.
WORD_CSS = """<style>
pre{background:#f3f3f3;color:#222;border:1px solid #ccc;font-family:Consolas,monospace;font-size:9pt}
.y,.r,.g,.c{color:#222}.r{color:#c0392b}.g{color:#1a7f37}.c{color:#666}
.grid{display:block}figure{margin:10px 0}body{font-family:Calibri,"Microsoft YaHei",Arial,sans-serif;font-size:10.5pt}
</style>"""


def render_word(analysis: dict, catalog: dict, notes: dict, lang: str, screenshots: list | None = None) -> bytes:
    """Word-editable report: an MHTML document (.doc) with the screenshots embedded as MIME parts.

    Word opens it directly (editable); it can be saved as .docx / PDF from Word.
    """
    shots = screenshots or []
    names = {s["name"]: f"img{i + 1}{Path(s['file']).suffix.lower()}" for i, s in enumerate(shots)}
    html = render(analysis, catalog, notes, lang, embed_images=False, screenshots=shots, editable=False, word=True,
                  img_src=lambda s: f"report_files/{names[s['name']]}")
    return mhtml(html, [(names[s["name"]], Path(s["file"])) for s in shots])


def mhtml(html: str, images: list) -> bytes:
    """HTML + images [(name, path)] -> MHTML bytes that Word opens as an editable document (.doc)."""
    if WORD_CSS not in html:
        html = html.replace(CSS, CSS + WORD_CSS)
    boundary = "----=_NextPart_diag_report"
    parts = [f"MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"{boundary}\"; type=\"text/html\"\r\n\r\n".encode()]
    parts.append(f"--{boundary}\r\nContent-Type: text/html; charset=\"utf-8\"\r\nContent-Transfer-Encoding: base64\r\n"
                 "Content-Location: file:///C:/report.htm\r\n\r\n".encode())
    parts.append(base64.encodebytes(html.encode("utf-8")) + b"\r\n")
    for name, path in images:
        data = base64.encodebytes(Path(path).read_bytes())
        mt = mimetypes.guess_type(str(path))[0] or "image/png"
        parts.append(f"--{boundary}\r\nContent-Type: {mt}\r\nContent-Transfer-Encoding: base64\r\n"
                     f"Content-Location: file:///C:/report_files/{name}\r\n\r\n".encode() + data + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts)
