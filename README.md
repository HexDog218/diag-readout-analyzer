# 诊断读取问题证据分析工具（diag-readout-analyzer）

使用 CANoe 等工具读取 ECU 失败时，用这个工具把
**ECU 支持什么**（CDD / PDX）和**测试设备在总线上实际做了什么**（BLF trace 日志 + 截图）放在一起比对，
自动得出每个 ECU 的读取结果和失败原因，并生成**只摆证据**的 HTML 报告（中文版和英文版各一份）。

- 完全离线：不联网，不上传任何数据。
- 只用 Python 标准库，**不需要 `pip install`**。
- 输入可以是文件，也可以是文件夹或 zip（自动递归查找、自动解压；内容相同的文件只读一次）。

## 环境要求
- Windows / Linux / macOS
- Python 3.10 及以上（检查：`python --version`）

## 可视化页面（推荐）
双击 **`diag_gui.bat`**（或运行 `python diag_gui.py`），浏览器会自动打开操作页面。黑色命令行窗口保持打开，关掉它程序就停止。

1. **① 参考诊断数据**：拖入 CDD / PDX（文件或整个文件夹），也可以直接输入本机路径（不复制，原地读取）。
2. **② 测试数据**：拖入 BLF / PCAP 日志、zip、docx 截图或图片。测试数据中如包含 CDD/PDX，将与参考文件逐项对比。
3. 点 **开始分析**。结果分 7 个页签：

| 页签 | 内容 |
|---|---|
| 总览 | 关键数字（被测 / 成功 / 失败 ECU、CAN 帧数、DoIP 设备）、关键事实（日志里的测量通道、有没有 CAN 通道、配置文件名）、总览表、原因 R1/R2…（点表格某一行可跳到该 ECU） |
| 时间线 | 所有日志的记录时间范围和截图请求时间放在一条时间轴上（虚线 = 请求时间不在任何日志范围内）；每个日志一张泳道图：DoIP 识别 / 路由激活 / 每个目标地址的请求和响应 / CAN 帧，红线 = 截图里的 "Tx" 时间。鼠标移到点上显示报文 payload |
| ECU 详情 | CDD 与 PDX 参数逐项对比（不一致标红）、数值来源字段、日志中的请求 / 响应、截图时间对齐、相关截图 |
| 参考数据 | 参考文件中全部 ECU 的接口一览；参考文件与测试文件的对比 |
| 日志与配置 | 每个日志内嵌的测量配置、各总线帧数柱状图、以太网链路、DoIP 车辆声明 |
| 截图标注 | 看着截图直接填：对应 ECU、测试结果、"Tx" 时间、中英文说明；"保存并更新分析"后立刻生效（不用重新读文件）。高级用户可以直接编辑 notes JSON |
| 报告 | 预览报告；下载中英文报告（HTML 和 Word）、analysis.json、notes.json；保存到指定文件夹 |

**报告可以编辑：**
- HTML 报告：用浏览器打开后，点右上角"编辑"，直接点击文字修改；改完点"保存副本"，会另存为 `xxx_edited.html`（截图仍内嵌）。编辑按钮在打印 / 另存 PDF 时不会出现。
- Word 报告（`report_EN.doc` / `report_CN.doc`）：用 Word 打开即可编辑，截图已内嵌；可在 Word 中另存为 `.docx` 或 PDF。
- 命令行版每次也会同时生成 `.html` 和 `.doc`。

右上角可以切换中文 / English。地址栏里的 `?sid=...` 可以收藏，程序没关之前刷新页面不会丢失结果。

安全：页面只监听本机 `127.0.0.1`，每次启动生成新的访问令牌，其他电脑无法访问。上传的文件保存在
`%LOCALAPPDATA%\diag-readout-analyzer\sessions\`（可以随时删除）；用"输入路径"方式添加的文件不会被复制。

## Wireshark 抓包（PCAP）读取：ECU 地址与 UDS DID 数据
用途：诊断仪读取 ECU 时用 Wireshark 抓了 PCAP，要确认**走 DoIP（直连或经网关转发）的 ECU 是否都在抓包里出现**，
并自动提取每个 ECU 的诊断地址以及抓包中所有 UDS `0x22`（ReadDataByIdentifier）正响应 DID 数据（支持 ISO 14229-1 标准识别 DID 如 `F187` / `F189` / `F191` 以及各类自定义 DID；`F190` VIN 自动遮盖）；没有出现的 ECU 也会汇总。

**ECU 清单**（二选一或一起用）：
- 参考 CDD / PDX 文件；或
- **ECU 地址 Excel（`.xlsx` / `.xlsm`）**：自动识别每个工作表中的表头行与列位置（ECU 名称、诊断/请求地址、可选响应地址、协议类型、硬件型号、DID），不限定固定列；若无表头，会按十六进制地址特征自动推断所在列。地址支持 `0x1161`、`1161h`、`7E0` 或 `0x7E0 / 0x7E8`（请求/响应对）等写法。未提供协议列时，地址大于 `0x7FF` 视为 DoIP 逻辑地址，否则视为 CAN 请求 ID（请按实际项目核对）。同名不同地址的 ECU 会自动附加型号或地址区分。
- Excel 和 CDD/PDX 一起放时，Excel 行按名称或硬件型号匹配到 CDD/PDX 的 ECU，地址不一致会在报告中标红。

**用法**
- 页面：Excel 或 CDD/PDX 拖到 ①，`.pcap` / `.pcapng` 拖到 ②，点"开始分析"，看"PCAP 读取结果"页签，可下载 HTML / Word。
- 命令行：
  ```
   python diag_analyzer.py pcap D:\case\readout.pcapng --reference "D:\case\ecu-list.xlsx"
   python diag_analyzer.py pcap D:\case\captures --reference D:\case\CDD_PDX "D:\case\ecu-list.xlsx" --out D:\case\pcap_report
  ```
  输出 `pcap_report_EN/CN.html`（可在浏览器中编辑）和 `pcap_report_EN/CN.doc`（Word）。

**报告内容**：总览数字 → 每个 ECU 一行（诊断地址、路径、是否出现、读取到的 DID 数据、备注）
→ 未出现的 ECU（DoIP 的写明原因；仅 CAN 的单独列出，因为以太网抓包中不可能出现）→ 抓包中出现、但不在清单中的地址
→ 证据（抓包文件信息、DoIP 车辆声明、原始 `0x22` 响应报文、每个地址来自 Excel 的哪一行或 CDD 的哪个字段）。
"经网关转发"是从抓包本身判断的：请求发往的 IP 属于另一个 DoIP 设备。

支持：pcap（微秒 / 纳秒、大小端）、pcapng（多接口、时间精度选项）、Ethernet / Linux SLL / SLL2 / Raw IP / Loopback 链路类型、
VLAN、IPv4 / IPv6、TCP 重组与去重。检测到 TLS（3496 端口）或被截断的报文会在报告中提示。

**BLF 转 pcapng**：`python diag_analyzer.py blf2pcap <xxx.blf> [--out 目录]`，把 CANoe 日志里的以太网帧导出为 pcapng，可以直接用 Wireshark 打开。

## 最快用法（命令行版，不懂命令行也能用）
1. 把这次的资料放进**同一个文件夹**：CDD、PDX、BLF 日志、zip 或 docx 截图都可以。
2. 把这个文件夹**拖到 `analyze_folder.bat` 上**。
3. 工具会在这个文件夹里生成 `diag_report\`，并自动用浏览器打开 `report_EN.html`：
   - `report_EN.html` / `report_CN.html`：证据报告
   - `analysis.json`：全部解析结果（给工程师或 AI 复查用）
   - `screenshots\`：从 docx 中提取的截图

如果文件夹里有 `notes.json`（见下文），工具会自动使用它。

## 命令行用法
```
python diag_gui.py [--port N] [--no-browser]       可视化页面
python diag_analyzer.py analyze <文件或文件夹...> [--notes notes.json] [--out 输出目录] [--lang en,cn] [--no-embed] [--no-open]
python diag_analyzer.py analyze --reference <参考 CDD/PDX...> --tester <测试日志/zip/docx...> [...]   分开两侧进行对比
python diag_analyzer.py init-notes <文件或文件夹...> [--out notes.json]     生成 notes.json 模板
python diag_analyzer.py cdd  <xxx.cdd ...>        只看 CDD：每个接口的 CAN ID、波特率、DoIP 地址
python diag_analyzer.py pdx  <xxx.pdx ...>        只看 PDX：协议层和解析后的通讯参数（含继承关系）
python diag_analyzer.py blf  <xxx.blf ...> [--dump]   只看日志：测量配置、通道、帧数、DoIP 报文时间线
python diag_analyzer.py docx <xxx.docx> [--out 目录]  提取 docx 里的截图（按文档顺序，带前面的文字标签）
```
`diag_analyzer.bat` 是同样的命令，可以省略 `python`：`diag_analyzer.bat analyze D:\case1`。
`--ref` 可作为 `--reference` 的简写参数使用。

## 推荐流程（证据最完整）
1. **先粗看**：`python diag_analyzer.py analyze D:\case1` —— 不需要任何额外信息就能出报告。
2. **补充截图信息**：`python diag_analyzer.py init-notes D:\case1 --out D:\case1\notes.json`，然后打开截图，填写 `notes.json`：
   - `tested_ecus`：本轮测试的 ECU（决定报告里列哪些 ECU 和顺序）
   - `results`：测试方报告的结果（OK / NOK）
   - `screenshots.<图片名>.console_times`：截图里 "Tx" 那一行的时间，例如 `["09:15:06", "09:15:15"]`
   - `screenshots.<图片名>.caption_en / caption_cn`：截图里能直接看到的内容（只写看得到的，不写推断）
   - `aliases`：docx 里的写法和 ECU 名称的对应，例如 `"Gateway A": "GATEWAY_A"`
   - `footnotes`：脚注，例如 `"ECU_A": {"en": "...", "cn": "...", "hide_trace": true}`
3. **再跑一次**：`python diag_analyzer.py analyze D:\case1 --notes D:\case1\notes.json`
   填了 `console_times` 后，报告会多一节"截图时间与日志时间对齐"：
   每个请求时刻落在哪个日志里、那一刻日志里记录到了什么；**请求时刻不在任何日志范围内**也会明确标出来。


## 报告结构
1. **总览**：每个 ECU 的测试结果、CDD/PDX 中定义的接口、trace 证据、原因编号（R1、R2…）
2. **原因**：每条原因都写明依据的是哪几项证据，再给出结论
3. **证据**
   - E1 日志中记录的测量配置（CANoe 版本、配置文件名、通道列表；用户名、计算机名、本地路径已去除）
   - E2 每个日志的记录时间范围和各总线帧数
   - E3 DoIP 报文 payload：车辆声明（VIN 已遮盖）、读取成功的 ECU 的完整请求/响应、每个日志中出现过的目标地址
   - E4 CDD/PDX 中定义的接口和地址（可展开查看每个数值来自哪个文件、哪个字段；CDD 与 PDX 不一致会标红）
   - E5 截图时间与日志时间对齐（填了 `console_times` 才有）
   - E6 截图
4. **建议**：只写中性的检查建议，不写由文件提供方承担的事项

## 能自动判断的原因
| 代码 | 含义 | 判断依据 |
|---|---|---|
| `NO_CAN_CHANNEL` | 测试配置中没有 CAN 通道 | ECU 只支持 CAN；日志里的测量配置中没有 CAN 通道；所有日志 CAN 帧为 0 |
| `NO_CAN_TRAFFIC` | 日志中没有 CAN 帧 | 同上，但日志中没有测量配置信息（非 CANoe 日志） |
| `CAN_NOT_SENT` | 请求没有在 CDD/PDX 定义的 CAN ID 上发出 | 有 CAN 帧，但请求 ID 上没有 |
| `CAN_NO_RESPONSE` | ECU 在 CAN 上没有响应 | 请求 ID 上有报文，响应 ID 上没有 |
| `NEGATIVE` | ECU 返回负响应 | 有 7F xx NRC（报告里列出 NRC） |
| `DOIP_ENTITY_MISSING` | OBD 以太网上没有该 DoIP 地址 | 车辆声明里没有 ECU / 网关的逻辑地址，也没有发往它的报文 |
| `DOIP_ROUTING_DENIED` | 路由激活被拒绝 | 路由激活响应码不是 0x10 |
| `DOIP_NACK` | 诊断报文被 DoIP 层拒绝 | 0x8003 NACK（报告里写出 NACK 码含义） |
| `DOIP_NO_RESPONSE` | 已发出但没有 UDS 响应 | 有发往 ECU 地址的报文，没有响应 |
| `DOIP_NOT_SENT` | 网关存在但没有发请求 | 网关已声明，没有发往该 ECU 地址的报文 |
| `NO_DIAG_DATA` | 没有该 ECU 的 CDD/PDX | — |

读取成功（`OK`）= 日志里有该 ECU 的正响应（DoIP 或 CAN）。

## 支持的数据
- **CDD**（CANdelaStudio）：接口开关（CAN_D、CAN_E、CAN_EXT、Ethernet_DoIP、DOBT、PTI …）、CAN ID、波特率、DoIP 逻辑地址 / 网关地址 / 测试仪地址；变体（VAR）的覆盖值会单独列出。
- **PDX**（ODX 2.x）：按 PROTOCOL → FUNCTIONAL-GROUP → BASE-VARIANT 的继承关系解析通讯参数；`CP_UniqueRespIdTable` 按 COMPARAM-SUBSET 中的成员名解码。
- **BLF**（Vector）：压缩容器（对象可以跨容器）、CAN / CAN FD、CAN 错误帧、以太网帧（含 ETHERNET_FRAME_EX）、以太网链路状态、CANoe 测量配置（APP_TEXT 中的 XML）。
  - 以太网：IPv4 / IPv6、VLAN、TCP 重组和去重（同一帧被两个端口各记录一次时只算一次）、DoIP 全部报文类型、TLS（3496 端口，标注为加密，不解码）。
  - CAN：ISO-TP 单帧 / 多帧 / 流控、CAN FD 长度。
- **DOCX**：按文档顺序提取截图，每张截图带上它前面的文字标签，并自动匹配 ECU 名称。
- **MF4**：不解码（会提示），可使用同一测量的 BLF 文件。

## 安全与数据
- 不联网，只读取你指定的文件；输出只写到 `--out` 目录。
- DoIP 车辆声明中的 VIN 会遮盖，但其他诊断报文、文件名、截图、注释和导出数据可能包含 VIN、路径或其他敏感信息，分享前必须逐项检查。
- `analysis.json` 包含完整解析数据（包括原始 payload 和输入路径），不能视为已脱敏数据。
- 发布前必须确认代码和依赖的知识产权与许可；`.gitignore` 只是辅助，不能保证敏感数据不会进入仓库或 Git 历史。

## 开发
```
python -m unittest discover -s tests -v
```
测试用的 BLF / CDD / PDX / DOCX 都是测试代码里临时生成的假数据，不包含真实数据。
`tests/test_web.py` 会在本机随机端口启动页面服务，测试上传、分析、标注、报告和访问控制。

代码结构：`diag_tool/` 下 `cdd.py` `pdx.py` `blf.py` `net.py`（以太网 / DoIP）`uds.py`（UDS / ISO-TP）`docx.py` 是解析器；
`catalog.py` 合并 CDD 与 PDX；`analyze.py` 判断原因；`report.py` 生成报告；`pipeline.py` 是命令行和页面共用的流程；
`webapp.py` + `webui.html` 是可视化页面（无外部依赖，离线可用）。
