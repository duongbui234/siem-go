# Wazuh: kiến trúc, luồng dữ liệu, quản lý agent và codebase (nghiên cứu cho mini-siem)

Ngày 11/12/2026. Đã đọc: tài liệu chính thức `documentation.wazuh.com/current` (khi truy cập trang phục vụ nhánh 4.14, release notes mới nhất là 4.14.11; các trang không ghi số phiên bản cụ thể), trang Wazuh Cloud bản 4.14; mã nguồn `wazuh/wazuh` tại tag `v4.14.11` và nhánh `main` (commit `7232a61`, 10/12/2026, `VERSION.json` = 5.1.0-alpha0), gồm bộ tài liệu thiết kế mdBook trong `docs/` của `main`; release notes `v5.0.0-rc2` (30/10/2026); khoảng 15 issue/PR GitHub; metadata các repo liên quan qua GitHub API. **Chưa đọc**: blog kỹ thuật của Wazuh, mã `wazuh-indexer-plugins` và `wazuh-dashboard-plugins`, các tài liệu 5.0 trên `documentation.wazuh.com` (nếu đã có). Wazuh 5.0 **chưa phát hành bản chính thức (GA)** tính đến ngày viết: chỉ có `v5.0.0-rc2` [28].

Quy ước: **Sự thật** là điều quan sát trực tiếp được trong nguồn; **Suy luận** là kết luận của người viết từ các sự thật đó; **Khuyến nghị** là đề xuất cho mini-siem.

## Tóm tắt

- Bản ổn định hiện hành là **4.14.11** (25/11/2026). **5.0.0** đang ở RC2 (30/10/2026). Nhánh `main` đã sang 5.1.0-alpha0 [28][29].
- Kiến trúc 4.x vẫn là mô hình kế thừa từ OSSEC: agent C giữ một kết nối TCP/UDP lâu dài tới cổng 1514, dùng giao thức riêng (AES/Blowfish, nén zlib, bộ đếm chống phát lại). Trên server, `remoted` chuyển dữ liệu qua Unix datagram socket sang `analysisd`. `analysisd` giải mã sự kiện và so khớp luật XML trong cùng một tiến trình, rồi ghi `alerts.json`. Filebeat đọc tệp đó và đẩy sang indexer (bản fork của OpenSearch) [1][4][9][27].
- 4.x **không bảo đảm at-least-once**: có ít nhất bốn điểm bỏ sự kiện một cách có chủ đích. Đó là bộ đệm agent (5.000 sự kiện, 500 EPS), hàng đợi `remoted` (131.072), các hàng đợi giải mã của `analysisd` và giới hạn EPS. Việc theo dõi các lần bỏ này cũng yếu: agent không có bộ đếm số sự kiện bị bỏ, còn cảnh báo "queue full" của `remoted` chỉ in một lần cho mỗi tiến trình cho tới 11/2026 [5][6][9][55][57].
- 5.0 tái kiến trúc gần như toàn bộ:
  - Giao tiếp agent–manager chuyển sang **HTTPS trên cổng 1517**, mỗi thao tác một request, xác thực bằng JWT HS256 ký bằng khoá riêng của agent, nén zstd.
  - `analysisd` được thay bằng **Wazuh Engine (C++)**, chỉ còn giải mã, chuẩn hoá về **Wazuh Common Schema (WCS)** và làm giàu dữ liệu.
  - Filebeat bị bỏ, thay bằng indexer connector gắn sẵn trong manager.
  - Mọi cài đặt đều chạy cụm, kể cả cụm một nút [27][31][34][52].
- Thay đổi lớn nhất về mặt khái niệm: trong 5.0 **manager không còn đánh giá luật**. Luật phát hiện viết theo **Sigma (YAML)** và được chạy trong indexer bằng các detector của một bản fork plugin OpenSearch Security Analytics. Mỗi lần khớp luật sinh một "finding" [30][36].
- Cái giá của thay đổi đó: 5.0 **không hỗ trợ luật tương quan** (`frequency`/`timeframe`/`if_matched_sid`), không có công cụ chuyển đổi luật tự động, và không cho nâng cấp tại chỗ từ manager 4.x. Tài liệu chính thức thừa nhận một vụ dò mật khẩu SSH sẽ chỉ sinh ra nhiều finding mức `low` [36][47].
- Lý do Wazuh tự nêu cho việc đổi giao thức: kết nối lâu dài "ghim" mỗi agent vào một nút, nên load balancer chỉ cân bằng được kết nối chứ không cân bằng được request, và mọi tính năng manager→agent đều phải biết nút nào đang "sở hữu" agent [31][50].
- Ngay cả 5.0 vẫn **không bền vững đầu–cuối**:
  - Bộ đệm sự kiện của agent nằm trong bộ nhớ và bỏ sự kiện khi đầy.
  - `202` chỉ có nghĩa engine đã nhận vào hàng đợi.
  - Hàng đợi engine→indexer cũng nằm trong bộ nhớ và bỏ sự kiện mới nhất khi đầy.

  Bù lại, 5.0 có back-pressure `503`, retry kèm `_id` để khử trùng lặp (một `409` được tính là đã khử trùng lặp) [33][37][38].
- Hỗ trợ đa tenant của Wazuh còn yếu, không có mô hình tenant gốc:
  - Cách ly được ghép từ nhãn nhóm agent, document-level security của OpenSearch và RBAC của API.
  - Tài liệu chính thức thừa nhận các index trạng thái (`wazuh-states-*`, lỗ hổng, inventory) không lọc được theo nhóm.
  - Tenant của dashboard chỉ cách ly saved objects, không cách ly dữ liệu [21][22][60].
- Tài liệu không công bố số agent hay EPS tối đa cho mỗi nút. Hướng dẫn chính thức là theo dõi `events_dropped`/`discarded_count`; nếu khác 0 thì thêm nút. Cụm 4.x có đúng một master, đồng bộ theo mô hình kéo định kỳ (9–10 giây) và không mô tả cơ chế failover cho master [15][19][39].
- Codebase là một monorepo lớn: C++ ≈ 29,8 MB, C ≈ 17,3 MB, Python ≈ 10 MB. Build bằng Make cùng CMake. Có 169 workflow CI, sanitizer, Coverity, kiểm thử tích hợp chia tầng, bộ issue template cho kiểm thử release, và tài liệu thiết kế theo từng module nằm ngay trong repo [48][49][63].
- **Khuyến nghị chính**: hướng đi của 5.0 xác nhận hướng mini-siem đang chọn: chuẩn hoá về một schema đóng, tách phát hiện khỏi ingest, dùng Sigma, transport HTTP có back-pressure. Tuy vậy mini-siem nên giữ tương quan theo cửa sổ thời gian như tính năng hạng nhất, đặt Kafka làm điểm bền vững duy nhất, và gắn tenant vào mọi bảng, kể cả bảng trạng thái. **Không nên tự viết agent ở giai đoạn đầu**: phần chi phí lớn nhất của Wazuh nằm ở agent (đa hệ điều hành, enrollment/PKI, nâng cấp từ xa, tương thích ngược).

---

## 1. Kiến trúc thành phần hiện hành

### 1.1 Bức tranh phiên bản (sự thật)

| Dòng | Trạng thái (11/12/2026) | Bằng chứng |
|---|---|---|
| 4.14.x | Ổn định, 4.14.11 (25/11/2026), 4.14.12-rc1 (02/12/2026) | GitHub releases [28] |
| 4.10.x | Vẫn ra bản vá song song: 4.10.4 (07/2026), 4.10.5 (09/2026), 4.10.6-rc1 (04/12/2026), chủ yếu là gia cố bảo mật | [28][64] |
| 5.0.0 | beta1 (15/04/2026) → rc2 (30/10/2026), chưa GA | [28] |
| `main` | 5.1.0-alpha0; đã có nhánh `5.0.1`, `6.0.0` | [29][66] |

### 1.2 Thành phần Wazuh 4.14

| Thành phần | Làm gì | Giao tiếp với | Cổng/giao thức | Trạng thái lưu ở đâu |
|---|---|---|---|---|
| Agent (`wazuh-agentd` + các daemon) | Thu log (logcollector), FIM (syscheck), SCA, inventory (syscollector), phát hiện rootkit (rootcheck), chạy lệnh, active response (execd), giám sát Docker và cloud (AWS/Azure/GCP qua wodle) [2] | Manager | TCP 1514 (UDP tuỳ chọn), mã hoá AES mặc định [1][11] | SQLite cục bộ cho inventory/FIM; `client.keys`; cấu hình `ossec.conf` cùng `etc/shared` [2][12] |
| `wazuh-authd` | Đăng ký agent, sinh khoá | Agent, `wazuh-db` | TLS 1515 [1][10] | `client.keys` |
| `wazuh-remoted` | Nhận kết nối agent, giải mã, đẩy cấu hình chung (`merged.mg`), nhận syslog | Agent, `analysisd`, `wazuh-db` | 1514; syslog 514 UDP/TCP (tắt mặc định) [1][6] | Hàng đợi trong bộ nhớ (`queue_size` 131.072) [6] |
| `wazuh-analysisd` | Pre-decode → decode → so khớp luật → ghi alert/archive | `remoted` qua Unix datagram socket ("MQ/DGRAM") [27][9] | Cục bộ | Các hàng đợi trong bộ nhớ, ví dụ cỡ 16.384 mỗi hàng [8]; `alerts.json`/`archives.json` |
| `wazuh-db` | Truy cập SQLite cho trạng thái agent, inventory, FIM, SCA | `remoted`, `analysisd`, API | Unix socket | SQLite (global và theo agent); thay bằng đồng bộ trực tiếp lên indexer ở 5.0 [27] |
| `wazuh-modulesd` | Chứa các module: vulnerability detection (từ 4.8 kéo CVE trực tiếp từ Wazuh CTI), agent upgrade, wodle cloud [43] | CTI, indexer | HTTPS ra ngoài | RocksDB/feed cục bộ |
| `wazuh-clusterd` (Python) | Đồng bộ master–worker | Các nút cụm | TCP 1516 [1] | Tệp đồng bộ |
| Server API (Python) | Quản trị agent, nhóm, luật, logtest; RBAC | Dashboard | HTTPS 55000 [1] | `rbac.db` |
| Filebeat | Đọc output của analysisd, đẩy lên indexer qua TLS [1][3] | Indexer | 9200 | Registry riêng của Filebeat |
| Indexer (fork OpenSearch [63]) | Lưu trữ và tìm kiếm alert/state | Dashboard, Filebeat | 9200 REST, 9300–9400 nội bộ cụm [1] | Index `wazuh-alerts-*`, `wazuh-states-*`… |
| Dashboard | Giao diện (OpenSearch Dashboards cùng plugin Wazuh) | Indexer, API | 443 [1] | Saved objects, tenant |

### 1.3 Thành phần Wazuh 5.0 (sự thật, theo tài liệu trong repo)

Manager 5.0 là hệ đa daemon, giao tiếp nội bộ qua Unix socket trong `queue/sockets/`. Phần lớn các socket nói HTTP trên UDS [29].

| Daemon | Vai trò |
|---|---|
| `wazuh-manager-remoted` | Cổng agent: HTTPS 1517 (enroll, events, state sync, control, download) viết bằng C++. Kênh legacy 1514 cho agent 4.x, viết bằng C, được installer bật mặc định [29][32] |
| `wazuh-manager-analysisd` (Engine) | Giải mã YAML, tra KVDB, làm giàu GeoIP/IOC, ghi vào `wazuh-events-v5-*`. **Không có luật** [30][34] |
| `wazuh-manager-db` | SQLite: registry agent và nhóm (`global.db`), tra cứu MITRE [29] |
| `wazuh-manager-authd` | Toàn bộ logic đăng ký. Agent 5.x đi qua `POST /enroll` của remoted; agent 4.x đi qua TLS 1515 [29] |
| `wazuh-manager-modulesd` | Vulnerability Scanner, Inventory Sync Server, Task Manager, Keystore, Control. Dùng shim C nạp bằng `dlopen` thư viện C++ [29] |
| `wazuh-manager-apid` | REST API (Python/Starlette) với JWT và RBAC, **chỉ chạy trên master** [29][39] |
| `wazuh-manager-clusterd` | Đồng bộ master–worker (Python asyncio); poller cho active response [29][45] |

Các module đã bị bỏ ở 5.0: `agentlessd`, `maild`, `dbd`, OpenSCAP, Filebeat, nhận syslog 514 trên manager (nay cần rsyslog cùng một agent), integratord (thay bằng notification của dashboard), osquery wodle [27][44]. Thư mục `src/` trên `main` không còn `analysisd`, `os_maild`, `os_csyslogd`, `reportd`, `agentlessd`, `monitord`, `os_integrator` [29].

**Suy luận.** 5.0 đẩy hầu hết trạng thái và nội dung về indexer: luật, decoder, KVDB, IOC, CVE, inventory, active response và cả cấu hình runtime đều nằm trong index. Manager trở thành tầng xử lý gần như không giữ trạng thái. Đổi lại, manager phụ thuộc chặt vào indexer: chính tài liệu ghi rằng Vulnerability Detection "now depends on a working `<indexer>` connection" [43], và indexer có heap 1 GB làm manager không sẵn sàng [46].

---

## 2. Đường đi của dữ liệu

### 2.1 Luồng 4.x

```mermaid
flowchart LR
  subgraph Agent
    LC[logcollector/syscheck/sca/...] --> Q[client buffer<br/>leaky bucket<br/>5000 sự kiện, 500 EPS]
  end
  Q -->|"TCP 1514, AES + zlib<br/>counter chống replay"| R[remoted<br/>queue 131072]
  R -->|Unix DGRAM| A[analysisd<br/>các hàng đợi decode]
  R --> WDB[(wazuh-db SQLite)]
  A -->|pre-decode → decode → rules| F[alerts.json / archives.json]
  F --> FB[Filebeat] -->|TLS 9200| IDX[(Indexer)]
```

**Sự thật về giao thức 1514** [4]:

- Khối plaintext gồm số ngẫu nhiên, global counter, local counter và nội dung sự kiện. Kèm MD5 của khối, nén bằng zlib (trang tài liệu tự mâu thuẫn khi gọi là "Gzip"), đệm `!`, rồi mã hoá AES (mặc định) hoặc Blowfish.
- Khoá được dẫn xuất từ mật khẩu, tên và ID trong `client.keys`.
- Trên TCP, mỗi message có tiền tố độ dài 4 byte little-endian.

**Sự thật về các điểm bỏ sự kiện:**

| Điểm | Cơ chế | Khi đầy | Nguồn |
|---|---|---|---|
| Bộ đệm agent | Leaky bucket `queue_size` 5.000, `events_per_second` 500. Cảnh báo ở 90% (rule 202), đầy (203), flood (204), về bình thường ở ≤70% (205) | "newly arriving events are dropped". Ví dụ trong tài liệu: 1.000 sự kiện vào bộ đệm đầy thì 500 bị bỏ | [5] |
| `remoted` | Hàng đợi `queue_size` mặc định 131.072, tối đa 262.144 | Bỏ sự kiện và đếm `discarded_count`. Cảnh báo chỉ in **một lần cho mỗi tiến trình** cho tới PR #41853 (25/11/2026): "A manager could drop half of the agent messages for hours with a single line in `ossec.log`" | [6][55] |
| `analysisd` input | `ad_input_main()` đọc Unix socket rồi `queue_push_ex()` vào từng hàng đợi decoder | Không chặn ngược: in "Input queue is full." và tăng bộ đếm dropped | [9] |
| Giới hạn EPS `analysisd` | `<limits><eps>` (mặc định tắt, tối đa 100.000) | Ghi log "Queues are full and no EPS credits, dropping events." Trên Wazuh Cloud: "When the queue is full, Wazuh discards new events, which causes event loss" | [7][9][23] |

Keep-alive: agent gửi mỗi `notify_time` = 20 giây. Manager coi agent là disconnected sau `agents_disconnection_time` = 15 phút [7][11].

### 2.2 Decoder → rule trong 4.x

**Sự thật:**

- Luật XML có `level` từ 0 đến 16, `id` từ 1 đến 999.999.
- Tương quan dùng `if_sid`/`if_group`/`if_level`/`if_matched_sid`/`if_matched_group`, kết hợp `frequency` (2–9.999 lần khớp) trong `timeframe` (1–99.999 giây) với `same_*`/`different_*`.
- Tra CDB list bằng `<list>`.
- Regex có ba loại: `osmatch`, `osregex`, `pcre2` [24].
- Cây decoder chỉ sâu tối đa 2 tầng (cha–con) [35].
- `wazuh-logtest` chạy ba pha: pre-decoding, decoding, filtering. Có session riêng giữ lịch sử sự kiện để thử luật tần suất, có thể gọi qua `PUT /logtest` [25].

### 2.3 Luồng 5.0

```mermaid
flowchart LR
  subgraph Agent5[Agent 5.x]
    M[modules] --> ACC[accumulator trong RAM<br/>≤ 4× batch.size, bỏ khi đầy]
    ST[(trạng thái FIM/SCA/inventory<br/>lưu cục bộ)]
  end
  ACC -->|"POST /stateless, HTTPS 1517<br/>JWT HS256, zstd, H/E batch"| RM[remoted<br/>byte budget → 503]
  ST -->|"POST /stateful (cả phiên)"| RM
  RM -->|UDS HTTP, 202 khi đã enqueue| EN[Engine<br/>decode → enrich → output]
  RM --> IS[Inventory Sync]
  EN -->|"bucket events trong RAM<br/>retry vô hạn, _id → 409 dedupe"| IDX[(Indexer<br/>wazuh-events-v5-*)]
  IS -->|transactional, lỗi → 500/503 để agent gửi lại| IDX
  IDX --> SA[Security Analytics detectors<br/>Sigma] --> FD[(wazuh-findings-v5-*)]
  FD --> AL[Alerting monitors<br/>đếm lặp lại, active response]
```

**Sự thật:**

- `/stateless` trả `202 Accepted` khi engine đã đưa batch vào hàng đợi. Engine mới chỉ kiểm tra dòng H và framing, chưa kiểm tra từng sự kiện. Trả `503` khi hết năng lực hoặc engine lỗi [33].
- Remoted không dùng hàng đợi cố định. Nó giới hạn bằng hai cơ chế: tổng byte đang xử lý (in-flight byte budget) và số request đang chờ dịch vụ phía sau (deferred-work limiter). Vượt giới hạn thì trả `503` không kèm `Retry-After`; agent tự backoff. Rate limit `429` chỉ áp dụng cho hai route không có thông tin xác thực agent (`/enroll`, `/cacerts`) [32].
- Bucket `events` của engine: khi đầy thì "The newest event is dropped; the router never waits". Retry không giới hạn. Mỗi sự kiện mang `_id` riêng, nên một `409` khi gửi lại được tính là `deduplicated`. Hàng đợi "are in memory only"; khi dừng tiến trình, phần chưa gửi bị bỏ và được đếm [37].
- Agent 5.x: accumulator trong bộ nhớ, chứa tối đa 4 × `<batch><size>`. "When it is full, new events are dropped". "Not persistent… Events still queued when the agent stops are lost" [38].
- Trạng thái FIM, inventory và SCA được agent lưu cục bộ và gửi theo **cả phiên** qua `/stateful`. Nếu indexer từ chối thì agent nhận `500`/`503` và gửi lại [27][37].
- Release notes 5.0 ghi một lỗi thật: probe `_cat/health` nhận `429` làm "the engine's event queue filled and could discard events" [27].

### 2.4 Kết luận về độ tin cậy

**Suy luận.** Cả 4.x lẫn 5.0 đều là **best-effort có đo đếm**, không phải at-least-once đầu–cuối:

- 4.x bỏ sự kiện ở bốn chặng và không có back-pressure ngược về agent.
- 5.0 cải thiện rõ ở chặng agent→manager nhờ back-pressure và retry, và ở chặng manager→indexer nhờ `_id` giúp gửi lại không sinh bản trùng. Tuy vậy cả hai đầu vẫn là bộ đệm trong RAM.

Phần dữ liệu "có trạng thái" (inventory/FIM/SCA) có giao thức theo phiên, có xác nhận, nên gần at-least-once hơn phần sự kiện.

---

## 3. Quản lý agent

**Enrollment 4.x (sự thật)** [10][11]:

- `authd` nghe TLS 1515.
- Mặc định `use_password = no`, `ssl_verify_host = no`, `ssl_agent_ca` không đặt.
- `force` bật sẵn: thay agent trùng tên nếu đã ngắt kết nối quá 1 giờ (`disconnected_time` 1h), hoặc khi khoá không khớp.
- Agent tự đăng ký khi khởi động (`<enrollment><enabled>` = yes), có thể truyền danh sách nhóm.

**Suy luận:** với cấu hình mặc định của 4.x, bất kỳ máy nào kết nối được tới cổng 1515 đều đăng ký được agent.

**Enrollment 5.0 (sự thật)** [27][33]:

- **Enrollment token** do master tạo ra. Token ghi tên manager, ghim CA, có TTL, giới hạn số lần dùng và thu hồi được; lưu trong `etc/enrollment_tokens.json` và được nhân bản sang worker như `client.keys`.
- Agent dán token rồi gọi `POST /enroll` trên 1517 với bearer `wazuh-enroll+jwt`.
- Mỗi agent có một **re-enrollment secret** riêng. Agent dùng nó để lấy khoá mới mà vẫn giữ nguyên ID.
- TLS tối thiểu 1.3. Mật khẩu dùng chung được bật mặc định và sinh từ CSPRNG.
- Mỗi request sau đó mang JWT tồn tại 60 giây, chấp nhận lệch đồng hồ 30 giây. Tài liệu gọi việc lệch đồng hồ là "a new failure mode with no 4.x equivalent" [31].

**Nhóm và cấu hình tập trung** [12]:

- Mỗi agent thuộc nhóm `default` và có thể thuộc nhiều nhóm.
- Tệp trong `etc/shared/<group>` được gộp thành `merged.mg`. Nhóm có ưu tiên cao nhất là nhóm đứng cuối trong thứ tự gộp.
- Mỗi keep-alive mang checksum của `merged.mg`; nếu khác, manager đẩy tệp mới xuống.
- Bộ lọc theo `name`/`os`/`profile`. `agent.conf` ghi đè `ossec.conf`.
- API từ chối tệp nhóm lớn hơn 10 MiB.

Ở 5.0, việc đẩy xuống đổi thành kéo về: phản hồi `notify` mang `config_hash`, agent tự gọi `POST /download`. Lệnh từ manager (active response, nâng cấp) đi kèm mảng `tasks` trong phản hồi `notify`. Agent gửi notify mỗi 10 giây [31][33].

**Nâng cấp từ xa (WPK):**

- WPK là gói lưu trữ chứa `upgrade.sh`/`upgrade.bat`. Script phải fork, khởi động lại agent và ghi `upgrade_result` [13].
- Ở 4.x, manager đẩy WPK qua kết nối legacy (open/write/close/sha1/upgrade).
- Ở 5.0 [41]:
  - Yêu cầu nâng cấp thành một task trong Task Manager.
  - Agent dưới 4.14.0 không được nâng thẳng lên 5.0, kể cả khi dùng `--force`.
  - Trình cài WPK kiểm tra cổng 1517 phản hồi được trước khi cài.
  - Manager không ghi nhận kết quả thành công hay thất bại: task giữ trạng thái `delivered`.

**Tương thích ngược** [47]: agent 4.x nối vào manager 5.0 vẫn gửi được sự kiện, nhận cấu hình và được nâng cấp. Nhưng nó **mất** active response, inventory, trạng thái FIM/SCA và vulnerability detection.

**Suy luận.** Chỉ riêng phần quản lý agent của 5.0 đã có token, CA rotation runbook, re-enroll secret, kênh legacy, ràng buộc phiên bản trung gian và cổng chặn trong WPK. Đây là khối lượng kỹ thuật cho thấy chi phí thật của việc sở hữu một agent.

---

## 4. Mở rộng và HA

**Cụm manager (sự thật)** [14][15][16][17][39][40]:

- Một cụm chỉ có **một master**.
- Master: tạo danh tính agent (worker chuyển tiếp yêu cầu enroll lên master), tạo enrollment token, phục vụ API (riêng 5.0: API chỉ chạy trên master).
- Worker: nhận sự kiện từ agent, kéo tệp đồng bộ, gửi trạng thái agent lên master.
- Tệp đồng bộ đi một chiều master→worker: `client.keys`, `authd.pass`, `enrollment_tokens.json`, `etc/shared/`, `merged.mg`.
- `wazuh-manager.conf`, chứng chỉ và RBAC DB **không** được đồng bộ.
- Chu kỳ (5.x) cố định, không cấu hình được:

  | Tác vụ | Chu kỳ |
  |---|---|
  | Keep-alive | 60 giây, ngắt sau 120 giây |
  | Integrity check | 9 giây |
  | Local integrity | 8 giây |
  | Agent-info sync | 10 giây |
  | Agent-groups | 10 giây |

- Kênh 1516 mã hoá bằng Fernet (AES-128-CBC cùng HMAC-SHA256), khoá riêng cho từng kết nối, dẫn xuất từ `<cluster><key>`. Mô hình bảo mật ghi rõ việc mở 1516 ra mạng không tin cậy là "Unsupported deployment".
- Không có trang nào mô tả failover hay bầu lại master.
- Agent kết nối qua load balancer (được khuyến nghị) hoặc danh sách `<server>` để failover vòng tròn.
- Ở 5.0, vì HTTPS không còn trạng thái, "any node can answer any request". Cụm luôn bật và mặc định chỉ bind cổng cụm vào localhost [31][52].

**Phần cứng và quy mô (sự thật):**

| Nguồn | Nội dung |
|---|---|
| Quickstart all-in-one 4.14 [18] | 1–25 agent: 4 vCPU, 8 GiB, 50 GB/90 ngày. 26–50: 8 vCPU, 8 GiB, 100 GB. 51–100: 8 vCPU, 8 GiB, 200 GB. Lớn hơn thì dùng triển khai phân tán |
| Server 4.14 [19] | Tối thiểu 2 GB RAM, 2 lõi. Khuyến nghị 4 GB, 8 lõi. Cần khoảng 20 GB trống cho lần khởi động đầu, vì cơ sở dữ liệu CVE chiếm khoảng 11 GB. **Không có số agent/EPS tối đa**. Hướng dẫn: `events_dropped` và `discarded_count` "should be zero"; nếu không thì thêm nút |
| Indexer 4.14 [20] | Tối thiểu 4 GB, 2 lõi; khuyến nghị 16 GB, 8 lõi. Cho 90 ngày, mỗi agent: server 0,25 APS → 3,7 GB; workstation 0,1 APS → 1,5 GB; thiết bị mạng 0,5 APS → 7,4 GB |
| Server 5.x [46] | Tối thiểu 4 lõi, 8 GB. Khoảng 8 GB đĩa ngay sau khi cài, chủ yếu là feed CVE (khoảng 7,6 GB, **mỗi nút tự tải một bản**). Indexer heap 1 GB làm cụm hai nút chạm circuit breaker; cần ít nhất 4 GB. Lần tải feed đầu mất khoảng 17,5 phút cho mỗi nút |
| Wazuh Cloud [23] | `<limits><eps>`: timeframe 1 giây, maximum = Peak EPS / số nút server |

**Suy luận.**

- Quy mô của Wazuh được điều chỉnh theo kinh nghiệm ("thấy drop thì thêm nút"), không theo mô hình năng lực được công bố.
- Chỉ đến 11/2026 analysisd mới có số liệu EPS đỉnh từng giây và "drop episode". Thay đổi này được làm vì "Cloud needs a per-node EPS peak… a burst of a few seconds over the limit is invisible in any figure a customer sees" [56].

---

## 5. Đa tenant và MSSP

**Sự thật:**

- Tài liệu RBAC dựng cách ly cho một "Team_A" theo ba bước [21]:
  1. Gắn nhãn nhóm vào `agent.conf` (chỉ alert *mới* mang nhãn).
  2. Tạo role trên indexer với DLS lọc `agent.labels.group` trên `wazuh-alerts*` và lọc `group` trên `wazuh-monitoring*`.
  3. Tạo policy API `agent:read` trên `agent:group`, đồng thời bật `run_as` trong dashboard.
- Tài liệu cảnh báo nguyên văn: "The `wazuh-states-*` indices have no agent group field to filter on, so this user can still see the vulnerability and inventory data of every agent" [21].
- Tenant của dashboard (Global, Private, Custom) là "containments for saving index patterns, visualizations, dashboards". Chúng không cách ly dữ liệu, và phải bật `opensearch_security.multitenancy.enabled` [22].
- Người dùng tự dựng đa tenant bằng Cross-Cluster Search (mỗi khách một manager cùng indexer, một cụm điều phối chung) và gặp lỗi: IT Hygiene không đọc được `wazuh-states-inventory-*` qua CCS (#33188). Wazuh đóng issue và chuyển sang repo dashboard [60].
- Các yêu cầu còn mở: RBAC với backend role/SSO "Unable to use Wazuh Multitenancy using SSO" (#17384, từ 2023); giới hạn số agent theo nhóm cho môi trường đa tenant (#21851, từ 2024) [61][62].
- Kết quả tìm `MSSP in:title` trong `wazuh/wazuh` rỗng [62].

**Suy luận.**

- Wazuh không có thực thể "tenant". Nhóm agent là thứ gần nhất, nhưng nhóm vốn là khái niệm cấu hình: một agent thuộc nhiều nhóm và có ưu tiên gộp. Vì vậy dùng nhóm làm ranh giới bảo mật là lạm dụng khái niệm.
- Tài liệu Cloud không cho biết môi trường có dành riêng cho từng khách không [23]. Mỗi "environment" có Peak EPS, retention và số nút riêng, nên nhiều khả năng mỗi khách hàng là một triển khai riêng. Điều này **chưa xác lập** được.
- MSSP dùng Wazuh trên thực tế thường phải chọn giữa một cụm mỗi khách (tốn vận hành) và cách ly bằng DLS (rò rỉ index trạng thái).

---

## 6. Ruleset và nội dung

**4.14 (sự thật, đếm tại `v4.14.11`)** [26]:

- 168 tệp luật chứa 4.521 thẻ `<rule id=`; 120 tệp decoder.
- Ánh xạ tuân thủ nằm trong `<group>` dạng chuỗi CSV. Số lần xuất hiện: `pci_dss_` 2.635, `nist_800_53_` 2.665, `gdpr_` 1.852, `hipaa_` 1.684, `tsc_` 4.300, `gpg13_` 1.148.
- MITRE dùng `<mitre><id>` [24].
- Kiểm thử: `ruleset/testing/runtests.py` cùng 107 tệp `.ini` (log mẫu → decoder, rule, level kỳ vọng) và `coverage.py`. README yêu cầu PR luật mới kèm `test.ini` [26].
- CI có workflow `4_testintegration_ruleset.yml` và `logtest-tier-0-1` [49].
- Repo cũ `wazuh/wazuh-ruleset` đã archive [63].
- Vulnerability detection: đến 4.7 dùng feed theo vendor; từ 4.8 kéo trực tiếp từ Wazuh CTI [43].

**5.0 (sự thật)** [27][35][36][43]:

- Nội dung chia thành **integration** (decoder, luật Sigma, KVDB và `category`). Có 8 category; mỗi category ánh xạ tới một index sự kiện và một index finding.
- Nội dung lưu trong index `wazuh-threatintel-*` và đi qua các **space**: Standard (Wazuh cung cấp), Draft → Test (logtest chạy được) → Custom (production).
- Luật có UUID, `level` theo từ khoá (informational…critical), object `mitre` và `compliance` có cấu trúc.
- Tên trường được **kiểm tra với WCS ngay khi tạo luật**. Trường lạ bị từ chối.
- Không còn tương quan, không có `if_sid`, `<time>`, `<weekday>`, `check_diff`. Đếm lặp lại phải làm bằng monitor kiểu bucket-level của plugin Alerting trên index finding.
- CDB list chuyển thành KVDB, chạy ở tầng decoder chứ không ở tầng luật.
- CVE: CTI → index `.wazuh-threatintel-vulnerabilities` → mỗi nút manager dựng feed RocksDB cục bộ. Manager không còn tự gọi `cti.wazuh.com`.
- MITRE ATT&CK nâng lên v19.2 [27]. SCA được sửa hàng loạt ánh xạ (PCI DSS v3.2.1 → v4.0, ISO 27001 2013 → 2022, 3.158 check có MITRE chung chung được ánh xạ lại) [27].
- Ruleset trên `main` chỉ còn `mitre/` và `sca/`. Decoder và luật đã rời repo, chuyển vào indexer và CTI [29].

**Suy luận.** Việc sửa ánh xạ SCA hàng loạt ở 5.0 cho thấy chất lượng ánh xạ tuân thủ và MITRE của 4.x khó tin cậy (bó kỹ thuật dùng lại cho hàng nghìn check không liên quan). Con số "có ánh xạ PCI/GDPR/HIPAA" không nói gì về độ chính xác.

---

## 7. Hướng tái kiến trúc gần đây và lý do

| Thay đổi | Lý do Wazuh tự nêu | Nguồn |
|---|---|---|
| HTTPS 1517 thay giao thức OSSEC | "difficulties in load balancing and in aligning with common industry standards"; kết nối lâu dài ghim agent vào nút; mỗi tính năng manager→agent phải biết nút sở hữu | [31][50] |
| Engine C++ thay `analysisd` | Epic #29585 yêu cầu EPS và tài nguyên "equal to or better than" `analysisd`, KVDB hàng triệu mục, chạy được độc lập (standalone) | [51] |
| Tách luật sang indexer (Sigma) | Tài liệu mô tả kết quả (luật quản lý qua API, không cần restart, schema được kiểm tra) chứ không nêu lý do trực tiếp | [36] |
| Inventory Sync thay `rsync`/`wazuh-db` | "reducing network traffic and server-side processing overhead"; đồng bộ lên indexer theo transaction | [27] |
| Bỏ Filebeat | Manager tự ghi vào indexer qua connector | [42][53] |
| Cluster luôn bật | Bỏ sự phân biệt có/không có cụm; yêu cầu tài nguyên chênh lệch không quá ±5% | [52] |
| Parser cấu hình XML nghiêm ngặt kèm JSON schema | Parser "pseudo-XML" cũ chấp nhận cấu trúc hỏng; nay mọi daemon cùng đọc một tài liệu hiệu lực duy nhất | [27] |
| Gia cố bảo mật mặc định | Không còn mật khẩu API mặc định, CA tự quản, thêm `agent:read_secrets`, che bí mật trong log, rate limit theo client | [27] |

**Suy luận.**

- Đây là cuộc tái kiến trúc kiểu "big bang": giao thức, engine, ruleset, lưu trữ trạng thái, active response và cấu hình đều đổi cùng lúc, không có đường nâng cấp tại chỗ.
- Repo `wazuh/wazuh-agent` (agent viết lại) vẫn ghi "Work in progress… not functional and is not compatible with the official release". Lần push cuối là 07/2026 [63]. Có thể đây là một nỗ lực viết lại agent đã bị gác lại, và agent 5.0 được tiến hoá từ mã C hiện có. Đây chỉ là suy luận từ metadata repo, chưa có bằng chứng thiết kế.

---

## 8. Codebase và quy trình kỹ thuật

**Cấu trúc `wazuh/wazuh` (sự thật)** [29][63]:

- Ngôn ngữ theo byte: C++ ≈ 29,8 MB, C ≈ 17,3 MB, Python ≈ 10 MB, Shell ≈ 1,5 MB, CMake ≈ 0,8 MB, Go ≈ 0,36 MB.
- Thư mục chính:
  - `src/`: daemon C/C++, `engine/`, `shared_modules/`, `wazuh_modules/`, `unit_tests/`, `win32/`.
  - `framework/` và `api/`: Python.
  - `ruleset/`, `wodles/`, `tests/integration/`, `packages/`, `docs/` (mdBook), `.github/`.
  - Bản 4.14 còn thư mục `architecture/` chứa sơ đồ PlantUML cho từng module (FIM, syscollector, router pub/sub, wazuh-db…) [65].
- Repo liên quan [63]:
  - `wazuh-indexer` và `wazuh-indexer-plugins` (Java): fork OpenSearch và các plugin, gồm WCS.
  - `wazuh-dashboard` và `wazuh-dashboard-plugins` (TypeScript).
  - `wazuh-docker`, `wazuh-kubernetes`, `wazuh-ansible`, `wazuh-documentation`.
  - `wazuh-packages` (trước đây là công cụ đóng gói).
  - `wazuh-qa` và `wazuh-ruleset` đã **archive**. Kiểm thử tích hợp nay nằm ở `tests/integration/` trong repo chính.

**Build và kiểm thử (sự thật)** [48]:

- `make -C src deps TARGET=manager|agent|winagent` rồi build bằng CMake.
- C: CMocka, luôn bật ASan và UBSan cho manager và agent Linux; agent Windows chạy test dưới Wine.
- C++: GoogleTest, chạy qua `ctest -L <label>`, mỗi module build một lần có coverage và một lần có ASan.
- Engine: có job ASan và TSan riêng.
- Python: pytest cho framework và API.
- Kiểm thử tích hợp chia theo **tier** (0-1, 2) cho từng daemon và từng hệ điều hành (ví dụ `5_testintegration_fim-tier-0-1-win`).

**CI (sự thật)** [49]:

- 169 workflow, đặt tên `<major>_<loại>_<thành phần>.yml`. Các loại: `builderpackage`, `codeanalysis` (Coverity, Bandit, scan-build), `codelinter_clangformat`, `codequality_changelog`/`spdx`/`externals`, `testcomponent`, `testintegration`, `testunit`.
- Hai thế hệ `4_*` và `5_*` cùng tồn tại.
- Có smoke test nâng cấp gói cho Linux, macOS và Windows, và kiểm tra danh sách tệp trong gói (`check_files/*.csv`).

**Quy trình release (sự thật)** [28][49][66]:

- Mỗi bản phát hành sắp tới có một nhánh riêng (`4.14.12`, `4.14.13`, `5.0.0`, `5.0.1`, `6.0.0`). `main` mang phiên bản minor kế tiếp.
- Tag theo chuỗi `-beta`/`-rc`.
- Issue template cho từng hạng mục kiểm thử release: unit C (server/agent), integration (agent/API/server), Coverity, ruleset, nâng cấp WPK, benchmark workload, kiểm thử thủ công, UI regression.
- Release notes dạng bảng `Issue | Comment`, giải thích chi tiết hệ quả vận hành [27].
- Không tìm thấy chính sách LTS viết thành văn bản. Dòng 4.10 vẫn nhận bản vá song song với 4.14 [64].

**Quy ước đóng góp (sự thật)** [49]:

- Repo `wazuh/wazuh` không có `CONTRIBUTING.md`.
- Có `pull_request_template.md` bắt buộc các mục Description, Proposed Changes, Results and Evidence, Manual tests ("If a determined section does not apply, it must not be removed but completed with `N/A`").
- Có `CODEOWNERS`, `.clang-format`, `.clang-tidy`, cấu hình astyle.
- Issue gắn nhãn `type/*`, `module/*`, `level/objective|task` [50][57].

**Tài liệu thiết kế (sự thật)** [29]:

- `docs/` trên `main` có mục tham chiếu cho **từng module**, gồm Architecture, API Reference, Configuration, Metrics, Database Schema, Test Tools.
- Có runbook (CA rotation), mô hình bảo mật cụm, và 22 hướng dẫn migration 4.x→5.x.
- Các tài liệu này ghi cả hành vi khi lỗi, mã lỗi và dòng log chính xác.

---

## 9. Điểm yếu lặp lại và bằng chứng

| Vấn đề | Bằng chứng | Tình trạng |
|---|---|---|
| Mất sự kiện âm thầm | Bỏ sự kiện ở agent, remoted, analysisd [5][6][9]. Agent không có bộ đếm drop: #21427 bị đóng "won't fix" (01/2024) [57]. Remoted chỉ cảnh báo một lần, sửa 11/2026 [55]. Bản tóm tắt SCA bị mất khi bộ đệm đầy (#42247, mở 09/12/2026) [58]. FIM bỏ sự kiện auditd (#4731, mở từ 2020) [59] | Cải thiện dần; 5.0 vẫn dùng bộ đệm RAM [37][38] |
| `wazuh-db` (SQLite) thành nút thắt | Remoted bỏ sự kiện vì `wazuh-db` khi đĩa đầy; hàng chục nghìn truy vấn `syscollector_processes`/`fim_registry` (#12930) [54] | 5.0 bỏ đường rsync/`wazuh-db` cho inventory [27] |
| Khó cân bằng tải, agent bị ghim vào nút | Wazuh tự thừa nhận [31][50] | Đổi sang HTTPS ở 5.0 |
| Luật và decoder khó bảo trì | Trường không tồn tại thì luật "never fires — there is no error, no warning"; cây decoder chỉ sâu 2 tầng; parser cấu hình chấp nhận XML hỏng [27][35][36] | 5.0 có WCS kèm kiểm tra khi tạo, nhưng mất tương quan |
| Đa tenant yếu | Index trạng thái rò rỉ dữ liệu giữa các nhóm [21]; tenant dashboard chỉ cách ly saved objects [22]; lỗi CCS [60]; SSO/backend role [61] | Chưa có mô hình tenant |
| Master là điểm đơn | Chỉ một master; không có tài liệu failover; API chỉ chạy trên master (5.x) [14][39] | Không đổi |
| Bảo mật mặc định lỏng (4.x) | `use_password=no`, `ssl_verify_host=no` [10]; 5.0 mới bỏ mật khẩu mặc định, chặn xuất khoá agent, che bí mật trong log API [27] | Sửa ở 5.0 |
| Chi phí di trú | Không nâng cấp tại chỗ manager; luật phải viết lại thủ công; agent cần lên 4.14 trước [36][41][47] | Đặc điểm của 5.0 |
| Hiệu năng là mối lo thường trực | Nhiều issue benchmark: VD làm tăng CPU, nghi rò bộ nhớ engine ở 5.0, so sánh 4.12 với 4.13 trong cụm tải lớn (#37120, #36799, #31632) [67] | Có quy trình benchmark trong release [49] |

Số issue cùng PR đang mở của `wazuh/wazuh` là 2.838 [63].

---

## Bài học cho mini-siem

### Nên học

1. **Schema đóng, kiểm tra ngay khi viết luật** (Khuyến nghị). WCS của Wazuh từ chối luật dùng trường lạ ngay lúc tạo [36]. mini-siem nên làm tương tự với OCSF:
   - Sigma → SQL chỉ được biên dịch khi mọi trường có ánh xạ OCSF và cột ClickHouse tương ứng.
   - Thêm kiểm thử "luật có từng khớp mẫu nào không", vì Wazuh chỉ ra rằng kiểm tra schema không bắt được trường mà decoder không bao giờ gán.
2. **Vòng đời nội dung Draft → Test → Production cùng một công cụ kiểu logtest** [25][36]. Cộng thêm bộ kiểm thử dạng `.ini` (log mẫu → kết quả kỳ vọng) chạy trong CI cho từng parser và từng luật [26].
3. **Back-pressure bằng `503`/`429` thay cho hàng đợi cố định âm thầm** [32]. Ingest Gateway nên trả lỗi có thể retry cho HTTP/RELP. Với syslog UDP thì không thể back-pressure, nên phải đo và cảnh báo.
4. **ID sự kiện gán sớm để sink idempotent**. Wazuh 5.0 dùng `_id` và coi `409` là "deduplicated" [37]. mini-siem nên gán `event_id` tại gateway và mang nó qua Kafka tới ClickHouse (insert dedup token hoặc ReplacingMergeTree).
5. **Đo đếm drop ở mọi chặng, theo tenant**. Không cảnh báo một lần rồi im; ghi "episode" có đầu, cuối và số lượng [55][56].
6. **Cấu hình chỉ có một loader, kiểm tra bằng schema, fail-closed** [27]. Không có mật khẩu mặc định; bí mật sinh riêng cho mỗi lần cài; có quyền riêng để đọc bí mật kèm audit [27].
7. **Tài liệu thiết kế nằm trong repo theo từng module** (Architecture, Metrics, Config, Test tools, Runbook), cùng release notes giải thích hệ quả vận hành [27][29]. Cách này hợp với quy trình ADR/LLD của chủ dự án.
8. **CI chia tầng và đặt tên có hệ thống**, có sanitizer, phân tích tĩnh, smoke test nâng cấp gói, và issue template cho kiểm thử release [48][49].

### Nên tránh

1. **Tránh dùng nhóm cấu hình làm ranh giới tenant.** Mọi bảng ClickHouse, kể cả bảng trạng thái, inventory, IoC match và case, phải có `tenant_id` lấy từ danh tính kết nối, và mọi truy vấn phải bị ép điều kiện tenant ở tầng API. Lỗ hổng `wazuh-states-*` [21] chính là kiểu sai sót do thêm một loại dữ liệu mới mà quên trường tenant.
2. **Tránh bỏ tương quan.** Wazuh 5.0 mất `frequency`/`timeframe` và phải vá bằng monitor đếm finding [36]. mini-siem đã có luật theo lịch dạng SQL, nên giữ tương quan theo cửa sổ (đếm, `same_*`, chuỗi sự kiện) như tính năng hạng nhất trong DSL hoặc Sigma correlation.
3. **Tránh bộ đệm trong RAM ở chặng mà mình kiểm soát.** Ở mini-siem, Kafka là điểm bền vững: gateway chỉ xác nhận (HTTP 2xx, RELP ack) **sau khi** Kafka đã ghi với `acks=all`. Mọi chặng sau Kafka chỉ commit offset sau khi ClickHouse ghi xong.
4. **Tránh tái kiến trúc kiểu big bang.** Wazuh đổi bảy thứ cùng lúc và mất đường nâng cấp tại chỗ [47]. mini-siem nên phiên bản hoá hợp đồng từ đầu: schema sự kiện, API, định dạng luật.
5. **Tránh thiết kế một master duy nhất cho phần điều khiển** khi chưa có phương án failover được viết thành văn bản.

### mini-siem có cần agent riêng để "như Wazuh" không?

**Sự thật về cái giá Wazuh phải trả:**

- Hỗ trợ nhiều hệ điều hành: Linux, Windows, macOS, Solaris, AIX; danh sách nhánh còn có HP-UX [2][66].
- Release notes 5.0 có hàng chục lỗi agent riêng theo nền tảng: aarch64 cùng glibc 2.43, macOS arm64, gói theo user trên Windows, gỡ cài sau WPK [27].
- Enrollment và PKI: token, re-enroll secret, CA rotation, lệch đồng hồ [27][31].
- Nâng cấp từ xa: WPK, ràng buộc 4.14 → 5.0, không ghi nhận kết quả [41].
- Kênh legacy song song để không bỏ rơi đội agent cũ [31].
- Một lần viết lại agent riêng vẫn ở trạng thái "not functional" [63].

**Suy luận.** Giá trị khác biệt của Wazuh (FIM, SCA, inventory, quét lỗ hổng, active response) đến từ agent. Một SIEM chỉ thu log thì không cần agent. Các công cụ thu log có sẵn (Vector, Fluent Bit, Winlogbeat) đã giải quyết phần thu, đệm ra đĩa và gửi lại.

**Khuyến nghị:**

1. Giai đoạn đầu **không viết agent**. Thay vào đó:
   - Thiết kế hợp đồng ingest HTTP NDJSON giống `/stateless` của Wazuh 5.0: batch, nén zstd, danh tính qua token hoặc mTLS, `event_id`, `503`/`429` kèm `Retry-After`.
   - Cung cấp cấu hình mẫu đã kiểm thử cho Vector, Fluent Bit và Winlogbeat, có bật bộ đệm đĩa.
2. Nếu khách cần inventory, SCA hoặc FIM, ưu tiên nhận dữ liệu từ EDR hoặc osquery qua ingest chuẩn, chuẩn hoá về OCSF (các lớp Inventory/Compliance).
3. Nếu sau này vẫn cần agent, nên bắt đầu bằng một "collector manager" hẹp: phân phối cấu hình, theo dõi sức khoẻ và nâng cấp Vector/Fluent Bit. Không nên làm một agent kiểu EDR. Phải dự trù từ đầu: ký gói, kênh nâng cấp có rollback, PKI và enrollment token cho từng tenant, ma trận hệ điều hành và CI cho từng nền tảng, chính sách hỗ trợ phiên bản N−1.

---

## Câu hỏi còn mở

1. Ngày GA và nội dung cuối cùng của Wazuh 5.0. Hiện mới có rc2; các chi tiết trong báo cáo lấy từ `main` (5.1.0-alpha0) và release notes rc2, nên có thể còn đổi.
2. Số agent và EPS tối đa cho mỗi nút manager hoặc engine 5.0. Không có nguồn chính thức công bố. Issue #29585 chỉ yêu cầu "bằng hoặc tốt hơn" 4.x.
3. Lý do kỹ thuật được viết thành văn bản cho việc chuyển phát hiện sang indexer (Sigma / Security Analytics). Tài liệu chỉ mô tả kết quả. Chưa đọc blog Wazuh hay design doc trong `wazuh-indexer-plugins`.
4. Lộ trình hỗ trợ tương quan trong 5.x: Sigma correlation hay luật tương quan riêng. Tài liệu chỉ nói "not supported in 5.0.0".
5. Cơ chế failover của master; khả năng mở rộng ngang của bước đánh giá luật trong indexer (percolator) khi số luật và EPS lớn.
6. Mô hình tenant của Wazuh Cloud (mỗi khách một môi trường hay chung hạ tầng) và chính sách LTS: vì sao dòng 4.10 vẫn được vá.
7. Agent 5.x có bộ đệm ra đĩa tuỳ chọn không. Tài liệu client nói accumulator "Not persistent"; chưa kiểm tra mã nguồn.
8. Các trang "Agent life cycle" và "agent states" của bản 4.14 trả 404 khi truy cập, nên chưa xác nhận danh sách trạng thái agent (never connected / pending / active / disconnected).

## Nguồn

Trang tài liệu `documentation.wazuh.com/current/...` truy cập ngày 11/12/2026, lúc đó phục vụ dòng 4.14 (release notes tới 4.14.11). Nguồn GitHub dùng tag `v4.14.11` hoặc `main` @ `7232a61` (10/12/2026).

1. Wazuh architecture — https://documentation.wazuh.com/current/getting-started/architecture.html
2. Wazuh agent (components) — https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html
3. Wazuh server (components) — https://documentation.wazuh.com/current/getting-started/components/wazuh-server.html
4. Message format — https://documentation.wazuh.com/current/development/message-format.html
5. Wazuh agent queue (anti-flooding) — https://documentation.wazuh.com/current/user-manual/agent/agent-management/antiflooding.html
6. `<remote>` reference — https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/remote.html
7. `<global>` reference (`<limits><eps>`, `agents_disconnection_time`) — https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/global.html
8. `wazuh-analysisd.state` — https://documentation.wazuh.com/current/user-manual/reference/statistics-files/wazuh-analysisd-state.html
9. `src/analysisd/analysisd.c` (`ad_input_main`), v4.14.11 — https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/analysisd.c
10. `<auth>` reference — https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/auth.html
11. `<client>` reference — https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/client.html
12. Centralized configuration — https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html
13. WPK files — https://documentation.wazuh.com/current/user-manual/agent/agent-management/remote-upgrading/wpk-files/index.html
14. Types of nodes — https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/types-of-nodes.html
15. How the cluster works — https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/how-server-cluster-works.html
16. Agent connections (cluster) — https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/agent-connections.html
17. Data synchronization — https://documentation.wazuh.com/current/user-manual/wazuh-server-cluster/data-synchronization.html
18. Quickstart (hardware) — https://documentation.wazuh.com/current/quickstart.html
19. Wazuh server installation (hardware, sizing) — https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html
20. Wazuh indexer installation (hardware, storage) — https://documentation.wazuh.com/current/installation-guide/wazuh-indexer/index.html
21. RBAC (user administration) — https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html
22. Dashboard multi-tenancy — https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/multi-tenancy.html
23. Wazuh Cloud settings (4.14) — https://documentation.wazuh.com/4.14/cloud-service/your-environment/settings.html
24. Rules syntax — https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
25. Testing decoders and rules (wazuh-logtest) — https://documentation.wazuh.com/current/user-manual/ruleset/testing.html
26. `ruleset/` tại v4.14.11 (README, rules, decoders, `testing/runtests.py`, `testing/tests`); số đếm do người viết chạy `git grep` — https://github.com/wazuh/wazuh/tree/v4.14.11/ruleset
27. Release notes v5.0.0-rc2 (30/10/2026) — https://github.com/wazuh/wazuh/releases/tag/v5.0.0-rc2
28. Danh sách release `wazuh/wazuh` (GitHub API, 11/12/2026) — https://github.com/wazuh/wazuh/releases
29. `docs/ref/architecture.md`, `docs/SUMMARY.md`, `VERSION.json`, `src/`, `ruleset/` @ main — https://github.com/wazuh/wazuh/blob/main/docs/ref/architecture.md
30. `docs/ref/description.md` @ main — https://github.com/wazuh/wazuh/blob/main/docs/ref/description.md
31. Agent-manager protocol migration — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/agent-manager-protocol.md
32. Remoted architecture — https://github.com/wazuh/wazuh/blob/main/docs/ref/modules/remoted/architecture.md
33. HTTPS Agent API — https://github.com/wazuh/wazuh/blob/main/docs/ref/modules/remoted/https-events-api.md
34. Engine architecture — https://github.com/wazuh/wazuh/blob/main/docs/ref/modules/engine/architecture.md
35. Engine introduction (migration) — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/engine-introduction.md
36. Migrating rules 4.x → 5.x — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/rules-4x-to-5x.md
37. Indexer client — https://github.com/wazuh/wazuh/blob/main/docs/ref/modules/indexer_client/README.md
38. Agent client module (buffering) — https://github.com/wazuh/wazuh/blob/main/docs/ref/modules/client/README.md
39. Cluster module — https://github.com/wazuh/wazuh/blob/main/docs/ref/modules/cluster/README.md
40. Cluster security model — https://github.com/wazuh/wazuh/blob/main/docs/ref/security/cluster-model.md
41. Remote agent upgrade migration — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/remote-agent-upgrade.md
42. Filebeat to Indexer Connector — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/filebeat-to-indexer-connector.md
43. Vulnerability Detection to CTI feeds — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/vulnerability-detection-cti-feeds.md
44. Syslog input migration — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/syslog-input-4x-to-5x.md
45. Active Response migration — https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/active-response.md
46. Requirements (5.x) — https://github.com/wazuh/wazuh/blob/main/docs/ref/getting-started/requirements.md
47. Compatibility (5.x) — https://github.com/wazuh/wazuh/blob/main/docs/ref/compatibility.md
48. Test execution — https://github.com/wazuh/wazuh/blob/main/docs/dev/test-execution.md
49. `.github/` (workflows, ISSUE_TEMPLATE, `pull_request_template.md`, CODEOWNERS) @ main — https://github.com/wazuh/wazuh/tree/main/.github
50. Issue #37702 "HTTPS comms" (đóng 15/07/2026) — https://github.com/wazuh/wazuh/issues/37702
51. Issue #29585 "Engine adaptation" — https://github.com/wazuh/wazuh/issues/29585
52. Issue #31295 "Cluster by default" — https://github.com/wazuh/wazuh/issues/31295
53. Issue #33124 "Filebeat references removal" — https://github.com/wazuh/wazuh/issues/33124
54. Issue #12930 "Unexpected discarded events in remoted due to wazuh-db" (2022) — https://github.com/wazuh/wazuh/issues/12930
55. PR #41853 "Repeat the remoted queue full warning while events are discarded" (25/11/2026) — https://github.com/wazuh/wazuh/pull/41853
56. PR #41034 "Add per-second EPS peaks and drop episodes to the analysisd statistics" (11/2026) — https://github.com/wazuh/wazuh/pull/41034
57. Issue #21427 "add msg_dropped metric to wazuh-agentd.state" (won't fix, 2024) — https://github.com/wazuh/wazuh/issues/21427
58. Issue #42247 "SCA: a policy's summary sent while the agent's client buffer is full is lost" (mở, 09/12/2026) — https://github.com/wazuh/wazuh/issues/42247
59. Issue #4731 "FIM: Some Auditd modified-events are dropped" (mở từ 2020) — https://github.com/wazuh/wazuh/issues/4731
60. Issue #33188 "Unable to use IT Hygiene in a CCS multi-tenant environment" (2025) — https://github.com/wazuh/wazuh/issues/33188
61. Issue #17384 "Wazuh RBAC - Not working with backend roles - Unable to use Wazuh Multitenancy using SSO" (mở, 2023; chỉ đọc tiêu đề) — https://github.com/wazuh/wazuh/issues/17384
62. Issue #21851 "Custom Agent Creation Limits for Multi-Tenancy Groups" (mở, 2024); kết quả tìm `MSSP in:title` rỗng — https://github.com/wazuh/wazuh/issues/21851
63. Metadata repo qua GitHub API (11/12/2026): ngôn ngữ của `wazuh/wazuh`; `wazuh-qa` và `wazuh-ruleset` đã archive; README `wazuh-agent` ("Work in progress… not functional"); README `wazuh-indexer-plugins` (fork OpenSearch) — https://github.com/wazuh
64. Release notes v4.10.5 và v4.14.11 — https://github.com/wazuh/wazuh/releases/tag/v4.10.5 , https://github.com/wazuh/wazuh/releases/tag/v4.14.11
65. Thư mục `architecture/` (PlantUML) tại v4.14.11 — https://github.com/wazuh/wazuh/tree/v4.14.11/architecture
66. Danh sách nhánh `wazuh/wazuh` (GitHub API, 11/12/2026) — https://github.com/wazuh/wazuh/branches
67. Issue hiệu năng (chỉ đọc tiêu đề qua GitHub search): #37120 "Possible memory leak in analysisd observed in performance tests for 5.0.0", #36799 "Increase on wazuh-analysisd on the master node during VD Performance in 4.14.6 RC1", #31632 "Benchmark 4.12.0 vs 4.13.0 Beta 2 performance in clustered environment with big load" — https://github.com/wazuh/wazuh/issues/37120 , https://github.com/wazuh/wazuh/issues/36799 , https://github.com/wazuh/wazuh/issues/31632
