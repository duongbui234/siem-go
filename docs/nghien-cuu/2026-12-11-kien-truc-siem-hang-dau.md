# Kiến trúc các SIEM hàng đầu: mẫu hội tụ và bài học cho mini-siem

- **Ngày:** 11/12/2026
- **Loại tài liệu:** nghiên cứu (không phải ADR, không thay HLD `docs/03-kien-truc-backend.md`)
- **Câu hỏi:** các SIEM hàng đầu tổ chức thu thập, chuẩn hoá, lưu trữ, phát hiện, cảnh báo/vụ việc và đa tenant thế nào; điều gì gần như ai cũng làm; mini-siem (Go, Kafka, ClickHouse, OCSF, đa tenant cho MSSP) nên thêm, đổi hay tránh gì.

**Phạm vi đã đọc.** Tài liệu chính thức của Splunk (Enterprise 10.6, ES 8.8, Cloud 10.6–10.7), Elastic (tài liệu `elastic.co/docs` hiện hành, ECS 9.6.0, Stack 9.x và Serverless), Google SecOps (`docs.cloud.google.com/chronicle`), Microsoft Sentinel (Learn, các trang cập nhật 05–11/12/2026), Panther, Falcon LogScale (`library.humio.com`), Sumo Logic, Datadog, OCSF 1.10.0, Amazon Security Lake, Cribl Stream 4.21, đặc tả Sigma correlation 2.1.0, tài liệu ClickHouse; cùng thông cáo chính thức về các vụ mua lại 2025–2026. Cột "Cách đọc" ở mục Nguồn ghi rõ nguồn nào đã mở toàn trang, nguồn nào chỉ đọc qua đoạn trích của công cụ tìm kiếm. Một số trang chưa mở được vì hết hạn mức truy cập trong phiên; chúng nằm ở `## Câu hỏi còn mở`. Bài bên thứ ba chỉ dùng làm manh mối, không dùng làm căn cứ.

**Quy ước nhãn.** **Sự thật**: điều nguồn chính thức nói, có trích dẫn `[n]`. **Suy luận**: điều người viết rút ra từ nhiều sự thật. **Khuyến nghị**: đề xuất cho mini-siem, chưa phải quyết định (quyết định đi qua RFC/ADR theo `CLAUDE.md`).

---

## Tóm tắt

1. **Sự thật:** mọi sản phẩm khảo sát đều tách tầng thu thập (agent/forwarder/collector, có quản lý cấu hình tập trung) khỏi tầng lưu trữ và phân tích; nhiều hãng còn chèn một tầng pipeline (lọc, che, định tuyến) trước kho [2][11][19][31][44][57][61][75].
2. **Sự thật:** tất cả đều có một lược đồ chuẩn (CIM, ECS, UDM, ASIM, OCSF, lược đồ record của Sumo, Data Model của Panther). Chỗ chuẩn hoá thì khác nhau có chủ đích: Splunk, LogScale và ASIM query-time chuẩn hoá lúc đọc; Google, Elastic, Sumo, Security Lake chuẩn hoá lúc ghi; Sentinel làm cả hai [3][4][21][31][43][61][65][74].
3. **Suy luận:** dù chuẩn hoá ở đâu, các hãng đều giữ bản gốc hoặc giữ được khả năng suy ra lại (raw log của Google, `raw_data`/`unmapped` của OCSF, parser query-time của ASIM sửa được cho dữ liệu cũ) [31][38][43][73].
4. **Sự thật:** phát hiện chủ đạo là **truy vấn theo lịch trên kho, có lookback và độ trễ an toàn cho dữ liệu đến muộn**. Đường gần thời gian thực (NRT, single-event streaming, filter alert) là đường phụ, có giới hạn chặt [16][33][45][46][62].
5. **Sự thật:** mọi hãng lớn đều có tầng **"tín hiệu dưới ngưỡng cảnh báo" gom theo thực thể**: intermediate findings và finding-based detections (Splunk), building block và entity risk score (Elastic), composite detections (Google), Fusion/UEBA (Microsoft), signals → insights (Sumo), signals và alerts (Panther) [5][16][23][34][47][48][55][65].
6. **Sự thật:** giảm nhiễu luôn có ba lớp tách bạch: ngoại lệ/allowlist gắn với luật, gom/nén theo khoá thực thể trong một cửa sổ, và giới hạn cứng số cảnh báo mỗi lần chạy [7][17][18][45][56][57][65].
7. **Sự thật:** detection-as-code đã thành luồng chính thức ở các hãng: repo luật kèm test và công cụ CI (contentctl của Splunk, detection-rules của Elastic, PAT của Panther, Repositories của Sentinel, Content Manager của Google) [9][25][42][53][55].
8. **Sự thật:** lưu trữ phân tầng theo cùng một mô hình: tầng nóng phục vụ luật và hunting, tầng hồ dữ liệu rẻ (object storage, Parquet/Iceberg) phục vụ lưu lâu và truy vấn không thường xuyên. Tầng hồ dữ liệu **không** chạy luật thời gian thực [1][10][22][49][50][74].
9. **Sự thật:** mô hình đa tenant cho MSSP nghiêng về **instance/workspace/org riêng cho mỗi khách cộng một lớp liên kết** (Google federation, Azure Lighthouse, Sumo parent/child, Datadog multi-org, Elastic cross-project search). Truy vấn chéo tenant bị giới hạn mạnh [27][39][52][67][72].
10. **Sự thật:** cả bốn hãng lớn đã đưa AI agent vào khâu triage trong 2025–2026. Agent bị ràng buộc bởi quyền dữ liệu: trợ lý triage của Google chỉ chạy cho người dùng có quyền toàn cục khi bật data RBAC [14][24][37][41][54].
11. **Sự thật:** 2025–2026 có làn sóng mua lại doanh nghiệp làm pipeline và hồ dữ liệu: CrowdStrike mua Onum, SentinelOne mua Observo AI, Databricks mua Panther [60][64][76].
12. **Suy luận:** thiết kế hiện tại của mini-siem đã khớp phần lớn mẫu hội tụ: lấy tenant từ danh tính kết nối, Kafka làm bộ đệm, OCSF giữ `raw_data`, cửa sổ theo `ingest_time` có `safety_lag`, `alert_id` tất định, ngoại lệ theo tenant, nén theo thực thể, luật có phiên bản.
13. **Khuyến nghị:** các khoảng trống lớn nhất so với chuẩn doanh nghiệp là (a) tầng tín hiệu và điểm rủi ro theo thực thể, (b) detection-as-code có test chạy trong CI, (c) quản trị nội dung nhiều tenant cho MSSP (thư viện, ghi đè, triển khai hàng loạt), (d) theo dõi sức khoẻ luật và nguồn, (e) hợp đồng tầng lưu trữ rõ ràng giữa ClickHouse và Parquet.
14. **Khuyến nghị:** không nên bắt chước ML tương quan kiểu Fusion, tìm kiếm không chỉ mục kiểu LogScale, chuẩn hoá hoàn toàn lúc đọc kiểu Splunk, hay mô hình "mỗi khách một instance" làm mặc định.

---

## 1. Splunk Enterprise và Enterprise Security

### 1.1 Đường dữ liệu

```mermaid
flowchart LR
  UF["Universal Forwarder<br/>xử lý tối thiểu"] --> IDX
  HF["Heavy Forwarder<br/>parse trước khi gửi"] --> IDX
  IP["Edge/Ingest Processor<br/>SPL2: lọc, che, định tuyến"] --> IDX
  IP --> S3a["Amazon S3"]
  AM["Agent management<br/>trước 10.0: deployment server"] -.cấu hình.-> UF
  subgraph IDX["Indexer cluster"]
    HOT["Bucket hot: cục bộ, nhân bản"] --> WARM["Bucket warm: bản gốc trên object store<br/>cache cục bộ (SmartStore)"]
  end
  SH["Search head cluster<br/>≥ 3 thành viên"] --> IDX
  SH --> ES["Enterprise Security<br/>detections, findings, risk index"]
  SH -.Federated Search.-> S3b["S3 / Security Lake"]
```

- **Sự thật:** forwarder nhẹ (UF) xử lý tối thiểu; indexer làm parse và index, đồng thời là search peer; search head điều phối tìm kiếm và lịch chạy; search head cluster cần ít nhất ba thành viên. Từ bản 10.0, deployment server được gọi là "agent management" [2].
- **Sự thật:** lúc index chỉ trích các trường mặc định (`host`, `source`, `sourcetype`). Phần lớn trường được trích lúc tìm. Splunk khuyên tránh trích thêm trường lúc index vì làm chậm ghi và phình chỉ mục. Riêng sourcetype và host không đổi được sau khi đã index [3].
- **Sự thật:** chuẩn hoá theo CIM là các data model định nghĩa lúc đọc. Để nhanh, Splunk "accelerate" data model: tạo bản tóm tắt dạng cột, truy vấn bằng `tstats`. Acceleration tắt mặc định, nhưng ES ép bật cho một số model [4].
- **Sự thật (SmartStore):** object store (S3, GCS, Azure Blob) giữ **bản gốc** của mọi bucket warm. Đĩa indexer chỉ là cache do cache manager quản lý, ưu tiên bucket mới tạo hoặc mới truy cập. Cluster chỉ nhân bản bucket hot. Lý do thiết kế: "97% of searches look back 24 hours or less" [1].
- **Sự thật:** Ingest Processor/Edge Processor chạy pipeline SPL2. Một mẫu được tài liệu hoá là dùng `thru` gửi một bản sao nguyên vẹn sang S3 rồi xử lý tiếp bản kia vào Splunk [11].

### 1.2 Phát hiện và Risk-Based Alerting (ES 8.x)

- **Sự thật:** ES 8 có hai loại detection. *Event-based* đọc sự kiện thô và "trigger every time a pattern is identified". *Finding-based* đọc findings đã có, gom theo thực thể (máy, người dùng, threat actor) thành *finding group*, và "trigger when a pattern is identified, or a risk threshold is crossed". Finding-based detections thay cho "risk incident rules" trước đây [5].
- **Sự thật:** *intermediate findings* là bất thường chưa đủ thành sự cố: không hiện trong hàng đợi analyst nhưng làm đầu vào cho finding-based detections. Ở 8.0, intermediate findings vào risk index, findings vào notable index [5].
- **Sự thật:** điểm rủi ro gộp của một tài sản hay danh tính là tổng điểm các risk event trong risk index trong một khoảng thời gian. Mọi detection ở 8.x phải có risk modifier. ESCU kèm sẵn các finding-based detection, ví dụ "Risk - 7 Day ATT&CK Tactic Threshold Exceeded", bắn khi có từ 3 tactic MITRE và hơn 4 detection khác nhau góp điểm [6].
- **Sự thật:** chống trùng có hai cơ chế. *Throttling* theo "Fields to group by" chặn trước khi ghi. *Suppress detection* từ hàng đợi analyst ẩn findings có trường cụ thể trong một thời hạn (1 ngày, 1 tuần, tuỳ chọn). Tài liệu 8.4 cảnh báo: trường group-by không có trong kết quả thì mọi kết quả bị throttle [7].
- **Sự thật:** làm giàu bằng tài sản và danh tính (asset & identity correlation) chạy lúc tìm, khớp theo `src`/`dest`/`user`. Tắt nó có thể làm hỏng detection và dashboard [8].

### 1.3 Nội dung, chi phí, đa tenant, AI

- **Sự thật:** nội dung ESCU sống trong repo `security_content`, được `contentctl` kiểm lược đồ YAML, build thành app, và test trên Splunk thật bằng dữ liệu tấn công ghi sẵn (`attack_data`) [9].
- **Sự thật:** Splunk Cloud có ba kiểu giá: theo activity, theo workload và theo ingest [12]. Federated Search for Amazon S3 và Federated Analytics (cho Security Lake) cho tìm trực tiếp trên S3 mà không index, tính phí bằng Data Scan Units. Splunk khuyên chỉ dùng cho truy vấn ad hoc, không dùng cho tần suất cao hay thời gian thực [10].
- **Sự thật:** cách ly trong một triển khai dựa vào role giới hạn index (`srchIndexesAllowed`). Có bẫy kế thừa: role kế thừa `user` có thể mang theo quyền `*` [13]. **Khoảng trống:** không tìm được nguồn chính thức mô tả mô hình tenant của Splunk Cloud.
- **Sự thật:** ES 8.7–8.8 có các agent (AI SOC analyst, AI detection engineer, AI threat hunter…) và "Enterprise Security on MCP". Agent chỉ ghi disposition gợi ý, không ghi đè disposition của analyst. Một số năng lực chỉ có trên cloud trước [14].

---

## 2. Elastic Security

- **Sự thật (thu thập):** Elastic Agent nhận *một* policy gồm nhiều integration. Fleet trong Kibana quản lý agent qua Fleet Server, và mọi trao đổi giữa Fleet UI và Fleet Server đi qua Elasticsearch [19]. Integration mang theo ingest pipeline mặc định để "preprocesses and enriches data before indexing". Người dùng mở rộng qua pipeline `@custom` ở nhiều mức (global, type, integration, dataset) mà không sửa pipeline mặc định [20].
- **Sự thật (tổ chức dữ liệu):** data stream đặt tên `<type>-<dataset>-<namespace>`. Namespace (≤ 100 byte) dùng để tách môi trường hay đơn vị, và để cấp quyền theo mẫu chỉ mục. Quyền ghi chỉ cần quyền append [20].
- **Sự thật (lược đồ):** ECS 9.6.0, đánh phiên bản theo SemVer [21]. Từ 04/2023, Elastic đã tặng ECS cho OpenTelemetry để hội tụ với semantic conventions; trang đối chiếu hiện vẫn so ECS 9.3.0 với OTel semconv 1.38.0, tức quá trình hội tụ chưa xong [21].
- **Sự thật (luật):** có bảy kiểu: custom query, EQL (gồm sequence và "missing events"), threshold, indicator match, new terms (giá trị hay tổ hợp ≤ 3 giá trị chưa thấy trong cửa sổ lịch sử), ML, ES|QL [15]. Luật chạy theo lịch "Runs every" cộng "Additional look-back time"; tài liệu khuyên look-back ≥ 1 phút để không bỏ sót khi chạy trễ. *Timestamp override* (ví dụ `event.ingested`) giảm sót do dữ liệu đến muộn. Max alerts mỗi lần chạy mặc định 100. *Building block* đánh dấu cảnh báo chỉ dùng làm đầu vào cho luật khác, ẩn khỏi bảng mặc định. MITRE mapping quyết định vị trí luật trên trang coverage [16].
- **Sự thật (giảm nhiễu):** alert suppression gom sự kiện thành một cảnh báo đại diện ("doesn't ignore events—it groups them"), tối đa 5 trường (Stack 9.2+), theo từng lần chạy hoặc theo cửa sổ thời gian. Mỗi kiểu luật có giới hạn riêng (ví dụ new terms bằng 5 lần max alerts) [17]. Shared exception list và value list dùng chung cho nhiều luật [18].
- **Sự thật (thực thể):** entity risk scoring tính lại định kỳ từ cảnh báo 30 ngày, cộng asset criticality và trạng thái đặc quyền, ra điểm 0–100. Điểm mới nhất của mỗi thực thể nằm ở `risk-score.risk-score-latest-<space-id>` [23].
- **Sự thật (detection-as-code):** repo `detection-rules` từ công cụ nội bộ đã mở cho khách quản lý luật riêng, với version lock, unit test chọn bật/tắt, lệnh `kibana import-rules/export-rules`. Elastic xuất bản Terraform resource cho luật và ngoại lệ vào cuối 2025 [25].
- **Sự thật (lưu trữ):** hot/warm/cold/frozen. Cold dùng searchable snapshot gắn toàn phần, không cần replica, nên bớt khoảng một nửa đĩa. Frozen gắn một phần, đọc từ snapshot repository khi cần, chứa "up to 20 times" so với warm nhưng chậm hơn [22]. Bản Serverless ("Search AI Lake") tách compute khỏi storage, index thẳng vào object store [29]. Bản Security Serverless tính tiền theo GB ingest và GB lưu mỗi tháng [30].
- **Sự thật (đa tenant):** trong một cụm, Elastic dùng Kibana Spaces và RBAC. Cụm lớn dùng cross-cluster search, hoặc mỗi khách một cụm [28]. Bài Security Labs 18/09/2026 mô tả cross-project search: luật chạy ở project gốc, phủ mọi project liên kết; cảnh báo và vụ việc lưu ở gốc; thao tác phản ứng thực hiện ở project sở hữu dữ liệu ("Triage centrally, act locally"). Giới hạn: mặc định 100 project liên kết, max alerts tính trên toàn phạm vi, mỗi project tự tính risk score [27].
- **Sự thật (vụ việc, AI):** Cases gắn cảnh báo và bằng chứng, đẩy cập nhật sang Jira hoặc ServiceNow [26]. Attack Discovery dùng LLM gom cảnh báo thành chuỗi tấn công, chỉ phân tích cảnh báo mở hoặc đã acknowledged trong 24 giờ [24].

---

## 3. Google Security Operations (Chronicle)

```mermaid
flowchart LR
  SRC["Forwarder / Bindplane / feeds / API"] --> RAW["Raw log<br/>giữ theo giờ ingest"]
  RAW --> P["Parser theo LogType<br/>+ parser extension"]
  P --> UDM["Sự kiện UDM<br/>giữ theo event time"]
  CTX["IdP, CMDB, threat intel"] --> ECG["Entity Context Graph<br/>ngữ cảnh có khoảng hiệu lực"]
  UDM --> SE["Luật single-event<br/>streaming, ~5 phút"]
  UDM --> ME["Luật multi-event<br/>batch 10 phút / 1 giờ / 24 giờ"]
  ECG --> ME
  SE --> DET["Detections"]
  ME --> DET
  DET --> CMP["Composite rules<br/>luật trên detections"]
  CMP --> DET
  DET --> SOAR["SOAR: alert grouping → case → playbook"]
```

- **Sự thật (chuẩn hoá lúc ghi, giữ bản gốc):** mỗi log có một LogType, mỗi LogType đúng một parser. Parser khách thay parser mặc định; *parser extension* bổ sung mà không thay. Giá trị không map được "remain in the raw log, but are not stored in the UDM record". Parse thất bại khi trường bắt buộc không hợp lệ [31]. Mặc định giữ 12 tháng, mua thêm tới 5 năm, áp cho cả instance. Raw log hết hạn theo giờ ingest; sự kiện UDM hết hạn theo event time [38].
- **Sự thật (thực thể):** Entity Context Graph gộp ngữ cảnh từ IdP, CMDB và threat intel. Bản ghi ngữ cảnh không có timestamp sự kiện mà có *khoảng hiệu lực*; sự kiện UDM chỉ khớp khi rơi vào khoảng đó. Ngữ cảnh được dựng với cửa sổ nhìn lùi 5 ngày [35].
- **Sự thật (YARA-L 2.0):** luật có các phần `meta`, `events`, `match`, `outcome`, `condition`. Luật không có `match` là single-event. Cửa sổ `over` là cửa sổ trượt neo vào sự kiện pivot, `by` là cửa sổ cố định. `outcome` tính biến như `$risk_score` để dùng ở hạ nguồn [32].
- **Sự thật (lịch chạy và dữ liệu muộn):** single-event chạy streaming, "typically within 5 minutes of ingestion". Multi-event có cửa sổ < 60 phút chạy mỗi 10 phút, cửa sổ 1–48 giờ chạy mỗi giờ, cửa sổ > 48 giờ chạy mỗi `match_window/10` (tối đa 24 giờ). Sự kiện đến sau lần chạy đầu được quét lại bằng *true-up* khoảng 4 giờ sau. Làm giàu có thể đổi sự kiện lịch sử tới 24 giờ sau ingest. Luật dùng ECG có thể chờ 30 giờ trở lên. Luật kiểu "không tồn tại" (`#e=0`) có độ trễ chốt sổ một giờ. Detection sinh từ dữ liệu muộn hay chạy lại mang nhãn Detection Type riêng [33].
- **Sự thật (luật trên luật):** composite rules lấy detections của luật khác làm đầu vào, đọc được `outcome` của chúng mà không quay lại UDM. Google khuyên chỉ dựng trên luật single-event vì lịch chạy. Composite rule không test được bằng TestRule vì cần detection có sẵn trong DB [34].
- **Sự thật (nội dung nhà cung cấp):** curated detections là bộ luật YARA-L do GCTI duy trì. Rule exclusion chỉ áp cho curated, không áp cho luật tự viết [36]. Detection-as-code qua repo `chronicle/detection-rules` (Content Manager, GitHub Actions kiểm cú pháp, kéo nội dung về repo) [42].
- **Sự thật (data RBAC):** nhãn gán lúc ingest (log type bắt buộc; namespace và nhãn ingestion tuỳ chọn). Scope gồm nhãn allow và deny, deny thắng. "Global access overrides scoped access". Giới hạn 200 scope và 200 nhãn tuỳ chỉnh. Sự kiện đã làm giàu chỉ thấy được khi sự kiện gốc thấy được [37]. Theo trang tác động (đọc qua đoạn trích): curated detections, raw log chưa parse và Triage Agent chỉ dành cho người dùng toàn cục; luật có sẵn được gán scope toàn cục khi bật RBAC [37].
- **Sự thật (MSSP):** mỗi khách được cấp một instance riêng dưới hợp đồng MSSP; tự cấp tối đa 25 instance. Một *managing instance* liên kết các instance khách bằng federation. Federated search giới hạn 150 instance, 30 ngày, 30 truy vấn/giờ, 1 triệu dòng; không hỗ trợ join, data table, raw log, ECG. "Each statistical result remains isolated to its specific tenant". Federated search tôn trọng data RBAC của từng tenant [39]. Giấy phép có hai kiểu, theo ingest hoặc theo số nhân viên [39].
- **Sự thật (SOAR):** alert grouping gom cảnh báo mở thành case theo entity (chỉ cần một entity trùng) hoặc theo source grouping identifier; có luật dự phòng không xoá được và tuỳ chọn "Don't Group". Case playbook chạy trên toàn case, kích hoạt cả khi đổi ưu tiên hay đổi người nhận [40]. Triage Agent điều tra cảnh báo, kết luận true/false positive kèm độ tin cậy [41].

---

## 4. Microsoft Sentinel

```mermaid
flowchart LR
  AMA["Azure Monitor Agent / Logs Ingestion API / connector"] --> DCR["DCR: biến đổi KQL lúc ingest<br/>lọc, che PII, làm giàu, chuẩn hoá ASIM"]
  DCR --> AN["Analytics tier<br/>30–90 ngày, tới 2 năm"]
  DCR --> LK["Data lake tier<br/>Parquet, tới 12 năm"]
  AN -. "mirror: một bản dữ liệu" .-> LK
  AN --> PARS["ASIM parser query-time<br/>(hàm KQL)"]
  PARS --> RULES["Scheduled 5 phút–14 ngày<br/>NRT mỗi phút"]
  AN --> UEBA["UEBA: baseline, peer group"]
  RULES --> INC["Incident: alert grouping theo entity"]
  INC --> AUTO["Automation rules + playbook"]
  LK --> JOBS["KQL job, Spark notebook,<br/>summary rule → đẩy lên analytics"]
```

- **Sự thật (ingest):** DCR áp truy vấn KQL lên dữ liệu trước khi lưu để lọc, làm giàu, che dữ liệu nhạy cảm và chuẩn hoá về bảng ASIM. Transformation trên bảng Analytics không bị tính phí lọc khi đã bật Sentinel; bảng Basic bị tính khi lọc bỏ trên 50% [44]. Cổng Defender thêm filter/split transformation để đưa dữ liệu vào đúng tầng mà không cần viết DCR [44].
- **Sự thật (ASIM):** ASIM dùng cả parser query-time (hàm KQL) và ingest-time. Parser query-time giữ nguyên định dạng nguồn, và khi sửa parser thì bản sửa áp ngay cho dữ liệu cũ; đổi lại, truy vấn chậm trên tập lớn. Ingest-time ghi vào các bảng chuẩn hoá (`ASimAuthenticationEventLogs`…) để truy vấn nhanh. ASIM đi theo nguyên tắc robustness và tương thích OSSEM [43].
- **Sự thật (scheduled rule):** chu kỳ và lookback trong khoảng 5 phút đến 14 ngày; luật chạy trễ cố định 5 phút để bù độ trễ ingest. Một lần chạy sinh tối đa 150 cảnh báo; cảnh báo thứ 150 tóm tắt phần còn lại. Có tuỳ chọn ngừng chạy tối đa 24 giờ sau khi đã sinh cảnh báo. Entity mapping là điều kiện để gom incident. Alert grouping mặc định 5 giờ (chỉnh được từ 5 phút đến 7 ngày), theo "all entities match", theo entity/detail chọn trước, hoặc gom hết; tối đa 150 cảnh báo mỗi incident. Results simulation cho xem 50 lần chạy giả định trước khi bật luật [45].
- **Sự thật (NRT):** chạy mỗi phút theo *thời gian ingest*, trễ 2 phút; tối đa 50 luật cho mỗi khách; chỉ hợp với nguồn có độ trễ dưới 12 giờ; tối đa 30 cảnh báo đơn lẻ mỗi lần chạy [46].
- **Sự thật (Fusion, UEBA):** Fusion là engine ML gom cảnh báo và bất thường thành incident đa giai đoạn, huấn luyện trên 30 ngày dữ liệu. Khi workspace chuyển sang cổng Defender, Fusion bị tắt và thay bằng engine tương quan của Defender XDR; Microsoft khuyên dùng *custom detections* cho luật mới [47]. UEBA dựng baseline cho user, host, IP và peer group (TF-IDF), cho hai điểm: `InvestigationPriority` 0–10 (theo từng sự kiện, gần thời gian thực) và `AnomalyScore` 0–1 (theo lô) [48].
- **Sự thật (tầng dữ liệu):** Analytics tier mặc định 30 ngày (bảng giải pháp Sentinel được 90 ngày miễn phí), kéo được tới 2 năm. Dữ liệu analytics được *mirror* sang data lake; data lake giữ tới 12 năm. Data lake tier "isn't available for real-time analytics features", truy vấn chậm hơn, dùng KQL job, Spark, notebook, summary rule. Chuyển một bảng sang lake thì mọi luật và hunting trên bảng đó ngừng chạy [49]. Data lake dùng tệp Parquet định dạng mở, giữ một bản dữ liệu, tách storage khỏi compute [50].
- **Sự thật (sức khoẻ dữ liệu):** Table insights phát hiện connector im lặng và biến động khối lượng (so với cùng ngày tuần trước, ngưỡng mặc định 10% và 1 MB), nhưng chỉ để xem; muốn cảnh báo thì tự viết luật trên `SentinelHealth` hay `Usage` [51].
- **Sự thật (MSSP):** mỗi khách một workspace trong tenant Azure của khách; MSSP truy cập qua Azure Lighthouse (cộng GDAP nếu cần triển khai connector). Sentinel trên Azure portal hết hỗ trợ sau 31/03/2027, chỉ còn trong cổng Defender [52].
- **Sự thật (detection-as-code, AI):** Repositories nối GitHub hoặc Azure DevOps để triển khai analytics rule, parser, playbook, workbook và custom detection; chỉ triển khai phần đã đổi; khuyên chỉ sửa nội dung trong repo [53]. Phishing Triage Agent đã mở rộng thành Security Alert Triage Agent, cần Security Copilot SCU [54].

---

## 5. Panther, LogScale, Sumo Logic, Datadog: các ý kiến trúc đặc trưng

### 5.1 Panther: detection-as-code bằng Python trên hồ dữ liệu

- **Sự thật:** log processing chạy trên Lambda/Fargate, parse theo schema của từng log type, áp ingestion filter, rồi rẽ hai nhánh: data lake (Snowflake qua Snowpipe, hoặc Databricks) và detection streaming. Scheduled search chạy bằng Step Function, kết quả đưa lại vào cùng bộ xử lý detection. Alert limiter chặn khi một detection sinh quá 1.000 cảnh báo/giờ. Mỗi khách có một instance trong một tài khoản AWS riêng [57].
- **Sự thật:** luật là hàm Python (`rule()` bắt buộc; `title`, `dedup`, `severity`, `alert_context`, `destinations`…). Dedup period mặc định 60 phút, chỉ nhận các giá trị 15/30/60/180/720/1440. Test nằm ngay trong YAML của luật (`Tests` gồm `Log`, `ExpectedResult`) [56]. Mỗi lần khớp sinh một *signal*; *alert* chỉ sinh theo threshold và dedup. Có correlation rule cho nhóm hoặc chuỗi sự kiện, Simple Detections viết bằng YAML, và công cụ PAT để test, đóng gói, triển khai [55].
- **Sự thật:** trường chuẩn `p_*`. Các trường indicator được chép vào cột `p_any_*` (IP, domain, username…) để tra một IoC trên mọi nguồn [58]. Sự kiện bị ingestion filter loại không tính vào hạn mức ingest [59].
- **Sự thật:** Databricks công bố ý định mua Panther ngày 16/06/2026 để đưa vào "security lakehouse" [60].

### 5.2 Falcon LogScale: không chỉ mục, Kafka làm hàng đợi ingest

- **Sự thật:** LogScale lưu nguyên dòng log, không lược đồ hay chỉ mục định trước, và tạo trường lúc truy vấn. Truy vấn được thu hẹp bằng khoảng thời gian của mỗi segment, tag theo nguồn và hash filter dựng trên Bloom filter [61][63].
- **Sự thật:** ingest node parse rồi đẩy vào Kafka. Digest node đọc theo partition (mỗi partition một worker) và dựng segment. Segment ghi xuống đĩa cục bộ và bucket storage. Segment mới bị coi là "untrusted" và có thể dựng lại từ Kafka; khi đã "trusted" mới xoá khỏi Kafka [61].
- **Sự thật:** có ba kiểu trigger. *Filter alert* là live query không tổng hợp, xử lý bù tới 24 giờ. *Aggregate alert* là live query có tổng hợp. *Scheduled search* chạy trên dữ liệu đã lưu, mặc định theo `@ingesttimestamp`; truy vấn có join phải dùng kiểu này [62].
- **Mâu thuẫn nguồn:** blog CrowdStrike 2022 viết "there are no tiers" [63], trong khi tài liệu vận hành mô tả bucket storage làm tầng lạnh [61]. **Suy luận:** blog nói về trải nghiệm truy vấn, còn tài liệu vận hành nói về tầng lưu vật lý.

### 5.3 Sumo Logic Cloud SIEM: records → signals → insights

- **Sự thật:** log mapper chuẩn hoá thông điệp thành *record* theo lược đồ Cloud SIEM và map các trường thực thể. Record khớp luật sinh *signal*, mỗi thuộc tính "On Entity" một signal. *Activity score* của một entity là tổng severity các signal **khác tên** trong 14 ngày. Vượt ngưỡng 12 thì sinh *insight* và điểm về 0. Signal trùng tên trên cùng entity bị nén 12 giờ, kéo dài tới 72 giờ [65].
- **Sự thật:** có sáu kiểu luật: match, threshold, chain (nhiều loại sự kiện với tần suất riêng trong một cửa sổ), aggregation, outlier, first seen (baseline theo tổ chức hoặc theo entity) [66].
- **Sự thật (MSSP):** mô hình parent org và child org. Admin parent triển khai luật và *tuning expression* xuống nhiều child org cùng lúc, có giới hạn cho mỗi job đồng bộ. Từ 12/2025, tìm kiếm chạy được trên nhiều child org cùng lúc, kết quả mang `_orgName`, chi phí tính cho child org [67].

### 5.4 Datadog Cloud SIEM: SIEM trên nền log management

- **Sự thật:** Cloud SIEM dựa trên Datadog Log Management và có ba lựa chọn lưu: index chuẩn, Flex Logs (lưu lâu, đôi khi cần truy vấn gấp; 15 tháng) và Log Archives [68][69]. *Security Filters* quyết định log nào được phân tích (và tính phí "analyzed logs"). Ở gói standalone, log không được index thì không được phân tích [71].
- **Sự thật:** các phương thức phát hiện gồm threshold, new value, anomaly, content anomaly, impossible travel, third party và sequence, chạy dưới dạng real-time rule, scheduled rule hoặc historical job. Sequence không hỗ trợ scheduled [69]. Content pack gói luật, dashboard, parser và workflow SOAR cho mỗi integration. Detection rule có facet `healthStatus:needs_attention` khi luật có thể gặp vấn đề về trường hay dữ liệu [70].
- **Sự thật (MSP):** mỗi khách một child organization; các org không thấy dữ liệu của nhau. SAML phải cấu hình riêng cho từng child org [72].

---

## 6. Security data lake và pipeline tách rời: OCSF, Amazon Security Lake, Cribl

- **Sự thật (OCSF):** phiên bản hiện tại là 1.10.0, có tám category (System, Findings, IAM, Network, Discovery, Application, Remediation, Unmanned Systems) [73]. Base Event có `observables` (khuyến nghị: "surfaces key indicators and entities… for correlation and detection"), `raw_data`, `unmapped`, `enrichments`. Metadata có `tenant_uid` (khuyến nghị, thay `customer_uid`), `processed_time`, `loggers` (mỗi chặng pipeline một mục), `correlation_uid`, và `version` cho biết phiên bản lược đồ [73].
- **Sự thật (Security Lake):** hồ dữ liệu nằm trong S3 của chính tài khoản khách, chuyển dữ liệu sang Parquet và OCSF, phân vùng tự động. Bảng nằm trong Glue và Lake Formation. *Subscriber* có hai mức quyền: nhận thông báo đối tượng mới để tự đọc, hoặc truy vấn. Có *rollup region* để gom dữ liệu theo yêu cầu cư trú dữ liệu [74]. Từ 29/02/2024, Security Lake hỗ trợ OCSF 1.1.0 và bảng Apache Iceberg; nguồn tuỳ chỉnh phải gửi OCSF dạng Parquet [74].
- **Sự thật (Cribl):** Stream nằm giữa nguồn và đích, làm giàu, che hoặc mã hoá trường nhạy cảm, tối ưu khối lượng. Control plane (Leader) tách khỏi data plane (Worker), chạy được kiểu lai [75]. *Replay* kéo dữ liệu từ object store, biến đổi rồi gửi lại cho SIEM. Cribl Search truy vấn tại chỗ trước khi quyết định có replay hay không [75].
- **Sự thật (hợp nhất thị trường):** CrowdStrike mua Onum (27/08/2025), một công ty pipeline có phát hiện ngay trong pipeline, để đưa vào Falcon Next-Gen SIEM [64]. SentinelOne mua Observo AI, hoàn tất 22/09/2025, để "ingest, enrich, summarize and route" dữ liệu trước SIEM [76].
- **Suy luận:** pipeline tách rời đang được các hãng SIEM mua về làm tính năng của mình (Onum, Observo; Splunk tự làm Ingest Processor; Sentinel làm filter/split). Năng lực "lọc, che, định tuyến trước kho" đã thành phần bắt buộc của SIEM, không còn là sản phẩm phụ.

---

## 7. Mẫu hội tụ

### 7.1 Bảng so sánh

| Chủ đề | Splunk ES | Elastic Security | Google SecOps | Microsoft Sentinel | Panther | LogScale | Sumo Cloud SIEM | Datadog Cloud SIEM |
|---|---|---|---|---|---|---|---|---|
| Thu thập tách khỏi phân tích | UF/HF, agent management [2] | Elastic Agent + Fleet [19] | Forwarder, Bindplane, feed, API [31] | AMA, Logs Ingestion API, connector [44] | Puller, S3/HTTP transport [59] | Ingest node → Kafka [61] | Collector → log mapper [65] | Datadog Agent, API [68] |
| Pipeline lọc/che trước kho | Ingest/Edge Processor (SPL2) [11] | Ingest pipeline, `@custom` [20] | Parser extension [31] | DCR transformation, filter/split [44] | Ingestion filter, không tính phí [59] | Parser lúc ingest [61] | Log mapping [65] | Security Filters [71] |
| Lược đồ chuẩn | CIM [4] | ECS 9.6 [21] | UDM [31] | ASIM, OSSEM [43] | `p_*`, Data Model [56][58] | Không bắt buộc [61] | Lược đồ record [65] | Thuộc tính chuẩn (chưa đọc chi tiết) |
| Chuẩn hoá ở đâu | Đọc; acceleration tóm tắt cột [3][4] | Ghi [20] | Ghi [31] | Cả hai [43] | Ghi [57] | Đọc [61] | Ghi [65] | Ghi (pipeline) [68] |
| Giữ bản gốc | `_raw` (suy luận) | Tuỳ integration | Raw log riêng, retention riêng [38] | Bảng gốc + parser đọc [43] | Data lake theo schema | Nguyên dòng [61] | Có (chưa kiểm) | Có |
| Đường phát hiện chính | Search theo lịch [5] | Luật theo lịch + lookback [16] | Streaming single-event, batch multi-event [33] | Scheduled 5 phút–14 ngày [45] | Streaming Python + scheduled [57] | Live query + scheduled [62] | Luật trên luồng record [66] | Real-time, scheduled, historical [69] |
| Đường gần thời gian thực | (chưa đọc) | Không có kiểu riêng | Single-event ~5 phút [33] | NRT 1 phút, ≤ 50 luật [46] | Mặc định streaming [57] | Filter alert [62] | Match rule [66] | Real-time rule [69] |
| Xử lý dữ liệu muộn | (chưa đọc) | Look-back, timestamp override [16] | True-up ~4 giờ, re-enrichment [33] | Trễ cố định 5 phút; NRT theo giờ ingest [45][46] | (chưa đọc) | `@ingesttimestamp`, bù 24 giờ [62] | (chưa đọc) | (chưa đọc) |
| Tương quan nhiều sự kiện | SPL | EQL sequence, threshold [15] | YARA-L `match`, cửa sổ trượt [32] | KQL, Fusion ML [47] | Correlation rule [55] | Join qua scheduled search [62] | Chain, aggregation [66] | Sequence [69] |
| Tầng tín hiệu → rủi ro theo thực thể | Intermediate findings, risk index, finding-based [5][6] | Building block, entity risk score [16][23] | Composite, `outcome` risk score [32][34] | UEBA, Fusion [47][48] | Signal ≠ alert [55] | — | Signal → activity score → insight [65] | Entity risk score [68] |
| Giảm nhiễu | Throttle theo trường, suppress có hạn [7] | Suppression ≤ 5 trường, exception list [17][18] | Exclusion (curated) [36] | Suppress ≤ 24 giờ, alert grouping [45] | Dedup 15 phút–24 giờ, threshold [56] | — | Nén 12–72 giờ, tuning expression [65][67] | Suppression query và rule [69] |
| Trần cảnh báo | (chưa đọc) | 100/lần chạy [16] | (chưa đọc) | 150/lần chạy, 30 với NRT [45][46] | 1.000/giờ/luật [57] | — | — | — |
| Detection-as-code, CI | contentctl, attack_data [9] | detection-rules, Terraform [25] | Content Manager, GitHub Actions [42] | Repositories GitHub/ADO [53] | PAT, test trong YAML [55][56] | (chưa đọc) | (chưa đọc) | Terraform (chỉ có link) [69] |
| MITRE ATT&CK | Ngưỡng theo tactic [6] | Threat mapping → trang coverage [16] | Gắn trong `meta` | Trường luật, trang coverage [45] | Map khung [55] | — | Có (chưa đọc) | Bản đồ coverage [69] |
| Gói nội dung nhà cung cấp | ESCU [6][9] | Prebuilt rules [25] | Curated detections [36] | Solution, template có tag "Update" [45] | Panther-managed (chưa đọc) | — | Built-in rules [66] | Content pack [70] |
| Tầng lưu | Hot cục bộ, warm trên object store [1] | Hot/warm/cold/frozen [22] | Một mức, 12 tháng–5 năm [38] | Analytics ≤ 2 năm, lake ≤ 12 năm [49] | Snowflake/Databricks [57] | Đĩa + bucket storage [61] | (chưa đọc) | Index, Flex, archive [68] |
| Tách storage/compute | SmartStore [1] | Frozen, Serverless [22][29] | Dịch vụ quản lý | Data lake [50] | Kho của khách [57] | Bucket storage [61] | Dịch vụ quản lý | Flex [68] |
| Truy vấn trên kho lưu trữ | Federated Search S3 (ad hoc) [10] | Searchable snapshot [22] | — | KQL job, Spark [49] | SQL trên lake | — | — | Flex [68] |
| Mô hình MSSP | Role theo index [13] | Space, CCS/CPS, cụm riêng [27][28] | Instance/khách + federation [39] | Workspace/khách + Lighthouse [52] | Instance/khách [57] | (chưa đọc) | Parent/child org [67] | Child org/khách [72] |
| Cô lập trong một instance | `srchIndexesAllowed` [13] | Namespace + role [20] | Data RBAC: nhãn, scope [37] | RBAC workspace [49] | RBAC theo log type [58] | — | RBAC trong org [67] | — |
| Vụ việc, SOAR nhẹ | Finding group, investigation [5] | Cases → Jira/ServiceNow [26] | Alert grouping, case playbook [40] | Incident, automation rule, playbook [45] | Destinations [56] | — | Insight [65] | Case Management, workflow [68][70] |
| AI triage (2025–2026) | AI SOC analyst, MCP [14] | Attack Discovery [24] | Triage Agent [41] | Security Alert Triage Agent [54] | AI SOC (qua Databricks) [60] | — | — | — |

"—" nghĩa là không có tính năng tương ứng hoặc không thuộc phạm vi đã đọc. "(chưa đọc)" nghĩa là có thể có nhưng chưa kiểm ở nguồn gốc.

### 7.2 Các mẫu gần như ai cũng làm

1. **Agent và pipeline tách khỏi kho.** Lý do: lớp phân tích phải nâng cấp, mở rộng và lỗi độc lập với lớp thu thập. Tầng pipeline nằm ở giữa để lọc, che và định tuyến (sự thật ở mục 6; suy luận về lý do).
2. **Một lược đồ chuẩn, có phiên bản, có cách mở rộng không sửa lõi.** Ví dụ: parser extension của Google [31], `@custom` của Elastic [20], ASIM cho phép sửa parser [43], `unmapped` của OCSF [73].
3. **Giữ khả năng suy ra lại.** Raw log có retention riêng (Google), parser query-time (ASIM, Splunk), replay từ object store (Cribl), segment dựng lại từ Kafka (LogScale) [31][38][43][61][75]. **Suy luận:** không hãng nào coi bản chuẩn hoá là bản duy nhất.
4. **Phát hiện chủ yếu theo lịch trên kho, cộng một đường nhanh có trần.** Sentinel giới hạn NRT ở 50 luật [46]. Google chỉ cho single-event chạy streaming [33]. LogScale bắt truy vấn có join dùng scheduled search [62].
5. **Thời gian ingest là trục chính để không bỏ sót.** Sentinel NRT và LogScale chạy theo giờ ingest; Elastic có timestamp override; Google chạy true-up [16][33][46][62]. Đây đúng là hướng `ingest_time` cộng `safety_lag` của mini-siem.
6. **Hai tầng: tín hiệu và cảnh báo, gom theo thực thể.** Có ở năm trên tám sản phẩm, gồm cả bốn hãng lớn [5][16][34][48][55][65].
7. **Ba lớp giảm nhiễu tách bạch** (ngoại lệ, nén theo khoá, trần cảnh báo), mỗi lớp có thời hạn và có kiểm toán [7][17][45][56][57].
8. **Nội dung là mã.** Repo, test, version lock, triển khai qua CI; tài liệu khuyên chỉ sửa luật trong repo [9][25][42][53][55].
9. **MITRE ATT&CK là trường bắt buộc của luật** và là nguồn cho trang coverage [16][45][55][69].
10. **Nội dung nhà cung cấp tách khỏi nội dung khách.** Template có cờ "Update" khi nhà cung cấp sửa (Sentinel), ngoại lệ riêng cho curated (Google), Elastic export riêng luật tự viết [25][36][45].
11. **Hai tầng lưu với hợp đồng rõ:** tầng nóng chạy luật, tầng hồ dữ liệu rẻ chỉ để tìm ad hoc, điều tra pháp chứng và tóm tắt [10][49][50].
12. **MSSP = cô lập mạnh cho mỗi khách + lớp liên kết có giới hạn,** thay vì một kho chung để truy vấn chéo [39][52][67][72].

---

## 8. Khác biệt có chủ đích

| Lựa chọn | Phe A | Phe B | Đánh đổi |
|---|---|---|---|
| Chuẩn hoá lúc đọc hay lúc ghi | Splunk, LogScale, ASIM query-time [3][43][61] | Google, Elastic, Sumo, Panther, Security Lake [20][31][57][65][74] | Đọc: sửa parser là áp ngay cho dữ liệu cũ, ingest nhanh, nhưng truy vấn chậm và phải "accelerate" [4][43]. Ghi: truy vấn và luật nhanh, nhưng sửa parser chỉ áp cho dữ liệu mới, trừ khi giữ raw để parse lại. Sentinel làm cả hai và nói thẳng đánh đổi này [43]. |
| Chỉ mục | Splunk (chỉ mục token), Elastic (Lucene) | LogScale (không chỉ mục, quét có lọc) [61]; hồ cột Parquet (Sentinel lake, Security Lake) [50][74] | Chỉ mục hợp câu hỏi biết trước; quét có lọc hợp dữ liệu thưa và câu hỏi mới. **Suy luận:** ClickHouse (cột, sparse index, skip index) nằm giữa hai phe. |
| Ngôn ngữ luật | SPL, KQL, EQL/ES\|QL, YARA-L | Python (Panther) [56] | DSL thì phân tích tĩnh và tối ưu được; Python linh hoạt, test như phần mềm nhưng khó đẩy xuống kho. Sigma là lớp trung lập; đặc tả correlation 2.1.0 (02/08/2025) đã có event_count, value_count, temporal, temporal_ordered, value_sum/avg/percentile [77]. |
| Tương quan cấp cao | Cộng điểm theo luật (Splunk risk, Sumo activity score, Elastic risk score) [6][23][65] | ML (Fusion, UEBA) [47][48]; luật trên luật (Google composite) [34] | Cộng điểm dễ giải thích và tinh chỉnh. ML cần lượng dữ liệu lớn và chính Microsoft đã thay Fusion bằng engine XDR khi chuyển portal [47]. Composite rule rõ ràng nhưng khó test [34]. |
| Cô lập tenant | Instance/workspace/org/tài khoản AWS riêng (Google, Sentinel, Panther, Sumo, Datadog) [39][52][57][67][72] | Logic trong một cụm (Splunk index + role, Elastic space + namespace, Google data RBAC) [13][20][37] | Riêng thì mạnh và đơn giản về pháp lý, nhưng tốn vận hành và khó dùng chung nội dung. Logic thì rẻ nhưng nhiều tính năng không hỗ trợ người dùng bị giới hạn scope (Google: curated detections, raw log, Triage Agent) [37]. |
| Mô hình giá | Theo GB ingest (Sentinel, Elastic Serverless) [30][49] | Workload/activity (Splunk) [12]; theo nhân viên (Google) [39]; theo log được phân tích (Datadog) [71] | Giá theo ingest khiến khách lọc bớt dữ liệu, nên lọc trước kho thành tính năng bán được [44][59]. |

---

## 9. Xu hướng 2024–2026 có bằng chứng

1. **Tầng hồ dữ liệu mở cạnh SIEM.** Security Lake chuyển sang OCSF 1.1.0 và Iceberg (02/2024) [74]; Sentinel data lake dùng Parquet, lưu 12 năm, tách storage/compute [49][50]; Splunk Federated Search trên S3 và Security Lake [10]; Elastic Search AI Lake [29]; Databricks mua Panther (06/2026) [60]. **Bằng chứng ngược:** cả Sentinel lẫn Splunk đều nói tầng này không dùng cho phát hiện thời gian thực và chỉ hợp truy vấn ad hoc [10][49].
2. **Pipeline bị hút vào SIEM:** Onum (08/2025), Observo AI (09/2025), Splunk Ingest Processor, Sentinel filter/split, Cribl Lake/Search [11][44][64][75][76].
3. **AI agent trong triage:** Google Triage Agent, Microsoft Security Alert Triage Agent, Splunk AI SOC analyst kèm ES trên MCP, Elastic Attack Discovery [14][24][41][54]. **Bằng chứng ngược và giới hạn:** Triage Agent của Google chỉ dành cho người dùng toàn cục khi bật data RBAC [37]; agent của Splunk chỉ ghi gợi ý và ra trên cloud trước [14]; Attack Discovery chỉ nhìn cảnh báo 24 giờ [24].
4. **SIEM hợp nhất với XDR:** Sentinel chỉ còn trong cổng Defender sau 31/03/2027, Fusion thay bằng tương quan Defender XDR, custom detections thành cách viết luật được khuyên [47][52].
5. **Detection-as-code trưởng thành:** Elastic DaC và Terraform (2025) [25], Sentinel triển khai cả custom detection từ repo [53], Google Content Manager [42], Sigma 2.1.0 [77].
6. **MSSP chuyển sang liên kết thay vì gom dữ liệu:** Google federation [39], Elastic cross-project search (09/2026) [27], Sumo tìm trên nhiều child org (12/2025) [67].
7. **Lược đồ hội tụ:** OCSF lên 1.10.0, có sẵn `tenant_uid` [73]; ECS đang hội tụ với OTel [21].

---

## 10. Bài học cho mini-siem

### 10.1 Thiết kế hiện tại đã khớp mẫu hội tụ ở đâu

**Suy luận** (đối chiếu `docs/03-kien-truc-backend.md` và `docs/06-thiet-ke-chi-tiet/06-*`):

- Tenant lấy từ danh tính kết nối: tương đương nhãn gán lúc ingest của Google [37], mạnh hơn namespace do người dùng tự đặt của Elastic [20].
- Kafka `ingest.raw` giữ 72 giờ, Normalizer tách khỏi Event Sink: cùng mẫu Kafka ingest queue và digest của LogScale [61].
- OCSF giữ `raw_data` và `unmapped`, parse lỗi vẫn thành Base Event: khớp OCSF [73] và nguyên tắc "không mất dữ liệu" của Google [31].
- Cửa sổ `[checkpoint, now − safety_lag)` theo `ingest_time`: đúng hướng NRT của Sentinel và `@ingesttimestamp` của LogScale [46][62].
- `alert_id` tất định, upsert, nén theo (tenant, luật, thực thể), trần M dòng mỗi lần chạy, ngoại lệ theo tenant, luật có phiên bản và chế độ Chạy thử: đủ ba lớp giảm nhiễu và khớp Results simulation của Sentinel [45].
- Gom cảnh báo vào vụ việc theo `entity_key` trong `group_window`: tương đương alert grouping của Sentinel và Google [40][45].
- Archiver xuất Parquet theo tenant: khớp mẫu hồ dữ liệu [50][74].

### 10.2 Nên thêm hoặc đổi (Khuyến nghị, xếp theo ưu tiên)

**P0: ảnh hưởng hợp đồng dữ liệu, cần quyết trước khi viết mã Phase 5–6.**

1. **Tầng tín hiệu và điểm rủi ro theo thực thể.** Tách *match* của luật thành hai loại đầu ra: *finding* (vào hàng đợi analyst) và *tín hiệu trung gian* (không triage, chỉ làm đầu vào). Lưu tín hiệu vào ClickHouse với `tenant_id, entity_type, entity_value, rule_id, rule_version, risk_score, mitre_tactic, mitre_technique, time`. Thêm kiểu luật "luật trên tín hiệu": ngưỡng tổng điểm hoặc số tactic khác nhau trên một thực thể trong N ngày, như mẫu ESCU "3 tactic, > 4 detection trong 7 ngày" [6] hay Sumo "tổng severity signal khác tên trong 14 ngày > 12" [65]. Bắt đầu bằng cộng điểm, không dùng ML. Lý do: cả bốn hãng lớn đều có tầng này, và nó là cách chính để giảm báo sai ở MSSP. Chạm hợp đồng (bảng ClickHouse, protobuf `alert`), nên cần RFC. Lưu ý tên: bảng `signals` hiện dùng cho đầu ra MV luật tức thời, cần đổi tên một trong hai để khỏi lẫn với "signal" theo nghĩa Sumo và Panther.
2. **Điền đủ trường OCSF có sẵn cho đa tenant và pipeline.** Gồm `metadata.tenant_uid` (song song cột `tenant_id`), `metadata.processed_time`, `metadata.loggers`, và mảng `observables` [73]. Trích `observables` thành cột kiểu `p_any_ip`, `p_any_domain`, `p_any_user` như Panther [58] để IoC đối chiếu lùi và tra "IoC này đã xuất hiện ở đâu" không phải quét `ocsf_json`. Xét lại phiên bản OCSF tạm 1.3.0 so với 1.10.0 hiện hành; Security Lake vẫn dừng ở 1.1.0 [74], nên ghi rõ lý do chọn trong ADR.
3. **Ngôn ngữ cho luật nhiều bước (việc mở 3 của LLD 06-6).** Dùng các kiểu correlation của Sigma 2.1.0 (event_count, value_count, temporal, temporal_ordered, value_sum…) làm ngữ nghĩa chuẩn [77], biên dịch sang SQL theo lịch (ví dụ `windowFunnel` cho temporal_ordered) trước; Correlation Engine streaming để sau. Bằng chứng: Google chạy luật multi-event theo lô 10 phút hoặc 1 giờ [33]; Elastic EQL sequence cũng là luật theo lịch [15]; streaming chỉ dành cho single-event.

**P1: chuẩn doanh nghiệp, làm trong Phase 5–6.**

4. **Detection-as-code có test chạy trong CI.** Mỗi luật là một tệp (YAML hoặc Sigma, metadata, MITRE, `tests:` gồm sự kiện OCSF dương tính và âm tính kèm kết quả mong đợi), như mẫu Panther [56] và contentctl [9]. CI biên dịch Sigma → SQL, nạp fixture vào ClickHouse thật (testcontainers), chạy luật và so kết quả. Version lock theo băm nội dung như Elastic [25]. Gói nội dung có SemVer riêng, tách khỏi phiên bản engine. Khi nội dung nhà cung cấp đổi, đánh dấu "có cập nhật" trên luật tenant đang dùng mà không ghi đè tuỳ chỉnh của tenant, như cờ "Update" của Sentinel [45]. Bộ `loggen` có ground truth hiện tại là nền tốt cho test hồi quy chất lượng, giống `attack_data` của Splunk [9].
5. **Quản trị nội dung nhiều tenant cho MSSP.** Gồm thư viện luật toàn cục, gán theo tenant kèm ghi đè (tham số, ngoại lệ, mức độ), triển khai hàng loạt có trần và có báo cáo khác biệt, như Sumo đẩy luật và tuning xuống child org có giới hạn mỗi job [67]. Ngoại lệ dùng chung dạng value list (danh sách IP máy quét lỗ hổng của một tenant dùng cho nhiều luật) như shared exception list của Elastic [18].
6. **Suppression do analyst tạo, có hạn và có kiểm toán.** Hiện có nén tự động và ngoại lệ do quản trị viên đặt. Thêm thao tác "suppress từ hàng đợi" theo tổ hợp trường với thời hạn bắt buộc (1 ngày, 1 tuần) như Splunk [7]. Hết hạn thì tự gỡ, để allowlist không tích tụ vĩnh viễn.
7. **Sức khoẻ luật và nguồn là tín hiệu hạng nhất.** (a) Trần cảnh báo theo luật theo giờ, quá trần thì tự chuyển luật sang Chạy thử và cảnh báo vận hành, như alert limiter 1.000/giờ của Panther [57]. (b) Kiểm tĩnh luật tham chiếu cột hoặc lớp OCSF mà tenant chưa có nguồn nào cung cấp, như `healthStatus:needs_attention` của Datadog [70]. (c) Phát hiện nguồn im lặng hay khối lượng lệch so với cùng ngày tuần trước, như Table insights của Sentinel [51], dựng trên `source.heartbeat` có sẵn và *phát được cảnh báo* (Sentinel chỉ hiển thị). (d) Ghi rõ loại detection sinh từ chạy bù hay chạy lại, như Detection Type của Google [33].
8. **Chạy lại khi ngữ cảnh đổi.** Đối chiếu lùi IoC đã có. Mở rộng cùng cơ chế cho bảng tài sản và danh tính: khi mức quan trọng của tài sản đổi, tính lại điểm rủi ro thực thể trong cửa sổ gần, như re-enrichment của Google [33]. Ngữ cảnh thực thể nên có khoảng hiệu lực (`valid_from`, `valid_to`) như ECG [35], để khớp đúng theo thời gian sự kiện, không theo trạng thái hiện tại.
9. **Lọc, che và định tuyến ở Normalizer, có số liệu.** Gồm luật lọc theo nguồn (khối lượng bị loại không tính vào hạn mức, như Panther [59]), che trường PII lúc ingest (như DCR [44]), và tuỳ chọn ghi một bản thô sang archive trước khi chuẩn hoá (như `thru` của Ingest Processor [11]). Không làm thành "Cribl thu nhỏ", chỉ làm đủ để khách giảm chi phí và tuân thủ.
10. **Hợp đồng tầng lưu viết thành văn bản.** ClickHouse là tầng analytics: mọi luật chỉ chạy ở đây. Parquet trên S3 là tầng lake: chỉ tìm ad hoc, tạo việc nền, có hạn mức theo tenant, không bao giờ chạy luật, như Sentinel [49] và Splunk [10]. Khi tenant chuyển một nguồn sang "chỉ lưu dài hạn", giao diện phải cảnh báo rằng luật trên nguồn đó sẽ ngừng (Sentinel có cảnh báo này [49]). Với triển khai tự quản, dùng TTL `TO VOLUME`/`TO DISK` với disk S3 cho tầng ấm; lưu ý tính năng này không có trên ClickHouse Cloud, TTL chỉ chạy khi merge, và nên phân vùng theo thời gian để xoá theo partition [79].

**P2: sau 1.0.**

11. **Vụ việc và ticket.** Cho tenant cấu hình luật gom: theo mọi entity trùng hay entity chọn trước, cửa sổ (Sentinel mặc định 5 giờ, chỉnh từ 5 phút đến 7 ngày), trần cảnh báo mỗi vụ việc, "không gom", và chính sách mở lại vụ việc đã đóng [40][45]. Đẩy vụ việc sang Jira/ServiceNow qua Integration Service như Elastic Cases [26]; đồng bộ hai chiều để sau.
12. **Giao diện MSSP chéo tenant.** Cho analyst MSSP chọn nhiều tenant trong một truy vấn, nhưng gắn nhãn tenant cho từng dòng, **không** gộp thống kê chéo tenant mặc định (Google để thống kê tách theo tenant [39]), có trần theo khoảng thời gian và số truy vấn mỗi giờ. Hàng đợi cảnh báo hợp nhất theo mẫu "triage centrally, act locally" của Elastic [27].
13. **Chuẩn bị cho AI agent, chưa xây.** Thiết kế API đọc (cảnh báo, vụ việc, thực thể, sự kiện liên quan) chạy được dưới scope tenant của người gọi, để sau này agent hay MCP không cần quyền toàn cục. Đây là giới hạn Google đang vấp [37]. Agent chỉ ghi trường "gợi ý", không ghi đè quyết định của analyst, như Splunk [14].

### 10.3 Không nên bắt chước, và vì sao

- **Chuẩn hoá hoàn toàn lúc đọc (Splunk CIM, ASIM query-time).** Đó là cách các nền tảng cũ xử lý khi đã lưu dữ liệu chưa chuẩn hoá, và họ phải bù bằng acceleration hoặc bảng ingest-time [4][43]. mini-siem tự sở hữu Normalizer và kho cột; chuẩn hoá lúc ghi cộng giữ `raw_data` (và Kafka/Parquet để parse lại) cho cả hai lợi ích.
- **Tìm kiếm không chỉ mục kiểu LogScale.** Hiệu quả của nó dựa trên engine riêng (segment, hash filter, tag) [61]. ClickHouse đã có sparse index và skip index như `tokenbf_v1` trên `raw_data`; bắt chước chỉ thêm độ phức tạp.
- **Tương quan bằng ML kiểu Fusion, UEBA đầy đủ.** Cần nhiều dữ liệu huấn luyện; Fusion còn không mã hoá dữ liệu huấn luyện bằng CMK [47]; và Microsoft đang thay nó trong cổng mới [47]. Với MSSP nhiều khách nhỏ, `new terms`, `first seen` và cộng điểm rủi ro giải thích được tốt hơn [15][66].
- **Mỗi khách một instance làm mặc định.** Google, Sentinel, Panther, Sumo, Datadog làm vậy vì là SaaS khổng lồ có tự động hoá cấp phát. Với Compose tại chỗ và Kubernetes do một đội nhỏ vận hành, cách này nhân chi phí vận hành và làm khó chia sẻ nội dung. Giữ cách ly logic nhiều lớp đã thiết kế, cộng phương án "khách lớn dùng cụm riêng" (ĐH#8). Cái giá là phải giữ kỷ luật bù trừ: row policy ClickHouse chỉ đáng tin với người dùng chỉ đọc toàn server, bị vượt qua nếu có quyền ghi hay DDL ở bảng khác, phải định nghĩa trên bảng nền chứ không trên bảng Distributed, và không che số dòng [78]. Đây là lý do F-02 (bộ dựng truy vấn bắt buộc tenant) phải là lớp chính, row policy chỉ là lớp hai.
- **Tính năng chỉ chạy cho người dùng toàn cục.** Google đang mắc ở curated detections, raw log và Triage Agent [37]. Mỗi tính năng mới của mini-siem phải khai báo hành vi khi người dùng chỉ có scope một hay vài tenant.
- **Trần cứng tuỳ tiện kiểu "50 luật NRT mỗi khách" [46].** Nên học cách công khai giới hạn, nhưng giới hạn của mini-siem đi theo gói dịch vụ của tenant (việc mở 4 của LLD 06-6), đo bằng chi phí truy vấn, không phải một hằng số.
- **Federated search hay tầng lake cho phát hiện.** Chính các hãng nói không nên [10][49].
- **Tự đặt ngôn ngữ luật mới.** Sigma cộng SQL đã đủ; các hãng có DSL riêng vì lịch sử sản phẩm, không phải vì đó là mẫu tốt cho sản phẩm mới.

---

## 11. Câu hỏi còn mở

1. **Splunk Cloud có đa tenant không, hay mỗi khách một stack?** Trang Service Details đã đọc không nói [12]. Ảnh hưởng: chỉ tới việc đối chiếu, không đổi khuyến nghị.
2. **Google data RBAC: luật tự viết có gán scope được không, và luật có scope chỉ thấy dữ liệu trong scope?** Trang tác động mới đọc qua đoạn trích; lần mở toàn trang bị chặn vì hết hạn mức [37]. Ảnh hưởng: mẫu "luật theo tenant trong một instance" của mini-siem.
3. **Splunk ES 8 finding-based detections:** cửa sổ mặc định, ngưỡng mặc định và cách cấu hình throttle chưa đọc toàn trang [6][7].
4. **Datadog:** real-time rule có chạy trên log Flex không, hay chỉ scheduled hoặc historical job? [69][71]
5. **ClickHouse đọc Parquet/Iceberg trên S3 tại chỗ** (hàm bảng `s3`, engine Iceberg) cho tìm kiếm tầng lake: chưa kiểm hiệu năng và bảo mật theo tenant. Nghiên cứu này không đọc tài liệu đó. Có thể thay đổi khuyến nghị 10 (restore hay query-in-place).
6. **Biên dịch Sigma correlation 2.1.0 sang SQL ClickHouse:** chưa chứng minh được temporal_ordered và value_percentile đúng ngữ nghĩa. Cần prototype trước khi chốt khuyến nghị 3.
7. **Chọn phiên bản OCSF:** 1.10.0 hiện hành, còn Security Lake dừng ở 1.1.0 [73][74]. Nếu muốn xuất sang Security Lake hay đối tác thì cần lớp hạ phiên bản.
8. **Mô hình giá của mini-siem (theo GB, theo tài sản, theo gói)** quyết định tầm quan trọng của khuyến nghị 9 về lọc trước kho.
9. **Phần chưa đọc** (đánh dấu "(chưa đọc)" trong bảng mục 7.1): xử lý dữ liệu muộn của Splunk, Panther, Sumo, Datadog; giữ bản gốc ở Sumo; MITRE ở Google, Sumo. Không ảnh hưởng mẫu hội tụ vì mỗi mẫu đã có ít nhất bốn bằng chứng độc lập.
10. **Mâu thuẫn LogScale "no tiers" và bucket storage** [61][63]: chưa có nguồn LogScale mới hơn để giải thích.

---

## Nguồn

Ngày truy cập mọi nguồn: 11/12/2026. "Mở trang" là đã đọc trang qua công cụ tải trang. "Trích đoạn" là chỉ đọc đoạn trích từ công cụ tìm kiếm trên chính trang chính thức đó; độ tin cậy thấp hơn, nên kiểm lại trước khi dựa vào chi tiết số.

| # | Nguồn | URL | Phiên bản/ngày | Cách đọc |
|---|---|---|---|---|
| 1 | Splunk: SmartStore architecture overview | https://help.splunk.com/en/data-management/manage-splunk-enterprise-indexers/10.6/implement-smartstore-to-reduce-local-storage-requirements/smartstore-architecture-overview | Splunk Enterprise 10.6 | Mở trang |
| 2 | Splunk: Components of a Splunk Enterprise deployment; SVA Topology components | https://help.splunk.com/en/splunk-enterprise/get-started/deployment-capacity-manual/10.6/hardware-capacity-planning/components-of-a-splunk-enterprise-deployment ; https://help.splunk.com/en/splunk-enterprise/splunk-validated-architectures/introduction-to-splunk-validated-architectures/topology-components | 10.6 | Trích đoạn |
| 3 | Splunk: Index time versus search time; When Splunk software extracts fields | https://help.splunk.com/en/data-management/manage-splunk-enterprise-indexers/10.6/indexing-overview/index-time-versus-search-time ; https://help.splunk.com/en/splunk-cloud-platform/manage-knowledge-objects/knowledge-management-manual/10.3.2512/fields-and-field-extractions/when-splunk-software-extracts-fields | 9.4–10.6; Cloud 10.3.2512 | Trích đoạn |
| 4 | Splunk CIM: Accelerate CIM data models; `tstats` | https://help.splunk.com/en/splunk-enterprise/common-information-model/8.8/using-the-common-information-model/accelerate-cim-data-models ; https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/search-commands/tstats | CIM 8.8; SPL 10.2 | Trích đoạn |
| 5 | Splunk ES: Use detections to search for threats | https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/detections/use-detections-to-search-for-threats-in-splunk-enterprise-security | ES 8.8 | Mở trang |
| 6 | Splunk ES: Create finding-based detections; Lantern: RBA in ES 8.0 | https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/detections/create-finding-based-detections-in-splunk-enterprise-security ; https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Using_risk-based_alerting_and_detection_in_Enterprise_Security_8.0 | ES 8.0–8.8 | Trích đoạn (mở trang bị chặn do hạn mức) |
| 7 | Splunk ES: Suppress specific detections or fields | https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/detections/suppress-specific-detections-or-fields-in-splunk-enterprise-security | ES 8.4–8.8 | Trích đoạn |
| 8 | Splunk ES: Manage assets and identities; Configure asset and identity correlation | https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/asset-and-identity-management/manage-assets-and-identities-to-enrich-findings-in-splunk-enterprise-security | ES 8.8 | Trích đoạn |
| 9 | Splunk `security_content` và `contentctl` | https://github.com/splunk/security_content ; https://github.com/splunk/contentctl | nhánh main | Trích đoạn |
| 10 | Splunk: About Federated Analytics; SVA Federated Search for Amazon S3 | https://help.splunk.com/en/splunk-cloud-platform/search/federated-search/10.6/ingest-and-search-amazon-security-lake-datasets/about-federated-analytics ; https://help.splunk.com/en/splunk-enterprise/splunk-validated-architectures/splunk-platform-indexing-and-search/federated-search-for-amazon-s3 | Cloud 10.6 | Trích đoạn |
| 11 | Splunk: Send data from Ingest Processor to Amazon S3 | https://help.splunk.com/en/splunk-cloud-platform/process-data-at-ingest-time/use-ingest-processors/send-data-out-from-ingest-processor/send-data-from-ingest-processor-to-amazon-s3 | Cloud 10.4.2604+ | Trích đoạn |
| 12 | Splunk Cloud Platform Service Details | https://help.splunk.com/en/splunk-cloud-platform/get-started/service-terms-and-policies/10.7/information-about-the-service/splunk-cloud-platform-service-details | 10.7 | Trích đoạn |
| 13 | Splunk: Create and manage roles with authorize.conf | https://docs.splunk.com/Documentation/Splunk/latest/Security/Addandeditroleswithauthorizeconf | latest | Trích đoạn |
| 14 | Splunk ES: Agentic AI offerings; blog ES 8.7 | https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.8/agentic-capabilities-in-splunk-enterprise-security/agentic-ai-offerings-in-splunk-enterprise-security ; https://www.splunk.com/en_us/blog/artificial-intelligence/splunk-enterprise-security-8-7.html | ES 8.7–8.8 | Trích đoạn |
| 15 | Elastic: About detection rules | https://www.elastic.co/docs/solutions/security/detect-and-alert/about-detection-rules | Stack 9.x/Serverless, GA | Mở trang |
| 16 | Elastic: Common rule settings | https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings | Stack 9.6/Serverless | Mở trang |
| 17 | Elastic: Suppress detection alerts | https://www.elastic.co/docs/solutions/security/detect-and-alert/suppress-detection-alerts | Stack 9.0–9.2+ | Mở trang |
| 18 | Elastic: Create and manage shared exception lists | https://www.elastic.co/docs/solutions/security/detect-and-alert/create-manage-shared-exception-lists | hiện hành | Trích đoạn |
| 19 | Elastic: Fleet and Elastic Agent | https://www.elastic.co/docs/reference/fleet | hiện hành | Mở trang |
| 20 | Elastic: Data streams (Fleet) | https://www.elastic.co/docs/reference/fleet/data-streams | hiện hành | Mở trang |
| 21 | Elastic Common Schema reference; OTel blog ECS convergence | https://www.elastic.co/docs/reference/ecs ; https://opentelemetry.io/blog/2023/ecs-otel-semconv-convergence/ | ECS 9.6.0; 04/2023 | Mở trang (ECS); trích đoạn (OTel) |
| 22 | Elastic: Data tiers | https://www.elastic.co/docs/manage-data/lifecycle/data-tiers | hiện hành | Mở trang |
| 23 | Elastic: Entity risk scoring | https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring | hiện hành | Trích đoạn |
| 24 | Elastic: Attack Discovery | https://www.elastic.co/docs/solutions/security/ai/attack-discovery | hiện hành | Trích đoạn |
| 25 | Elastic Security Labs: Detection as code timeline and new features | https://www.elastic.co/security-labs/detection-as-code-timeline-and-new-features | 2025 | Trích đoạn |
| 26 | Elastic: Cases | https://www.elastic.co/docs/explore-analyze/alerts-cases/cases | hiện hành | Mở trang |
| 27 | Elastic Security Labs: Centralized alert triage with cross-project search | https://www.elastic.co/security-labs/blog/centralized-alert-triage-cross-project-search | 18/09/2026 | Mở trang |
| 28 | Elastic blog: Forward-looking MSSPs are moving to Elastic Security | https://www.elastic.co/blog/managed-security-service-providers | không rõ ngày | Trích đoạn |
| 29 | Elastic: Serverless architecture; Search AI Lake | https://www.elastic.co/blog/elastic-serverless-architecture ; https://www.elastic.co/blog/search-ai-lake-elastic-cloud-serverless | 05/2024 trở đi | Trích đoạn |
| 30 | Elastic Security Serverless pricing; Security billing dimensions | https://www.elastic.co/pricing/serverless-security ; https://www.elastic.co/docs/deploy-manage/cloud-organization/billing/security-billing-dimensions | giá từ 01/11/2025 | Trích đoạn |
| 31 | Google SecOps: Parsing overview | https://docs.cloud.google.com/chronicle/docs/event-processing/parsing-overview | hiện hành | Mở trang |
| 32 | Google SecOps: YARA-L 2.0 overview | https://docs.cloud.google.com/chronicle/docs/detection/yara-l-2-0-overview | hiện hành | Mở trang (100k ký tự đầu) |
| 33 | Google SecOps: Understand rule detection delays; Set the run frequency | https://docs.cloud.google.com/chronicle/docs/detection/detection-delays ; https://docs.cloud.google.com/chronicle/docs/detection/run-frequency | hiện hành | Mở trang; trích đoạn |
| 34 | Google SecOps: Composite detections overview; Construct composite detection rules | https://docs.cloud.google.com/chronicle/docs/detection/rule-chaining ; https://docs.cloud.google.com/chronicle/docs/yara-l/composite-detection-rules | hiện hành | Trích đoạn |
| 35 | Google SecOps: Entity Context Graph; Context-aware analytics | https://docs.cloud.google.com/chronicle/docs/event-processing/entity-graph ; https://docs.cloud.google.com/chronicle/docs/detection/context-aware-analytics | hiện hành | Trích đoạn |
| 36 | Google SecOps: Manage curated detections | https://docs.cloud.google.com/chronicle/docs/detection/curated-detections | hiện hành | Trích đoạn |
| 37 | Google SecOps: Data RBAC overview; Impact of data RBAC on features | https://docs.cloud.google.com/chronicle/docs/administration/datarbac-overview ; https://docs.cloud.google.com/chronicle/docs/administration/datarbac-impact | hiện hành | Mở trang (overview); trích đoạn (impact) |
| 38 | Google SecOps: Data retention | https://docs.cloud.google.com/chronicle/docs/about/data-retention | cập nhật 24/06/2026 theo đoạn trích | Trích đoạn |
| 39 | Google SecOps: MSSP multi-tenant operations; Deploy an additional instance; SOAR migration for MSSPs | https://docs.cloud.google.com/chronicle/docs/secops/mssp-multi-tenant-operations ; https://docs.cloud.google.com/chronicle/docs/onboard/provision-additional-instance ; https://docs.cloud.google.com/chronicle/docs/soar/admin-tasks/advanced/migrate-soar-mssp-instance | hiện hành | Mở trang (trang đầu); trích đoạn |
| 40 | Google SecOps SOAR: Configure alert grouping; Case playbooks | https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-alerts/alert-grouping-mechanism-admin ; https://docs.cloud.google.com/chronicle/docs/soar/respond/working-with-playbooks/case-playbooks | hiện hành | Trích đoạn |
| 41 | Google SecOps: Use Triage Agent to investigate alerts | https://docs.cloud.google.com/chronicle/docs/secops/triage-agent | hiện hành | Trích đoạn |
| 42 | `chronicle/detection-rules` (Content Manager) | https://github.com/chronicle/detection-rules | nhánh main | Trích đoạn |
| 43 | Microsoft Sentinel: Normalization and ASIM | https://learn.microsoft.com/en-us/azure/sentinel/normalization | cập nhật 11/12/2026 | Mở trang |
| 44 | Microsoft Sentinel: Custom data ingestion and transformation | https://learn.microsoft.com/en-us/azure/sentinel/data-transformation | cập nhật 05/12/2026 | Mở trang |
| 45 | Microsoft Sentinel: Scheduled analytics rules | https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview | cập nhật 05/12/2026 | Mở trang |
| 46 | Microsoft Sentinel: Near-real-time (NRT) rules | https://learn.microsoft.com/en-us/azure/sentinel/near-real-time-rules | cập nhật 05/12/2026 | Mở trang |
| 47 | Microsoft Sentinel: Advanced multistage attack detection (Fusion) | https://learn.microsoft.com/en-us/azure/sentinel/fusion | cập nhật 05/12/2026 | Mở trang |
| 48 | Microsoft Sentinel: UEBA | https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics | cập nhật 05/12/2026 | Mở trang |
| 49 | Microsoft Sentinel: Manage tables, tiers, and retention | https://learn.microsoft.com/en-us/azure/sentinel/manage-table-tiers-retention | cập nhật 05/12/2026 | Mở trang |
| 50 | Microsoft Sentinel data lake overview | https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-lake-overview | cập nhật 05/12/2026 | Mở trang |
| 51 | Microsoft Sentinel: Manage data (Data & connectors, Table insights) | https://learn.microsoft.com/en-us/azure/sentinel/manage-data-overview | cập nhật 05/12/2026, preview | Mở trang |
| 52 | Microsoft Sentinel: Manage multiple tenants as an MSSP | https://learn.microsoft.com/en-us/azure/sentinel/multiple-tenants-service-providers | cập nhật 05/12/2026 | Mở trang |
| 53 | Microsoft Sentinel: Deploy custom content from your repository | https://learn.microsoft.com/en-us/azure/sentinel/ci-cd | cập nhật 05/12/2026 | Mở trang |
| 54 | Microsoft Defender: Phishing/Security Alert Triage Agent | https://learn.microsoft.com/en-us/defender-xdr/phishing-triage-agent | hiện hành | Trích đoạn |
| 55 | Panther: Detections | https://docs.panther.com/detections | hiện hành | Mở trang |
| 56 | Panther: Python rules | https://docs.panther.com/detections/rules/python | hiện hành | Mở trang |
| 57 | Panther: Architecture | https://docs.panther.com/resources/panther-architecture | hiện hành | Mở trang |
| 58 | Panther: Standard Fields; Databricks backend | https://docs.panther.com/search/panther-fields ; https://docs.panther.com/search/backend/databricks | hiện hành | Trích đoạn |
| 59 | Panther: Data onboarding | https://docs.panther.com/data-onboarding | hiện hành | Mở trang |
| 60 | Databricks: Agrees to acquire Panther | https://www.databricks.com/company/newsroom/press-releases/databricks-agrees-acquire-panther-further-establishing-security | 16/06/2026 | Mở trang |
| 61 | LogScale: Index-Free Data Storage; Ingestion Kafka/Digest; Bucket Storage | https://library.humio.com/logscale-architecture/training-arch-op-indexfree.html ; https://library.humio.com/logscale-architecture/training-arch-op-ingest-kafka.html ; https://library.humio.com/deployment/cluster-management-storage-bucket.html | hiện hành | Mở trang (index-free); trích đoạn (còn lại) |
| 62 | LogScale: What Trigger Type to Choose | https://library.humio.com/data-analysis/automated-alerts-selector.html | hiện hành | Trích đoạn |
| 63 | CrowdStrike blog: What makes Falcon LogScale so fast | https://www.crowdstrike.com/en-us/blog/what-makes-crowdstrike-falcon-logscale-so-fast/ | 22/11/2022 | Mở trang |
| 64 | CrowdStrike: Agrees to acquire Onum | https://ir.crowdstrike.com/news-releases/news-release-details/crowdstrike-agrees-acquire-onum-supercharge-falcon-next-gen-siem | 27/08/2025 | Trích đoạn |
| 65 | Sumo Logic: Insight generation process | https://www.sumologic.com/help/docs/cse/get-started-with-cloud-siem/insight-generation-process/ | hiện hành | Mở trang (bản .md) |
| 66 | Sumo Logic: About Cloud SIEM rules | https://www.sumologic.com/help/docs/cse/rules/about-cse-rules/ | hiện hành | Trích đoạn |
| 67 | Sumo Logic: Manage orgs for MSSPs; Search across child orgs | https://www.sumologic.com/help/docs/manage/manage-subscription/create-and-manage-orgs/manage-orgs-for-mssps/ ; https://www.sumologic.com/help/docs/search/search-across-child-orgs/ | release note 02/12/2025 | Trích đoạn |
| 68 | Datadog: Cloud SIEM | https://docs.datadoghq.com/security/cloud_siem/ | hiện hành | Mở trang |
| 69 | Datadog: Detect and monitor; Create rule | https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/ ; https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/ | hiện hành | Mở trang; trích đoạn |
| 70 | Datadog: Cloud SIEM content packs | https://docs.datadoghq.com/security/cloud_siem/ingest_and_enrich/content_packs/ | hiện hành | Trích đoạn |
| 71 | Datadog: Customize which logs Cloud SIEM analyzes | https://docs.datadoghq.com/security/cloud_siem/guide/customize-which-logs-cloud-siem-analyzes/ | hiện hành | Trích đoạn |
| 72 | Datadog: Multi-organization accounts | https://docs.datadoghq.com/account_management/multi_organization/ | hiện hành | Trích đoạn |
| 73 | OCSF Schema browser; Metadata object; Base Event | https://schema.ocsf.io/ ; https://schema.ocsf.io/1.10.0/objects/metadata ; https://schema.ocsf.io/1.10.0/classes/base_event | OCSF 1.10.0 | Mở trang |
| 74 | Amazon Security Lake user guide; What's New OCSF 1.1.0 + Iceberg | https://docs.aws.amazon.com/security-lake/latest/userguide/what-is-security-lake.html ; https://aws.amazon.com/about-aws/whats-new/2024/02/amazon-security-lake-analytics-ocsf-iceberg | latest; 29/02/2024 | Mở trang; trích đoạn |
| 75 | Cribl Stream: About; Replay use case; Cribl Lake | https://docs.cribl.io/stream/about/ ; https://docs.cribl.io/use-cases/usecase-replay/ ; https://docs.cribl.io/lake/about | Stream 4.21 | Mở trang; trích đoạn |
| 76 | SentinelOne: To acquire Observo AI; 10-Q | https://sentinelone.com/press/sentinelone-to-acquire-observo-ai ; https://www.sec.gov/Archives/edgar/data/1583708/000158370825000159/s-20251031.htm | 08/09/2025; hoàn tất 22/09/2025 | Trích đoạn |
| 77 | SigmaHQ: Sigma correlation rules specification | https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md | 2.1.0, 02/08/2025 | Mở trang |
| 78 | ClickHouse: Access control and account management (row policy) | https://clickhouse.com/docs/operations/access-rights | hiện hành | Mở trang |
| 79 | ClickHouse: Manage data with TTL | https://clickhouse.com/docs/concepts/features/operations/delete/ttl | hiện hành | Mở trang |
