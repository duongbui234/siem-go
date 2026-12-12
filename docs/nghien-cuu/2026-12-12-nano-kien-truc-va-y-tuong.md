# nano (nano-rs/nano): kiến trúc, ý tưởng thiết kế và những gì mini-siem nên lấy

Ngày 12/12/2026. Đã đọc: mã nguồn `github.com/nano-rs/nano` nhánh mặc định, commit `11c1200` (30/11/2026), workspace version `2.0.38`. Phần đã đọc gồm README; DDL ClickHouse (`clickhouse/ocsf/init.sql`, `clickhouse/init.sql`, một số migration 110–201); cấu hình Vector (`config/vector/`); comment đầu module (`//!`) và một phần thân hàm của các module `query`, `search`, `detection`, `content_bundle`, `ingest_tokens`, `auth`, `parsers`, `audit`, `siem_health`, `prevalence`, `risk`, `baseline`, `tuning`, `leader`, `transient_outage`, `ingest_stall`, `egress_proxy`, `principal_gate`, `known_public_secrets`, `typeid`, `sql_hygiene`; crate `nano-connector` (tài liệu `AUTHORING.md`, `sandbox.rs`, spec Okta). **Chưa đọc**: tài liệu thiết kế nội bộ mà comment trỏ tới (`docs/design/OCSF-CLICKHOUSE.md` không có trong bản mở), trang `nano.rs/docs`, mã `nanosiem-web`, phần lớn thân hàm của bộ sinh SQL nPL (302 KB), bản trả phí (`nanosiem-enterprise`, không công khai). Chưa chạy thử hệ thống.

Quy ước như các báo cáo trước: **Sự thật** là điều thấy trực tiếp trong mã; **Suy luận** là kết luận của người viết; **Khuyến nghị** là đề xuất cho mini-siem. Tham chiếu `[n]` ở mục 12.

**Giấy phép.** nano dùng AGPL-3.0-or-later [1]. Báo cáo này chỉ lấy **ý tưởng thiết kế** và mô tả lại bằng lời của mình. Không chép mã Rust, DDL hay cấu hình của nano vào mini-siem. Nếu chép, mini-siem có thể phải phát hành theo AGPL. mini-siem hiện chưa có tệp `LICENSE`: nên chốt giấy phép trước khi đọc sâu thêm mã của dự án khác.

## Tóm tắt

- nano là SIEM tự host, viết bằng Rust, mô hình open core. Luồng chính là Vector → ClickHouse; PostgreSQL giữ luật, cảnh báo, người dùng và kiểm toán. Có ba dịch vụ: `nano-api`, `nano-search` và `nano-jobs`. Truy vấn bằng nPL, một ngôn ngữ dạng pipe giống SPL, biên dịch sang SQL ClickHouse [1].
- **nano là đơn tenant**: mỗi deployment là một tenant và một ClickHouse; bảng sự kiện không có `tenant_id` [2]. Đây là khác biệt lớn nhất với mini-siem. Mọi ý tưởng dưới đây phải được xem lại với câu hỏi "khi có hàng trăm tenant thì sao".
- nano không có bus giữa nơi nhận và kho. Vector ghi thẳng vào ClickHouse, dùng disk buffer và `async_insert` có chờ flush [3]. Comment trong cấu hình ghi lại một sự cố: buffer bộ nhớ cũ chỉ giữ được khoảng 4 nghìn trên 180 nghìn sự kiện khi ClickHouse bị kẹt [3]. Việc mini-siem chọn Kafka (ADR-0004) tránh được đúng loại lỗi này.
- Luật tức thời của nano chạy bằng MV ClickHouse ghi vào bảng `signals`, rồi một tiến trình đọc theo **một watermark chung**. Chính mã nano thừa nhận rằng một tín hiệu lỗi giữ watermark của mọi luật tức thời, và có lúc từng bị bỏ qua sau khoảng 5 phút mà không để lại dấu vết [4]. Đây là bằng chứng ủng hộ ADR-0006 (bộ khớp Go đọc Kafka).
- Những thứ đáng lấy nhất, theo thứ tự giá trị:
  1. **Kho OCSF "không gắn phiên bản"**: cột `JSON` gốc của ClickHouse giữ toàn bộ sự kiện, khoảng 120 đường dẫn nóng được nâng lên cột có kiểu và đánh `SKIP` trong JSON. DDL **sinh từ một tệp danh sách** và CI kiểm tra khớp. Lên phiên bản OCSF mới chỉ là thêm cột `MATERIALIZED` [2]. mini-siem đang lưu `ocsf_json String` rồi dùng `JSONExtract*`.
  2. **Bộ lập lịch luật** đã được sửa qua nhiều sự cố: nhận việc bằng `SKIP LOCKED`, lệch pha theo băm `rule_id`, chạy bù từ cũ tới mới theo lát, chạy lỗi thì không tiến watermark. Có giới hạn số dòng mỗi lần chạy nhưng **không làm rơi thực thể**, và có trạng thái `PARTIAL` [5][6].
  3. **Gói nội dung có chữ ký**: container tự mô tả, chữ ký Ed25519 có tách miền (domain separation), payload tất định, danh sách khoá và danh sách kênh biên dịch sẵn trong binary, chống quay lui phiên bản [7]. 06-9 của mini-siem đã có phần lớn ý này; nano bổ sung vài chi tiết cứng hoá.
  4. **Danh tính quyết định nguồn**: token ingest gắn với một nguồn; loại nguồn người gửi tự khai chỉ được giữ làm trường thông tin. Ngoài ra có danh sách `source_type` dành riêng (`audit`, `findings`), chặn cả ở pipeline lẫn ở MV ClickHouse [8][9]. Ý này trùng ADR-0003 và thêm một lớp chống giả mạo mà mini-siem chưa có.
  5. **Kiểm soát nạp truy vấn** (admission): xếp hàng thay vì từ chối, phục vụ người trước agent, permit là lease có hạn, chia lượt theo principal, giới hạn theo principal chứ không theo IP [10][11].
  6. **Sandbox cho mã do người dùng viết** (VRL): kiểm độ sâu lồng trước khi biên dịch; chạy trong tiến trình con là chính binary chạy lại với tham số worker, có rlimit, seccomp và môi trường rỗng [12][13]. Cách "chạy lại chính binary" khớp với ADR-0005.
  7. **Độ tin cậy vận hành**: leader lease bằng advisory lock trên session ngoài pool; phân loại lỗi theo kiểu, không theo nội dung thông điệp; outbox PostgreSQL cho sự kiện kiểm toán quan trọng; phát hiện nguồn lệch múi giờ; phát hiện insert bị kẹt chỉ bằng bảng `system.*` [14]–[19].
- Không nên lấy: mô hình đơn tenant; Vector ghi thẳng vào kho; luật tức thời bằng MV; làm giàu bằng `dictGet` trong MV trên đường ghi (nano tốn khoảng 30 migration để sửa dictionary prevalence và IP, trong đó có lần dictionary lỗi làm hỏng flush insert [3][20]); "SIEM Health" dựa trên AI.

## 1. nano trong một trang

**Sự thật.**

| Thành phần | Vai trò | Ghi chú |
|---|---|---|
| Vector (bản fork `nano-rs/vector`) | Nhận HTTP/NDJSON, Splunk HEC, OTLP, Vector-to-Vector (mTLS), kéo Kafka/S3/SQS/PubSub/Event Hubs; parse bằng VRL sang OCSF; ghi ClickHouse | Syslog tắt mặc định [1] |
| ClickHouse | Kho sự kiện `nanosiem.ocsf_logs`, TTL 365 ngày, phân vùng theo ngày [2] | Cũng là kho kiểm toán (`source_type='audit'`) và kho finding (`source_type='findings'`) [21][22] |
| PostgreSQL | Luật, cảnh báo, người dùng, phân quyền, lịch, outbox kiểm toán | Bắt buộc, cùng ClickHouse [1] |
| `nano-api` | REST, quản lý luật, parser, nguồn, nội dung | `routes.rs` 158 KB |
| `nano-search` | Chạy nPL, thống kê trường, việc tìm kiếm nền | Admission control riêng [10] |
| `nano-jobs` | Chạy luật theo lịch, đồng bộ Git, tác vụ chỉ leader | Leader lease qua PostgreSQL [14] |
| `nano-connector` | Engine connector khai báo bằng YAML, kéo log từ API nhà cung cấp | Có sandbox VRL riêng [23] |

Mã có quy ước rất rõ: mỗi quyết định gắn mã ticket (`NAN-xxxx`), comment đầu module giải thích **vì sao** và **sự cố nào** dẫn tới thiết kế đó, và test được đặt tên theo lỗi đã xảy ra (`*_live_tests.rs`, `catchup_tests.rs`, `crash_checkpoint_tests.rs`). Cách làm này giống quy ước NFR/T/TD của mini-siem.

**Suy luận.** Phần lớn giá trị của nano nằm ở **các bài học sự cố được ghi trong comment**, không nằm ở kiến trúc tổng thể. Kiến trúc tổng thể của mini-siem (Kafka, đa tenant, bộ khớp Go) chặt hơn nano ở các điểm bền vững và cách ly. Ngược lại, nano đã chạy thật nên đã gặp và sửa những lỗi mà mini-siem mới chỉ dự đoán trên giấy.

## 2. Kho sự kiện OCSF trên ClickHouse

### 2.1 Sự thật

`clickhouse/ocsf/init.sql` [2]:

- **Một bảng cho mọi phiên bản OCSF.** Mỗi dòng giữ `metadata.version` riêng. Toàn bộ đối tượng OCSF nằm trong cột `event JSON(max_dynamic_paths = 1024, ...)`. Trường parser không ánh xạ được nằm ở `unmapped JSON(max_dynamic_paths = 256)`.
- **Khoảng 120 đường dẫn nóng được nâng thành cột có kiểu** (`class_uid UInt32`, `src_endpoint.ip String`, `process.cmd_line String`…). Các đường dẫn này được khai `SKIP` trong kiểu `JSON` nên **chỉ lưu một lần**. Một số đường dẫn nóng khác được khai kiểu sẵn trong JSON (typed path hint) như `action LowCardinality(Nullable(String))`.
- **Sinh mã.** Bảng landing, bảng lưu và MV đều sinh từ `nanosiem-core/docs/ocsf/events/promoted.json` (1.704 dòng) bằng script, có `--check` trong test. Phần sau khối `@generated` mới viết tay.
- **Tiến hoá chỉ thêm.** Comment ghi quy tắc: muốn nâng thêm một đường dẫn thì `ADD COLUMN x MATERIALIZED <biểu thức trên event>`. Part cũ tính giá trị từ `event` khi đọc, nên ALTER chỉ đổi metadata. **Không bao giờ** `MODIFY` tham số kiểu của cột `event`, vì việc đó viết lại mọi part.
- **Đường ghi:** writer gửi `{event, source_type}` vào `ocsf_logs_raw` (`ENGINE = Null`). MV `ocsf_logs_raw_mv` trích cột và ghi sang `ocsf_logs`. `timestamp` được tính bằng một `multiIf` nhận diện micro, milli, giây và chuỗi; không parse được thì lấy `now64()`.
- **Chống giả mạo trong MV:** nếu `source_type` gửi lên là `audit` hoặc `findings` thì MV ghi đè thành `reserved_spoof` [2][9].
- Khoá: `PARTITION BY toYYYYMMDD(timestamp)`, `ORDER BY (class_uid, source_type, timestamp, src_endpoint.ip, cityHash64(id))`, `SAMPLE BY cityHash64(id)`, `id UUID DEFAULT generateUUIDv7()`.
- **Index:** `bloom_filter(0.001)` trên `lower(col)` cho định danh (user, host, hash, đường dẫn); `text(tokenizer = splitByNonAlpha)` trên `lower(message)`, `lower(raw_data)`, `lower(cmd_line)`, URL, user agent; `minmax` cho các `*_id`; `set(256)` cho tên lớp. Có index trên biểu thức "hợp nhất", ví dụ `lower(if(notEmpty(process.name), process.name, actor.process.name))`, để một truy vấn "process" bắt được cả hai vai trò. Migration 118 và 120 bỏ các index `tokenbf` "chết", 119 chuyển sang `splitByNonAlpha` [20].
- Quy tắc truy vấn ghi ngay trong DDL: một `WHERE` mang cận thời gian, không viết `PREWHERE` thủ công, index dạng `lower(col)`.
- Hợp đồng OCSF nhúng sẵn (`schema/ocsf_contracts/ocsf-1.9.0-contract.json.gz`, 30 KB). Hợp đồng dùng để phân giải trường trong nPL và để kiểm parser **lúc onboarding**, không lọc lúc ingest [12].

### 2.2 So với mini-siem

06-1 mục 6 dùng `ocsf_json String` cùng `unmapped_json String`, khoảng 20 cột trích viết tay (`user_name`, `src_ip IPv6`…). Đường dẫn ngoài danh mục được đọc bằng `JSONExtract*` (06-8 mục 3.1). Tìm văn bản dùng `tokenbf_v1` trên `raw_data` và vẫn để mở ở ĐH#12.

**Suy luận.**

- `JSONExtract*` trên `String` phải parse lại toàn bộ chuỗi JSON cho mỗi dòng đọc. Cột `JSON` gốc tách mỗi đường dẫn thành subcolumn riêng, nên đọc một trường chỉ đọc đúng cột đó. Với SIEM, nơi analyst hỏi những trường bất kỳ, khác biệt này lớn.
- Cách "nâng cột bằng `MATERIALIZED` trên `event`" biến việc thêm cột trích thành thay đổi chỉ chạm metadata. mini-siem hiện phải sửa Normalizer, protobuf `events.norm` và DDL cùng lúc.
- Sinh DDL từ một tệp danh sách giải quyết đúng rủi ro "LLD lệch mã" mà quy trình mini-siem lo ngại.
- nano chọn `String` cho IP. mini-siem chọn `IPv6`, gọn hơn và hỗ trợ CIDR tốt hơn. Nên giữ lựa chọn của mini-siem.
- Kinh nghiệm của nano (bỏ `tokenbf`, chuyển sang `text` index với `splitByNonAlpha` trên `lower()`) là dữ liệu cho ĐH#12.
- **Điểm cần đo trước khi chọn:** `JSON` với `max_dynamic_paths` lớn và hàng trăm tenant có lược đồ khác nhau có thể làm số subcolumn tăng nhanh trong một part. nano chỉ có một tenant nên chưa gặp vấn đề này.

### 2.3 Khuyến nghị

| # | Khuyến nghị | Chạm | Mức |
|---|---|---|---|
| K-1 | Viết RFC "kho OCSF dùng cột `JSON` gốc": `event JSON` thay `ocsf_json String`, `unmapped JSON`, cột trích có kiểu và `SKIP` trong JSON. Đo ở Phase 3 với bộ truy vấn mẫu VM-1 và dữ liệu nhiều tenant giả lập | 06-1 mục 6, 06-5, 06-8 mục 3.1; hợp đồng lược đồ nên cần RFC và ADR | Cao |
| K-2 | Danh sách cột trích là **một tệp nguồn** (ví dụ `schema/promoted.yaml`). `go generate` sinh DDL, struct Go và danh mục trường của Event Search; fitness check F-xx kiểm tra khớp | 06-1, quy tắc code | Cao |
| K-3 | Quy tắc tiến hoá chỉ thêm: thêm cột trích là `ADD COLUMN ... MATERIALIZED`; cấm `MODIFY` cột JSON. Ghi vào 06-1 mục "đổi lược đồ theo expand, migrate, contract" | 06-1 | Trung bình |
| K-4 | Đưa vào phép đo ĐH#12: `text(tokenizer = splitByNonAlpha)` trên `lower(raw_data)` so với `tokenbf_v1`; bloom trên `lower(col)` cho định danh; index trên biểu thức hợp nhất actor/target | ĐH#12, VM-11 | Trung bình |
| K-5 | Giữ `PARTITION BY (storage_class, ngày)` và `tenant_id` đầu khoá của mini-siem. Không lấy khoá của nano (không có tenant) | | |

## 3. Nhận log và danh tính nguồn

### 3.1 Sự thật

- **Token quyết định nguồn** [8]. Mỗi token ingest gắn với **một** log source. Giá trị token chỉ trả về **một lần**; PostgreSQL lưu SHA-256 và một tiền tố để hiển thị. Danh sách băm được ghi ra tệp, Vector đọc lại mỗi 2 giây, nên không phải reload. Tên nguồn trong tệp được Vector gắn vào sự kiện và quyết định `source_type`. `sourcetype` hay `X-Source-Type` người gửi khai **không bao giờ chọn parser**; giá trị đó chỉ được giữ ở trường `claimed_source_type`. Token chưa gắn nguồn bị loại khỏi tệp, nên request bị trả 401.
- **Độ sẵn sàng của token** [8]: khi phát hoặc xoay token, API báo token đã chạy được trên ingest hay chưa. Câu trả lời trung thực tuỳ cách phân phối: trên một máy thì chờ hết một chu kỳ đọc lại rồi trả `ready`; trên nhiều máy thì không hứa. Khi thu hồi trên một máy, API chờ hết chu kỳ cache rồi mới trả lời, để không còn request nào được xác thực bằng bản cũ.
- **`source_type` dành riêng** [9]: `audit`, `findings` do chính nano ghi và được người đọc tin. Danh sách này nằm ở **một chỗ**, được áp ở hai lớp: biên pipeline Vector và MV ClickHouse.
- **Độ bền đường ghi** [3]: ClickHouse chạy `async_insert=1` cùng `wait_for_async_insert=1`, nên HTTP 200 nghĩa là flush đã xong. Vector bật `async_insert_deduplicate`, nên một lô gửi lại sau timeout bị loại. Disk buffer có `when_full = "block"` để dồn áp lực ngược về người gửi thay vì trả thành công giả.
- Bảng `ingestion_errors` (TTL 90 ngày) giữ `raw_content` và lý do lỗi [24].
- **Nguồn bị bỏ khỏi cấu hình không được im lặng** [25]: nguồn thiếu cấu hình bị loại khỏi bản render để không làm hỏng các nguồn khác. Nếu nguồn đó đang bật thì hệ thống ghi lý do vào chính nguồn và bật một sự kiện sức khoẻ mức High.

### 3.2 Khuyến nghị

**Suy luận.** ADR-0003 của mini-siem nói "tenant từ danh tính kết nối". nano làm cùng ý ở cấp nguồn: danh tính kết nối quyết định **cả tenant lẫn nguồn**, và điều người gửi tự khai chỉ là dữ liệu.

| # | Khuyến nghị | Chạm |
|---|---|---|
| K-6 | Ghi rõ trong 06-4: chứng chỉ hoặc token xác định **cặp (tenant, source)**; parser chọn theo source đã đăng ký. Trường người gửi khai (`app-name`, header) chỉ lưu vào `unmapped.claimed_source` | 06-4, ADR-0003 (bổ sung trong LLD, không sửa ADR) |
| K-7 | Token: lưu băm SHA-256 kèm tiền tố hiển thị, trả giá trị một lần. API phát hoặc thu hồi trả trạng thái lan truyền (`ready` / `pending`); thu hồi chỉ trả thành công khi mọi gateway đã nhận | 06-4 mục 5.2 |
| K-8 | Danh sách `source`/`class` dành riêng cho dữ liệu do mini-siem tự sinh (kiểm toán, tín hiệu, cảnh báo). Chặn ở Ingest Gateway **và** trong MV `events_raw → events`. Thêm một T-xx "giả mạo bản ghi kiểm toán qua kênh nhận log" vào D5 | 06-4, 06-5, D5 |
| K-9 | Event Sink: giữ `insert_deduplication_token` như 06-5 mục 2. Ghi thêm bài học của nano: buffer bộ nhớ trước kho là nơi mất dữ liệu; Ack chỉ phát sau khi ClickHouse xác nhận | 06-5 (đã đúng hướng) |
| K-10 | Parser hoặc nguồn bị bỏ khỏi cấu hình vì lỗi thì phải hiện lý do và có cảnh báo vận hành, không im lặng | 06-5, 06-9 |

## 4. Phát hiện

### 4.1 Vòng đời luật

**Sự thật.** `RuleMode` có bốn giá trị [26]:

- `Staging`: đang soạn, không chạy.
- `Live`: chạy thật nhưng chỉ ghi `detection_matches`, không tạo cảnh báo.
- `Alerting`: tạo cảnh báo.
- `Paused`: tạm dừng; khi resume, luật trở lại **đúng chế độ trước khi dừng**.

Sửa một luật đang chạy sẽ đưa luật đó về `Staging` [27]. Mọi kết quả khớp, kể cả của luật `Live`, đều được ghi thành sự kiện tìm được với `source_type="findings"`, nhờ đó có thể viết **luật trên luật** (meta-detection) và dashboard chất lượng luật [22].

**So với mini-siem.** 06-6 mục 7 có Nháp → Chạy thử → Bật cảnh báo → Tắt, tương đương. Hai điểm nên thêm:

- K-11: trạng thái `Tạm dừng` nhớ chế độ trước đó (khác `Tắt`).
- K-12: kết quả của luật Chạy thử và cảnh báo được ghi vào kho dưới dạng sự kiện OCSF Detection Finding (`class_uid` 2004), theo tenant, để tra cứu và để luật rủi ro hoặc meta-luật đọc chung một nguồn. Việc này chạm 06-10 (`signals`): cân nhắc `signals` chính là tập con các finding này.

### 4.2 Bộ lập lịch

**Sự thật** (`detection/distributed_scheduler.rs`) [5]:

- Mọi node tranh việc bằng `SELECT ... FOR UPDATE SKIP LOCKED`, không cần leader.
- **Lệch pha tất định:** mỗi luật chạy ở `tick cron + hash(rule_id) mod min(chu kỳ/2, cap)`, để vài trăm luật `*/5` không cùng nổ ở giây 0.
- **Claim cũ:** thời hạn coi claim là đã chết luôn ≥ `execution_timeout + 60s`. Lý do ghi trong comment: hai giá trị cùng mặc định 300 giây từng khiến một luật bị chạy hai lần.
- **Cửa sổ:** thành công thì `last_run_at = end`. Thất bại thì giữ nguyên `last_run_at` để quét lại. Riêng lần chạy đầu bị lỗi thì đặt `last_run_at = start`, để lần sau không trượt cửa sổ khởi động.
- **Chạy bù:** từ cũ tới mới, theo lát tối đa `max_catchup_minutes`. Lát lỗi vì kích thước thì được chia nhỏ rồi thử lại. Comment ghi lại lỗi cũ: cửa sổ từng bị chặn ở `now - 24h`, nên sự cố dài hơn 24 giờ làm mất dữ liệu vĩnh viễn.
- **Độ trễ lịch** là một chỉ số riêng: `now - next_run_at` của luật đã đến hạn [28].
- **Điểm yếu:** cửa sổ tính theo thời gian sự kiện `timestamp`, chỉ chồng lấn 5 giây (`last_run - 5s`). Bảng có `_inserted_at` nhưng luật theo lịch không dùng [5].

**So với mini-siem.** 06-6 mục 3 đã có lease với `SKIP LOCKED`, cửa sổ theo `ingest_time` với `safety_lag` 60 giây và lát tối đa 15 phút. Cách của mini-siem **đúng hơn** nano ở chỗ tính cửa sổ theo thời điểm nhận: sự kiện đến muộn hơn 5 giây vẫn được quét, còn ở nano thì bị lọt. Nên lấy thêm:

| # | Khuyến nghị | Chạm |
|---|---|---|
| K-13 | Lệch pha `hash(tenant_id, rule_id) mod min(chu kỳ/2, cap)` khi tính `next_run_at` | 06-6 mục 3.1 |
| K-14 | Ràng buộc cấu hình: `lease ≥ timeout truy vấn + biên` (06-6 đã đặt 2 × timeout; ghi thành bất biến, kiểm lúc khởi động) | 06-6 |
| K-15 | Ghi rõ nhánh "lần chạy đầu thất bại" và "lát lỗi vì kích thước thì chia đôi" | 06-6 mục 3.2 |
| K-16 | Chỉ số `detection_schedule_lag_seconds` theo tenant; NFR về độ trễ phát hiện đo bằng chỉ số này | 06-6 mục 11, D2 |

### 4.3 Chạy có giới hạn mà không làm rơi thực thể

**Sự thật** (`run_bound.rs`) [6]. Một luật khớp mọi sự kiện Sysmon (khoảng 700 nghìn dòng) từng làm `nano-jobs` hết bộ nhớ ở mỗi lần chạy. Cách sửa:

- Luật trên sự kiện thô chỉ lấy `max_matches_per_run + 1` dòng.
- Nếu tràn, chạy thêm truy vấn lấy **sự kiện mới nhất của mỗi giá trị khác nhau** của từng trường dùng để gom cảnh báo (`LIMIT 1 BY`). Nhờ đó mọi thực thể trong cửa sổ vẫn có mặt; chỉ các sự kiện vượt trần không được lưu. Lần chạy được đánh dấu `PARTIAL`.
- Nếu vẫn quá lớn, hệ thống tạo **cảnh báo "phủ không đủ"** ở mức của luật, tức là báo to, không im lặng.
- Luật có bước gom (`stats`…) không bao giờ cắt đầu vào, vì cắt sẽ làm sai số đếm; chỉ giới hạn số nhóm đầu ra.
- Lỗi ở truy vấn mở rộng thì quay về lấy đủ: "đúng trước, nhanh sau".

**Suy luận.** Trong SIEM đa tenant, một tenant ồn có thể làm luật chung hết bộ nhớ, nên đây là vấn đề thật của mini-siem. 06-6 chưa có giới hạn số dòng mỗi lần chạy.

- K-17: thêm vào 06-6 giới hạn `max_matches_per_run`, trạng thái lần chạy `ok | partial | failed`, chiến lược đại diện cho mỗi thực thể và cảnh báo "phủ không đủ". Ghi một NFR hoặc T-xx về "một tenant ồn làm mù luật của chính tenant đó".

### 4.4 Cô lập lỗi theo sự kiện và phân loại lỗi

**Sự thật** [4][29]:

- Lỗi được phân loại theo **kiểu**: mã `Code: N` của ClickHouse, lớp SQLSTATE của PostgreSQL. Không bao giờ phân loại theo nội dung thông điệp.
- **Lỗi hạ tầng** (mất kết nối, timeout, SQLSTATE 08/40/53/57/58): giữ watermark và thử lại không giới hạn, đánh luật là `failing` để sức khoẻ phát hiện lên mức critical. Lý do: một lần ClickHouse khởi động lại không được biến cảnh báo thật thành khoảng trống.
- **Lỗi dữ liệu** (SQLSTATE 22/54, dòng không giải mã được): xử lý riêng sự kiện đó. Hệ thống ghi một dòng `detection_skipped_events` (không chứa nội dung sự kiện) và tạo cảnh báo tham chiếu tối thiểu. Sự kiện không có cảnh báo tham chiếu thì **không** được đánh là đã khớp, để lần sau còn thử lại.

**Khuyến nghị.** K-18: đưa vào quy tắc code một hàm phân loại lỗi dùng chung (`errs.Transient(err)` theo kiểu lỗi pgx và clickhouse-go, không theo chuỗi). 06-6, 06-5 và 06-10 dùng chung hàm này. Mục "Hành vi khi lỗi" của mỗi LLD chia hai nhánh hạ tầng và dữ liệu như trên.

### 4.5 Đối chiếu lùi IoC (retro hunt)

**Sự thật** [30]. Retro hunt là một luật theo lịch hạng nhất:

- Mỗi lần chạy lấy **delta** các IoC mới, nằm trên watermark, trừ các giá trị đã săn.
- Mỗi lần có trần số giá trị; phần dư chuyển sang lần sau và được ghi vào lịch sử chạy (không cắt im lặng).
- Kết quả đi qua **đúng đường xử lý** của luật thường.
- Chống trùng ba lớp: anti-join trên tập đã săn, lọc sự kiện đã khớp theo id ổn định, gộp finding theo (IoC, lần thấy cuối).

**Khuyến nghị.** K-19: 06-6 mục 8 (`backmatch_jobs`) nên ghi ba lớp chống trùng, cơ chế dồn phần dư sang lần sau, và quy tắc kết quả đi cùng đường với cảnh báo thường để dùng chung suppression và rủi ro.

### 4.6 Nguồn gốc dữ liệu của kết quả luật

**Sự thật** [31]. Một bước trong truy vấn luật (`eval`, `rename`, `lookup`…) có thể ghi đè trường `source_type`. Vì vậy engine không tin giá trị đó ở kết quả, mà lấy nguồn gốc từ **truy vấn cơ sở**. Việc phân loại dựa trên cấu trúc: thêm một lệnh mới mà chưa phân loại thì không biên dịch được.

**Suy luận và khuyến nghị.** Trong mini-siem, trường tương ứng là `tenant_id`. K-20: Detection Engine gán `tenant_id` của cảnh báo từ **việc** (cặp luật, tenant), không bao giờ từ dòng kết quả. Ghi thành T-xx trong D5 và thêm test "luật cố đổi tenant_id trong SELECT".

### 4.7 Luật tức thời bằng MV: bằng chứng cho ADR-0006

**Sự thật** [4][32]. Luật `RealTime` sinh MV ghi vào `signals`. `SignalProcessor` đọc bảng này mỗi 1,5 giây theo `(inserted_at, id)` sau **một watermark chung**. Trước NAN-5428, tín hiệu lỗi được thử lại khoảng 5 phút rồi bị **bỏ qua kèm một dòng log**: không có cảnh báo, sức khoẻ vẫn báo ok. Luật tức thời bị giới hạn: không gom, không join, phải khai trường thực thể.

**Khuyến nghị.** K-21: thêm nano làm dẫn chứng trong mục "Hệ quả" hoặc "Tham khảo" của ADR-0006 khi duyệt. Bộ khớp Go của mini-siem phải tránh watermark chung: offset Kafka là theo partition, và lỗi dữ liệu đi DLQ theo từng bản ghi.

## 5. Tra cứu

### 5.1 nPL và an toàn của bộ sinh SQL

**Sự thật.**

- nPL có khoảng 50 lệnh: `stats`, `timechart`, `eval`, `rex`, `lookup`, `join`, `transaction`, `sequence`, `funnel`, `anomaly`, `prevalence`, `baseline`, `lateral`, `retro`… Parser viết bằng `nom`; có bộ chuyển ngược SQL → nPL [33].
- **Ngân sách độ phức tạp** [34]: giới hạn độ sâu AST và **kích thước sau khi inline alias**. Một chuỗi `eval` tưởng nhỏ có thể làm biểu thức phình theo cấp số nhân khi ClickHouse thay alias. Cùng một kiểm tra áp cho tìm kiếm, `explain` và trình biên dịch luật.
- **Tripwire trên SQL sinh ra** [35]: kiểm theo token xem SQL đầu ra có hình dạng mà bộ sinh không bao giờ tạo cho truy vấn hợp lệ hay không. Giai đoạn đầu chỉ log và đếm; sẽ bật chặn khi số lần bắt nhầm trên dữ liệu thật bằng 0.
- **Một hàm escape duy nhất** cho chuỗi literal ClickHouse; hàm này escape cả backslash [36].

**So với mini-siem.** 06-8 mục 3.1 chọn JSON có cấu trúc, mọi giá trị là tham số `{pN:Type}` và tên cột lấy từ danh mục. Cách này an toàn hơn nPL ngay từ thiết kế.

- K-22: giữ JSON cho 1.0. Nếu sau này thêm ngôn ngữ pipe, lấy ba lớp của nano: ngân sách độ phức tạp sau khi inline, tripwire trên SQL đầu ra (log trước, chặn sau), và một trình biên dịch dùng chung cho tìm kiếm và luật.
- K-23: áp ngay cho bộ lọc JSON của 06-8 một giới hạn độ sâu lồng `and`/`or`/`not` và số nút. Đây là đầu vào của client, và Go cũng có thể tràn stack khi đệ quy đủ sâu.

### 5.2 Kiểm soát nạp truy vấn

**Sự thật** [10][11]:

- Truy vấn của detection không xếp hàng. Truy vấn tương tác chịu giới hạn đồng thời toàn cục và theo người dùng.
- Phần tràn **chờ trong hàng đợi công bằng có giới hạn**, theo ngân sách chờ do client gửi qua header. Chỉ khi hết ngân sách hoặc hàng đầy mới trả 429 kèm `Retry-After`.
- Thứ tự phục vụ: **người trước agent**, rồi theo độ ưu tiên, rồi chia lượt giữa các principal.
- Mỗi permit là **lease có hạn**, nên holder chết không làm rò slot. Client ngắt kết nối thì rời hàng ngay và việc của nó không bao giờ được bắt đầu.
- Khoá giới hạn là **principal**, không phải IP. Sau reverse proxy hoặc NAT, giới hạn theo IP biến thành giới hạn toàn cục.
- **Dùng lại kết quả đã ổn định:** cùng người, cùng truy vấn chuẩn hoá, cùng cửa sổ tuyệt đối, cùng tập quyền, và việc đã chạy xong sau `cuối cửa sổ + thời gian ân hạn đến muộn`.

**Khuyến nghị.** 06-8 mục 3.2 hiện chỉ có "3 mỗi người dùng, 10 mỗi tenant". K-24: viết lại thành hàng đợi công bằng có ngân sách chờ, chia lượt theo (tenant, người dùng), permit là lease có hạn (Redis hoặc PostgreSQL), hàng ưu tiên cho detection, và trả 429 kèm `Retry-After`. K-25: cache kết quả việc nền theo quy tắc "cửa sổ đã ổn định", với khoá gồm cả tập tenant được cấp.

### 5.3 Phân quyền theo nguồn và đóng khi lỗi

**Sự thật** [37][38]:

- Tập nguồn bị cấm của người dùng được tính bằng `restricted − grants`. Nếu PostgreSQL lỗi, hệ thống trả **cấm hết** (không cache), hoặc 503 nếu chưa từng nạp được. Không bao giờ trả về và cache một tập cấm rỗng.
- Ghi lại một lỗi IDOR cũ: bộ lọc nguồn chỉ áp cho đường đọc, còn đường đếm và đường sửa thì không. Cách sửa là đặt vị từ (predicate) ở **một module duy nhất**, dùng chung cho đọc, đếm và ghi.

**Khuyến nghị.** K-26: 06-8 ghi rõ là bộ phân giải tenant được cấp **đóng khi lỗi**, không cache kết quả lỗi. Vị từ tenant cho alert, case và finding nằm ở một package (`internal/authz/scope`), và test F-03 phủ cả đường đếm lẫn đường sửa.

## 6. Gói nội dung có chữ ký

**Sự thật** [7]:

- Container `NANCONT1`: 8 byte magic, độ dài descriptor, descriptor JSON đã ký, rồi payload. Tệp phải kết thúc **đúng** ở cuối payload.
- Descriptor ghi kênh, commit nguồn, băm payload và băm cây thư mục. Descriptor **không ghi nơi lưu**, nên cùng một tệp kiểm được dù tải từ R2, mirror hay USB.
- Chữ ký Ed25519 ký trên `DOMAIN || JSON chuẩn tắc`. Miền khác với gói feed, nên chữ ký của loại này không phát lại được cho loại kia dù cùng khoá.
- **Danh sách khoá tin cậy biên dịch sẵn** trong binary. Bản release chỉ tin khoá production; script build từ chối cấu hình debug trong mọi profile release.
- **Danh sách kênh biên dịch sẵn:** kênh lạ bị từ chối ở mọi nơi, nên không đưa nội dung vào được qua cấu hình hay dữ liệu.
- **Payload tất định:** tar gzip sắp theo đường dẫn, mode, mtime, uid và gid cố định. Cùng một commit luôn cho cùng một chuỗi byte. Khi giải nén, mọi thứ không phải tệp thường ở đường dẫn tương đối sạch đều bị từ chối.
- Trình tự cài: lấy về, kiểm, chấp nhận, cài, áp. Bước chấp nhận chặn **quay lui, thay thế cùng số thứ tự và hết hạn**. Cài trong một giao dịch PostgreSQL, có lease để chỉ một tiến trình cài cùng lúc. Lỗi thì giữ bản tốt cuối cùng. **Không bao giờ** lấy nội dung từ GitHub để dự phòng. Có đường nhập thủ công cho môi trường air-gap.

**So với mini-siem.** 06-9 đã có `.siempack`, `manifest.sig` Ed25519, `keys.json` và `revoked.json`, kênh `stable`/`candidate`. Phần nên thêm:

| # | Khuyến nghị | Chạm |
|---|---|---|
| K-27 | Chữ ký có tách miền: ký `"mini-siem/content/v1\x00" ‖ manifest chuẩn tắc`. Loại gói khác (GeoIP, IoC feed) dùng miền khác | 06-9 mục 3, ADR-0008 |
| K-28 | Manifest có `sequence` tăng dần theo kênh và `expires_at`. Content Service từ chối gói có `sequence` nhỏ hơn hoặc bằng bản đang cài mà băm khác (chống quay lui và chống thay thế) | 06-9 |
| K-29 | Khoá gốc tin cậy nhúng trong binary (`embed`); `keys.json` chỉ là khoá con do khoá gốc ký. Build release từ chối khoá test (build tag) | 06-9, ADR-0008 |
| K-30 | Đóng gói tất định (sắp đường dẫn, metadata cố định). Khi giải nén, từ chối symlink, `..` và đường dẫn tuyệt đối. Thêm T-xx "zip-slip trong gói nội dung" | 06-9, D5 |
| K-31 | Descriptor không chứa URL; cùng một tệp dùng được cho cả kênh trực tuyến lẫn nhập tay | 06-9 |

## 7. Parser, sandbox và connector

### 7.1 Sandbox cho mã do người dùng viết

**Sự thật.**

- `vrl_guard` [12]: mọi lần biên dịch VRL do tenant viết đi qua **một hàm**. Hàm này giới hạn kích thước rồi quét theo lexer để giới hạn độ sâu cây cú pháp, có tính toán tử, `else if`, chuỗi gọi hàm… Lý do: tràn stack không phải panic, nó giết cả tiến trình của mọi tenant.
- `worker_process` [13]: mã nháp **không bao giờ chạy trong tiến trình API**. API chạy lại chính binary của nó với tham số worker; `main` rẽ nhánh **trước khi** nạp cấu hình, mở pool hay chạy server. Worker có `RLIMIT_DATA`, `RLIMIT_AS`, `RLIMIT_CPU` theo pha (biên dịch, thực thi), `PR_SET_NO_NEW_PRIVS`, môi trường rỗng, không core dump, và tự tăng `oom_score_adj` để OOM giết worker chứ không giết API.
- Sandbox của connector [23] thêm seccomp allowlist (không mở tệp, không socket, không fork), cgroup v2 nếu có, và chế độ `Require`/`Prefer` cho từng lớp. `Prefer` thiếu lớp nào thì báo, không im lặng.

**Suy luận.** Parser của mini-siem là khai báo trong gói (06-9 mục 3.2). Nếu có biểu thức hoặc regex do người dùng viết (grok, regex trích), rủi ro tương tự vẫn có: regex thảm hoạ thì Go RE2 tránh được, nhưng bộ nhớ và độ sâu thì không. ADR-0005 (một binary, nhiều `-target`) cho phép làm worker y hệt nano.

| # | Khuyến nghị | Chạm |
|---|---|---|
| K-32 | Chạy thử parser hoặc luật nháp (console "test parser") trong tiến trình con `mini-siem -target=sandbox-worker`, với rlimit, `no_new_privs`, môi trường rỗng và stdin/stdout có giới hạn byte. Không chạy trong Content Service hay API | 06-9 mục 3.4, ADR-0005 |
| K-33 | Một hàm biên dịch duy nhất cho mọi biểu thức do tenant viết, có giới hạn kích thước và độ sâu trước khi biên dịch | 06-9, quy tắc code |
| K-34 | Kiểm hợp đồng OCSF **lúc onboarding parser** bằng hợp đồng nhúng (không cần OCSF server), không lọc lúc ingest | 06-9 mục 3.4, 06-5 |

### 7.2 Connector khai báo

**Sự thật** [23][39]. Mỗi connector là một tệp YAML theo JSON Schema. Engine lo HTTP, xác thực, phân trang, thử lại, rate limit, cửa sổ thời gian, khử trùng, checkpoint và trần. VRL chỉ dùng khi cần logic. Spec Okta khai:

- `allow` (host, hậu tố, tiền tố đường dẫn được gọi);
- `window` với `lag_secs: 30` (chờ sự kiện muộn), `lookback_secs: 120` (đọc lại chồng lấn), `uid_field` (khử trùng), `max_span_secs`;
- rate limit đọc header của nhà cung cấp.

Có `preview` chạy offline trên response đã ghi, `shadow` so với bản cũ, và `check-uids` kiểm uid ổn định qua hai lần parse. Credential không bao giờ nhận qua dòng lệnh.

**Khuyến nghị.** K-35: 06-11 (quản lý collector, Phase 9) và Integration Service nên dùng mô hình "connector là dữ liệu trong gói nội dung", với các trường `allow`, `window{lag, lookback, uid}`, `checkpoint`, `rate_limit`. Kèm công cụ `preview` offline và kiểm uid ổn định. Danh sách `allow` là biện pháp chống SSRF bắt buộc.

## 8. Vận hành và độ tin cậy

| Ý tưởng (sự thật) | Nguồn | Khuyến nghị cho mini-siem |
|---|---|---|
| Leader bằng `pg_try_advisory_lock` trên session **mở ngoài pool**: trả connection về pool sẽ giữ khoá và tự deadlock. Chế độ lease: gia hạn mỗi 2 giây với timeout 3 giây; gia hạn lỗi thì **dừng và chờ các tác vụ leader xong rồi mới** thả session | [14] | K-36: ghi vào HLD mục HA và quy tắc code (pgx: `pgx.Connect` riêng, không dùng `pgxpool`) |
| Lỗi tạm thời: mỗi lần thử lại ghi WARN; chỉ ghi ERROR **một lần** khi sự cố kéo dài quá 5 phút; ghi INFO khi hồi phục. Phân loại theo kiểu lỗi | [15] | K-37: `OutageTracker` trong `internal/platform`; tránh bão cảnh báo khi Kafka hoặc ClickHouse khởi động lại |
| Phát hiện insert kẹt (async insert không flush, hết slot, mọi INSERT lỗi 202) **chỉ bằng `system.*`**, vì chính journal của watchdog cũng không ghi được | [16] | K-38: health check của Event Sink đọc `system.processes`/`system.asynchronous_inserts`, không phụ thuộc INSERT |
| Kiểm toán: sự kiện **quan trọng về bảo mật** ghi PostgreSQL trước (bản gốc), rồi ClickHouse; lỗi thì outbox drain thử lại. Sự kiện thường không vào PostgreSQL, vì kẻ tấn công có thể dùng chúng để làm ngập control plane | [17] | K-39: 06-8 mục 4 tách hai lớp kiểm toán theo đúng cách này |
| Trước khi `DROP PARTITION` vì áp lực đĩa: copy dòng kiểm toán sang `audit_archive`, kiểm đủ số rồi mới drop | [40] | K-40: TTL hoặc xoá phân vùng không được xoá kiểm toán; kiểm toán nằm ở bảng riêng có TTL riêng (CMP) |
| Nguồn lệch múi giờ: parser đánh dấu sự kiện có giờ được đọc theo múi giả định. Health lấy trung vị `timestamp − _inserted_at`; nếu gần một độ lệch múi giờ thật (≥ 30 phút) thì báo "đặt timezone cho nguồn X" | [18] | K-41: Normalizer đã có `time_suspect`; thêm cờ "múi giờ giả định" và một kiểm tra sức khoẻ nguồn theo tenant |
| Nguồn đã xoá: chỉ ẩn khỏi cảnh báo "nguồn im lặng" khi có tombstone của nguồn từng thật sự chạy. Lý do: một nguồn nháp tạo rồi xoá không được làm mù health với luồng thật | [19] | K-42: cảnh báo "nguồn im lặng" của Registry dùng tombstone |
| Từ chối khởi động nếu bí mật là giá trị **đã công khai** (giá trị mẫu trong compose, `.env.example`, tài liệu). Danh sách dùng chung cho Rust và shell, có test giữ hai bản giống nhau | [41] | K-43: `make check` và lúc khởi động so với `config/known-public-secrets.txt` |
| TypeID: lưu UUIDv7, API trả dạng `alert_01h...` (Crockford base32) | [42] | K-44: tuỳ chọn cho API v1 (06-3); chạm hợp đồng API nên quyết trước khi phát hành |
| Egress: chế độ "bắt buộc proxy"; đích do người dùng đặt (webhook, URL) được resolve, kiểm mọi địa chỉ rồi **ghim** client vào các địa chỉ đó (chống DNS rebinding) | [43] | K-45: Notification và Integration Service dùng dialer có ghim IP; thêm T-xx SSRF |
| Cắt chuỗi an toàn UTF-8 cho văn bản từ bên ngoài | [44] | Go không panic khi cắt giữa ký tự nhưng tạo chuỗi UTF-8 hỏng; dùng helper cắt theo rune cho log và preview |

## 9. Prevalence, baseline và rủi ro

**Sự thật.**

- **Prevalence** (độ hiếm theo số host): cột `MATERIALIZED` trên bảng sự kiện, tính lúc insert bằng `dictGetOrDefault('hash_prevalence_dict', 'host_count', ...)`. MV gom theo giờ ghi vào `*_prevalence_agg`, rồi chuỗi MV đổ sang `*_summary` để nạp dictionary [2][20]. Cột `prevalence_min` có index `minmax` để lọc "sự kiện có artefact hiếm".
- Đã tốn rất nhiều migration để sửa phần này (109–172, 185–188): layout dictionary, credential, cache, thời gian sống, dictionary hỏng làm flush lỗi [3][20].
- **Baseline** ghi hai bẫy [45]: (1) cửa sổ nền phải **loại trừ** cửa sổ sự cố, nếu không 10 nghìn lần đăng nhập lỗi sẽ thành chính đường nền của nó; (2) **nền rỗng không có nghĩa là bất thường**: thực thể mới có mọi giá trị đều "chưa từng thấy", nên phải chặn hoặc gắn cờ.
- **Rủi ro tích luỹ có suy giảm** tính lúc truy vấn trên luồng finding chỉ thêm: trọng số theo tuổi 0–24 giờ là 1,0; 1–3 ngày 0,7; 3–5 ngày 0,4; 5–7 ngày 0,2; quá 7 ngày bị loại. SQL nằm ở một chỗ, dùng chung cho mọi nơi đọc [46].

**Khuyến nghị.**

- K-46: **Không** lấy cách tra dictionary trong MV trên đường ghi. Với đa tenant, dictionary phải có khoá `(tenant_id, value)`, và một dictionary hỏng sẽ chặn ingest của mọi tenant. Nếu cần prevalence, tính trong Normalizer hoặc bằng bảng gom chạy nền, rồi đọc lúc phát hiện.
- K-47: 06-10 mục 2.3 hiện cộng `risk_score` trong lookback cố định. Cân nhắc trọng số suy giảm theo tuổi (tham số theo tenant), viết ở **một** builder SQL dùng chung cho luật `risk-threshold` và cho màn hình thực thể.
- K-48: khi thêm luật "lần đầu thấy" hoặc baseline, ghi hai bẫy của nano thành tiêu chí test trong 06-10 mục 12.

## 10. Không nên lấy

| Điều nano làm | Vì sao không |
|---|---|
| Đơn tenant, không có `tenant_id` | Trái mục tiêu sản phẩm. Mọi bảng, cache, dictionary và hàng đợi của mini-siem phải có tenant trong khoá |
| Vector ghi thẳng vào ClickHouse, không có bus | Mất khả năng phát lại, khó tách nhận khỏi ghi. Chính nano từng mất dữ liệu vì buffer [3]. Giữ ADR-0004 |
| Luật tức thời bằng MV và một watermark chung | Đã phân tích ở mục 4.7; giữ ADR-0006 |
| `dictGet` làm giàu trên đường ghi | Đã phân tích ở mục 9 (K-46) |
| Cửa sổ luật theo thời gian sự kiện, chồng lấn 5 giây | mini-siem tính theo `ingest_time` cộng `safety_lag`, đúng hơn |
| "SIEM Health" do AI tóm tắt mỗi 12 giờ [47] | Không kiểm chứng được và không tất định. mini-siem nên dùng kiểm tra có ngưỡng và cảnh báo vận hành |
| Hai lược đồ song song (UDM cũ và OCSF) | Nợ di cư lớn: nhiều migration chỉ để đồng bộ hai bên. mini-siem dùng OCSF từ đầu (ADR-0002) |
| Tệp `routes.rs` 158 KB, `clickhouse_sql_gen.rs` 302 KB | Ngược với quy tắc package nhỏ của mini-siem |

## 11. Đề xuất việc cho mini-siem

Phase 0 chưa xong nên chưa viết mã. Các việc dưới đây là sửa tài liệu. Việc chạm hợp đồng cần RFC và ADR theo `docs/plan.md` mục 5.

| Việc | Khuyến nghị | Tài liệu | Khi nào |
|---|---|---|---|
| N-1 | K-1, K-2, K-3: RFC kho OCSF dùng cột `JSON` gốc, cột trích sinh từ một tệp nguồn | `docs/rfc/`, 06-1, 06-5, 06-8 | Trước khi chốt 06-1 cho Phase 1; đo ở Phase 3 |
| N-2 | K-4: thêm phương án `text` index `splitByNonAlpha` vào phép đo ĐH#12 | 03 mục ĐH#12, VM-11 | Phase 3 |
| N-3 | K-6, K-7, K-8, K-10: danh tính quyết định (tenant, source); token lưu băm; `source` dành riêng; nguồn bị bỏ khỏi cấu hình phải báo | 06-4, 06-5, D5 | Phase 0 (áp HLD 0.2 vào LLD Phase 1, việc 0.14) |
| N-4 | K-11 đến K-17: Tạm dừng nhớ chế độ; finding vào kho; lệch pha; bất biến lease; chạy bù chia đôi; độ trễ lịch; chạy có giới hạn với `PARTIAL` | 06-6, 06-10, D2 | Trước Phase 5; K-13, K-14, K-16 áp được ngay cho luật đầu tiên ở Phase 1 |
| N-5 | K-18, K-37: phân loại lỗi theo kiểu và `OutageTracker` dùng chung | `quy-tac-code.md` | Phase 0 (việc 0.13) |
| N-6 | K-20, K-26: `tenant_id` của cảnh báo lấy từ việc; vị từ tenant ở một package; bộ phân giải đóng khi lỗi | 06-6, 06-8, D5 | Phase 0 |
| N-7 | K-23, K-24, K-25: giới hạn độ sâu bộ lọc; hàng đợi công bằng; cache cửa sổ đã ổn định | 06-8 | Trước Phase 4 |
| N-8 | K-27 đến K-31: tách miền chữ ký, `sequence` và hết hạn, khoá gốc nhúng, đóng gói tất định, descriptor không URL | 06-9, ADR-0008 (đang Đề xuất nên còn sửa được) | Phase 0 (việc 0.12) |
| N-9 | K-32, K-33, K-34: worker sandbox `-target=sandbox-worker`, một hàm biên dịch, kiểm OCSF lúc onboarding | 06-9, ADR-0005 | Trước Phase 3 |
| N-10 | K-36, K-38 đến K-43: leader ngoài pool, watchdog insert, kiểm toán hai lớp, lưu trữ kiểm toán, lệch múi giờ, tombstone, bí mật công khai | HLD (03) mục HA và quan sát, 06-8, 06-4, `quy-tac-code.md` | Rải theo phase; K-43 làm ngay khi dựng Compose lab |
| N-11 | K-35, K-45: connector khai báo có `allow`; dialer ghim IP | 06-11, D5 | Phase 6 và 9 |
| N-12 | K-21: thêm dẫn chứng nano vào ADR-0006 lúc duyệt | ADR-0006 | Việc 0.12 |
| N-13 | Chốt giấy phép mini-siem (`LICENSE`) trước khi tham khảo thêm mã AGPL | repo | Phase 0 |

### Việc còn mở

| # | Câu hỏi | Cách trả lời |
|---|---|---|
| 1 | Cột `JSON` của ClickHouse có ổn khi hàng trăm tenant có lược đồ `unmapped` khác nhau trong cùng part (số subcolumn động, `max_dynamic_paths`)? | Spike 2 ngày ở Phase 3: nạp dữ liệu `loggen` của 200 tenant giả, đo kích thước part, thời gian merge và truy vấn VM-1 |
| 2 | Phiên bản ClickHouse tối thiểu cho `JSON` với `SKIP` và `text` index? nano yêu cầu 26.3 LTS [1] | Đọc release notes ClickHouse; ghi vào HLD bảng phiên bản |
| 3 | Có cần ngôn ngữ pipe (kiểu nPL) cho analyst ở 1.0 không, hay chỉ JSON và console? | Hỏi người dùng beta ở Phase 4; ghi thành ĐH mới nếu cần |
| 4 | `signals` của 06-10 có nên là tập con của Detection Finding (2004) trong kho sự kiện không (K-12)? | Quyết khi duyệt 06-10 |

## 12. Nguồn

Đường dẫn tính từ gốc repo `nano-rs/nano` tại commit `11c1200`.

1. `README.md`; `Cargo.toml` (workspace, `license = "AGPL-3.0-or-later"`, version 2.0.38).
2. `clickhouse/ocsf/init.sql` (comment đầu tệp, bảng `ocsf_logs_raw`, `ocsf_logs`, MV `ocsf_logs_raw_mv`, cột `prevalence_*`).
3. `config/vector/sources/parsers/_pipeline.toml` (khối "ClickHouse Sink": NAN-1406, NAN-1728, NAN-2253, NAN-5004).
4. `nanosiem-core/src/detection/signal_failure.rs` (NAN-5428).
5. `nanosiem-core/src/detection/distributed_scheduler.rs` (cấu hình, `effective_stale_claim_timeout_secs`, `next_last_run_at`, `compute_window_start`, `compute_window_end`).
6. `nanosiem-core/src/detection/service/run_bound.rs` (NAN-5736, NAN-5751).
7. `nanosiem-core/src/content_bundle/{mod,contract,consumer,channels,tree}.rs` (NAN-4955).
8. `nanosiem-core/src/ingest_tokens/{mod,readiness}.rs` (NAN-4907, NAN-5395).
9. `nanosiem-core/src/auth/reserved_source_types.rs` (NAN-5032).
10. `nanosiem-core/src/search/admission.rs` (NAN-3299, NAN-4664, NAN-4703, NAN-4915).
11. `nanosiem-core/src/principal_gate.rs`; `nanosiem-core/src/search/settled_reuse.rs` (NAN-3809).
12. `nanosiem-core/src/parsers/{vrl_guard,ocsf_validation}.rs` (NAN-3494).
13. `nanosiem-core/src/parsers/{worker_process,test_sandbox}.rs` (NAN-5234, NAN-4919).
14. `nanosiem-core/src/leader.rs` (NAN-4933).
15. `nanosiem-core/src/transient_outage.rs` (NAN-5886).
16. `nanosiem-core/src/ingest_stall.rs` (NAN-5296); `nanosiem-core/src/ingest_watchdog.rs` (NAN-4988).
17. `nanosiem-core/src/audit/outbox.rs` (NAN-4954).
18. `nanosiem-core/src/siem_health/source_clock_skew.rs` (NAN-5839).
19. `nanosiem-core/src/siem_health/removed_sources.rs` (NAN-5760).
20. `clickhouse/` migration 109–201, đặc biệt 118, 119, 120, 129, 133, 152, 185–188.
21. `nanosiem-core/src/audit/mod.rs`.
22. `nanosiem-core/src/detection/findings.rs`.
23. `nano-connector/src/{lib,sandbox}.rs`.
24. `clickhouse/init.sql` (bảng `ingestion_errors`).
25. `nanosiem-core/src/parsers/unrouted.rs`; `nanosiem-core/src/log_sources/source_binding.rs` (NAN-5789).
26. `nanosiem-core/src/models/detection_rule.rs` (`RuleMode`, `DetectionMode`).
27. `nanosiem-core/src/detection/service/rules.rs` (dòng 442–447, 1150).
28. `nanosiem-core/src/detection/schedule_lag.rs` (NAN-3064).
29. `nanosiem-core/src/detection/service/per_event.rs` (NAN-5424).
30. `nanosiem-core/src/detection/service/retro_hunt.rs` (NAN-1791).
31. `nanosiem-core/src/detection/service/provenance.rs` (NAN-5227).
32. `nanosiem-core/src/detection/{materialized_view,signal_processor}.rs`.
33. `nanosiem-core/src/query/{mod.rs,ast/commands.rs,sql_to_npl/}`.
34. `nanosiem-core/src/query/complexity.rs` (NAN-4917).
35. `nanosiem-core/src/query/generated_sql_tripwire.rs`.
36. `nanosiem-core/src/sql_hygiene.rs` (NAN-1616, NAN-1620).
37. `nanosiem-core/src/auth/source_scope_resolver.rs` (NAN-1789, NAN-1797).
38. `nanosiem-core/src/detection/match_scope.rs` (NAN-2071, NAN-2155).
39. `nano-connector/docs/AUTHORING.md`; `nano-connector/specs/okta_system_log.yaml`.
40. `nanosiem-core/src/audit/archive.rs` (NAN-5447).
41. `nanosiem-core/src/known_public_secrets.rs`; `config/known-public-secrets.txt`.
42. `nanosiem-core/src/typeid.rs`.
43. `nanosiem-core/src/egress_proxy.rs` (NAN-5441).
44. `nanosiem-core/src/text_bounds.rs`.
45. `nanosiem-core/src/baseline/mod.rs` (NAN-1864).
46. `nanosiem-core/src/risk/clickhouse_sql.rs` (NAN-1803).
47. `nanosiem-core/src/siem_health/mod.rs`.
