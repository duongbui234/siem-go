# Nghiên cứu: nền tảng dữ liệu và động cơ phát hiện cho SIEM đa tenant trên Kafka + ClickHouse

- **Ngày:** 11/12/2026
- **Mục đích:** cung cấp bằng chứng cho các quyết định ở HLD `docs/03-kien-truc-backend.md` (mục 8.1–8.4, 9, 13) và các ADR sắp viết. Không phải ADR.
- **Phạm vi đã đọc:** tài liệu chính thức ClickHouse (bản 26.x, changelog tới 26.11 ngày 24/11/2026), blog kỹ thuật ClickHouse (LogHouse, full-text search GA, ClickHouse Security), Cloudflare, Uber; tài liệu Kafka 4.4 (phát hành 22/10/2026), KIP-405, franz-go; tài liệu giấy phép Redpanda 26.3, AutoMQ, WarpStream; đặc tả OpAMP, README các thành phần OpenTelemetry Collector contrib (bản phát hành v0.167.0 ngày 11/12/2026), Vector, Fluent Bit; đặc tả Sigma 2.1.0, danh sách backend pySigma; Flink 2.3; Elastic Security; OCSF 1.10 (20/11/2026), Amazon Security Lake; Jepsen; Google SRE Workbook.
- **Không đọc được ở nguồn gốc** (chỉ có tóm tắt từ kết quả tìm kiếm, ghi rõ ở từng chỗ): trang Splunk RBA (403), bài Chaperone của Uber (429), trang cấu hình `materialized_views_ignore_errors` và `insert_quorum` của ClickHouse.
- **Nhãn:** **Sự thật** là điều nguồn ghi; **Suy luận** là điều người viết rút ra từ nhiều nguồn, chưa có nguồn nói thẳng; **Khuyến nghị** là đề xuất cho mini-siem, cần ADR mới thành quyết định. Trích dẫn dạng `[n]` trỏ tới mục Nguồn.

## Tóm tắt

1. ClickHouse đã chạy log ở quy mô PB trong sản phẩm thật: LogHouse của ClickHouse đạt hơn 100 PB chưa nén, gần 500 nghìn tỉ dòng [2]; bản 19 PiB nén còn 1,13 PiB (≈17 lần) [1]; Uber báo nén 3–30 lần [4]; Cloudflare giảm từ 600 B/bản ghi (Elasticsearch) xuống 60 B/dòng [3]. FortiSIEM dùng ClickHouse làm kho sự kiện từ 6.5.0 [31]; RunReveal (SIEM trên ClickHouse) về với ClickHouse tháng 9/2026 thành "ClickHouse Security" [28].
2. Mẫu lược đồ hội tụ: cột trích sẵn cho trường hay truy vấn, `Map(LowCardinality(String), String)` cho thuộc tính còn lại, `LowCardinality` cho chuỗi ít giá trị, `ZSTD` cho chuỗi lớn [1][5]. Kiểu `JSON` sẵn sàng production từ 25.3 [6] nhưng chính LogHouse vẫn chưa dùng vì lo hiệu năng [2].
3. **Text index (full-text) GA từ 26.2** [7][9]; `tokenbf_v1`/`ngrambf_v1` đã bị đánh dấu deprecated [13]. Đổi lại: index lớn (216 GiB so với 477 GiB dữ liệu nén trong benchmark) và thông lượng INSERT giảm khoảng 50% trên benchmark log 50 TB [8]. Phải đo ở 50k EPS.
4. Hai thay đổi mặc định của ClickHouse 26.x chạm thẳng Event Sink: khử trùng INSERT bật cho mọi INSERT kể cả async và MV từ 26.2 [9][18]; `async_insert` bật mặc định (ghi ở release notes Cloud 26.4, `compatibility` < 26.2 trả về mặc định cũ) [11]. Event Sink phải đặt các setting này tường minh.
5. INSERT vào bảng có MV **không nguyên tử** với MV [15]; MV lỗi làm INSERT lỗi (mặc định) và kéo theo cả đường ghi [14][16]. Một MV gom mọi luật tức thời là điểm ghép nối rủi ro: một luật hỏng làm dừng ghi kho.
6. Row policy chỉ đáng tin với người dùng chỉ đọc; người dùng **không có** policy mặc định **thấy mọi dòng**; với bảng `Distributed` policy phải đặt trên bảng local ở từng shard và giữ `serialize_query_plan = 0` [23][24]. Quota tính trên máy khởi tạo truy vấn và reset khi khởi động lại [25]. Workload scheduling có CPU, IO, slot truy vấn; phần bộ nhớ còn experimental và lập lịch CPU/bộ nhớ chưa áp cho merge [26].
7. Kafka hiện hành 4.4.0 (22/10/2026), chỉ còn KRaft từ 4.0 [36][37][38]. Producer mặc định đã là `acks=all` và idempotent [32], nhưng topic mặc định `min.insync.replicas=1` [33] và Kafka không fsync mỗi lần ghi [34]: "0 mất sau Ack" dựa vào bản sao ở nhiều miền lỗi, không dựa vào đĩa.
8. Redpanda từ 26.3.1 giới hạn bản Community miễn phí ở 50 nhân trên toàn tổ chức, Tiered Storage là tính năng Enterprise [41]; AutoMQ là Apache 2.0 nhưng độ trễ trên S3 là hàng trăm ms [43]; WarpStream là BYOC, control plane ở cloud của hãng [44]. Với vận hành tại chỗ, Apache Kafka vẫn là lựa chọn ít rủi ro giấy phép nhất.
9. **OTel Collector + OpAMP đủ làm "bộ gửi log có quản lý", chưa đủ làm "agent kiểu Wazuh".** Đặc tả OpAMP còn Beta, Supervisor alpha, chưa hiện thực nâng cấp gói/binary; extension không khởi động lại được trên Windows; không có receiver FIM; inventory chỉ qua osquery receiver alpha [46][47][48][54].
10. Vector: nguồn `syslog` và `socket` **không** hỗ trợ end-to-end acknowledgement [57][59]; Vector không có giao thức quản lý fleet tương đương OpAMP (suy luận, xem mục 4). Không nên đặt Vector làm edge collector có quản lý.
11. Backend Sigma cho ClickHouse đã có nhưng ở mức "Testing", gói PyPI 0.1.x từng ghi "not production ready" [64][65]. Correlation của Sigma 2.x có `event_count`, `value_count`, `temporal`, `temporal_ordered` và các biến thể tổng hợp [63].
12. Chạy luật theo thời điểm nhận (`ingest_time`) là thực hành có tiền lệ: RunReveal khuyên lọc theo `receivedAt` [29], Elastic dùng timestamp override `event.ingested` và "additional look-back time" để không sót do trễ nhận [69]. Flink mặc định bỏ phần tử đến muộn sau watermark [67].
13. OCSF hiện hành 1.10 (20/11/2026), ba bản/năm [75]; Amazon Security Lake vẫn dùng OCSF 1.1.0 cho nguồn gốc AWS [77]. Sản phẩm thật thường dùng OCSF làm mô hình ngữ nghĩa và giữ dữ liệu gốc kèm theo, không ép lưu đúng cấu trúc lồng của OCSF [28][77].
14. Đo "không mất" end-to-end bằng đếm đối soát theo cửa sổ ở từng tầng (Chaperone của Uber, 10 phút theo event time) [80] và chỉ số completeness theo cách của Spotify (đếm đã publish so với đã giao) [81], cộng sự kiện canary có số thứ tự.

## 1. ClickHouse cho log và dữ liệu bảo mật ở quy mô lớn

### 1.1 Các hệ thống đã công bố

| Hệ thống | Quy mô | Lược đồ | Khoá sắp xếp, phân vùng | Đường nhận | Nguồn |
|---|---|---|---|---|---|
| LogHouse (ClickHouse), 2024 | 19 PiB chưa nén, 37 nghìn tỉ dòng, nén 1,13 PiB (~17×); vùng lớn nhất > 1,1 triệu dòng/s; cụm lớn nhất 5 nút nhận > 1M dòng/s | Cột trích sẵn + `Map(LowCardinality(String), String)`; `LowCardinality` khi < ~10.000 giá trị; `ZSTD(1)`, `Delta` cho thời gian | `ORDER BY (PodName, Timestamp)`, `PARTITION BY EventDate`, TTL 180 ngày, `ttl_only_drop_parts=1` | OTel gateway, lô 15K dòng / 5 s, async insert vào bảng `Null` + MV; không Kafka | [1] |
| LogHouse, 2025 | > 100 PB chưa nén, ~500 nghìn tỉ dòng | Giữ `Map`; JSON "đang đánh giá" | Không mô tả | Thay OTel bằng SysEx (Go, kéo dữ liệu dạng Native): 70 nhân cho 37M dòng/s so với 800 nhân OTel cho 2M dòng/s | [2] |
| Cloudflare, 2022 | 35–45M HTTP req/s, lưu 100% lỗi thay vì lấy mẫu | Khuyến nghị mảng theo kiểu (typed arrays) + materialized column; cảnh báo JSON động khi > 1.000 trường | `toStartOfHour` làm partition | Kafka, lô lớn, Cap'n Proto | [3] |
| Uber, 2021 | Hàng triệu log/s, vài PB; một nút nhận ~300K log/s | Cặp mảng (names, values) theo kiểu; materialized column thích ứng; giữ `_source` gốc | Không mô tả; tenant chung bảng, cột `_namespace` | Kafka → batcher, commit offset sau khi ghi xong (at-least-once) | [4] |
| ClickStack (bảng `otel_logs`) | Lược đồ mặc định | `Map(LowCardinality(String), String)` cho thuộc tính; `ZSTD(3)` | `ORDER BY (toStartOfFiveMinutes(Timestamp), ServiceName, Timestamp)`, `PARTITION BY toDate(Timestamp)`, `ttl_only_drop_parts=1` | OTel Collector | [5] |
| ClickHouse Security (RunReveal), 11/2026 | 120+ tích hợp | Lược đồ "giống OCSF nhưng có chủ kiến hơn", giữ log gốc | Không công bố | Webhook, API polling, object storage | [28] |
| FortiSIEM 6.5+ | 1 tới > 15 shard; nhiều doanh nghiệp dùng 2 shard × 2 replica | Không công bố | Không công bố | Nội bộ sản phẩm | [31] |

**Suy luận:** các hệ thống công bố số liệu đều là log vận hành, chưa có SIEM đa tenant nào công bố chi tiết lược đồ và số đo trên ClickHouse. Số liệu của LogHouse là log của một tổ chức, phân phối trường đồng đều hơn log của nhiều khách hàng MSSP.

### 1.2 Lược đồ: cột trích sẵn, `Map` hay `JSON`

**Sự thật:**

- Đọc một khoá trong `Map` (bản 24.2) phải giải nén cả map, nên LogHouse trích các trường hay lọc ra cột riêng [1]. ClickStack làm tương tự bằng cột `MATERIALIZED` từ map [5].
- `JSON` "production ready" từ 25.3 [6]. `max_dynamic_paths` mặc định 1024, tài liệu khuyên không quá 10.000 trên đĩa local và 1024 trên object storage; đường vượt giới hạn rơi vào "shared data" (trong bộ nhớ là `Map(String, String)`), vẫn truy vấn được nhưng chậm hơn. INSERT chậm hơn cột `String` vì phải tách đường và suy kiểu; `null` và khoá vắng mặt không phân biệt được; đổi `max_dynamic_paths` trên dữ liệu cũ là mutation nặng [6]. Bản 26.11 thêm modifier `SHARED` cho typed path để giảm số tệp trên object storage [12].
- LogHouse 2025 chưa dùng JSON: quét nhiều cột JSON để tìm chuỗi tốn kém, log một tầng thường đủ [2]. Cloudflare cảnh báo cột động: "one lousy application can easily bring down the ClickHouse cluster" [3]. Uber bỏ thiết kế mỗi trường một cột vì số tệp tăng làm merge quá tải, dù nhanh hơn 50 lần [4].

**Suy luận:** với SIEM đa tenant, tập trường tuỳ ý (`unmapped`) do khách hàng quyết định, không do mình. JSON có `max_dynamic_paths` theo part, nên một tenant "nổ trường" vẫn bị chặn ở mức part, nhưng các tenant khác trong cùng part mất lợi thế cột con. `Map` có chi phí đọc đoán trước được.

**Khuyến nghị:** lớp trường OCSF chung (khoảng 40–80 trường hay lọc nhất) là cột có kiểu; thuộc tính riêng của lớp OCSF vào một `Map`; `unmapped` vào một `Map` khác; `raw_data` là `String` `ZSTD`. Đo JSON với typed path cho lớp OCSF như phương án B ở Phase 3, không chọn trước.

### 1.3 ORDER BY, PARTITION BY và TTL

**Sự thật:**

- Tài liệu đa tenant của ClickHouse khuyên đưa `tenant_id` vào khoá chính, ví dụ `ORDER BY (tenant_id, timestamp)` [27]. ClickStack đặt bucket thời gian thô trước (`toStartOfFiveMinutes`), rồi trường lọc, rồi thời gian chính xác [5].
- TTL chỉ áp dụng khi merge; `merge_with_ttl_timeout` mặc định 4 giờ; nên phân vùng theo đúng cột thời gian dùng cho TTL để xoá cả phân vùng [21]. LogHouse và ClickStack bật `ttl_only_drop_parts=1` để xoá nguyên part [1][5].
- Cloudflare cảnh báo khoá phân vùng quá mịn [3]; tài liệu async insert nhắc khoá phân vùng nhiều giá trị vẫn gây lỗi "too many parts" [17].

**Suy luận (quan trọng với "TTL theo gói tenant"):** khi `ttl_only_drop_parts=1`, một part chỉ bị xoá khi **mọi** dòng trong part hết hạn. Một lô của Event Sink chứa nhiều tenant với gói khác nhau, nên part chứa dữ liệu 7 ngày nằm cạnh dữ liệu 365 ngày sẽ sống tới ngày thứ 365: vi phạm cam kết xoá với khách hàng gói ngắn. Tắt `ttl_only_drop_parts` thì TTL phải viết lại part trong merge, tốn I/O ở 50k EPS. Lời giải là để mỗi part chỉ chứa một mức lưu trữ: đưa lớp lưu trữ vào khoá phân vùng. HLD mục 8.11 đã nhắc phân vùng `(storage_class, ngày)` cho Archiver, nên hướng này khớp.

**Suy luận (cửa sổ phát hiện):** luật theo lịch lọc theo `ingest_time`, tra cứu lọc theo `time`. Phân vùng theo ngày của `ingest_time` giữ mỗi lô INSERT trong 1–2 phân vùng, kể cả khi nguồn gửi bù log cũ; phân vùng theo `time` làm lô có log cũ chạm nhiều phân vùng (giới hạn `max_partitions_per_insert_block`, chưa đọc giá trị mặc định ở đợt này). Lọc `time` vẫn cắt được nhờ khoá sắp xếp, lọc `ingest_time` cắt được nhờ phân vùng và một index `minmax`; 26.2 còn có `add_minmax_index_for_temporal_columns` [10].

**DDL mẫu (Khuyến nghị, cần đo; cú pháp text index theo ClickStack [5] và tài liệu [7]):**

```sql
-- Bảng local trên mỗi shard; Event Sink ghi thẳng vào đây (xem 1.7).
CREATE TABLE siem.events_local ON CLUSTER siem
(
    tenant_id       LowCardinality(String),
    storage_class   LowCardinality(String),        -- '7d','30d','90d','365d': gói lưu trữ lúc ghi
    retention_days  UInt16,
    ingest_time     DateTime64(3),                 -- HLD 8.3: gán ở MV bằng giờ máy chủ
    time            DateTime64(3),                 -- giờ sự kiện theo nguồn
    event_uid       UUID,                          -- tất định, để đo trùng và khử trùng
    source_id       LowCardinality(String),
    ocsf_version    LowCardinality(String),
    class_uid       UInt32,
    activity_id     UInt8,
    severity_id     UInt8,
    src_ip          IPv6,
    dst_ip          IPv6,
    dst_port        UInt16,
    actor_user_name String CODEC(ZSTD(3)),
    device_hostname String CODEC(ZSTD(3)),
    process_cmd     String CODEC(ZSTD(3)),
    observables     Array(String),                 -- 'ip:1.2.3.4', 'sha256:...' cho đối chiếu IoC
    attrs           Map(LowCardinality(String), String) CODEC(ZSTD(3)),
    unmapped        Map(LowCardinality(String), String) CODEC(ZSTD(3)),
    raw_data        String CODEC(ZSTD(3)),
    INDEX idx_obs    observables      TYPE text(tokenizer = 'array'),
    INDEX idx_raw    lower(raw_data)  TYPE text(tokenizer = 'splitByNonAlpha'),
    INDEX idx_ingest ingest_time      TYPE minmax GRANULARITY 1
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/events', '{replica}')
PARTITION BY (storage_class, toDate(ingest_time))
ORDER BY (tenant_id, toStartOfHour(time), class_uid, time)
TTL toDateTime(ingest_time) + toIntervalDay(retention_days)
SETTINGS ttl_only_drop_parts = 1, index_granularity = 8192;
```

Số phân vùng hoạt động ước tính với bốn lớp: 7 + 30 + 90 + 365 ≈ 492. Một lô chạm tối đa 4 lớp × 2 ngày = 8 phân vùng, nên số part sinh ra mỗi INSERT tăng tới 8 lần. Phải đo cùng mục 1.6.

### 1.4 Chỉ mục bỏ qua và full-text

**Sự thật:**

- Skip index chỉ có lợi khi giá trị liên quan với khoá chính hoặc hiếm; "if a value occurs even once in an indexed block, it means the entire block must be read"; thêm index "incurs a meaningful cost both on data ingest and on queries"; chỉ áp cho dữ liệu mới, dữ liệu cũ cần `MATERIALIZE INDEX` [13]. `bloom_filter` mặc định tỉ lệ dương tính giả 0,025; `tokenbf_v1` và `ngrambf_v1` deprecated, tài liệu khuyên dùng text index [13].
- Text index: "generally available (GA) in ClickHouse version 26.2 and newer", không cần setting [7]; đi qua experimental ở 25.9, beta ở 25.12 [10]. Hàm dùng index: `hasAnyTokens`, `hasAllTokens` (khuyên dùng), `hasToken`, `hasPhrase`, `=`/`IN`, `LIKE` chỉ với một số tokenizer, `has`/`mapContainsKey`/`mapContainsValue` cho mảng và map; không hỗ trợ `NOT IN`, `NOT LIKE`; `%chuỗi_con%` thường không dùng được index; tìm cụm từ còn beta [7]. Một part có một index (granularity 100 triệu) [7].
- Benchmark của ClickHouse: GitHub Events 10 tỉ+ dòng, đếm một từ: quét tuần tự 193 s, bloom filter 143 s, text index 0,42 s. Index 215,84 GiB nén so với bảng 477,09 GiB; tỉ lệ nén tổng từ ~9× xuống ~6×. Trên benchmark log 50 TB, thông lượng INSERT giảm khoảng 50% khi có index. Không có xếp hạng BM25/TF-IDF. Chưa bật mặc định trong ClickStack vì còn câu hỏi về cache [8]. Bảng `otel_logs` của ClickStack hiện đã dùng text index cho `lower(Body)` và cho khoá, giá trị map với tokenizer `array` [5].
- 26.11 thêm `JSONExtractLeafValues` để text index dùng được trên cột `String` chứa JSON [12].

**Khuyến nghị:** dùng text index cho `raw_data` và `observables`; bỏ kế hoạch dùng `tokenbf_v1`. Đo thông lượng INSERT có và không có `idx_raw` ở 100k EPS trước khi chốt, vì con số giảm 50% [8] có thể làm thiếu dư địa ở đỉnh. Phương án lùi: chỉ index `observables` và vài trường định danh, tìm toàn văn `raw_data` bằng quét có giới hạn thời gian.

### 1.5 Materialized view và chi phí INSERT

**Sự thật:**

- MV là trigger chạy trên từng khối được INSERT, chỉ thấy khối đó; chỉ bảng trái nhất kích hoạt MV; cập nhật bảng bên phải JOIN không làm MV tính lại; CTE không được vật chất hoá và có thể tính lại mỗi lần INSERT [14].
- `parallel_view_processing` mặc định 0: nhiều MV chạy tuần tự; ví dụ ba MV mỗi cái ngủ 1 s: 3,786 s tuần tự, 1,588 s song song [14].
- "The insert is not atomic with respect to materialized views"; client khác có thể thấy trạng thái trung gian [15]. Theo tóm tắt tìm kiếm của trang setting (chưa mở trực tiếp), `materialized_views_ignore_errors` mặc định 0: MV lỗi thì INSERT lỗi, và setting không hoàn tác phần đã ghi vào bảng nguồn [16].
- Từ 26.2, `deduplicate_blocks_in_dependent_materialized_views` bật mặc định; ID khối của bảng đích MV được băm từ ID khối nguồn [18]. Với async insert, đầu ra MV của một batch nằm trong bộ nhớ, MV nhân dòng lớn có thể gây `MEMORY_LIMIT_EXCEEDED` [18].
- LogHouse dùng đúng mẫu "INSERT vào `Null` → MV → bảng đích" [1].

**Suy luận:** mẫu `events_raw` (Null) → MV → `events` có tiền lệ [1] và an toàn khi MV chỉ biến đổi một-một. Rủi ro nằm ở `mv_signals` (HLD 8.4): (a) mọi luật tức thời nằm trong đường ghi kho, một biểu thức lỗi hoặc chậm làm INSERT lỗi hoặc chậm, Event Sink thử lại mãi và Kafka lag tăng cho mọi tenant; (b) MV chỉ thấy một khối nên không làm được luật có trạng thái; (c) số luật tăng làm CPU của INSERT tăng tuyến tính trên chính các nút cần cho tra cứu p95 < 3 s; (d) đổi tập luật là DDL `ON CLUSTER`, phụ thuộc Keeper.

### 1.6 Async insert, lô phía client và khử trùng

**Sự thật:**

- Khuyến nghị: lô ít nhất 1.000 dòng, lý tưởng 10.000–100.000; khoảng **một truy vấn INSERT mỗi giây**; định dạng Native hiệu quả nhất; nén LZ4 phía client [19].
- Async insert: gom ở máy chủ theo ngưỡng 10 MiB, 200 ms (thích ứng 50–200 ms), 450 truy vấn; "Our strong recommendation is to use `async_insert=1,wait_for_async_insert=1`"; `wait_for_async_insert=0` có thể mất dữ liệu âm thầm [17].
- Từ 26.2: "Deduplication is now enabled by default for all inserts", giữ hành vi cũ bằng `deduplicate_insert='backward_compatible_choice'`; `insert_deduplicate = 0` không còn tắt được khử trùng [9][18]. Với async, khử trùng theo từng truy vấn: mỗi truy vấn trong batch đóng góp một token [18].
- `insert_deduplication_token` thay băm dữ liệu: thử lại cùng token bị bỏ "even if the data differs"; cửa sổ khử trùng hữu hạn (`replicated_deduplication_window`, `..._seconds`); nếu mọi lần thử đều lỗi thì không biết dữ liệu đã vào chưa [18].
- Release notes Cloud 26.4: "Async insert is now enabled by default", `compatibility` < 26.2 trả về `false` [11]. Trang chiến lược INSERT vẫn viết "Inserts are synchronous by default" [19]: hai trang mâu thuẫn, cần kiểm bằng `system.settings` trên bản sẽ chạy.

**Suy luận (con số của HLD 8.3):** "một lô chỉ chứa bản ghi của một partition, tới 50 nghìn dòng hoặc 2 giây". Ở 50k EPS, mỗi partition nhận khoảng 1.040 EPS, nên lô thực tế khoảng 2.000 dòng và cả cụm có khoảng 24 INSERT/s (12 INSERT/s mỗi shard nếu chia đều). Con số này cao hơn nhiều mức "một INSERT mỗi giây" [19], lô lại nhỏ hơn mức 10.000, và mỗi INSERT có thể sinh tới 8 part nếu phân vùng theo lớp lưu trữ (1.3).

**Khuyến nghị:** giữ một lô một partition và token theo (topic, partition, offset đầu, offset cuối) vì nó tất định khi khởi động lại. Đo hai phương án:

- (A) `async_insert=1, wait_for_async_insert=1`: máy chủ gộp các lô nhỏ thành ít part, token vẫn khử trùng theo từng truy vấn [18]. Kafka chỉ commit sau khi INSERT trả về, nên không mất.
- (B) `async_insert=0`, kéo dài cửa sổ lô (ví dụ 5–10 s) và giảm số partition mỗi Event Sink. Độ trễ hiển thị tăng tương ứng.

Đặt tường minh `async_insert`, `wait_for_async_insert`, `deduplicate_insert` trong profile của tài khoản Event Sink để nâng cấp ClickHouse không âm thầm đổi hành vi. Kiểm `replicated_deduplication_window_seconds` lớn hơn thời gian thử lại dài nhất của Event Sink.

**ReplacingMergeTree không thay được khử trùng lúc INSERT:** chỉ gộp khi merge ("eventual correctness only"), chỉ trong cùng phân vùng, `FINAL` tốn thêm chi phí [20]. Chỉ dùng cho bảng trạng thái như `ioc`, như HLD 8.10 đã làm.

### 1.7 Ghi vào cụm 2 shard × 2 replica

**Sự thật:**

- INSERT vào bảng `Distributed` mặc định chạy nền: khối ghi xuống đĩa local của máy nhận rồi mới gửi đi; nếu máy chết trước khi gửi, "the inserted data might be lost". Ghi thẳng vào từng shard là "the most optimal solution". Với bảng `Replicated*`, đặt `internal_replication=true` [22b].
- `insert_quorum` yêu cầu đủ số replica ghi thành công trong `insert_quorum_timeout` (mặc định 600.000 ms); `insert_quorum_parallel` mặc định 1 (theo tóm tắt tìm kiếm trang setting) [22c].

**Suy luận:** nếu Event Sink INSERT vào `Distributed` rồi commit offset Kafka, dữ liệu chỉ nằm trên đĩa một máy, chưa vào shard: mất một máy là mất dữ liệu đã qua Ack. Không có `insert_quorum`, INSERT trả về khi một replica ghi xong; replica đó chết trước khi replica kia kéo part thì cũng mất. Thêm một rủi ro cho phát hiện: truy vấn qua `Distributed` có thể đọc replica còn chậm. Theo hiểu biết của người viết, `max_replica_delay_for_distributed_queries` mặc định là 300 s, tức cao hơn `safety_lag` 60 s. Giá trị này chưa kiểm ở đợt này.

**Khuyến nghị:** Event Sink tự chọn shard theo `cityHash64(tenant_id, source_id)` và ghi thẳng bảng local; đặt `insert_quorum = 2` (hoặc `'auto'`) cho tài khoản Event Sink và đo độ trễ INSERT. Detection worker đọc với `select_sequential_consistency` hoặc dùng watermark (mục 5.3).

### 1.8 Tiered storage

**Sự thật:** TTL có `TO VOLUME`/`TO DISK`, `RECOMPRESS`, `GROUP BY` (rollup) [21]. Disk S3 cấu hình qua storage policy, có disk cache; cảnh báo "Don't configure any AWS/GCS life cycle policy. This isn't supported and could lead to broken tables"; tài liệu cho rằng tách lưu trữ và tính toán tự vận hành phức tạp hơn và khuyên dùng ClickHouse Cloud/SharedMergeTree [22]. LogHouse chạy SharedMergeTree trên S3 với NVMe làm cache [1].

**Khuyến nghị:** giai đoạn đầu chỉ dùng đĩa local cho dữ liệu nóng và giữ thiết kế Archiver xuất Parquet (HLD 8.11) cho lưu trữ dài hạn. Chỉ thêm volume S3 qua `TTL ... TO VOLUME` khi đã đo chi phí đọc lạnh, và không đặt lifecycle policy trên bucket.

### 1.9 Nén đo được

| Nguồn | Con số | Ghi chú |
|---|---|---|
| LogHouse [1] | ~17× (19 PiB → 1,13 PiB) | Log ClickHouse, Keeper; `ZSTD(1)` |
| Uber [4] | 3×, có ca 30× | Có giữ `_source` gốc |
| Cloudflare [3] | 60 B/dòng so với 600 B/tài liệu ES | So với Elasticsearch, không phải tỉ lệ nén |
| ClickHouse FTS [8] | ~9× không text index, ~6× có text index | Dữ liệu GitHub Events |

HLD 13.2 giả định nén ~8×. Có `raw_data` đầy đủ và text index thì 5–6× an toàn hơn để tính dung lượng cho tới khi đo.

## 2. Đa tenant trong ClickHouse

### 2.1 Cơ chế và giới hạn

| Cơ chế | Làm được | Giới hạn | Nguồn |
|---|---|---|---|
| Row policy | Lọc dòng như một `WHERE` ẩn; PERMISSIVE nối bằng OR, RESTRICTIVE nối bằng AND; có policy mức database | "Row policies should only be relied on for users with read-only access across the server"; quyền ghi hay DDL, kể cả trên bảng khác, có thể vượt policy. Người dùng không có policy áp dụng **thấy mọi dòng** (`users_without_row_policies_can_read_rows` bật mặc định); `throw_on_unmatched_row_policies` tắt mặc định. Không ẩn số dòng (`system.parts`, `EXPLAIN ESTIMATE`, `read_rows`). Đổi policy không làm mất hiệu lực query cache. `Buffer` và MV không kế thừa policy | [23][24] |
| Row policy + `Distributed` | Đặt policy trên bảng local từng shard | Truy vấn `Distributed` của người dùng bị policy trên chính bảng `Distributed` bị từ chối (`ILLEGAL_PREWHERE`); với `serialize_query_plan = 1` máy từ xa **không** áp policy | [23][24] |
| Settings profile | Gom setting và ràng buộc cho user/role | Thứ tự ưu tiên: user → role mặc định → profile → mặc định | [23] |
| Quota | Giới hạn theo khoảng: queries, read_rows, read_bytes, execution_time, result_rows, profile event; khoá theo `quota_key`, IP, mẫu truy vấn | Truy vấn phân tán: lượng tích luỹ nằm ở máy khởi tạo; reset khi khởi động lại; profile event tính khi truy vấn xong | [25] |
| Workload scheduling | `CREATE RESOURCE` cho CPU, bộ nhớ, slot truy vấn, IO; `CREATE WORKLOAD` có `priority`, `weight`, `max_concurrent_threads`, `max_concurrent_queries`, `max_bytes_per_second`; gán qua setting `workload` | Bộ nhớ: experimental; CPU và bộ nhớ chưa áp cho merge/mutation; giới hạn theo từng máy; truy vấn bị chặn chờ vô hạn và không hiện trong `SHOW PROCESSLIST`. Từ 26.11 quyền `CREATE WORKLOAD` phải cấp riêng | [12][26] |

**Sự thật (khi nào tách):** tài liệu ClickHouse liệt kê bảng chung (đến "potentially millions" tenant, hợp khi lược đồ chung và dữ liệu "< TBs"), bảng riêng, database riêng (cả hai "doesn't scale for 1000s of tenants"), dịch vụ riêng (cho yêu cầu vùng địa lý, pháp lý) và tách compute dùng chung storage [27]. Uber cho tenant dùng chung bảng, cách ly bằng hạn mức nhận theo tenant, giới hạn truy vấn đang chạy và tài nguyên mỗi truy vấn [4].

**Suy luận:** ở 50k EPS mini-siem vượt mức "< TBs" của bảng chung trong vài ngày, nhưng Uber và LogHouse chạy bảng chung ở quy mô PB [1][4]. Ngưỡng "< TBs" nói về độ lệch hiệu năng giữa tenant lớn và nhỏ, và `tenant_id` đứng đầu ORDER BY xử lý phần lớn vấn đề này [27].

### 2.2 Khuyến nghị cho mini-siem

1. **Hai lớp cách ly:** Event Search và Detection Engine luôn chèn `tenant_id = {tenant:String}` dạng tham số (lớp 1). Tài khoản ClickHouse đọc của mỗi dịch vụ có row policy RESTRICTIVE trên bảng local (lớp 2). Không coi row policy là lớp duy nhất [23].
2. **Chặn mặc định "thấy hết":** đặt `users_without_row_policies_can_read_rows = 0` hoặc `throw_on_unmatched_row_policies = 1` cho profile đọc, kèm F-xx kiểm định một user không có policy không đọc được dòng nào [24].
3. **Cố định setting nguy hiểm:** ràng buộc `readonly`, `serialize_query_plan = 0`, `use_query_cache = 0` trong profile của tài khoản đọc theo tenant [23][24].
4. **Tài nguyên:** quota theo `quota_key = tenant_id` cho truy vấn tương tác (nhớ quota reset khi khởi động lại [25]); workload `realtime_detection` > `interactive_search` > `backfill_ioc` > `export` theo `priority`, `max_concurrent_queries` [26]. Giới hạn cứng mỗi truy vấn (`max_execution_time`, `max_memory_usage`, `max_rows_to_read`) qua profile.
5. **Tách khi nào:** tenant có yêu cầu nơi lưu trữ hoặc pháp lý → cụm riêng; tenant cần lược đồ riêng → database riêng; còn lại dùng bảng chung.

## 3. Kafka cho đường nhận

### 3.1 Phiên bản và cấu hình chống mất

**Sự thật:**

- Phát hành 2026: 4.2.0 (17/2), 4.3.0 (22/5), 4.4.0 (22/10), 4.3.2 (23/10, sửa hai lỗi có thể mất dữ liệu ở tiered storage) [36]. Từ 4.0 (18/3/2025) Kafka chạy không ZooKeeper; KIP-848 GA; ELR (KIP-966) ở dạng preview [38]. 4.4 có KIP-1241 (`remote.copy.lag.*`) và KIP-1312 (gỡ controller) [37].
- Producer mặc định: `acks=all`, `enable.idempotence=true` ("enabled by default if no conflicting configurations are set"; cấu hình xung đột thì idempotence bị tắt âm thầm), `max.in.flight.requests.per.connection=5` (idempotence cần ≤ 5), `delivery.timeout.ms=120000`, `linger.ms=5`, `batch.size=16384`, `compression.type=none` [32].
- Topic: `min.insync.replicas` mặc định 1; tài liệu đưa ví dụ RF 3 với `min.insync.replicas=2`; ngữ nghĩa thay đổi khi bật ELR; `unclean.leader.election.enable=false` [33].
- Thiết kế: dữ liệu vào page cache "without necessarily flushing to disk", Kafka không đòi fsync mỗi lần ghi; replica hồi phục phải đồng bộ lại [34]. Jepsen cũng ghi `acks=all` của Kafka không fsync mặc định [45].
- Jepsen (2022, trên Redpanda với client Kafka 3.0.0): giao thức transaction của Kafka cho phép ghi đan xen giữa các transaction; một số lỗi mơ hồ (`NotLeaderOrFollowerException` có thể đi kèm lần gửi đã thành công) [45].

**Khuyến nghị:** RF 3, `min.insync.replicas=2` đặt ở broker và kiểm ở từng topic; ba broker ở ba miền lỗi (rack, nguồn điện) với `broker.rack`; đặt tường minh `acks=all` và `enable.idempotence=true` để cấu hình xung đột gây lỗi khởi động, không tắt âm thầm [32]. Không dùng Kafka transaction cho đường nhận; khử trùng dựa trên producer idempotent cộng token INSERT và `event_uid`.

### 3.2 Partition nóng, quota, tiered storage

**Sự thật:**

- Bản ghi có khoá được băm theo khoá; `partitioner.adaptive.partitioning.enable` chỉ ảnh hưởng bản ghi không khoá [32].
- Quota client theo principal, áp bằng **trì hoãn** chứ không trả lỗi; có quota tốc độ request (CPU broker), băng thông, `controller_mutation_rate`, số kết nối [34][35].
- Tiered storage (KIP-405) production-ready từ 3.9; không hỗ trợ topic compact, JBOD; Apache Kafka **không** kèm plugin S3, phải dùng bên thứ ba [39]; tắt cần `remote.log.delete.on.disable` [33].

**Suy luận:** Ingest Gateway là một producer cho mọi tenant, nên quota của Kafka (theo principal) không phân biệt được tenant. Hạn mức theo tenant phải nằm ở Gateway, như HLD 8.1 đã làm. Quota Kafka chỉ dùng để bảo vệ broker khỏi một dịch vụ.

**Khuyến nghị:**

- Nguồn rất nóng (HLD ghi VM-2: firewall 20k EPS dồn vào một partition): cấu hình số "bucket" theo nguồn trong Registry, khoá thành `tenant|source|bucket`. Bucket chọn theo `connection_id` để giữ thứ tự trong một kết nối, đủ cho parser đa dòng. Luật chuỗi không nên dựa vào thứ tự Kafka mà dựa vào `time` (mục 5).
- `ingest.raw` lưu 72 giờ là đủ cho phát lại; không cần tiered storage ở giai đoạn này, nên tránh phụ thuộc plugin bên thứ ba [39].

### 3.3 franz-go

**Sự thật:** BSD-3-Clause; idempotent producer, EOS, KIP-848 (`ServerSideBalancer`), share group (KIP-932); `Produce` nhận callback từng bản ghi; có `kadm`, `sr`, `kmsg`; ví dụ cài đặt ghi v1.21.0 [40].

**Khuyến nghị:** Gateway Ack RELP/HTTP từ callback của từng bản ghi (HLD 8.1 bước 7). Đặt `RecordDeliveryTimeout` (tương đương `delivery.timeout.ms`) ngắn hơn timeout phía nguồn để lỗi Kafka trả về dưới dạng NACK hoặc `5xx`/`429`, không treo.

### 3.4 So sánh nền tảng (giấy phép hiện hành)

| Nền tảng | Giấy phép | Vận hành tại chỗ | Lưu ý | Nguồn |
|---|---|---|---|---|
| Apache Kafka 4.4 | Apache 2.0 | Có, KRaft | Tiered storage cần plugin bên thứ ba | [36][39] |
| Redpanda 26.3 | Trang tài liệu: "Redpanda Community Edition License", miễn phí kể cả production tới **50 nhân trên toàn tổ chức**, áp từ 26.3.1; vượt mức thì cần license key. Tệp `bsl.md` trên GitHub vẫn ghi BSL: cấm dùng làm "Streaming or Queuing Service", sau bốn năm chuyển Apache 2.0 | Có | Tiered Storage, Audit Logging, RBAC, Continuous Data Balancing là Enterprise; hết trial thì không tạo hay sửa được topic Tiered Storage | [41][42] |
| AutoMQ | Apache 2.0 | Có (S3 tương thích, ví dụ MinIO) | Mặc định chạy thẳng trên S3, "hundreds of milliseconds of latency"; độ trễ một chữ số ms chỉ ở bản enterprise | [43] |
| WarpStream | Không ghi trên trang tổng quan | BYOC: agent chạy ở VPC khách, control plane ở WarpStream Cloud; không thấy tài liệu air-gapped | Agent chỉ Ack sau khi đã flush xuống object storage; batch timeout mặc định 250 ms (theo tóm tắt tìm kiếm). Việc Confluent sở hữu WarpStream là manh mối, chưa kiểm ở nguồn gốc | [44] |

**Khuyến nghị:** giữ Apache Kafka. Redpanda vướng hai điều khoản cần pháp chế đọc (50 nhân, "Streaming or Queuing Service"), và hai nguồn chính thức đang ghi khác nhau [41][42]. WarpStream không hợp với yêu cầu tự vận hành. AutoMQ chỉ đáng xét khi chi phí đĩa Kafka là vấn đề, và độ trễ trăm ms ảnh hưởng trực tiếp tới thời gian Ack.

## 4. Bộ thu thập và agent mở

Mục này trả lời câu hỏi: dựa vào OpenTelemetry Collector + OpAMP để có "agent như Wazuh" được tới đâu, hay phải tự viết agent.

### 4.1 OpenTelemetry Collector

**Sự thật:**

- Bản phát hành mới nhất v0.167.0 (11/12/2026), vẫn 0.x; Supervisor phát hành cùng nhịp, có bản `windows_amd64.exe` [49][50].
- Receiver: `filelog` beta (offset chỉ bền khi có storage extension, nếu không thì giữ trong RAM và khởi động lại từ `start_at=end`) [52]; `syslog` beta (TCP/UDP, TLS chỉ TCP, octet counting tắt mặc định, không có ack; `retry_on_failure` tắt mặc định, bật thì bỏ dữ liệu sau `max_elapsed_time` 5 phút) [51]; `windowseventlog` beta, chỉ Windows, bookmark bền qua storage extension, có XML query, đọc từ xa; kênh lỗi lúc khởi động làm dừng collector nếu không bật `ignore_channel_errors` [53]; `osquery` alpha (cần osqueryd chạy cùng máy) [54].
- Persistent queue: `sending_queue.storage` trỏ tới `file_storage`; sống qua khi bị kill. Mặc định `queue_size` 1000 batch; hàng đợi đầy thì **từ chối** (`block_on_overflow=false`); retry mặc định dừng sau 300 s rồi bỏ batch; dữ liệu bị từ chối trước khi vào hàng đợi không được retry; ngữ cảnh xác thực không được lưu [55].

### 4.2 OpAMP

**Sự thật:**

- Đặc tả "Status: [Beta]"; nhiều capability mang nhãn Beta hoặc Development. Packages (quản lý gói tải về) là Beta. Luồng CSR để agent xin chứng chỉ client là Development. Truyền tải: WebSocket hoặc HTTP polling (mặc định 30 s) [46].
- Supervisor: **alpha**. Đã có: nhận và báo cấu hình từ xa, báo effective config, lệnh restart, health, tự báo telemetry, nhận connection settings, báo component có sẵn. **Chưa có:** nhận gói và báo trạng thái gói (#47272), cập nhật binary Collector (#33947), lọc hay hạn chế cấu hình (#24310) [47]. Theo CNCF (7/2026), Supervisor ghi cấu hình mới, khởi động lại Collector, và quay về cấu hình tốt gần nhất nếu cấu hình mới không chạy [56].
- OpAMP extension: **alpha**, chỉ đọc (báo cấu hình, health, heartbeat); restart qua `SIGHUP`, **không hỗ trợ trên Windows** và làm Collector lỗi khởi động nếu bật ở đó; cấu hình hỏng sau restart thì Collector nằm chết tới khi có người khởi động lại [48].
- Có sản phẩm dùng thật: Bindplane quản lý fleet Collector bằng OpAMP, telemetry đi thẳng tới đích và Collector vẫn chạy khi mất server; Collector tự build cần opamp extension, healthcheck, snapshotprocessor; OpAMP Gateway extension còn alpha (theo tóm tắt tìm kiếm tài liệu Google Cloud và blog Bindplane) [83]. Nike trình bày triển khai OpAMP ở KubeCon NA 2025 [56].
- FIM: không tìm thấy receiver FIM trong Collector; gần nhất là `filestats` (beta) chỉ đọc metadata tệp (kích thước, thời gian), không băm nội dung [84].

### 4.3 Vector và Fluent Bit

**Sự thật:**

- Vector (MPL-2.0, Datadog duy trì) [60b]. End-to-end acknowledgement có ở `http_server`, `kafka`, `aws_sqs`; `socket` không có; Vector cảnh báo "silent data loss may occur" khi sink cần ack mà nguồn không có [57]. Nguồn `syslog`: "acknowledgements: no" [59]. Nguồn `file`: "delivery: best effort", checkpoint "after each successful read" [60].
- Disk buffer của Vector: sync mỗi 500 ms, tối thiểu ~256 MiB, `when_full` mặc định `block`; `overflow` "not yet suitable for production workloads" [58].
- Fluent Bit: buffer `filesystem` qua mmap; `storage.total_limit_size` theo output, chạm giới hạn thì **bỏ chunk cũ nhất**; `memrb` bỏ dữ liệu cũ âm thầm; tài liệu có nhắc tính năng cần Fluent Bit 5.1 [61]. Có dự án fluent-opamp [56].

### 4.4 Bảng năng lực: "agent kiểu Wazuh" so với OTel Collector + OpAMP (12/2026)

Wazuh liệt kê các ca dùng: đánh giá cấu hình, phát hiện mã độc, FIM, phân tích log, phát hiện lỗ hổng, phản ứng sự cố, an ninh container (bản 4.14.11 trong mục lục release notes) [82].

| Năng lực | OTel Collector + OpAMP | Mức sẵn sàng | Nguồn |
|---|---|---|---|
| Thu log tệp Linux/Windows | `filelog` + `file_storage` | Beta, dùng được | [52] |
| Windows Event Log | `windowseventlog` + bookmark | Beta, dùng được; cần `ignore_channel_errors` | [53] |
| Đệm đĩa, không mất khi Collector chết | persistent queue | Được, nhưng phải đặt `block_on_overflow: true` và `max_elapsed_time: 0` | [55] |
| Cấu hình từ xa, quay về bản tốt | Supervisor | Alpha | [47][56] |
| Health, effective config, danh sách component | Supervisor/extension | Alpha | [47][48] |
| Nâng cấp agent từ xa | Đặc tả có Packages (Beta); Supervisor chưa hiện thực | **Chưa có** | [46][47] |
| Cấp và xoay chứng chỉ client | CSR flow | Development | [46] |
| Restart từ xa trên Windows | Qua Supervisor; extension không hỗ trợ | Hạn chế | [47][48] |
| FIM (băm, phát hiện thay đổi) | Không có | **Không có** | [84] |
| Inventory phần mềm, phần cứng | `osquery` receiver (cần osqueryd) | Alpha | [54] |
| SCA, lỗ hổng, phản ứng chủ động | Không có thành phần tương ứng | **Không có** (suy luận từ danh sách component) | [84] |

**Suy luận:** OTel Collector + Supervisor + máy chủ OpAMP tự viết bằng Go thay được phần "thu log có quản lý" của agent Wazuh: cấu hình từ xa, giám sát sức khoẻ, Windows Event Log, đệm bền. Phần còn thiếu là nâng cấp từ xa, FIM, inventory và SCA. Collector cho phép viết receiver riêng, nên FIM và inventory có thể là component Go riêng trong bản Collector tự build, thay vì một agent riêng. osquery có bảng sự kiện tệp; theo hiểu biết của người viết đây là cách nhiều đội làm FIM, nhưng đợt này chưa kiểm tài liệu osquery.

**Khuyến nghị (ảnh hưởng quyết định "tự viết agent"):**

1. **Không tự viết agent từ đầu ở MVP.** Phát hành "mini-siem collector" là bản build OTel Collector contrib rút gọn (chỉ receiver cần, exporter `otlphttp` hoặc HTTP NDJSON về Ingest Gateway), chạy dưới Supervisor, cùng một máy chủ OpAMP trong control plane (thư viện opamp-go). Danh tính là chứng chỉ client mTLS cấp lúc đăng ký, khớp quy tắc "tenant từ danh tính kết nối".
2. **Nâng cấp:** trong lúc Supervisor chưa có packages [47], dùng trình cài đặt của hệ điều hành (MSI, deb/rpm) cùng kho gói riêng, và báo phiên bản qua OpAMP (`AgentDescription`). Theo dõi #33947.
3. **FIM và inventory:** để sau MVP. Thứ tự thử: (a) osquery + `osquery` receiver; (b) receiver Go tự viết (theo dõi tệp + băm SHA-256, inventory gói). Chỉ cân nhắc agent riêng khi cần phản ứng chủ động trên máy, và khi đó tái dùng hợp đồng của EXT Agent bên ext_edr thay vì làm agent thứ hai.
4. **Vector:** không dùng làm edge collector có quản lý, vì không có fleet management và nguồn syslog không có ack [57][59]. Nếu khách hàng đã có Vector, nhận qua sink HTTP vào Gateway, sink HTTP có ack theo mã trả về.
5. **Ghi rõ ranh giới "0 mất":** bắt đầu từ Ack của Gateway. UDP syslog và TCP syslog thường không có ack mức ứng dụng (HLD 8.1 đã ghi), và receiver syslog của OTel cũng không có [51].

## 5. Động cơ phát hiện

### 5.1 Sigma

**Sự thật:**

- Đặc tả luật Sigma 2.1.0 (02/08/2025): `logsource` gồm `category`/`product`/`service`; `detection` gồm các search-identifier (map nối AND, list nối OR) và `condition`; modifier nối bằng `|`. Taxonomy mặc định `sigma` (tên trường theo nguồn, với Windows lấy theo EventViewer); bộ chuyển đổi ánh xạ trường qua cấu hình [62].
- Correlation: `event_count`, `value_count`, `temporal`, `temporal_ordered`, cộng `value_sum`, `value_avg`, `value_median`, `value_percentile` ("not yet implemented by every backend"); trường `rules`, `group-by` (dạng `group_by` bị bỏ qua âm thầm), `timespan`, `condition`, `aliases`, `generate`. Ví dụ dùng bucket cố định (`bin _time span=5m`). Correlation hiện chỉ có ở SPL, ES|QL, Loki, SQL, OpenSearch; `temporal_ordered` chỉ SQLite làm [63].
- Backend ClickHouse của tổ chức clicksiem có trên danh sách, trạng thái "Testing"; backend SQL chính thức duy nhất là SQLite ("Testing") [64]. Gói `pysigma-backend-clickhouse` 0.1.x, bản 0.1.0 ghi "not production ready" [65].
- RunReveal chạy hai loại: SQL theo lịch (cron, tham số `{from:DateTime}`, `{to:DateTime}`) và Sigma dạng stream, không truy vấn được dữ liệu lịch sử; Sigma chỉ khớp trường mà pipeline đã trích [28][29].

**Suy luận:** phần khó của Sigma → ClickHouse không phải cú pháp mà là ánh xạ taxonomy Sigma (tên trường Sysmon, Windows) sang cột OCSF của mini-siem, và correlation. Backend có sẵn quá non để dựa vào.

**Khuyến nghị:** tự viết trình biên dịch Sigma → SQL ClickHouse trong Go (Detection Engine đã viết bằng Go), lấy bộ luật SigmaHQ làm ca kiểm thử chuyển đổi. Bảng ánh xạ `logsource` → `class_uid` và trường Sigma → cột OCSF là dữ liệu có phiên bản. Luật không ánh xạ được thì từ chối lúc biên dịch, không chạy với trường rỗng.

### 5.2 Streaming hay truy vấn theo lịch

**Sự thật:**

- Flink 2.3: watermark(t) khẳng định event time đã tới t; toán tử nhiều đầu vào lấy watermark nhỏ nhất; độ trễ đổi lấy độ đầy đủ [66]. "By default, late elements are dropped when the watermark is past the end of the window"; có `allowedLateness`, `sideOutputLateData`; late firing sinh kết quả cập nhật, phía sau phải khử trùng [67]. Flink CEP: sắp xếp theo watermark, phần tử muộn bị bỏ hoặc vào side output; mẫu trên luồng không khoá chạy với độ song song 1 [68].
- Elastic: "Additional look-back time" nên ít nhất 1 phút; vùng chồng lấn "doesn't create duplicate alerts"; timestamp override (ví dụ `event.ingested`) "can prevent missing alerts from ingestion delays"; tối đa 100 cảnh báo mỗi lần chạy [69].
- RunReveal: "Use `receivedAt` for all time-based filtering and queries" [29]; bảng `scheduled_query_runs` lưu kết quả, thời gian chạy, số dòng mỗi lần [29 qua tóm tắt tìm kiếm].

**Suy luận:** cửa sổ theo `ingest_time` của mini-siem (HLD 8.4) cùng hướng với Elastic và RunReveal: không sót vì log đến muộn theo `time`, đổi lại luật ngưỡng nhìn lùi theo `time` phải xử lý nhóm vắt qua ranh giới cửa sổ, và HLD bước 3 đã làm điều này. Rủi ro còn lại là **khả năng hiển thị**, không phải trễ nguồn: dòng có `ingest_time` = T (gán lúc MV chạy) có thể chỉ đọc được sau T + thời gian INSERT + độ trễ replica (1.7). `safety_lag` cố định 60 s không bảo đảm điều này khi ClickHouse chậm.

**Khuyến nghị:**

- **Watermark thay `safety_lag` cố định:** mỗi Event Sink công bố "thời điểm bắt đầu của INSERT đang chạy cũ nhất" (hoặc `now` khi rảnh) vào PostgreSQL hay Kafka; watermark W = min trên mọi sink (giống luật min của Flink [66]); cửa sổ là `[checkpoint, W − biên)`. Khi sink treo, W đứng yên, luật chờ chứ không bỏ qua. Ghi khoảng trống khi W đứng quá ngưỡng.
- **Luật tức thời:** chuyển khỏi `mv_signals` sang một bộ khớp Go đọc `events.norm` (consumer group riêng; HLD đã có Correlation Engine đọc topic này). Bộ khớp biên dịch luật một sự kiện (Sigma không correlation) thành hàm Go, tải luật nóng theo tenant, ghi `signals` qua Kafka. Lỗi luật chỉ làm chậm phát hiện, không làm dừng ghi kho (1.5). Giữ `mv_signals` là phương án B chỉ khi đo cho thấy bộ khớp Go không theo kịp 100k EPS.
- **Correlation:** biên dịch `event_count` và `value_count` thành SQL theo lịch với cửa sổ trượt `[to − timespan, to]` chạy mỗi `interval`, khoá cảnh báo tất định `(rule_version, tenant, group-by, bucket)` để chạy chồng không sinh trùng (cách Elastic làm với vùng chồng lấn [69]). `temporal_ordered` để sau.

### 5.3 Khử trùng, suppression, risk-based alerting

**Sự thật:**

- Splunk ES (theo tóm tắt tìm kiếm, tài liệu 7.x; trang 8.x trả 403): risk rule ghi sự kiện rủi ro gắn "risk object" (user, system, other) vào index `risk`; điểm = impact × confidence (ví dụ 80 và 70 → 56); risk incident rule tổng hợp và tạo notable khi tổng điểm vượt ngưỡng, thường chạy mỗi giờ; bản 8.x đổi tên thành "entity", "findings", có điểm rủi ro thực thể trong 7 ngày [70].
- RunReveal: điểm rủi ro 0–100; `signals` (không có kênh thông báo) và `alerts` (có kênh) là view trên bảng `detections`; lưu phát hiện cạnh log để làm giàu lùi không cần xử lý lại; khoảng 10.000 phát hiện mỗi giờ [29][30].

**Khuyến nghị:** ba tầng dữ liệu: `signals` (mọi khớp, rẻ, không thông báo) → `alerts` (sau suppression theo `(rule, tenant, khoá nhóm)` trong cửa sổ) → điểm rủi ro theo thực thể (user, host, IP) cộng dồn trong N ngày, luật tương quan rủi ro tạo vụ việc. Gắn `risk_score` và MITRE technique ở siêu dữ liệu luật ngay từ đầu, vì thêm sau phải sửa mọi luật.

### 5.4 Detection-as-code và kiểm thử luật

**Sự thật:**

- Atomic Red Team: 1950 atomic, giấy phép MIT, chạy bằng Invoke-AtomicRedTeam [71].
- OTRF Security-Datasets: dữ liệu độc hại và lành tính để kiểm thử phát hiện; trang ghi giấy phép không thống nhất (MIT ở thanh bên, GPL-3.0 trong README) [72].
- EVTX-ATTACK-SAMPLES: khoảng 200 tệp EVTX xếp theo tactic ATT&CK, ánh xạ tới mức technique (không tới procedure), GPL-3.0 [73].

**Khuyến nghị:** mỗi luật trong Git có (a) mẫu dương tính lấy từ EVTX-ATTACK-SAMPLES hoặc Security-Datasets đã qua chính Normalizer của mini-siem, (b) mẫu âm tính, (c) kết quả mong đợi. CI nạp mẫu vào ClickHouse testcontainer và chạy SQL đã biên dịch. Atomic Red Team chạy định kỳ trên lab Windows có collector thật để kiểm cả đường thu. Dữ liệu GPL chỉ dùng làm fixture kiểm thử, không đóng gói vào sản phẩm; cần pháp chế xác nhận.

## 6. OCSF

**Sự thật:**

- Bản 1.10 (20/11/2026), 1.9.0 (03/08/2026), 1.8.0 (18/03/2026), 1.7.0 (14/11/2025) [75]. Trình duyệt lược đồ 1.10.0: 8 category, 80 event class (kể cả lớp deprecated), 16 profile, 3 extension (Linux, Windows, macOS) [74]. 1.10 thêm lớp `dns_zone_transfer_activity`, profile `physical_site` [75].
- Khái niệm: class (`class_uid`), category, object, attribute (mức yêu cầu đặt theo class), profile là "dynamic mix-in class of attributes", extension có dải UID riêng; `unmapped` giữ trường đã parse nhưng chưa ánh xạ; `raw_data` giữ bản gốc; `observables` là mảng (name, value, type_id) để tìm chỉ báo ở một chỗ; `type_uid = class_uid × 100 + activity_id`; OCSF "agnostic to storage format" [76].
- Amazon Security Lake: nguồn AWS gốc chuyển sang OCSF, nguồn tuỳ chỉnh phải theo OCSF và Parquet; bảng định danh nguồn ghi `metadata.version` là `1.0.0-rc.2` (phiên bản 1) và `1.1.0` (phiên bản 2) [77].
- Splunk: lệnh SPL2 `ocsf`/`to_ocsf` trong Edge Processor (Splunk Cloud 9.2.2406+), danh sách sourcetype được hỗ trợ có hạn, ngoài danh sách thì rơi vào lớp chung "Application Error"; add-on OCSF-CIM (Splunkbase 6841) để dùng dữ liệu OCSF với CIM (theo tóm tắt tìm kiếm) [78].
- Elastic giữ ECS; tích hợp Amazon Security Lake theo OCSF 1.1.0, ánh xạ nông với đối tượng lồng sâu (theo tóm tắt tìm kiếm) [79]. Không tìm thấy bảng ánh xạ ECS ↔ OCSF chính thức của OCSF hay Elastic; chỉ có hướng dẫn của bên thứ ba (Tenzir) [79].
- ClickHouse Security dùng lược đồ "similar to OCSF" nhưng có chủ kiến hơn, kèm log gốc [28].

**Suy luận (ưu, nhược khi OCSF là lược đồ lưu trữ chính):**

| Ưu | Nhược |
|---|---|
| Từ vựng chung cho parser, luật, UI; `class_uid`/`activity_id` là số, nén và lọc tốt | Cấu trúc lồng sâu (`src_endpoint.ip`, `actor.process.file.hashes[]`) phải làm phẳng thành cột; tên cột tự đặt nên không còn "đúng OCSF" khi xuất ra |
| `observables` khớp tự nhiên với đối chiếu IoC | Ba bản mỗi năm [75]; Security Lake vẫn ở 1.1.0 [77]: sản phẩm thật chạy sau đặc tả nhiều phiên bản |
| `unmapped` và `raw_data` cho phép ánh xạ lại sau | Sigma dùng taxonomy riêng, cần lớp ánh xạ thứ hai (5.1) |
| Profile và extension cho trường riêng mà không sửa lõi [76] | Mức yêu cầu theo class, khó ép bằng một lược đồ bảng chung |

**Khuyến nghị:** OCSF là **mô hình ngữ nghĩa và hợp đồng** của `events.norm` (protobuf `siem.event.v1`), ghim một phiên bản (đề xuất 1.8 hoặc 1.10, chốt trong ADR) và ghi `metadata.version` vào mỗi dòng. Bảng ClickHouse là phép chiếu phẳng của hợp đồng đó (1.3). Nâng phiên bản OCSF là thay đổi hợp đồng (RFC + ADR theo `CLAUDE.md`). Xuất ra ngoài (Security Lake, SIEM khác) thì dựng lại cấu trúc lồng từ cột và map. Không viết ánh xạ ECS → OCSF tổng quát; mỗi parser ánh xạ thẳng từ định dạng nguồn sang OCSF.

## 7. Kiểm chứng độ tin cậy dữ liệu

**Sự thật:**

- Chaperone của Uber (08/12/2016, theo tóm tắt tìm kiếm; trang gốc trả 429): kiểm toán Kafka nhiều trung tâm dữ liệu ở từng tầng; cửa sổ tumbling 10 phút theo **event time nhúng trong bản ghi** để mọi tầng đếm cùng một bản ghi vào cùng cửa sổ; yêu cầu "đếm mỗi bản ghi đúng một lần"; khoảng một nghìn tỉ bản ghi mỗi ngày; repo nay đã lưu trữ, không còn duy trì [80].
- SRE Workbook: SLO cho pipeline gồm freshness, correctness, completeness. Spotify định nghĩa completeness là "the percentage of events that are delivered after they are successfully published", đối soát số đã publish và đã giao hằng ngày. Mỗi tầng tự báo ổn vẫn có thể làm rơi dữ liệu âm thầm, nên phải đo end-to-end; "golden data" để kiểm tính đúng; canary chạy song song ở chế độ không ghi; "Stale data is almost always better than incorrect data" [81].
- Jepsen: chèn lỗi gồm crash một hay nhiều nút, tạm dừng tiến trình, chia cắt mạng, thay đổi thành viên, nhảy đồng hồ; dùng Elle để phân tích lịch sử [45].

**Khuyến nghị cho mini-siem:**

1. **Đối soát đếm:** Gateway ghi bộ đếm đã Ack theo `(tenant, source, phút của received_at)` vào topic `audit.counts`. Event Sink ghi bộ đếm đã INSERT thành công (sau quorum) theo cùng khoá, đếm cả bản ghi vào DLQ. Bộ đối soát so hai phía sau một khoảng ân hạn và báo `missing` và `extra`. Khoá theo `received_at` (do Gateway gán) để hai tầng đếm cùng một bản ghi vào cùng cửa sổ, đúng nguyên tắc của Chaperone [80].
2. **Đo trùng:** `event_uid` tất định (Gateway gán, HLD 8.1 bước 4); chỉ số `count() − uniqExact(event_uid)` theo tenant/ngày.
3. **Canary:** mỗi Gateway (và mỗi collector có quản lý) gửi sự kiện tổng hợp có số thứ tự cho một tenant hệ thống mỗi giây; một job tìm lỗ hổng số thứ tự và đo độ trễ từ Ack tới hiển thị trong ClickHouse. Đây cũng là SLI freshness [81]. Thêm một luật canary khớp sự kiện canary để đo độ trễ phát hiện.
4. **Chaos test (F-xx, chạy trong lab Compose hoặc k8s):** `kill -9` Event Sink giữa INSERT; tắt một broker (và hai broker để kiểm `min.insync.replicas`); chia cắt mạng giữa Sink và một shard (toxiproxy); tắt replica ClickHouse đang nhận INSERT; mất một nút Keeper; đầy đĩa Kafka; lô có bản ghi hỏng giữa hai lô tốt (ca VM-6 của HLD). Tiêu chí: đối soát `missing = 0`, trùng trong ngưỡng, canary không có lỗ hổng.
5. **Golden data cho Normalizer:** bộ mẫu cố định → OCSF mong đợi, so trong CI; canary phiên bản Normalizer mới chạy ở chế độ không ghi và so đầu ra với bản đang chạy [81].

## Đánh giá thiết kế hiện tại của mini-siem

| Lựa chọn (Bối cảnh, HLD) | Đánh giá | Lý do, nguồn |
|---|---|---|
| Ingest Gateway: syslog UDP/TCP/TLS, RELP, HTTP NDJSON; tenant từ danh tính kết nối | **Giữ** | Đúng ranh giới tin cậy. Ghi rõ "0 mất" chỉ cho kênh có ack (RELP, HTTP); UDP/TCP thường là best-effort [51][57] |
| Ack sau khi Kafka xác nhận | **Giữ, bổ sung** | `acks=all` + idempotent là mặc định [32], nhưng phải đặt tường minh; `min.insync.replicas=2` ở mọi topic (mặc định là 1) [33]; broker ở ba miền lỗi vì Kafka không fsync mỗi lần ghi [34] |
| Kafka `ingest.raw`, khoá `tenant_id\|source_id`, 48 partition | **Giữ, cần đo** | 48 đủ cho 100k EPS; nguồn nóng cần bucket theo nguồn (3.2). Hạn mức tenant ở Gateway vì quota Kafka theo principal [35] |
| Kafka (Apache) so với Redpanda/WarpStream/AutoMQ | **Giữ Apache Kafka 4.x** | Giấy phép Redpanda 26.3 (50 nhân, điều khoản dịch vụ) và WarpStream BYOC không hợp tự vận hành [41][42][44] |
| Normalizer Go, OCSF, GeoIP/IoC | **Giữ** | Ghim phiên bản OCSF, ghi `metadata.version`, giữ `unmapped`, `raw_data`, `observables` [76][77] |
| Event Sink INSERT lô vào `events_raw` (Null) → MV → `events` | **Giữ mẫu, đổi chi tiết** | Mẫu có tiền lệ [1]. Đổi: ghi thẳng bảng local từng shard, không qua `Distributed` nền [22b]; `insert_quorum`; đặt tường minh `async_insert`, `deduplicate_insert` vì mặc định 26.x đã đổi [9][11]; lô một partition chỉ khoảng 2.000 dòng và khoảng 24 INSERT/s, nên đo async insert (1.6) [19] |
| `insert_deduplication_token` = băm (topic, partition, offset) | **Giữ** | Đúng cơ chế [18]; MV đích cũng được khử trùng từ 26.2 [18]. Kiểm cửa sổ khử trùng ≥ thời gian thử lại; gỡ ghi chú "kiểm chứng với MV" sau khi có test |
| `tenant_id` đầu ORDER BY | **Giữ** | Khuyến nghị chính thức [27]; thêm `toStartOfHour(time)` theo mẫu ClickStack [5] |
| Row policy theo tenant | **Giữ làm lớp 2, không phải lớp duy nhất** | Chỉ an toàn với tài khoản chỉ đọc; mặc định user không policy thấy hết; phải đặt trên bảng local; `serialize_query_plan = 0` [23][24] |
| TTL theo gói tenant | **Đổi** | `ttl_only_drop_parts` chỉ xoá part khi mọi dòng hết hạn [1][21]; part trộn nhiều gói giữ dữ liệu quá hạn. Phân vùng `(storage_class, toDate(ingest_time))` (1.3) |
| ClickHouse 2 shard × 2 replica + Keeper | **Giữ, cần đo** | FortiSIEM cũng dùng 2×2 [31]; Keeper cần 3 nút cho quorum; đo INSERT có text index ở 100k EPS (thông lượng có thể giảm khoảng 50%) [8] |
| Luật theo lịch: `FOR UPDATE SKIP LOCKED`, cửa sổ `ingest_time − safety_lag` | **Giữ, đổi `safety_lag` thành watermark** | Cùng hướng RunReveal, Elastic [29][69]; `safety_lag` cố định không tính độ trễ replica [22b]; watermark min theo sink (5.2) |
| Luật tức thời bằng một MV gom mọi luật ghi `signals` | **Đổi** | INSERT không nguyên tử với MV, MV lỗi làm INSERT lỗi [15][16]; MV chỉ thấy một khối [14]; chuyển sang bộ khớp Go đọc `events.norm` (5.2) |
| Sigma → SQL | **Giữ, tự viết trình biên dịch** | Backend ClickHouse sẵn có chỉ "Testing", 0.1.x [64][65]; phần chính là ánh xạ taxonomy → OCSF [62] |
| Đối chiếu lùi IoC | **Giữ** | `observables` + text index tokenizer `array` [5][7]; chạy trong workload ưu tiên thấp [26] |
| Mục tiêu 50k/100k EPS | **Cần đo** | LogHouse một cụm 5 nút > 1M dòng/s [1]; Uber ~300K/s mỗi nút [4]; nhưng text index, MV và lô nhỏ làm giảm con số này |
| 0 mất sau Ack | **Cần đo** | Cần đối soát end-to-end, canary, chaos test (mục 7) [80][81] |
| Tra cứu 24 giờ p95 < 3 s | **Cần đo** | Uber báo vài giây cho cửa sổ < 1 ngày [4]; LogHouse p50 khoảng 1 phút do truy vấn quét toàn bộ [1]. Phụ thuộc khoá sắp xếp, text index, workload scheduling |
| Vector làm edge collector | **Đổi** | Nguồn syslog không ack [59], không có quản lý fleet; dùng OTel Collector + Supervisor + máy chủ OpAMP (mục 4) [47][56] |

## Câu hỏi còn mở

1. **Mặc định thật của 26.x trên bản sẽ chạy:** `async_insert` (release notes Cloud 26.4 và trang chiến lược INSERT nói khác nhau [11][19]), `max_replica_delay_for_distributed_queries`, `max_partitions_per_insert_block`, `replicated_deduplication_window(_seconds)`. Kiểm bằng `system.settings` trên bản ClickHouse chốt cho lab; câu trả lời có thể đổi phương án ở 1.6.
2. **Chi phí text index ở 100k EPS** với dữ liệu `loggen` thật: thông lượng INSERT, dung lượng, p95 tra cứu. Nếu giảm 50% như benchmark [8], cần thêm nút hoặc bỏ `idx_raw`.
3. **JSON có typed path so với `Map`** cho thuộc tính riêng của lớp OCSF: đo kích thước, thời gian INSERT, truy vấn một khoá.
4. **Số phân vùng và part** khi phân vùng theo `(storage_class, ngày)`: có chạm "too many parts" ở đỉnh không; có nên tách bảng theo lớp lưu trữ thay vì phân vùng.
5. **Đổi gói giữa chừng:** dòng đã ghi giữ `retention_days` cũ. Cần quy tắc sản phẩm (áp cho dữ liệu mới, hay chạy `ALTER ... UPDATE`/xoá theo tenant).
6. **Giấy phép Redpanda:** trang tài liệu (Community Edition License, 50 nhân) và `bsl.md` trên GitHub (BSL) ghi khác nhau [41][42]. Chỉ quan trọng nếu xét lại Kafka.
7. **OpAMP:** thời điểm Supervisor hỗ trợ packages (#47272, #33947) và restart trên Windows; độ ổn định của CSR flow. Hai điểm này quyết định lúc nào bỏ trình cài đặt riêng.
8. **FIM:** osquery (chưa kiểm tài liệu ở đợt này) so với receiver Go tự viết; yêu cầu thật của khách hàng MSSP về FIM, inventory, SCA.
9. **Giấy phép dữ liệu kiểm thử:** Security-Datasets ghi hai giấy phép [72]; EVTX-ATTACK-SAMPLES là GPL-3.0 [73].
10. **Hiệu năng bộ khớp Go cho luật tức thời** ở 100k EPS với vài nghìn luật trên nhiều tenant, so với `mv_signals`.

## Nguồn

Ngày truy cập chung: 11/12/2026. "TT" = chỉ đọc qua tóm tắt kết quả tìm kiếm, chưa mở trang gốc.

1. ClickHouse Blog, "How we Built a 19 PiB Logging Platform with ClickHouse and Saved Millions", 26/03/2024. https://clickhouse.com/blog/building-a-logging-platform-with-clickhouse-and-saving-millions-over-datadog
2. ClickHouse Blog, "Scaling our Observability platform beyond 100 Petabytes by embracing wide events and replacing OTel", 19/06/2025. https://clickhouse.com/blog/scaling-observability-beyond-100pb-wide-events-replacing-otel
3. Cloudflare Blog, "Log analytics using ClickHouse", 02/09/2022. https://blog.cloudflare.com/log-analytics-using-clickhouse/
4. Uber Engineering, "Fast and Reliable Schema-Agnostic Log Analytics Platform", 19/02/2021. https://www.uber.com/en-GB/blog/logging/
5. ClickHouse Docs, ClickStack schemas (`otel_logs`). https://clickhouse.com/docs/use-cases/observability/clickstack/ingesting-data/schemas
6. ClickHouse Docs, JSON data type. https://clickhouse.com/docs/sql-reference/data-types/newjson
7. ClickHouse Docs, Full-text search with text indexes (GA từ 26.2). https://clickhouse.com/docs/engines/table-engines/mergetree-family/invertedindexes
8. ClickHouse Blog, "Full-text search is now GA", 10/03/2026. https://clickhouse.com/blog/full-text-search-ga-release
9. ClickHouse Changelog 26.2. https://clickhouse.com/docs/changelogs/26.2
10. ClickHouse Blog, "ClickHouse release 26.2". https://clickhouse.com/blog/clickhouse-release-26-02
11. ClickHouse Cloud release notes 26.4. https://clickhouse.com/docs/resources/changelogs/cloud/release-notes/26_4
12. ClickHouse Changelog (mục 26.11, 24/11/2026). https://clickhouse.com/docs/whats-new/changelog
13. ClickHouse Docs, Data skipping indexes. https://clickhouse.com/docs/optimize/skipping-indexes
14. ClickHouse Docs, Incremental materialized view. https://clickhouse.com/docs/materialized-view/incremental-materialized-view
15. ClickHouse Knowledge Base, "Are materialized views inserted asynchronously?". https://clickhouse.com/docs/resources/support-center/knowledge-base/materialized-views/are-materialized-views-inserted-asynchronously
16. ClickHouse Docs, Session settings: materialized views (`materialized_views_ignore_errors`) (TT). https://clickhouse.com/docs/reference/settings/session-settings/materialized-views
17. ClickHouse Docs, Asynchronous inserts. https://clickhouse.com/docs/optimize/asynchronous-inserts
18. ClickHouse Docs, Deduplicating inserts on retries. https://clickhouse.com/docs/guides/developer/deduplicating-inserts-on-retries
19. ClickHouse Docs, Selecting an insert strategy. https://clickhouse.com/docs/best-practices/selecting-an-insert-strategy
20. ClickHouse Docs, ReplacingMergeTree guide. https://clickhouse.com/docs/guides/replacing-merge-tree
21. ClickHouse Docs, Manage data with TTL. https://clickhouse.com/docs/guides/developer/ttl
22. ClickHouse Docs, Separation of storage and compute. https://clickhouse.com/docs/guides/separation-storage-compute
22b. ClickHouse Docs, Distributed table engine. https://clickhouse.com/docs/engines/table-engines/special/distributed
22c. ClickHouse Docs, `insert_quorum` settings (TT). https://clickhouse.com/docs/reference/settings/session-settings/insert-quorum
23. ClickHouse Docs, Access control and account management. https://clickhouse.com/docs/operations/access-rights
24. ClickHouse Docs, CREATE ROW POLICY. https://clickhouse.com/docs/sql-reference/statements/create/row-policy
25. ClickHouse Docs, Quotas. https://clickhouse.com/docs/operations/quotas
26. ClickHouse Docs, Workload scheduling. https://clickhouse.com/docs/operations/workload-scheduling
27. ClickHouse Docs, Multi-tenancy (Cloud best practices). https://clickhouse.com/docs/cloud/bestpractices/multi-tenancy
28. ClickHouse Blog, ClickHouse Security agentic SIEM overview, 26/11/2026. https://clickhouse.com/blog/clickhouse-security-agentic-siem-overview
29. RunReveal Docs, Detections. https://docs.runreveal.com/detections
30. RunReveal Blog, "Scaling Detection Engineering: How We Built a Better Alert System", 09/09/2025. https://blog.runreveal.com/scaling-detection-engineering-better-alert-system/
31. Fortinet Docs, FortiSIEM 7.0.2 Reference Architecture using ClickHouse: ClickHouse overview. https://docs.fortinet.com/document/fortisiem/7.0.2/fortisiem-reference-architecture-using-clickhouse/522282/clickhouse-overview
32. Apache Kafka 4.4 Docs, Producer configs. https://kafka.apache.org/44/configuration/producer-configs/
33. Apache Kafka 4.4 Docs, Topic configs. https://kafka.apache.org/44/configuration/topic-configs/
34. Apache Kafka 4.4 Docs, Design. https://kafka.apache.org/44/design/design/
35. Apache Kafka 4.4 Docs, Multi-tenancy. https://kafka.apache.org/44/operations/multi-tenancy/
36. Apache Kafka Blog, release announcements 2026. https://kafka.apache.org/blog/releases/
37. Apache Kafka 4.4.0 Release Announcement, 22/10/2026. https://kafka.apache.org/blog/2026/10/22/apache-kafka-4.4.0-release-announcement/
38. Apache Kafka 4.0.0 Release Announcement, 18/03/2025. https://kafka.apache.org/blog/2025/03/18/apache-kafka-4.0.0-release-announcement/
39. KIP-405: Kafka Tiered Storage. https://cwiki.apache.org/confluence/display/KAFKA/KIP-405%3A+Kafka+Tiered+Storage
40. franz-go (GitHub, BSD-3-Clause). https://github.com/twmb/franz-go
41. Redpanda Docs 26.3, Licenses and Enterprise Features. https://docs.redpanda.com/current/get-started/licensing/overview/
42. Redpanda GitHub, `licenses/bsl.md` (nhánh dev). https://raw.githubusercontent.com/redpanda-data/redpanda/dev/licenses/bsl.md
43. AutoMQ (GitHub, Apache 2.0). https://github.com/AutoMQ/automq
44. WarpStream Docs, tổng quan; Agent configuration reference (TT). https://docs.warpstream.com/warpstream ; https://docs.warpstream.com/warpstream/reference/agent-configuration
45. Jepsen, "Redpanda 21.10.1", 29/04/2022. https://jepsen.io/analyses/redpanda-21.10.1
46. OpAMP Specification (Status: Beta). https://github.com/open-telemetry/opamp-spec/blob/main/specification.md
47. OpenTelemetry Collector contrib, OpAMP Supervisor README. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/cmd/opampsupervisor
48. OpenTelemetry Collector contrib, OpAMP extension README. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/extension/opampextension
49. OpenTelemetry Docs, Collector management. https://opentelemetry.io/docs/collector/management/
50. OpenTelemetry Collector releases (v0.167.0, 11/12/2026). https://github.com/open-telemetry/opentelemetry-collector-releases/releases
51. Collector contrib, syslog receiver. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/syslogreceiver
52. Collector contrib, filelog receiver. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/filelogreceiver
53. Collector contrib, windowseventlog receiver. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/windowseventlogreceiver
54. Collector contrib, osquery receiver. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/osqueryreceiver
55. OpenTelemetry Collector, exporterhelper README (sending queue, persistent queue). https://github.com/open-telemetry/opentelemetry-collector/blob/main/exporter/exporterhelper/README.md
56. CNCF Blog, "Operating OpenTelemetry at scale with OpAMP", 13/07/2026. https://www.cncf.io/blog/2026/07/13/operating-opentelemetry-at-scale-with-opamp/
57. Vector Docs, End-to-end acknowledgements. https://vector.dev/docs/architecture/end-to-end-acknowledgements/
58. Vector Docs, Buffering model. https://vector.dev/docs/architecture/buffering-model/
59. Vector Docs, syslog source. https://vector.dev/docs/reference/configuration/sources/syslog/
60. Vector Docs, file source. https://vector.dev/docs/reference/configuration/sources/file/
60b. Vector (GitHub, MPL-2.0). https://github.com/vectordotdev/vector
61. Fluent Bit Docs, Buffering and storage. https://docs.fluentbit.io/manual/administration/buffering-and-storage
62. Sigma Rules Specification 2.1.0, 02/08/2025. https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
63. SigmaHQ Docs, Correlations. https://sigmahq.io/docs/meta/correlations.html
64. SigmaHQ Docs, Backends. https://sigmahq.io/docs/digging-deeper/backends.html
65. PyPI, pysigma-backend-clickhouse 0.1.0, 0.1.1 (TT). https://pypi.org/project/pysigma-backend-clickhouse/0.1.1/
66. Apache Flink 2.3 Docs, Timely stream processing. https://nightlies.apache.org/flink/flink-docs-stable/docs/concepts/time/
67. Apache Flink 2.3 Docs, Windows (Allowed lateness). https://nightlies.apache.org/flink/flink-docs-stable/docs/dev/datastream/operators/windows/
68. Apache Flink 2.3 Docs, FlinkCEP. https://nightlies.apache.org/flink/flink-docs-stable/docs/libs/cep/
69. Elastic Docs, Detection rules: common rule settings. https://www.elastic.co/docs/solutions/security/detect-and-alert/common-rule-settings
70. Splunk Docs, Enterprise Security 7.x "How risk-based alerting works", risk scoring; ES 8.x risk-based alerting (TT, trang gốc trả 403). https://docs.splunk.com/Documentation/ES/7.1.0/RBA/HowRBAWorks ; https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.3/risk-based-alerting
71. Atomic Red Team (GitHub, MIT). https://github.com/redcanaryco/atomic-red-team
72. OTRF Security-Datasets (GitHub). https://github.com/OTRF/Security-Datasets
73. EVTX-ATTACK-SAMPLES (GitHub, GPL-3.0). https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
74. OCSF Schema Browser v1.10.0. https://schema.ocsf.io/
75. OCSF schema releases (1.10, 20/11/2026). https://github.com/ocsf/ocsf-schema/releases
76. OCSF, "Understanding the Open Cybersecurity Schema Framework" (RFC 1.17, 04/2026). https://github.com/ocsf/ocsf-docs/blob/main/overview/understanding-ocsf.md
77. AWS, Amazon Security Lake User Guide: OCSF in Security Lake. https://docs.aws.amazon.com/security-lake/latest/userguide/open-cybersecurity-schema-framework.html
78. Splunk, OCSF translation with Edge Processor; Overview of the OCSF-CIM add-on (TT). https://www.splunk.com/en_us/blog/security/splunk-edge-processor-ocsf-data-translation-security.html ; https://help.splunk.com/en/splunk-enterprise-security-8/common-information-model/8.5/introduction/overview-of-the-ocsf-cim-add-on
79. Elastic, Amazon Security Lake integration; Tenzir, Map to other schemas (bên thứ ba) (TT). https://www.elastic.co/docs/reference/integrations/amazon_security_lake ; https://tenzir.com/docs/guides/normalization/map-to-other-schemas
80. Uber Engineering, "Introducing Chaperone: How Uber Engineering Audits Apache Kafka End-to-End", 08/12/2016 (TT); repo đã lưu trữ. https://eng.uber.com/chaperone-audit-kafka-messages/ ; https://github.com/uber-archive/chaperone
81. Google SRE Workbook, "Data Processing Pipelines". https://sre.google/workbook/data-processing/
82. Wazuh Docs, Use cases (mục lục release notes tới 4.14.11). https://documentation.wazuh.com/current/getting-started/use-cases/index.html
83. Google Cloud Docs, About Bindplane; Bindplane Blog về OpAMP Gateway (TT). https://docs.cloud.google.com/stackdriver/bindplane ; https://bindplane.com/blog/opamp-for-opentelemetry-managing-collector-fleets-and-introducing-the-new-opamp-gateway-extension
84. OpenTelemetry Registry Explorer, filestats receiver (TT; không tìm thấy receiver FIM). https://explorer.opentelemetry.io/collector/components/contrib/filestatsreceiver
