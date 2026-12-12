# RFC-0001. Kho sự kiện dùng cột `JSON` gốc của ClickHouse

- **Trạng thái:** draft
- **Tác giả:** Claude, theo phiên thống nhất thiết kế với ddevtk ngày 12/12/2026
- **Ngày:** 12/12/2026
- **Chạm hợp đồng:** DDL ClickHouse (06-1 mục 6.2), protobuf `events.norm` (06-1 mục 4), danh mục trường của Event Search (06-8 mục 3.1), ánh xạ Sigma (06-9 `mappings/sigma-fields.yaml`)
- **Nguồn:** [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) mục 2 (K-1 đến K-4)

## Tóm tắt

Thay `ocsf_json String` và `unmapped_json String` của bảng `siem.events` bằng hai cột kiểu `JSON` gốc của ClickHouse: `event` giữ toàn bộ đối tượng OCSF, `unmapped` giữ trường parser chưa ánh xạ. Các đường dẫn hay lọc (user, IP, host, tiến trình, URL…) vẫn là cột có kiểu, được khai `SKIP` trong `event` để chỉ lưu một lần. Danh sách cột trích là **một tệp nguồn** (`schema/promoted.yaml`); DDL, MV, struct Go và danh mục trường của Event Search sinh từ tệp đó. Nâng thêm một đường dẫn sau này là `ADD COLUMN … MATERIALIZED`, chỉ đổi metadata. Chưa chốt: cần spike đo với dữ liệu nhiều tenant ở Phase 3.

## Bối cảnh

- 06-1 mục 6.2 lưu sự kiện OCSF đầy đủ ở `ocsf_json String`. Trường ngoài khoảng 20 cột trích được đọc bằng `JSONExtract*` (06-8 mục 3.1), tức là parse lại cả chuỗi JSON của mọi dòng đọc. Analyst SIEM thường lọc theo trường bất kỳ (`firewall_rule.name`, `service.name`, `auth_protocol`), nên đường chậm này là đường thường gặp.
- Thêm một cột trích hiện phải sửa cùng lúc Normalizer, protobuf `events.norm`, DDL và danh mục Event Search, bốn nơi viết tay dễ lệch nhau.
- nano (SIEM Rust trên ClickHouse, đã chạy thật) dùng đúng cách đề xuất: một bảng cho mọi phiên bản OCSF, `event JSON` với khoảng 120 đường dẫn trích có `SKIP`, DDL sinh từ một tệp danh sách có kiểm `--check` trong test, tiến hoá chỉ thêm (báo cáo nano mục 2.1). nano đơn tenant nên chưa chứng minh được cách này ở quy mô hàng trăm tenant.
- NFR bị ảnh hưởng: NFR-06 (truy vấn 24 giờ một tenant p95 < 3 s), NFR-03 (độ trễ tới khi tra cứu được), dung lượng lưu trữ theo gói.

## Mục tiêu, không phải mục tiêu

**Mục tiêu:** đọc một đường dẫn OCSF bất kỳ mà không parse lại cả sự kiện; một nguồn sự thật cho danh sách cột trích; thêm cột trích không viết lại dữ liệu; nhận phiên bản OCSF mới không đổi bảng.

**Không phải mục tiêu:** đổi khoá sắp xếp hay phân vùng (giữ `tenant_id` đầu khoá, `PARTITION BY (storage_class, ngày)`); đổi kiểu IP (giữ `IPv6`); chốt ĐH#12 (RFC chỉ đưa thêm phương án text index vào phép đo); làm giàu trong MV bằng dictionary (không làm, báo cáo nano K-46).

## Đề xuất

### Luồng ghi

```mermaid
flowchart LR
    N["Normalizer: OCSF đã chuẩn hoá"] -->|"events.norm: envelope + event_json + unmapped_json"| S["Event Sink"]
    S -->|"INSERT"| R["siem.events_raw (Null)"]
    R -->|"MV mv_events: CAST AS JSON, trích cột theo promoted.yaml"| E["siem.events"]
```

- Normalizer vẫn gửi chuỗi JSON (protobuf `events.norm` giữ `bytes event_json`, đổi tên từ `ocsf_json`); việc tách subcolumn do ClickHouse làm trong MV.
- Cột trích được **tính trong MV từ `event`**, không do Normalizer điền riêng: một nơi tính, không thể lệch giữa giá trị trong cột và trong JSON.
- `SKIP` chỉ áp cho tập cột trích có từ lúc tạo bảng. Đổi danh sách `SKIP` là `MODIFY COLUMN` kiểu của `event`, viết lại mọi part, nên **cấm**. Đường dẫn nâng thêm về sau là cột `MATERIALIZED` đọc từ `event` và vẫn còn trong `event` (lưu hai lần; chấp nhận được vì số đường nâng thêm nhỏ).

### Đọc lại sự kiện đầy đủ

Vì đường đã `SKIP` không còn trong `event`, hợp đồng đọc (06-1 mục 7) ghép lại đối tượng OCSF từ `event` cộng các cột trích. Hàm ghép sinh từ `promoted.yaml` cùng lúc với DDL, nên không thể quên một trường.

### Tệp nguồn `schema/promoted.yaml`

```yaml
# Mỗi mục là một đường dẫn OCSF được trích thành cột có kiểu.
- path: src_endpoint.ip
  type: IPv6
  skip: true            # có từ lúc tạo bảng; false với cột nâng thêm về sau
  index: bloom_filter(0.01)
  normalize: none
- path: device.hostname
  type: String
  skip: true
  index: bloom_filter(0.01) on lower
  normalize: lower
```

`go generate ./schema/...` sinh: khối `@generated` trong DDL và MV, struct đọc trong `internal/storage/chquery`, danh mục trường của Event Search, bảng ánh xạ cột cho trình biên dịch Sigma. Fitness check mới **F-13**: sinh lại rồi `git diff --exit-code`; CI đỏ khi DDL, MV hay danh mục lệch tệp nguồn.

### Tiến hoá

| Việc | Cách làm | Viết lại dữ liệu |
|---|---|---|
| Nâng một đường dẫn lên cột có kiểu | `ALTER TABLE siem.events ADD COLUMN x T MATERIALIZED <biểu thức trên event>`, kèm `ADD INDEX` nếu cần | Không: part cũ tính từ `event` khi đọc (đã kiểm, mục Hợp đồng) |
| Phiên bản OCSF mới thêm thuộc tính | Không làm gì: thuộc tính mới thành subcolumn động | Không |
| Bỏ một cột trích | Expand, migrate, contract: ngừng đọc, rồi `DROP COLUMN` ở bản phát hành sau | Không |
| Đổi danh sách `SKIP` hay `max_dynamic_paths` | Cấm | Có, mọi part |

## Hợp đồng

DDL dưới đây đã chạy trên ClickHouse 26.3.77.6 (container tạm) và chạy lại trên 26.8.62.8, bản tối thiểu theo ADR-0001 (ClickHouse của lab), cùng kết quả, một node, 12/12/2026. Chỉ gồm 13 cột trích để minh hoạ; bản thật sinh từ `promoted.yaml`. TTL, `storage_policy` và row policy giữ như 06-1 mục 6.2 và 6.4, lược ở đây.

```sql
CREATE DATABASE IF NOT EXISTS siem;

CREATE TABLE siem.events_raw
(
    tenant_id         LowCardinality(String),
    source_id         LowCardinality(String),
    event_id          FixedString(32),
    ingest_attempt_id UUID,
    time              DateTime64(3, 'UTC'),
    received_at       DateTime64(3, 'UTC'),
    class_uid         UInt32,
    category_uid      UInt16,
    activity_id       UInt16,
    type_uid          UInt64,
    severity_id       UInt8,
    status_id         UInt8,
    ocsf_version      LowCardinality(String),
    parser            LowCardinality(String),
    parser_version    LowCardinality(String),
    storage_class     UInt8,
    cold_at           DateTime('UTC'),
    expires_at        DateTime('UTC'),
    ioc_labels        Array(LowCardinality(String)),
    time_suspect      UInt8,
    parse_error       LowCardinality(String),
    raw_data          String,
    event             String,
    unmapped          String
)
ENGINE = Null;

CREATE TABLE siem.events
(
    tenant_id         LowCardinality(String),
    source_id         LowCardinality(String),
    event_id          FixedString(32),
    ingest_attempt_id UUID,
    time              DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    received_at       DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    ingest_time       DateTime64(3, 'UTC') CODEC(DoubleDelta, ZSTD(1)),
    class_uid         UInt32,
    category_uid      UInt16,
    activity_id       UInt16,
    type_uid          UInt64,
    severity_id       UInt8,
    status_id         UInt8,
    ocsf_version      LowCardinality(String),
    parser            LowCardinality(String),
    parser_version    LowCardinality(String),
    storage_class     UInt8,
    cold_at           DateTime('UTC'),
    expires_at        DateTime('UTC'),
    ioc_labels        Array(LowCardinality(String)),
    time_suspect      UInt8,
    parse_error       LowCardinality(String),
    raw_data          String CODEC(ZSTD(3)),

    -- @generated từ schema/promoted.yaml: cột trích có kiểu, tính từ event trong MV
    `actor.user.name`        String,
    `user.name`              String,
    `src_endpoint.ip`        IPv6,
    `src_endpoint.port`      UInt16,
    `dst_endpoint.ip`        IPv6,
    `dst_endpoint.port`      UInt16,
    `device.hostname`        String,
    `process.name`           String,
    `process.cmd_line`       String CODEC(ZSTD(3)),
    `http_request.url.url_string` String CODEC(ZSTD(3)),
    `http_response.code`     UInt16,
    `query.hostname`         String,
    `src_endpoint.location.country` LowCardinality(String),

    -- Toàn bộ đối tượng OCSF trừ các đường đã trích (SKIP: lưu đúng một lần, ở cột có kiểu)
    event JSON(
        max_dynamic_paths = 1024,
        `metadata.product.name` LowCardinality(String),
        SKIP `class_uid`, SKIP `category_uid`, SKIP `activity_id`, SKIP `type_uid`,
        SKIP `severity_id`, SKIP `status_id`, SKIP `time`, SKIP `raw_data`, SKIP `unmapped`,
        SKIP `actor.user.name`, SKIP `user.name`,
        SKIP `src_endpoint.ip`, SKIP `src_endpoint.port`,
        SKIP `dst_endpoint.ip`, SKIP `dst_endpoint.port`,
        SKIP `device.hostname`, SKIP `process.name`, SKIP `process.cmd_line`,
        SKIP `http_request.url.url_string`, SKIP `http_response.code`, SKIP `query.hostname`,
        SKIP `src_endpoint.location.country`
    ) CODEC(ZSTD(1)),
    unmapped JSON(max_dynamic_paths = 256) CODEC(ZSTD(1)),

    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_src_ip `src_endpoint.ip` TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip `dst_endpoint.ip` TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user lower(`user.name`) TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host lower(`device.hostname`) TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_raw_words lower(raw_data) TYPE text(tokenizer = splitByNonAlpha) GRANULARITY 1,
    INDEX idx_cmd_words lower(`process.cmd_line`) TYPE text(tokenizer = splitByNonAlpha) GRANULARITY 1
)
ENGINE = MergeTree
PARTITION BY (storage_class, toDate(received_at))
ORDER BY (tenant_id, toStartOfHour(time), class_uid, time)
SETTINGS ttl_only_drop_parts = 1, index_granularity = 8192;

CREATE MATERIALIZED VIEW siem.mv_events TO siem.events AS
SELECT
    tenant_id, source_id, event_id, ingest_attempt_id,
    time, received_at, now64(3, 'UTC') AS ingest_time,
    class_uid, category_uid, activity_id, type_uid, severity_id, status_id,
    ocsf_version, parser, parser_version, storage_class, cold_at, expires_at,
    ioc_labels, time_suspect, parse_error, raw_data,
    -- @generated
    ifNull(toString(e.actor.user.name), '')                AS `actor.user.name`,
    ifNull(toString(e.user.name), '')                      AS `user.name`,
    ifNull(toIPv6OrNull(toString(e.src_endpoint.ip)), toIPv6('::')) AS `src_endpoint.ip`,
    ifNull(accurateCastOrNull(e.src_endpoint.port, 'UInt16'), 0) AS `src_endpoint.port`,
    ifNull(toIPv6OrNull(toString(e.dst_endpoint.ip)), toIPv6('::')) AS `dst_endpoint.ip`,
    ifNull(accurateCastOrNull(e.dst_endpoint.port, 'UInt16'), 0) AS `dst_endpoint.port`,
    lower(ifNull(toString(e.device.hostname), ''))         AS `device.hostname`,
    ifNull(toString(e.process.name), '')                   AS `process.name`,
    ifNull(toString(e.process.cmd_line), '')               AS `process.cmd_line`,
    ifNull(toString(e.http_request.url.url_string), '')    AS `http_request.url.url_string`,
    ifNull(accurateCastOrNull(e.http_response.code, 'UInt16'), 0) AS `http_response.code`,
    lower(ifNull(toString(e.query.hostname), ''))          AS `query.hostname`,
    ifNull(toString(e.src_endpoint.location.country), '')  AS `src_endpoint.location.country`,
    e AS event,
    CAST(unmapped AS JSON) AS unmapped
FROM (SELECT *, CAST(event AS JSON) AS e FROM siem.events_raw);
```

Đã kiểm trên hai sự kiện mẫu (sshd của `acme`, CEF firewall của `globex`):

| Kiểm | Kết quả |
|---|---|
| Cột trích có kiểu tính đúng trong MV (IPv6, cổng, host chữ thường) | Đạt |
| Đọc đường chưa trích từ `event` (`event.auth_protocol`, `event.firewall_rule.name`) | Đạt |
| Đường đã `SKIP` không còn trong `event` | Đạt (0 dòng) |
| Mảng đối tượng `event.connections[].proto` | Đạt |
| `unmapped.ssh_version` | Đạt |
| Text index `splitByNonAlpha` trên `lower(raw_data)` với `hasToken` | Đạt (chưa đo hiệu năng) |
| `ADD COLUMN … MATERIALIZED` từ `event`: part cũ trả giá trị, không sinh mutation | Đạt |

## Phương án đã cân nhắc

1. **Giữ `ocsf_json String` cùng `JSONExtract*`** (06-1 hiện tại). Đơn giản, đã quen. Loại vì đọc trường ngoài danh mục phải parse cả chuỗi mỗi dòng, và danh sách cột trích vẫn viết tay ở bốn nơi.
2. **Chỉ cột có kiểu, không giữ JSON đầy đủ** (bảng rộng hàng trăm cột). Đọc nhanh nhất. Loại vì OCSF có hàng nghìn thuộc tính, mỗi phiên bản thêm thuộc tính mới, và trường của nguồn lạ sẽ mất.
3. **`Map(String, String)` cho phần còn lại.** Ổn định, không có subcolumn động. Loại vì mất kiểu và cấu trúc lồng (mảng đối tượng), và đọc một khoá vẫn phải đọc cả map.
4. **Cột `JSON` gốc kèm cột trích có `SKIP`** (đề xuất).

## Đa tenant và bảo mật

- Tenant vẫn là cột `tenant_id` từ envelope, đầu khoá sắp xếp, row policy theo `SQL_siem_tenants` như 06-1 mục 6.4. `event` không mang tenant: `metadata.tenant_uid` bị Normalizer ghi đè (T-19), và không cột hệ thống nào được trích từ `event`.
- Rủi ro mới: số subcolumn động. Mỗi tenant có nguồn khác nhau, nên trong một part trộn nhiều tenant số đường dẫn khác nhau có thể vượt `max_dynamic_paths`; phần vượt rơi vào kho chung của cột, đọc chậm hơn. Một tenant gửi JSON với hàng nghìn khoá ngẫu nhiên có thể đẩy đường dẫn của tenant khác ra khỏi subcolumn. Biện pháp đề xuất: giới hạn số khoá của `unmapped` theo bản ghi ở Normalizer (06-5 đã giới hạn JSON 10.000 khoá, đề xuất hạ cho `unmapped`), và đo ở spike. Thêm vào T-03 (nguồn bị chiếm gửi lũ log) nếu spike xác nhận.
- Không T-xx mới nếu spike không thấy ảnh hưởng chéo tenant.

## Sẵn sàng vận hành

| Câu hỏi | Trả lời |
|---|---|
| Bật, tắt, rollback | Chưa có dữ liệu khách trước Phase 3, nên chọn trước khi bảng có dữ liệu thật. Sau đó, rollback là bảng mới và đọc kép theo expand, migrate, contract |
| Metric báo phải rollback | `siem_search_seconds` p95 của bộ truy vấn VM-1 tệ hơn phương án 1 quá 20%; kích thước part trung bình tăng quá 30% |
| SLI bị ảnh hưởng | NFR-06, NFR-03, dung lượng theo gói |
| Khi ClickHouse chậm | Như 06-5; không đổi |
| Tài nguyên cạn trước ở 50k EPS | CPU merge của ClickHouse khi số subcolumn lớn; bộ nhớ khi INSERT lô lớn có nhiều đường dẫn khác nhau |
| Bản N và N−1 cùng chạy | Protobuf: thêm `event_json`, giữ `ocsf_json` một bản phát hành rồi bỏ; MV đọc trường nào có giá trị |
| Runbook | `docs/runbooks/events-json-subcolumns.md` (viết ở Phase 3 nếu chấp nhận) |

## Kế hoạch test

- Nhỏ: test sinh mã từ `promoted.yaml` (golden), test hàm ghép sự kiện đầy đủ (mọi đường `skip: true` có mặt sau khi ghép).
- Vừa: testcontainers ClickHouse, chạy DDL sinh ra, chèn bộ sự kiện mẫu của mọi parser, so kết quả đọc với golden; fuzz `unmapped` nhiều khoá.
- Lớn (spike): xem câu hỏi 1.

## Rollout và rollback

Quyết định trước Phase 3, khi bảng `events` chưa có dữ liệu khách. Phase 1 có thể chạy với DDL hiện tại của 06-1 (đánh dấu tạm); nếu RFC được chấp nhận, đổi DDL trước khi tiếp nhận tenant beta, không cần di cư dữ liệu thật.

## Câu hỏi còn mở

| # | Câu hỏi | Cách trả lời |
|---|---|---|
| 1 | `JSON` có ổn khi hàng trăm tenant có lược đồ `unmapped` khác nhau trong cùng part? | Spike 2 ngày ở đầu Phase 3: `loggen` 200 tenant giả, mỗi tenant một tập nguồn; đo kích thước part, thời gian merge, truy vấn VM-1, và trường hợp một tenant gửi khoá ngẫu nhiên; so với phương án 1 |
| 2 | `max_dynamic_paths` của `event` và `unmapped` bao nhiêu? | Từ spike câu 1 |
| 3 | Đường dẫn nào vào danh sách `SKIP` ban đầu (không đổi được về sau)? | Từ bộ truy vấn VM-1 và trường của mọi luật trong `vendor-core`, chốt khi chấp nhận RFC |
| 4 | Text index `splitByNonAlpha` có thay được `tokenbf_v1` cho ĐH#12? | Đo cùng spike (VM-11) |
| 5 | ~~Phiên bản ClickHouse tối thiểu~~ | Đã chốt ở ADR-0001: 26.8 LTS, DDL chạy được; ghi vào HLD bảng phiên bản khi chấp nhận |
