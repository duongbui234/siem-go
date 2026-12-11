# 06-5. Chuẩn hoá và ghi kho: Normalizer, Event Sink, Archiver

**HLD cha:** [03 mục 8.2, 8.3, 8.11](../03-kien-truc-backend.md#82-chuẩn-hoá-và-làm-giàu-lld-06-5)

**Trạng thái:** Bản nháp. Normalizer với parser sshd và Event Sink cần duyệt trước Phase 1; registry parser, làm giàu, DLQ trước Phase 3; Archiver trước Phase 7.

**Thay đổi 11/12/2026:** bản đầu. DDL `archive` đã chạy thử trên PostgreSQL 16.

---

## 1. Mục tiêu và ranh giới

- **Normalizer:** `ingest.raw` → `events.norm`. Chọn parser, parse, map OCSF, làm giàu, tính `storage_class`, `cold_at`, `expires_at`. Không ghi kho, không sinh cảnh báo.
- **Event Sink:** `events.norm` → ClickHouse `events_raw`. Gom lô, ghi, commit offset sau khi ghi. Không biến đổi dữ liệu.
- **Archiver (Phase 7):** xuất phân vùng cũ ra Parquet, giữ danh mục, khôi phục theo yêu cầu.

## 2. Normalizer

### 2.1 Vòng xử lý một partition

```mermaid
flowchart TB
    poll["Poll lô từ ingest.raw"] --> dec{"Giải mã envelope?"}
    dec -- "không" --> dlq["Ghi ingest.raw.dlq kèm toạ độ"]
    dec -- "được" --> sel["Chọn parser"]
    sel --> parse["Parse có giới hạn thời gian"]
    parse -- "lỗi" --> base["Base Event class 0 kèm parse_error"]
    parse -- "được" --> map["Map OCSF, điền siem.*"]
    map --> enr["Làm giàu GeoIP, tài sản, IoC"]
    base --> ret["Tính storage_class, cold_at, expires_at"]
    enr --> ret
    ret --> prod["Produce events.norm"]
    dlq --> track["Ghi nhận offset đã xong"]
    prod --> track
    track --> commit["Commit offset liên tục thấp nhất"]
```

- Mỗi partition một goroutine xử lý tuần tự để giữ thứ tự; song song giữa partition. Trong một partition có thể chạy parse song song theo lô nhỏ rồi produce theo đúng thứ tự **(tạm, chỉ làm nếu đo thấy cần)**.
- Commit offset: chỉ commit tới offset `o` khi mọi bản ghi `≤ o` đã được Kafka xác nhận (`events.norm` hoặc DLQ). Theo dõi bằng cửa sổ offset đã xong theo partition.
- Rebalance: khi mất partition, chờ các produce đang bay của partition đó xong rồi commit, trong giới hạn 10 s; quá thì bỏ, partition sẽ được xử lý lại (at-least-once, `event_id` giữ nguyên).

### 2.2 Chọn parser

| Thứ tự | Quy tắc |
|---|---|
| 1 | `parser` của nguồn khác `auto` → dùng parser đó, phiên bản ghim nếu có |
| 2 | Payload bắt đầu `CEF:` (có thể sau header syslog) → `cef` |
| 3 | `LEEF:` → `leef` |
| 4 | `<PRI>1 ` → `syslog5424`, sau đó chọn parser theo APP-NAME (`sshd`, `nginx`…) nếu nguồn cho phép tự nhận |
| 5 | `<PRI>` theo sau là tháng → `syslog3164`, như trên |
| 6 | `{` → `json` (giữ đối tượng ở `unmapped`, Base Event) |
| 7 | Còn lại → Base Event, `parse_error="no_parser"` |

### 2.3 Parser có phiên bản

```go
// Parser biến một bản ghi đã tách header syslog thành sự kiện OCSF.
// Parse không được giữ trạng thái giữa các lần gọi; Registry gọi đồng thời.
type Parser interface {
    Name() string          // ví dụ "sshd"
    Version() string       // semver; đổi đầu ra là tăng minor trở lên
    Parse(ctx context.Context, in Input) (Output, error)
}
```

- Đăng ký trong `internal/normalize/parsers/registry.go`; mỗi parser một thư mục, có `testdata/*.in` và `*.golden.json`. Đổi đầu ra là đổi golden trong cùng PR và tăng phiên bản.
- Phase 1: `syslog3164`, `syslog5424`, `sshd`. Phase 3: `nginx`, `sysmon` (XML hoặc JSON từ forwarder), `cef`, `leef`, `json`. Phase 6: `ext-edr-alert`.
- Giới hạn: mỗi bản ghi tối đa 5 ms CPU **(tạm)** đo bằng `context` có deadline; regex chỉ dùng RE2 (`regexp` của Go); JSON giới hạn độ sâu 32 và 10.000 khoá.
- Hiệu năng: benchmark mỗi parser trong CI, chậm đi hơn 10% so với nhánh chính thì chặn (F-05).

### 2.4 Làm giàu

| Bộ làm giàu | Dữ liệu | Nạp lại | Ghi vào |
|---|---|---|---|
| GeoIP | MaxMind GeoLite2 hoặc DB-IP Lite (giấy phép phải cho dùng thương mại, VM ở mục 6) | Mỗi tuần, tệp mới kiểm băm rồi đổi con trỏ nguyên tử | `src_endpoint.location`, cột `src_country` |
| Tài sản | Danh sách tài sản theo tenant (IP/CIDR, tên máy → nhóm, mức quan trọng) từ Registry | `WatchSources` mở rộng, Phase 3 | `device.groups`, `siem.asset_criticality` |
| IoC | Tập IoC hiệu lực theo tenant từ ClickHouse `ioc` | Mỗi 60 s, theo `version` lớn nhất | `siem.ioc`, cột `ioc_labels` |

Bộ làm giàu lỗi (tệp hỏng, ClickHouse không đọc được) thì giữ dữ liệu cũ và báo metric; không bao giờ chặn đường xử lý.

### 2.5 Thời gian lưu

`storage_class`, `hot_days`, `retention_days` lấy từ cấu hình tenant (Registry). `cold_at = toStartOfDay(received_at) + hot_days + 1 ngày`, `expires_at = toStartOfDay(received_at) + retention_days + 1 ngày`. Đổi gói của tenant chỉ áp dụng cho sự kiện nhận sau thời điểm đổi.

### 2.6 Module Go

```text
cmd/normalizer/
internal/normalize/
  consume/        # vòng đọc theo partition, theo dõi offset
  route/          # chọn parser (mục 2.2)
  parsers/        # syslog3164, syslog5424, sshd, nginx, sysmon, cef, leef, json, extedr
  ocsf/           # kiểu OCSF dùng chung, dựng ocsf_json
  enrich/         # geoip, asset, ioc
  retention/      # tính storage_class, cold_at, expires_at
```

## 3. Event Sink

### 3.1 Gom lô và ghi

| Tham số | Mặc định **(tạm, đo ở Phase 3)** | Lý do |
|---|---|---|
| Số dòng tối đa mỗi lô | 50.000 | ClickHouse thích ít INSERT lớn; mỗi INSERT tạo một part |
| Thời gian gom tối đa | 2 s | Giữ NFR-03 (tra cứu được trong 15 s p95) |
| Byte tối đa mỗi lô | 64 MiB | Giới hạn bộ nhớ |
| Timeout INSERT | 30 s | Lớn hơn p99 thời gian INSERT; ảnh hưởng `safety_lag` (VM-3) |
| Số INSERT song song mỗi bản | 4 | Tránh quá nhiều part mới mỗi giây |

- Một lô chỉ chứa bản ghi của một partition Kafka và là một dải offset liên tục.
- Ghi bằng giao thức native, `INSERT INTO siem.events_raw` với `async_insert=0`, `insert_deduplication_token` = hex SHA-256 của `events.norm|{partition}|{offset đầu}|{offset cuối}` (VM-7).
- Thành công → commit offset cuối lô + 1.

### 3.2 Lô bị từ chối

```mermaid
flowchart TB
    ins["INSERT lô"] --> ok{"Kết quả"}
    ok -- "thành công" --> commit["Commit offset cuối lô"]
    ok -- "lỗi tạm thời" --> retry["Backoff, thử lại cùng lô, không commit"]
    retry --> ins
    ok -- "lỗi dữ liệu" --> split{"Lô còn hơn 1 dòng?"}
    split -- "có" --> halves["Chia đôi, INSERT từng nửa theo thứ tự"]
    halves --> ins
    split -- "không" --> dlq["Ghi events.norm.dlq kèm toạ độ"]
    dlq --> commit
```

- Lỗi tạm thời: mất kết nối, timeout, `TOO_MANY_PARTS`, `MEMORY_LIMIT_EXCEEDED`, replica chỉ đọc. Lỗi dữ liệu: lỗi kiểu, giá trị ngoài miền.
- Commit chỉ khi mọi dòng của lô đã ở ClickHouse hoặc DLQ. **Ca test bắt buộc:** lô 1 thành công, lô 2 có một dòng hỏng, lô 3 thành công; sau khi xử lý, offset commit = cuối lô 3, đúng một bản trong DLQ, mọi dòng khác có trong `events`.
- `TOO_MANY_PARTS` lặp lại: giảm số INSERT song song, tăng kích thước lô, báo cảnh báo vận hành.

### 3.3 Module Go

```text
cmd/event-sink/
internal/sink/
  batch/      # gom theo partition, ngưỡng dòng, byte, thời gian
  writer/     # dùng internal/storage/chquery, phân loại lỗi
  bisect/     # chia đôi lô hỏng
  commit/     # commit offset theo partition
```

`writer` dùng `chquery.Inserter`, không import `clickhouse-go` (F-01).

## 4. Archiver (Phase 7)

| Bước | Việc |
|---|---|
| 1 | Mỗi ngày, chọn phân vùng `(storage_class, ngày)` của các gói có `archive_days > 0`, còn 2 ngày tới `expires_at` |
| 2 | Với mỗi tenant trong phân vùng, `SELECT … FROM siem.events WHERE tenant_id = … AND storage_class = … AND toDate(received_at) = …` và ghi Parquet (ZSTD) theo khối 1 triệu dòng |
| 3 | Tải lên `s3://{bucket}/events/tenant={t}/date={d}/part-{n}.parquet`, ghi danh mục: đường dẫn, số dòng, SHA-256, khoảng `time` |
| 4 | Kiểm: tổng số dòng trong danh mục = `count()` của truy vấn nguồn; lệch thì không đánh dấu xong |
| 5 | Chỉ khi xong, phân vùng mới được phép TTL xoá: Archiver giữ một "khoá xoá" bằng cách gia hạn TTL phân vùng chưa xuất (`ALTER TABLE … MODIFY TTL` không làm theo phân vùng, nên dùng cờ trong `archive.partitions` và việc kiểm tra trước ngày hết hạn; cơ chế cụ thể là VM ở mục 6) |

```sql
CREATE SCHEMA IF NOT EXISTS archive;

CREATE TABLE archive.partitions (
    storage_class smallint NOT NULL,
    day           date NOT NULL,
    status        text NOT NULL CHECK (status IN ('pending', 'exporting', 'exported', 'failed')),
    rows_expected bigint,
    rows_exported bigint,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (storage_class, day)
);

CREATE TABLE archive.files (
    tenant_id   text NOT NULL,
    day         date NOT NULL,
    part_no     integer NOT NULL,
    object_key  text NOT NULL,
    rows        bigint NOT NULL,
    sha256      text NOT NULL,
    time_min    timestamptz NOT NULL,
    time_max    timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, day, part_no)
);

CREATE TABLE archive.restore_jobs (
    tenant_id    text NOT NULL,
    job_id       uuid NOT NULL,
    requested_by text NOT NULL,
    day_from     date NOT NULL,
    day_to       date NOT NULL,
    status       text NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed')),
    rows_loaded  bigint NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);
```

Khôi phục: nạp Parquet vào `siem.events_restored` (TTL 14 ngày), tra cứu qua Event Search với cờ `include_restored`. Mỗi lần khôi phục có kiểm toán.

## 5. Hành vi khi lỗi

| Tình huống | Thành phần | Hành vi | Phát hiện bằng |
|---|---|---|---|
| Envelope không giải mã được | Normalizer | DLQ có toạ độ, commit | `siem_dlq_records_total{topic="ingest.raw.dlq"}` |
| Parser lỗi, timeout, panic | Normalizer | Base Event + `parse_error` | `siem_normalize_parse_errors_total{parser,kind}` |
| `events.norm` không ghi được | Normalizer | Dừng partition, backoff, không commit | consumer lag tăng |
| Bảng GeoIP mới hỏng | Normalizer | Giữ bảng cũ | `siem_enrich_reload_errors_total` |
| ClickHouse không nhận | Event Sink | Thử lại, không commit; Kafka giữ 24 giờ là vùng đệm | lag `event-sink`, `siem_sink_insert_errors_total` |
| Lag `event-sink` vượt 6 giờ | Vận hành | Cảnh báo đỏ: còn 18 giờ trước khi mất dữ liệu do hết hạn lưu Kafka | cảnh báo `SinkLagCritical` |
| Dòng bị từ chối | Event Sink | Chia đôi, DLQ | `siem_dlq_records_total{topic="events.norm.dlq"}` |
| Xuất Parquet thiếu dòng | Archiver | Không đánh dấu xong, thử lại ngày sau, cảnh báo | `archive.partitions.status='failed'` |

## 6. Việc còn mở

1. Giấy phép cơ sở dữ liệu GeoIP cho sản phẩm thương mại.
2. Cơ chế giữ phân vùng chưa xuất khỏi TTL (đổi `expires_at` qua `ALTER TABLE … UPDATE` tốn kém; phương án: TTL theo bảng có thêm điều kiện `WHERE` đọc bảng trạng thái qua dictionary). Chốt ở Phase 7.
3. Parse song song trong một partition: chỉ làm nếu đo ở Phase 3 thấy một partition không đạt 4k EPS.
4. Công cụ xem và phát lại DLQ (`siemctl dlq replay`): phát lại về topic gốc sau khi sửa parser.
5. VM-1, VM-3, VM-7 ở HLD.
