# 06-5. Chuẩn hoá và ghi kho: Normalizer, Event Sink, Archiver

**HLD cha:** [03 mục 8.2, 8.3, 8.11](../03-kien-truc-backend.md#82-chuẩn-hoá-và-làm-giàu-lld-06-5)

**Trạng thái:** Bản nháp. Normalizer với parser sshd (mục 2.1, 2.2 quy tắc 1, 2.5) và Event Sink (mục 3) đã duyệt cho Phase 1 (ddevtk, 12/12/2026, ticket 05); registry parser, làm giàu, DLQ trước Phase 3; Archiver trước Phase 7.

**Thay đổi 11/12/2026:** bản đầu. DDL `archive` đã chạy thử trên PostgreSQL 16.

**Thay đổi 13/12/2026 (1):** khớp mã Normalizer Phase 1. (1) Mục 2.1: Phase 1 xử lý mỗi lô `Poll` tuần tự trong một vòng, produce toàn bộ đầu ra của lô (`events.norm` và DLQ) chờ xác nhận rồi commit cả lô; chưa có goroutine theo partition và cửa sổ offset đã xong, vì `kafkax.Consumer` chặn rebalance tới khi commit nên ngữ nghĩa "chỉ commit tới bản ghi đã xác nhận" vẫn giữ. Lỗi produce: thử lại có backoff, không commit, `/readyz` báo chưa sẵn sàng; khi tắt thử thêm một lần trong 10 s rồi bỏ lô (đọc lại sau). (2) Mục 2.3: `Parse` trả `(ocsf.Event, error)`, khi lỗi `Event` mang phần header đã đọc (thời gian, máy) để Base Event giữ chúng; bảng parser nằm trong `internal/normalize` (`NewNormalizer`), golden ở seam `Normalizer.Process` (`internal/normalize/testdata/sshd.in`, `sshd.golden.json`); giới hạn 5 ms CPU chưa làm (TD-09). Dòng `sshd` không phải xác thực (mở phiên, ngắt kết nối) thành Base Event `parse_error = "syntax"`. STRUCTURED-DATA của RFC 5424 không được map (có thể mang tenant tự khai, TD-02). (3) Mục 2.5: gói lưu trữ, parser và múi giờ của nguồn đọc từ cùng tệp Registry YAML với gateway (06-4 mục 5.1, TD-01) qua `internal/normalize/catalog`, khoá cấu hình `normalizer.registry_file`. (4) Mục 5: thêm bốn trường hợp vào DLQ stage `normalize` thay vì đoán: khoá Kafka không có tenant hợp lệ, `tenant_id`/`source_id` của envelope lệch khoá, `event_id` không đủ 16 byte, nguồn không có trong Registry của Normalizer (thiếu gói lưu trữ thì không tính được `expires_at`). `DeadLetter.error` là lý do cố định, không chứa nội dung bản ghi (T-17). (5) `ocsf_json` không thoát `<`, `>`, `&`. Sửa theo: ticket `.scratch/phase-1/issues/05-normalizer-va-parser-sshd.md`.

**Thay đổi 12/12/2026 (4):** mục 3.1: một lô có thể thuộc nhiều shard (một partition chứa nhiều cặp tenant, nguồn), token khử trùng thêm `{shard}`. Sửa theo: HLD thay đổi (11); review ticket 05–16 (12/12/2026), ticket `.scratch/phase-0/issues/16-dong-phase-0.md`.

**Thay đổi 12/12/2026 (3):** áp HLD 0.2 cho phần Phase 1. Mục 1, 3.1: Event Sink ghi `events_raw_local` trên shard đích với settings profile `siem_sink` (`insert_quorum`, `async_insert` tường minh), công bố watermark lên `sink.watermark`; dòng `safety_lag` thay bằng watermark. Mục 2.6, 3.3: Normalizer và Event Sink là target của binary `mini-siem` (ADR-0005), không có `cmd/` riêng. Mục 5: panic của một bản ghi vào DLQ với `stage` hậu tố `-panic` (quy-tac-code mục 3). Tên trường làm giàu thống nhất là `siem.asset.criticality` (việc mở 6 đóng). Sửa theo: ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 12/12/2026 (2):** `auto` chỉ chọn parser trong `allowed_parsers` của nguồn, định dạng tự khai giữ ở `unmapped.claimed_format` (mục 2.2); thêm quy tắc trường hệ thống (mục 2.3, T-19); parser được gán nhưng chưa có hiệu lực thì báo vận hành; hành vi khi lỗi chia theo nhóm lỗi. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-6, K-8, K-10) và 06-4 mục 5.3.

**Thay đổi 12/12/2026 (trước khi áp bản 0.2):** chưa sửa nội dung. Phần đã làm ở thay đổi (3). **Chưa sửa theo** (không dùng ở Phase 1; Phase 1 chỉ có parser `syslog3164`, `syslog5424`, `sshd` viết bằng Go, gán thẳng cho nguồn): mục 2.2, 2.3, parser registry viết bằng Go → parser khai báo trong gói nội dung, nạp qua Content Service (06-9 mục 3.2, 5), làm ở Phase 3; bước lọc và che (HLD mục 8.2) và đếm vào `audit.counts` (HLD mục 8.13), Phase 2–3; mục 2.4, làm giàu ngữ cảnh tài sản theo thời gian sự kiện (HLD mục 8.8 bước 6), Phase 3; mục 3.1, nhóm ghi `signals` (06-10 mục 3.2), Phase 5; mục 4, bản Parquet đọc được ít nhất 24 tháng (NFR-15), Phase 7.

---

## 1. Mục tiêu và ranh giới

- **Normalizer:** `ingest.raw` → `events.norm`. Chọn parser, parse, map OCSF, làm giàu, tính `storage_class`, `cold_at`, `expires_at`. Không ghi kho, không sinh cảnh báo.
- **Event Sink:** `events.norm` → ClickHouse `events_raw_local` trên shard đích (HLD mục 8.3). Gom lô, ghi, commit offset sau khi ghi. Không biến đổi dữ liệu.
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

Danh tính nguồn quyết định parser (06-4 mục 5.3). Quy tắc 2–6 chỉ chạy khi nguồn để `auto`, và chỉ chọn được parser có trong `allowed_parsers` của nguồn; tiền tố hay APP-NAME (định dạng tự khai) không bao giờ đưa bản ghi sang parser ngoài tập đó.

| Thứ tự | Quy tắc |
|---|---|
| 1 | `parser` của nguồn khác `auto` → dùng parser đó, phiên bản ghim nếu có |
| 2 | Payload bắt đầu `CEF:` (có thể sau header syslog) → `cef` |
| 3 | `LEEF:` → `leef` |
| 4 | `<PRI>1 ` → `syslog5424`, sau đó chọn parser theo APP-NAME (`sshd`, `nginx`…) nếu parser đó có trong `allowed_parsers` |
| 5 | `<PRI>` theo sau là tháng → `syslog3164`, như trên |
| 6 | `{` → `json` (giữ đối tượng ở `unmapped`, Base Event) |
| 7 | Còn lại, hoặc định dạng dò được trỏ tới parser ngoài `allowed_parsers` → Base Event, `parse_error="no_parser"`; giá trị tự khai (APP-NAME, tiền tố) ghi vào `unmapped.claimed_format` |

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
- Phase 1: `syslog3164`, `syslog5424`, `sshd`. Phase 3: `nginx`, `sysmon` (XML hoặc JSON từ forwarder), `cef`, `leef`, `json`. Phase 6: `ext-edr-cef` (06-2 mục 4.1).
- Giới hạn: mỗi bản ghi tối đa 5 ms CPU **(tạm)** đo bằng `context` có deadline; regex chỉ dùng RE2 (`regexp` của Go); JSON giới hạn độ sâu 32 và 10.000 khoá.
- Hiệu năng: benchmark mỗi parser trong CI, chậm đi hơn 10% so với nhánh chính thì chặn (F-05).

**Trường hệ thống (T-19).** Parser và nội dung log không đặt được trường hệ thống. Ba lớp:

1. **Theo kiểu dữ liệu.** `Output` của parser chỉ gồm đối tượng OCSF và `unmapped`. Cột hệ thống (`tenant_id`, `source_id`, `event_id`, `ingest_attempt_id`, `received_at`, `ingest_time`, `parser`, `parser_version`, `storage_class`, `cold_at`, `expires_at`, `ioc_labels`, `time_suspect`, `parse_error`) nằm trên envelope do Normalizer điền từ `RawRecord` và cấu hình; parser không có trường nào để ghi vào đó.
2. **Tiền tố `siem.`** trong JSON sự kiện chỉ dành cho kết quả làm giàu của Normalizer (mục 2.4). Kiểm gói (06-9 mục 3.4) từ chối parser có ánh xạ đích bắt đầu bằng `siem.`; Normalizer xoá mọi khoá `siem.*` có trong đầu ra của parser (kể cả trong `unmapped`) trước khi làm giàu, và đếm `siem_normalize_reserved_stripped_total{parser}`.
3. **`metadata.tenant_uid`** của OCSF luôn bị ghi đè bằng `tenant_id` của envelope, dù parser có đặt hay không.

Test: fuzz với bản ghi chứa `siem.asset.criticality`, `siem.ioc`, `metadata.tenant_uid` và khoá trùng tên cột hệ thống; sự kiện ra không mang giá trị nào từ log ở các trường đó.

### 2.4 Làm giàu

| Bộ làm giàu | Dữ liệu | Nạp lại | Ghi vào |
|---|---|---|---|
| GeoIP | MaxMind GeoLite2 hoặc DB-IP Lite (giấy phép phải cho dùng thương mại, VM ở mục 6) | Mỗi tuần, tệp mới kiểm băm rồi đổi con trỏ nguyên tử | `src_endpoint.location`, cột `src_country` |
| Tài sản | Danh sách tài sản theo tenant (IP/CIDR, tên máy → nhóm, mức quan trọng) từ Registry | `WatchSources` mở rộng, Phase 3 | `device.groups`, `siem.asset.criticality` |
| IoC | Tập IoC hiệu lực theo tenant từ ClickHouse `ioc` | Mỗi 60 s, theo `version` lớn nhất | `siem.ioc`, cột `ioc_labels` |

Bộ làm giàu lỗi (tệp hỏng, ClickHouse không đọc được) thì giữ dữ liệu cũ và báo metric; không bao giờ chặn đường xử lý.

### 2.5 Thời gian lưu

`storage_class`, `hot_days`, `retention_days` lấy từ cấu hình tenant (Registry). `cold_at = toStartOfDay(received_at) + hot_days + 1 ngày`, `expires_at = toStartOfDay(received_at) + retention_days + 1 ngày`. Đổi gói của tenant chỉ áp dụng cho sự kiện nhận sau thời điểm đổi.

### 2.6 Module Go

Target `normalizer` của binary `mini-siem` (ADR-0005), đăng ký trong `internal/app`; không có `cmd/` riêng.

```text
internal/normalize/
  normalize.go    # Normalizer.Process: một bản ghi → sự kiện hoặc DLQ; bảng parser
  service.go      # target: vòng đọc, produce chờ xác nhận, commit (Phase 1, mục 2.1)
  catalog/        # nguồn và gói lưu trữ từ Registry (Phase 1: tệp YAML, TD-01)
  route/          # chọn parser khi nguồn để auto (mục 2.2), Phase 3
  parsers/        # hợp đồng Parser; syslog/ (5424, 3164), sshd/; Phase 3: nginx, sysmon, cef, leef, json, extedr
  ocsf/           # kiểu OCSF dùng chung, dựng ocsf_json
  enrich/         # geoip, asset, ioc, Phase 3
  retention/      # tính storage_class, cold_at, expires_at, time_suspect
```

## 3. Event Sink

### 3.1 Gom lô và ghi

| Tham số | Mặc định **(tạm, đo ở Phase 3)** | Lý do |
|---|---|---|
| Số dòng tối đa mỗi lô | 50.000 | ClickHouse thích ít INSERT lớn; mỗi INSERT tạo một part |
| Thời gian gom tối đa | 2 s | Giữ NFR-03 (tra cứu được trong 15 s p95) |
| Byte tối đa mỗi lô | 64 MiB | Giới hạn bộ nhớ |
| Timeout INSERT | 30 s | Lớn hơn p99 thời gian INSERT; watermark đứng yên tối đa chừng này khi một INSERT treo (HLD mục 8.3, VM-3) |
| Số INSERT song song mỗi bản | 4 | Tránh quá nhiều part mới mỗi giây |

- Một lô chỉ chứa bản ghi của một partition Kafka và là một dải offset liên tục.
- Chọn shard bằng `cityHash64(tenant_id, source_id) % số_shard` từ cấu hình cụm. Một partition Kafka chứa nhiều cặp (tenant, nguồn) nên một lô có thể thuộc nhiều shard: chia lô theo shard, mỗi phần một INSERT, commit offset khi mọi phần đã thành công; phần đã ghi được thử lại cùng token nên không trùng. Phase 1 có một shard nên lô không bị chia.
- Ghi bằng giao thức native, `INSERT INTO siem.events_raw_local` trên shard đích, tài khoản `siem_sink` với settings profile cùng tên (06-1 mục 6.4): `async_insert` đặt tường minh (VM-10), `insert_quorum` bằng số replica (1 ở lab), `insert_deduplication_token` = hex SHA-256 của `events.norm|{partition}|{offset đầu}|{offset cuối}|{shard}` (VM-7). Không ghi qua bảng `Distributed` vì INSERT vào đó chạy nền và mất được sau Ack (HLD mục 8.3).
- **Watermark:** trước mỗi INSERT ghi nhận mốc bắt đầu; sau mỗi lô và ít nhất mỗi 5 s công bố lên `sink.watermark` (khoá `sink_instance_id`) mốc của INSERT cũ nhất còn chạy, hoặc giờ hiện tại khi không có INSERT nào. Detection dùng `min(W) − 5 s` làm cận trên cửa sổ (06-6 mục 3.2). Lý do và cách loại bản sink đã chết ở HLD mục 8.3. Test: watermark không bao giờ vượt mốc bắt đầu của một INSERT đang chạy (`synctest`, việc 1.7).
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

Target `event-sink` của binary `mini-siem` (ADR-0005).

```text
internal/sink/
  batch/      # gom theo partition, ngưỡng dòng, byte, thời gian
  writer/     # dùng internal/storage/chquery, phân loại lỗi
  bisect/     # chia đôi lô hỏng
  commit/     # commit offset theo partition
  watermark/  # công bố mốc của INSERT cũ nhất đang chạy lên sink.watermark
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

Nhóm lỗi theo [quy-tac-code.md mục 3](../quy-tac-code.md#3-lỗi-panic-và-thoát-chương-trình): `Transient` thì dừng, thử lại, không commit offset; `Data` thì xử lý riêng bản ghi đó (Base Event hoặc DLQ) và đi tiếp. Không bản ghi nào bị bỏ mà không để lại dấu vết.

| Tình huống | Thành phần | Hành vi | Phát hiện bằng |
|---|---|---|---|
| Envelope không giải mã được | Normalizer | DLQ có toạ độ, commit | `siem_dlq_records_total{topic="ingest.raw.dlq"}` |
| Parser lỗi, timeout (`Data`) | Normalizer | Base Event + `parse_error` | `siem_normalize_parse_errors_total{parser,kind}` |
| Parser panic với một bản ghi | Normalizer | `recover` riêng bản ghi đó, ghi `ingest.raw.dlq` với `stage = "normalize-panic"`, log ERROR không kèm nội dung bản ghi, đi tiếp (quy-tac-code mục 3) | `siem_dlq_records_total{topic="ingest.raw.dlq",stage="normalize-panic"}` |
| Nguồn gán parser chưa có hiệu lực cho tenant (gói chưa kích hoạt, parser bị gỡ khỏi gói) | Normalizer | Base Event + `parse_error="parser_unavailable"`; không im lặng: cảnh báo vận hành theo (tenant, nguồn), tự đóng khi parser có lại | `siem_normalize_parser_unavailable_total{tenant,source}` |
| `events.norm` không ghi được (`Transient`) | Normalizer | Dừng partition, backoff, không commit | consumer lag tăng |
| Bảng GeoIP mới hỏng | Normalizer | Giữ bảng cũ | `siem_enrich_reload_errors_total` |
| ClickHouse không nhận (`Transient`) | Event Sink | Thử lại, không commit; Kafka giữ 24 giờ là vùng đệm | lag `event-sink`, `siem_sink_insert_errors_total` |
| Lag `event-sink` vượt 6 giờ | Vận hành | Cảnh báo đỏ: còn 18 giờ trước khi mất dữ liệu do hết hạn lưu Kafka | cảnh báo `SinkLagCritical` |
| Dòng bị từ chối (`Data`) | Event Sink | Chia đôi, DLQ | `siem_dlq_records_total{topic="events.norm.dlq"}` |
| Xuất Parquet thiếu dòng | Archiver | Không đánh dấu xong, thử lại ngày sau, cảnh báo | `archive.partitions.status='failed'` |

## 6. Việc còn mở

1. Giấy phép cơ sở dữ liệu GeoIP cho sản phẩm thương mại.
2. Cơ chế giữ phân vùng chưa xuất khỏi TTL (đổi `expires_at` qua `ALTER TABLE … UPDATE` tốn kém; phương án: TTL theo bảng có thêm điều kiện `WHERE` đọc bảng trạng thái qua dictionary). Chốt ở Phase 7.
3. Parse song song trong một partition: chỉ làm nếu đo ở Phase 3 thấy một partition không đạt 4k EPS.
4. Công cụ xem và phát lại DLQ (`siemctl dlq replay`): phát lại về topic gốc sau khi sửa parser.
5. VM-1, VM-3, VM-7 ở HLD.
6. ~~Tên trường làm giàu mức quan trọng.~~ Đã chốt 12/12/2026: `siem.asset.criticality` (dạng lồng như OCSF), khớp 06-10 mục 2.3.
7. Watchdog insert bị kẹt chỉ đọc `system.*` của ClickHouse, không phụ thuộc INSERT (K-38 của [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md)). Viết cùng runbook Event Sink, Phase 3.
8. Không làm giàu bằng `dictGet` trong MV trên đường ghi: dictionary hỏng sẽ chặn ghi của mọi tenant (K-46). Ghi thành ràng buộc khi thiết kế prevalence, nếu có.
