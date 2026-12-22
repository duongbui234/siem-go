# 06-5. Chuẩn hoá và ghi kho: Normalizer, Event Sink, Archiver

**HLD cha:** [03 mục 8.2, 8.3, 8.11](../03-kien-truc-backend.md#82-chuẩn-hoá-và-làm-giàu-lld-06-5)

**Trạng thái:** Bản nháp. Normalizer với parser sshd (mục 2.1, 2.2 quy tắc 1, 2.5) và Event Sink (mục 3) đã duyệt cho Phase 1 (ddevtk, 12/12/2026, ticket 05); registry parser, làm giàu, DLQ trước Phase 3; Archiver trước Phase 7.

**Thay đổi 11/12/2026:** bản đầu. DDL `archive` đã chạy thử trên PostgreSQL 16.

**Thay đổi 22/12/2026:** bổ sung mục 3 trước mã Event Sink (chờ ddevtk xem lại phần mới). (1) Mục 3.4 mới: khai báo lô trong metadata của offset commit trước INSERT. Token khử trùng chỉ có tác dụng khi lô ghi lại có đúng dải offset cũ, mà ranh giới lô phụ thuộc thời gian: sập sau INSERT trước commit rồi gom lại thì dải khác, token khác, sự kiện trùng. (2) Mục 3.5 mới: vòng xử lý Phase 1 (một vòng, giữ rebalance trong lúc có lô dở) và cách tắt. (3) Mục 3.6 mới: ngữ nghĩa `sink.watermark` cho người đọc (sink rảnh, INSERT thử lại, sink chết, sink tắt sạch), message `siem.sink.v1.Watermark` (06-1 mục 4). (4) Mục 3.2: bản ghi hỏng chia hai tầng (Event Sink tự phát hiện, ClickHouse từ chối); chia đôi theo offset để chạy lại ra đúng các nửa cũ; bảng mã lỗi ClickHouse. (5) Mục 3.3: gói con còn `batch`, `row`, `writer`, `watermark`. (6) Mục 3.7, 3.8 mới: metric, seam test. (7) Lag của nhóm dùng `kafkax.RegisterLag` (ticket 09). (8) `TOO_MANY_PARTS` lặp lại ở Phase 1 chỉ thử lại có backoff và báo; tự giảm song song dời sang Phase 3 (việc mở 9). Sửa theo: ticket `.scratch/phase-1/issues/07-event-sink-va-watermark.md`.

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
- **Watermark:** trước mỗi INSERT ghi nhận mốc bắt đầu; sau mỗi lô và ít nhất mỗi 5 s công bố lên `sink.watermark` (khoá `sink_instance_id`) mốc của INSERT cũ nhất còn chạy, hoặc giờ hiện tại khi không có INSERT nào. Detection dùng `min(W) − 5 s` làm cận trên cửa sổ (06-6 mục 3.2). Lý do và cách loại bản sink đã chết ở HLD mục 8.3. Test: watermark không bao giờ vượt mốc bắt đầu của một INSERT đang chạy (`synctest`, việc 1.7). Ngữ nghĩa đầy đủ cho người đọc ở mục 3.6.
- Thành công → commit offset cuối lô + 1. Trước INSERT đã khai báo dải của lô (mục 3.4).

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
- `TOO_MANY_PARTS` lặp lại: Phase 1 thử lại có backoff, đếm ở `siem_sink_insert_errors_total{kind="too_many_parts"}`, quá 5 phút thì ERROR một lần (`OutageTracker`). Giảm số INSERT song song và tăng kích thước lô: Phase 3, cùng lúc đo các tham số ở mục 3.1 (việc mở 9).

**Hai tầng phát hiện bản ghi hỏng:**

| Tầng | Bắt được | Cách xử lý |
|---|---|---|
| Event Sink, trước INSERT | Protobuf hỏng; khoá Kafka không có tenant hợp lệ hoặc lệch `tenant_id`, `source_id` của sự kiện (T-01); `event_id` khác 16 byte; UUID sai; IP không rỗng mà khác 16 byte; số vượt kiểu cột; thời điểm thiếu hoặc ngoài miền của `DateTime`, `DateTime64` | Vào DLQ ngay, không nằm trong INSERT. Driver cắt cụt im lặng `FixedString` quá dài và `DateTime` cuộn vòng, nên không để lọt xuống dưới. `expires_at` thiếu là hỏng: giá trị 0 làm TTL xoá dòng ngay |
| ClickHouse từ chối cả lô | Ràng buộc, lỗi kiểu, lỗi chuyển đổi mà tầng trên không biết | Chia đôi tới khi còn một bản ghi rồi vào DLQ |

- **Chia đôi theo offset**, không theo số dòng: giữa = `đầu + (cuối − đầu) / 2`. Mỗi nửa là một INSERT với token tính từ dải của chính nó, nên chạy lại sau khi sập ra đúng các nửa cũ, token cũ, và nửa đã ghi không ghi lần hai.
- **Thứ tự:** bản ghi hỏng tầng một ghi DLQ xong rồi mới INSERT phần còn lại. Ngược lại thì sập ở giữa cộng nâng phiên bản (bản mới nhận bản ghi đó) sẽ bỏ sót nó: token của lô đã có nên ClickHouse bỏ qua INSERT.
- DLQ là ít nhất một lần: sập giữa ghi DLQ và commit thì bản ghi hỏng vào DLQ lần nữa. Bỏ trùng theo toạ độ (`source_topic`, `source_partition`, `source_offset`). Không sập thì đúng một bản.
- `DeadLetter.error` là chuỗi cố định hoặc tên và mã lỗi ClickHouse (`clickhouse rejected row: VIOLATED_CONSTRAINT (469)`), không bao giờ là thông điệp của máy chủ: thông điệp loại này chứa giá trị của dòng (T-17). `stage = "sink"`.

**Mã lỗi ClickHouse theo nhóm** (`chquery.Error`, quy-tac-code mục 3; test table-driven từng mã):

| Nhóm | Mã |
|---|---|
| `Data` | 6, 27, 38, 41, 72 (không đọc được văn bản, ngày, số), 69 `ARGUMENT_OUT_OF_BOUND`, 70 `CANNOT_CONVERT_TYPE`, 117 `INCORRECT_DATA`, 128, 131 (mảng, chuỗi quá dài), 321 `VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE`, 349 (NULL vào cột không NULL), 376, 441, 467, 675, 676 (UUID, IP, bool), 469 `VIOLATED_CONSTRAINT`, 691 `UNKNOWN_ELEMENT_OF_ENUM` |
| `Transient` | Lỗi mạng và timeout của driver; 3, 32, 33, 95, 96, 198, 209, 210, 279 (mạng), 159 `TIMEOUT_EXCEEDED`, 173, 241 (bộ nhớ), 202, 203, 439, 745 (quá tải), 225, 242, 999 (Keeper, bảng chỉ đọc), 236, 394 (bị huỷ), 243 `NOT_ENOUGH_SPACE`, 252 `TOO_MANY_PARTS`, 285, 286, 289, 319 (quorum, replica), 425, 473, 499, 1000 (hệ điều hành, khoá, S3, thư viện mạng) |
| `Bug` | Mọi mã còn lại, ví dụ 60 `UNKNOWN_TABLE`, 16 `NO_SUCH_COLUMN_IN_TABLE`, 47, 62, 452 `SETTING_CONSTRAINT_VIOLATION`, 497 `ACCESS_DENIED`, 516 `AUTHENTICATION_FAILED`: `Run` trả lỗi, không commit, tiến trình thoát mã 1 |

### 3.3 Module Go

Target `event-sink` của binary `mini-siem` (ADR-0005).

```text
internal/sink/            # Service: vòng Poll → gom → ghi → commit, cấu hình, metric
internal/sink/batch/      # bộ đệm theo partition, ngưỡng dòng, byte, thời gian; dải offset, token, khai báo lô
internal/sink/row/        # NormalizedEvent → cột của events_raw_local, kiểm miền giá trị
internal/sink/writer/     # INSERT một lô: thử lại, chia đôi, DLQ
internal/sink/watermark/  # mốc các INSERT đang chạy, công bố sink.watermark
```

`writer` dùng `chquery.Inserter`, không import `clickhouse-go` (F-01). `batch` và `row` không có I/O và không đọc đồng hồ, nên test thuần. Phân loại lỗi hỏi `errclass.Of` (quy-tac-code mục 3).

### 3.4 Khai báo lô trước INSERT

Token khử trùng chỉ bỏ được bản ghi lại khi lần ghi lại có **đúng dải offset** của lần trước. Dải của một lô phụ thuộc thời gian (2 s) và số bản ghi đã tới, nên sau khi sập, lô gom lại gần như chắc chắn khác lô cũ. Ví dụ: sink INSERT xong `[100..149]` rồi bị kill trước commit; trong lúc khởi động lại có thêm log, lô mới là `[100..380]`, token khác, 50 sự kiện nằm trong kho hai lần.

Cách giải: ghi dải của lô vào Kafka **trước** khi INSERT, ngay trong metadata của offset commit.

| Bước | Offset commit của partition | Metadata |
|---|---|---|
| Trước INSERT | `đầu` (không đổi vị trí) | `siem-sink-batch/1\|{đầu}\|{cuối}` |
| INSERT, chia đôi, DLQ xong | `cuối + 1` | rỗng |

- Một lần commit cho mọi partition của vòng, nên mỗi vòng thêm đúng một yêu cầu tới Kafka.
- Khi được giao partition, sink đọc metadata cùng offset đã commit. Có khai báo thì lô đầu tiên của partition đó phải đúng `[đầu..cuối]`, token tính từ dải **đã khai báo** kể cả khi vài bản ghi đã hết hạn lưu. Chưa đọc tới `cuối` thì partition đó chờ, các partition khác vẫn ghi.
- Khai báo hết hiệu lực khi bản ghi đầu tiên đọc được nằm ngoài dải: lớn hơn `cuối` (cả lô đã hết hạn lưu) hoặc nhỏ hơn `đầu` (topic bị tạo lại); sink log WARN rồi gom bình thường.
- Metadata không có tiền tố `siem-sink-batch/1` thì bỏ qua: client khác hay công cụ của Kafka ghi gì vào đó cũng được. Dải viết sai sau tiền tố đúng là `Bug`: đoán ở đây là chấp nhận trùng.
- Commit khai báo còn là phép kiểm "còn là thành viên của nhóm": bị nhóm loại (`ILLEGAL_GENERATION`, `UNKNOWN_MEMBER_ID`) thì không INSERT.
- Hai sink cùng cầm một lô (bản cũ bị loại khỏi nhóm khi INSERT còn chạy) có cùng token, ClickHouse giữ một bản.

| Phương án đã loại | Vì sao |
|---|---|
| Ranh giới lô cố định theo offset (chia hết cho N) | Không giới hạn được thời gian chờ: nguồn ít log thì lô không bao giờ đầy (NFR-03) |
| Token theo nội dung lô | Cùng vấn đề: lô khác thì nội dung khác |
| Bỏ trùng khi đọc theo `event_id` | Mọi luật và truy vấn phải nhớ bỏ trùng; `count()` của luật ngưỡng sai |
| Lưu dải ở PostgreSQL | Thêm một phụ thuộc vào đường ghi; commit và dải nằm ở hai nơi |
| Giao dịch Kafka | Không bao được ClickHouse |

Lô ghi lại phải đi đúng đường cũ. Khi sập giữa lúc chia đôi, dòng hỏng đã khiến cả lô bị từ chối cũng phải bị từ chối lần nữa để ra đúng các nửa cũ. Nếu trong lúc sink dừng, dòng đó hết hạn lưu (24 giờ) hoặc bảng được sửa để nhận nó, lô sẽ vào nguyên vẹn dưới token của cả lô và những nửa đã ghi bị trùng. Vì vậy không sửa ràng buộc của `events_local` khi `event-sink` còn lô dở.

Giới hạn khác: đặt lại offset bằng tay về trước (`kafka-consumer-groups --reset-offsets`) sẽ gom lô khác và sinh trùng; runbook phát lại phải nói rõ. Cửa sổ khử trùng của lab là 10.000 khối (`non_replicated_deduplication_window`): khoảng 7 phút ở 48 partition, mỗi lô 2 s. Lần ghi lại luôn là lô **mới nhất** của partition đó và khi sink dừng thì không có khối mới, nên cửa sổ chỉ cần dài hơn thời gian một sink khác tiếp tục ghi trong lúc partition này chờ người nhận.

### 3.5 Vòng xử lý Phase 1

```mermaid
flowchart TB
    poll["Poll, giữ rebalance"] --> buf["Thêm vào bộ đệm theo partition"]
    buf --> due{"Đủ 2 s kể từ bản ghi đầu, hoặc đủ dòng, đủ byte?"}
    due -- "chưa" --> poll
    due -- "rồi" --> cut["Cắt tối đa một lô mỗi partition"]
    cut --> intent["Commit khai báo dải của các lô"]
    intent --> ins["INSERT song song, tối đa 4"]
    ins --> commit["Commit cuối lô + 1 cho lô đã xong"]
    commit --> more{"Bộ đệm còn?"}
    more -- "còn" --> cut
    more -- "hết" --> allow["Cho phép rebalance"]
    allow --> poll
```

- Một vòng cho mọi partition, như Normalizer Phase 1. Mỗi partition có tối đa một INSERT đang chạy, nên offset của nó tiến tuần tự và không cần cửa sổ offset đã xong.
- Rebalance bị giữ từ bản ghi đầu tiên vào bộ đệm tới khi bộ đệm rỗng: partition không đổi chủ khi lô của nó đang dở. Giữ quá rebalance timeout (60 s; ClickHouse dừng lâu trong lúc có sink khác vào nhóm) thì nhóm loại sink này.
- Commit bị nhóm từ chối vì bất kỳ lý do nào (đã bị loại, hoặc `REBALANCE_IN_PROGRESS` khi vẫn giữ partition): sink bỏ bộ đệm, **đóng consumer và mở consumer mới** từ offset đã commit. Dùng tiếp consumer cũ thì nó đọc từ sau những bản ghi vừa bỏ và commit kế tiếp nhảy qua chúng. Không mất vì chưa commit, không trùng vì có khai báo.
- Trần bộ nhớ: tổng bộ đệm đạt `4 × 64 MiB` thì ghi ngay, không Poll thêm.
- ClickHouse dừng: lô đang ghi thử lại với backoff 100 ms tới 30 s có jitter, không giới hạn số lần, không Poll thêm; log nằm ở Kafka. `/readyz` báo chưa sẵn sàng tới lần INSERT thành công kế tiếp.
- **Tắt** (SIGTERM):

| Lúc nhận tín hiệu | Hành vi |
|---|---|
| Đang gom, chưa khai báo | Bỏ bộ đệm; lần sau đọc lại |
| INSERT đang chạy | Chờ INSERT đó xong (tối đa 18 s), commit phần đã xong, thoát |
| Đang chờ backoff, hoặc còn nửa chưa ghi | Không thử thêm; lô giữ nguyên khai báo, bản sau ghi lại đúng dải |

### 3.6 Watermark: hợp đồng với người đọc

`sink.watermark` có một partition, khoá là `sink_instance_id` (bằng `instance_id` của tiến trình), giá trị `siem.sink.v1.Watermark{schema_version, sink_instance_id, watermark, published_at}`.

**Bất biến:** với mọi giá trị W mà một sink đã công bố, mọi dòng do sink đó ghi mà chưa thấy được trong kho lúc công bố sẽ có `ingest_time ≥ W` (sai số lệch đồng hồ trừ bằng biên 5 s).

| Trạng thái sink | W công bố |
|---|---|
| Rảnh hoặc đang gom | Giờ hiện tại |
| Có INSERT đang chạy | Mốc bắt đầu của lô cũ nhất chưa xong |
| INSERT lỗi, đang backoff, đang chia đôi, đang ghi DLQ | Vẫn mốc của **lần thử đầu tiên** của lô đó. Lần INSERT trước có thể đã được máy chủ ghi dù sink thấy timeout, nên không được nâng mốc tới khi lô xong hẳn |
| Tắt sạch, mọi lô đã xong | Bản ghi rỗng (tombstone) với khoá của mình |
| Tắt hoặc chết khi còn lô dở | Không có gì; `published_at` đứng yên |

- Công bố sau mỗi lô và mỗi 5 s kể cả khi W không đổi: `published_at` mới mà W cũ nghĩa là sink sống nhưng chậm, luật chờ.
- **INSERT chỉ bắt đầu khi lần công bố gần nhất được Kafka xác nhận chưa quá 20 s**; quá thì chờ công bố xong. INSERT dài tối đa 30 s (`max_execution_time` của profile), nên sink im 60 s chắc chắn không còn INSERT nào đang chạy và loại nó là an toàn (HLD mục 8.3). Quy tắc này cũng buộc sink mới công bố trước INSERT đầu tiên của nó.
- Một partition cho cả topic là có chủ đích: thứ tự toàn cục. Người đọc đã thấy W của sink B thì cũng đã thấy mọi công bố trước đó của sink A, nên không có sink nào đang INSERT mà người đọc chưa biết.

**Người đọc (Detection Scheduler, ticket 08) phải:**

1. Đọc topic từ đầu khi khởi động, giữ giá trị mới nhất theo khoá; tombstone thì xoá khoá đó ngay.
2. Bỏ sink có `published_at` cũ hơn 60 s so với giờ của người đọc.
3. `W = min` trên các sink còn lại. **Không còn sink nào thì W không xác định và luật chờ**; không bao giờ thay bằng giờ hiện tại, vì log đang dồn ở Kafka sẽ vào kho với `ingest_time` về sau, còn cửa sổ của nó đã chạy qua.
4. Không lùi: đồng hồ của sink bị chỉnh lùi có thể làm W nhỏ đi một lần; cửa sổ đã chạy thì giữ nguyên.

### 3.7 Metric

| Metric | Loại, nhãn | Dùng cho |
|---|---|---|
| `siem_sink_rows_total` | counter | EPS ghi kho: `rate()` |
| `siem_sink_batch_rows` | histogram | Lô nhỏ bất thường |
| `siem_sink_insert_seconds` | histogram | Mỗi lần INSERT, kể cả lần lỗi |
| `siem_sink_insert_errors_total` | counter, `kind` | `kind` là tên mã lỗi ClickHouse viết thường trong bảng mục 3.2, `network`, `timeout`, `other`: tập đóng |
| `siem_sink_watermark_lag_seconds` | gauge | Giờ hiện tại − W đã được xác nhận gần nhất |
| `siem_kafka_consumer_lag_records{group="event-sink"}` | gauge, `topic`, `partition` | Bản ghi chưa commit của cả nhóm, từ `kafkax.RegisterLag` (06-12 mục 3); hỏi broker nên vẫn tăng khi ClickHouse dừng |
| `siem_dlq_records_total` | counter, `topic`, `stage` | Dùng chung với Normalizer |

### 3.8 Seam test

| Seam | Bắt được | Bỏ sót |
|---|---|---|
| `batch` (đơn vị) | Ngưỡng, cắt lô, khai báo ép dải, token so với `sha256sum` | |
| `row` (đơn vị) | Mọi lý do hỏng tầng một, ánh xạ cột | Kiểu cột thật của bảng |
| `writer` với kho giả ở biên `Store` (`synctest`) | Backoff, chia đôi, thứ tự DLQ, tắt giữa chừng | Lỗi thật của ClickHouse |
| `watermark` (`synctest`) | Bất biến mục 3.6, nhịp 5 s, cổng 20 s | |
| `sink.Service` trên Kafka và ClickHouse lab (`integration`) | KT-03; tiến trình bị SIGKILL ngay sau INSERT; hai sink và rebalance; commit bị từ chối khi vẫn giữ partition; ClickHouse dừng; tắt êm; tombstone | Cụm nhiều shard, nhiều replica (VM-5) |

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
| Lược đồ lệch, sai quyền, sai mật khẩu (`Bug`) | Event Sink | `Run` trả lỗi, không commit, tiến trình thoát mã 1; lô còn nguyên khai báo | Số lần khởi động lại; `siem_sink_insert_errors_total` |
| Sập sau INSERT, trước commit | Event Sink | Bản sau đọc khai báo, ghi lại đúng dải, ClickHouse bỏ qua (mục 3.4) | Test `integration` với SIGKILL |
| Bị nhóm consumer loại khi đang giữ lô | Event Sink | Bỏ bộ đệm, vào nhóm lại từ offset đã commit | log WARN |
| Kafka không nhận watermark hay DLQ | Event Sink | Thử lại; INSERT mới chờ khi công bố cũ hơn 20 s (mục 3.6) | `siem_sink_watermark_lag_seconds` tăng, `/readyz` 503 |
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
9. Tự giảm INSERT song song và tăng kích thước lô khi `TOO_MANY_PARTS` lặp lại: Phase 3, cùng lúc đo tham số mục 3.1.
10. Token không chứa định danh của topic: tạo lại Kafka mà giữ ClickHouse thì offset quay về 0, một lô mới có thể trùng token cũ còn trong cửa sổ khử trùng và **bị bỏ im lặng** (mất sau Ack). Đề xuất thêm topic ID của Kafka vào token; công thức đã duyệt và ghi trong ticket nên chờ ddevtk. Cho tới lúc đó: tạo lại Kafka thì tạo lại cả bảng `events_local`.
