# LLD 01. Lát cắt đầu: từ một dòng sshd tới đúng một cảnh báo

**Trạng thái:** Đã ngừng ngày 22/12/2026, trước khi có mã. ddevtk chốt giữ Kafka và làm sản phẩm HA (ADR-0020, 0021); LLD này thiết kế cho một máy không có Kafka. LLD 02 sẽ thay nó.

**Còn dùng lại được**, khi viết LLD mới: token (mục 3), dạng yêu cầu và trần của `POST /ingest` (mục 4), ngôn ngữ truy vấn (mục 8), tệp luật và cửa sổ (mục 9), cảnh báo và API của nó (mục 10), metric và log (mục 13). **Không dùng lại:** ghi thẳng ClickHouse rồi trả 200, tra token mỗi yêu cầu, lược đồ sự kiện, công thức `event_id`.

**Thuộc:** bước 0 và 1 của kế hoạch cũ; không phải giai đoạn 0 và 1 của [plan.md](../plan.md#4-các-bước) hiện nay. **Ticket:** [.scratch/lat-cat-1](../../.scratch/lat-cat-1/spec.md).

**Thay đổi 22/12/2026:** bản đầu.

Đọc [kien-truc.md](../kien-truc.md) trước: tài liệu này không nhắc lại sơ đồ chung và bất biến.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại (mục 17, và ADR-0011 đến 0018)
- [x] 3. Hợp đồng đã chạy thử: DDL ở mục 7, 11 chạy trên ClickHouse 26.8.62.8 và PostgreSQL 18.7
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết thì sao (mục 5, 14)
- [x] 5. Danh tính lấy từ đâu; `T-xx` đã vào [mô hình đe doạ](../mo-hinh-de-doa.md) (mục 3, 4)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 4, 5, 8, 9)
- [x] 7. Metric và log (mục 13)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 16)
- [x] 9. Chuyển đổi từ mã hiện có (mục 15)
- [x] 10. Việc còn mở không chặn mã (mục 18)
- [x] 11. ddevtk đã duyệt (22/12/2026)

## 1. Phạm vi

**Mục tiêu.** Phát một đợt dò mật khẩu SSH bằng `loggen`, nhận qua HTTP có token, lưu ClickHouse, chạy một luật mỗi phút, và thấy **đúng một** cảnh báo với đúng IP. Kèm theo: không mất sự kiện nào đã báo nhận.

**Liên quan.** INV-01 đến INV-10; NFR-03, 04, 05, 13, 17.

**Không làm ở đây.** TLS, syslog, WAL, khoá idempotency, API tìm kiếm, web, người dùng, thêm hoặc sửa luật khi đang chạy, cửa sổ gối nhau, các lệnh truy vấn ngoài `stats` và `where`.

## 2. Chạy thử khi xong

```bash
make lab-up && make migrate
go run ./cmd/siemctl source create bastion -parser sshd
go run ./cmd/siemctl token create bastion > /tmp/bastion.token     # token chỉ hiện một lần, ra stdout
make run                                                           # siem-go -target=all, ở cửa sổ khác

go run ./cmd/loggen -http-url http://127.0.0.1:8444/ingest -token-file /tmp/bastion.token \
    -scenario-once ssh-bruteforce -scenario-start "$(date -u +%Y-%m-%dT%H:%M:00Z)" -seed 7

go run ./cmd/siemctl query -from -15m 'class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip'
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" http://127.0.0.1:8086/v1/alerts
```

## 3. Nguồn và token

Gói `internal/source`. Chỉ gói này viết SQL lên `siem.sources` và `siem.source_tokens`.

```go
// Source là một nơi gửi log đã được khai báo.
type Source struct {
    ID       string
    Parser   string         // tên parser, ví dụ "sshd"
    Location *time.Location // múi giờ cho định dạng log không ghi múi giờ
}

// ErrUnknownToken gộp mọi lý do từ chối: sai, đã thu hồi, sai dạng. Nơi gọi không cần
// và không được nói cho client biết là lý do nào.
var ErrUnknownToken = errors.New("unknown source token")

// Resolve đổi token thành nguồn. Lỗi khác ErrUnknownToken là lỗi hạ tầng (phân loại bằng errclass).
func (s *Store) Resolve(ctx context.Context, token string) (Source, error)
```

**Dạng token:** `sgo_` cộng base64url không đệm của 32 byte từ `crypto/rand`, tổng 47 ký tự. Tiền tố giúp công cụ quét bí mật nhận ra token lỡ commit.

**Lưu:** chỉ SHA-256 của cả chuỗi. Token đã có 256 bit ngẫu nhiên nên không cần bcrypt hay muối: hai thứ đó bù cho mật khẩu dễ đoán.

**Mã token** (`token-id`) là 12 ký tự hex đầu của băm. `siemctl token create` in mã này ra stderr, dùng để thu hồi. Hai token trùng 12 ký tự đầu thì `revoke` báo lỗi thay vì chọn.

**Tra cứu**, một câu cho mỗi yêu cầu, không cache (INV-09):

```sql
SELECT s.source_id, s.parser, s.timezone
FROM siem.source_tokens t JOIN siem.sources s USING (source_id)
WHERE t.token_sha256 = $1 AND t.revoked_at IS NULL;
```

`source create` kiểm tên parser có trong bảng parser của binary và múi giờ nạp được. Vì vậy lúc chạy, hai thứ đó chỉ sai khi binary cũ hơn database; khi ấy parser lạ cho Base Event `no_parser`, múi giờ lạ cho lỗi 500.

## 4. API nhận log

`POST /ingest`, gói `internal/ingest`, target `ingest`, mặc định `127.0.0.1:8444`.

### 4.1 Yêu cầu

- Đúng **một** header `Authorization: Bearer <token>`. Hai header thì 401: proxy phía trước và siem-go có thể chọn hai cái khác nhau.
- Thân là các dòng ngăn bởi `\n`; `\r` ở cuối dòng bị bỏ. Không kiểm `Content-Type`, để `curl --data-binary` dùng được ngay.
- Không nhận `Content-Encoding` (T-23).

Mỗi dòng được hiểu theo thứ tự:

| Dòng | Bản ghi thô (`payload`) | Phần còn lại |
|---|---|---|
| Trống hoặc chỉ có khoảng trắng | Bỏ qua, không đếm | |
| Đối tượng JSON có `message` là chuỗi không rỗng | Giá trị của `message` | Mỗi khoá khác thành `unmapped["envelope.<khoá>"]`: chuỗi giữ nguyên, kiểu khác giữ dạng JSON |
| Mọi dòng khác, kể cả JSON hỏng | Cả dòng, đúng từng byte | |

Các khoá trong `envelope.` chỉ để đọc. Chúng **không** đổi được nguồn, parser hay thời gian (INV-03).

```text
Token của nguồn "bastion" (parser sshd). Thân yêu cầu:

{"message":"<86>1 2026-12-22T09:01:10.120Z bastion-01 sshd 4211 - - Failed password for root from 45.9.1.2 port 51234 ssh2","source_id":"firewall"}
        → payload = "<86>1 …"; unmapped["envelope.source_id"] = "firewall"; source_id vẫn là "bastion"
<86>1 2026-12-22T09:01:11Z bastion-01 sshd 4212 - - Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2
        → không phải JSON: cả dòng là payload, parser đọc được
        → dòng trống ở đây bị bỏ qua
xin chào
        → payload = "xin chào", parser báo sai cú pháp → Base Event, raw_data = "xin chào"

Phản hồi: 200 {"request_id":"01938c5e-…","accepted":3,"unparsed":1}
```

### 4.2 Trình tự

```mermaid
sequenceDiagram
    participant C as Client
    participant H as Handler
    participant P as PostgreSQL
    participant B as Bộ gom lô
    participant K as ClickHouse
    C->>H: header (Expect: 100-continue)
    H->>P: tra băm của token
    alt sai hoặc đã thu hồi
        H-->>C: 401
    else PostgreSQL lỗi
        H-->>C: 503 + Retry-After
    end
    H->>H: giữ chỗ theo byte
    alt hết chỗ
        H-->>C: 429 + Retry-After, chưa đọc thân
    end
    C->>H: thân
    H->>H: tách dòng, chuẩn hoá từng dòng
    H->>B: Submit(sự kiện), chờ
    B->>K: một INSERT cho nhiều yêu cầu
    alt ghi được
        K-->>B: xong, đã fsync
        B-->>H: nil
        H-->>C: 200
    else hết lượt thử
        B-->>H: lỗi
        H-->>C: 503 + Retry-After
    end
```

Xác thực đứng trước giữ chỗ, giữ chỗ đứng trước đọc thân: người lạ không chiếm được bộ nhớ (T-22). `net/http` chỉ gửi `100 Continue` khi handler đọc thân lần đầu, nên client dùng `Expect: 100-continue` không tốn công gửi thân cho một câu 401 hay 429.

### 4.3 Phản hồi

`accepted` là số dòng không trống, tất cả đã bền. `unparsed` là số dòng trong đó thành Base Event.

Lỗi theo RFC 9457 (`application/problem+json`), cùng dạng với API hiện có; cột "loại" là phần đuôi của `urn:siem:problem:`.

| Mã | Loại | Khi nào |
|---|---|---|
| 400 | `empty-body` (mới) | Không có dòng nào khác trống |
| 401 | `unauthenticated` | Thiếu, sai, đã thu hồi, hoặc hai header. Luôn cùng một câu trả lời |
| 404, 405 | `not-found`, `method-not-allowed` | Đường dẫn, phương thức sai |
| 413 | `too-large` (mới) | Thân > 4 MiB hoặc > 10.000 dòng không trống. Không dòng nào được ghi |
| 415 | `unsupported-encoding` (mới) | Có `Content-Encoding` |
| 429 | `overloaded` (mới) | Hết chỗ; `Retry-After: 1` |
| 500 | `internal` | Lỗi nhóm Bug |
| 503 | `unavailable` | Kho hoặc PostgreSQL lỗi tạm thời, hoặc đang tắt; `Retry-After: 5` |

**503 và mất kết nối không có nghĩa là "chưa ghi".** Gửi lại có thể tạo bản trùng (TD-14). 200 là câu trả lời duy nhất có bảo đảm.

Mọi phản hồi có `X-Request-Id` (UUIDv7 do server sinh, bỏ giá trị client gửi), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.

### 4.4 Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Thân một yêu cầu | 4 MiB | 413 |
| Số dòng một yêu cầu | 10.000 | 413 |
| Một dòng | 256 KiB | Giữ 256 KiB đầu, thành Base Event `truncated`, không gọi parser |
| Chỗ đang giữ của một nguồn | 8 MiB | 429 (T-03) |
| Chỗ đang giữ của cả cửa nhận | 32 MiB | 429 |
| Đọc header, đọc cả yêu cầu | 5 s, 30 s | Cắt kết nối |
| Ghi phản hồi, kết nối rỗi | 60 s, 60 s | Cắt kết nối |
| Kích thước header | 16 KiB | 431 |

Giữ chỗ dùng `Content-Length`; không khai thì giữ 4 MiB. Khai quá 4 MiB thì 413 ngay. Chỗ được trả khi handler thoát, kể cả khi panic (`defer`).

32 MiB là byte của thân. Bộ nhớ thật khoảng ba tới bốn lần, vì mỗi dòng còn thành `ocsf.Event` và JSON. Ticket 08 đo và ghi số thật vào đây.

### 4.5 Chỉ nghe trên loopback

Chưa có TLS thì token đi rõ trên đường truyền. Vì vậy `ingest.listen_addr` và `api.listen_addr` phải là địa chỉ loopback (`127.0.0.0/8`, `::1`, `localhost`); giá trị khác thì tiến trình không khởi động, thoát mã 2 (T-21). Bước 4 thêm TLS và nới luật này.

## 5. Gom lô và ghi bền

`ingest.Batcher`: **một** goroutine, tại mỗi lúc có nhiều nhất **một** INSERT đang chạy.

```go
// Submit đưa mọi sự kiện của một yêu cầu vào lô kế tiếp và chờ. Trả nil chỉ khi tất cả đã bền.
// Dùng đồng thời được. ctx hết hạn trước khi lô được gửi thì sự kiện không được ghi.
func (b *Batcher) Submit(ctx context.Context, evs []ocsf.Event) error

// Run chạy vòng gom lô tới khi Close được gọi và lô cuối đã xong.
func (b *Batcher) Run()

// Close báo không còn Submit nào nữa. Chỉ gọi sau khi http.Server đã Shutdown.
func (b *Batcher) Close()
```

Ví dụ ba yêu cầu tới gần nhau:

```text
t=0 ms     yêu cầu A, 100 dòng   → mở lô 1, hẹn cắt lúc 200 ms
t=120 ms   yêu cầu B, 50 dòng    → vào lô 1 (150 dòng)
t=200 ms   hết hẹn               → INSERT lô 1, token = UUIDv7 của lô
t=230 ms   yêu cầu C, 80 dòng    → chờ ở channel, vì goroutine đang bận ghi
t=260 ms   ClickHouse xong       → A và B nhận 200; C mở lô 2
```

**Cắt lô** khi một trong ba điều đúng: 200 ms từ yêu cầu đầu tiên, đủ 10.000 dòng, đủ 4 MiB payload. Một yêu cầu không bị chia ra hai lô: yêu cầu làm lô vượt trần thì mở đầu lô sau. Trần của lô bằng trần của yêu cầu nên yêu cầu nào cũng vừa một lô.

**Yêu cầu đã bỏ cuộc** (client đi mất, `ctx` xong) bị loại ngay trước INSERT.

**Thử lại.** Lỗi nhóm Transient: gọi lại `Append` với **cùng** `batchID`, tối đa 3 lần, mỗi lần 8 s, chờ giữa hai lần 200 ms rồi 800 ms có jitter, tổng 10 s. Cùng token nên lần ghi lại không nhân đôi. Hết lượt thì mọi yêu cầu trong lô nhận 503. Lỗi nhóm Bug: không thử lại, 500, log ERROR.

**Hạn chờ của handler** là 25 s: lô trước tối đa 10 s, gom 200 ms, lô của mình 10 s.

**INSERT không bị huỷ theo client.** Nó chạy với `context.WithoutCancel` và hạn riêng: một client ngắt kết nối không được làm hỏng lô của người khác.

**Tắt êm**, trong `shutdown_timeout` 30 s:

1. SIGTERM: `/readyz` trả 503.
2. `http.Server.Shutdown`, hạn 25 s: ngừng nhận kết nối mới, chờ handler đang chạy. Bộ gom lô **vẫn chạy**, nếu không các handler đó sẽ chờ mãi.
3. `Batcher.Close`, rồi chờ `Run` thoát.
4. Đóng ClickHouse và PostgreSQL.

## 6. Chuẩn hoá và định danh

### 6.1 `normalize.Process`

```go
// Record là một bản ghi thô đã gắn danh tính. Mọi trường trừ Payload và Envelope do siem-go điền.
type Record struct {
    SourceID   string
    Parser     string
    Location   *time.Location
    ReceivedAt time.Time
    EventID    ids.EventID
    Payload    []byte
    Truncated  bool              // dòng dài hơn trần; Payload là phần đầu
    Envelope   map[string]string // các khoá khác của dòng JSON, đã có tiền tố "envelope."
}

// Process biến một bản ghi thành đúng một sự kiện. Không I/O, không trả lỗi: bản ghi không hiểu
// được thành Base Event giữ nguyên bản gốc (INV-04). Dùng đồng thời được.
func (n *Normalizer) Process(ctx context.Context, r Record) ocsf.Event
```

Kiểu `Record` cũ mang khoá và toạ độ Kafka, và `Result` có hai nhánh Event hoặc DeadLetter. Cả hai biến mất: không còn DLQ, nên "panic của parser" cũng là một lý do của Base Event.

| `parse_error` | Khi nào |
|---|---|
| rỗng | Parser hiểu |
| `no_parser` | Nguồn chỉ tới parser không có trong binary |
| `syntax` | Parser báo không đúng định dạng. Giữ thời gian, tên máy đã đọc được từ header |
| `panic` | Parser panic. Log ERROR kèm stack, không kèm giá trị panic (T-17) |
| `truncated` | Dòng dài quá 256 KiB |
| `store_rejected` | Kho từ chối dòng (mục 7.3) |

`timeout` cũ bị bỏ: parser không chờ gì nên `ctx` không làm nó dừng được.

**Thứ tự ghi:** parser chạy trước, trường hệ thống ghi sau và luôn đè (T-19). Khoá `siem` và `siem.*` trong `unmapped` bị xoá.

**Thời gian (T-28).** Không có thời gian trong log thì `time = received_at`. Có mà lệch quá +15 phút hoặc quá −365 ngày so với `received_at` thì `time = received_at`, `time_suspect = true`, và giờ gốc ghi vào `metadata.original_time` (RFC 3339).

```text
received_at = 2026-12-22T09:01:10Z
log ghi 2026-12-22T09:01:09Z  → time = 09:01:09
log ghi 2027-06-01T00:00:00Z  → time = 09:01:10, time_suspect, original_time = "2027-06-01T00:00:00Z"
```

### 6.2 `ocsf.Event`

Chuyển từ `internal/normalize/ocsf` sang `internal/ocsf`, vì kho và cửa nhận cũng dùng. Khác bản cũ:

- Bỏ `Metadata.TenantUID`, `Siem.TenantID`, `Siem.IngestAttemptID`.
- Thêm `Metadata.OriginalTime`, kiểu `string`, `omitempty`.
- `Metadata.LogName` ghi `"http"`.
- `RawData` mang thẻ `json:"-"`. Bản gốc có cột riêng `raw_data`; để trong JSON nữa là lưu hai lần, và JSON không giữ được byte không phải UTF-8.
- Thứ tự trường giữ nguyên, để golden chỉ đổi đúng các chỗ trên.

### 6.3 `ids` phiên bản 2

Bản cũ ghép thành phần bằng `|` và từ chối thành phần có `|`. Tên đăng nhập là do kẻ tấn công chọn, nên `root|x` làm mất cảnh báo (T-27). Bản mới ghép theo tiền tố độ dài: mỗi thành phần là 4 byte độ dài (big-endian) rồi tới các byte của nó. Không cặp đầu vào nào ghép ra cùng chuỗi byte, nên không cần từ chối gì.

```go
// HTTPEventID tính event_id của dòng thứ line (đếm từ 1, chỉ đếm dòng không trống).
func HTTPEventID(sourceID, requestID string, line int) EventID
// AlertID tính alert_id. windowStart được đưa về UTC.
func AlertID(ruleID, entityValue string, windowStart time.Time) string
```

| Hàm | Thành phần, theo thứ tự | Kết quả |
|---|---|---|
| `HTTPEventID` | `siem-v2`, `event`, `http`, source, request, số dòng (thập phân) | 16 byte đầu của SHA-256 |
| `AlertID` | `siem-v2`, `alert`, rule, thực thể, đầu cửa sổ (RFC 3339, UTC) | 64 ký tự hex |

Giá trị mẫu, tính bằng một chương trình khác để test không tự khẳng định chính nó:

```text
HTTPEventID("bastion", "01938c5e-7a10-7c3e-8a55-6f0d2b9e4c11", 1)
    = b366fc5b349bf20b9fcd093af0e53612
AlertID("ssh-bruteforce", "45.9.1.2", 2026-12-22T09:00:00Z)
    = d9211c981325f145d75e86b03ff95a00211db1f782584b9e9a6285511daf6c3c
AlertID("ssh-bruteforce", "root|admin", 2026-12-22T09:00:00Z)
    = 9893e34e978faed635618be85b3af4facf98fd74c25bc296df3fa86196d6fffc
```

## 7. Kho: ClickHouse

### 7.1 Lược đồ

`migrations/clickhouse/0001_events.up.sql` (thay hẳn tệp cũ; lab cũ phải `make lab-down` một lần):

```sql
-- ddl:clickhouse
CREATE TABLE IF NOT EXISTS events
(
    event_id        FixedString(16),
    source_id       LowCardinality(String),
    time            DateTime64(3, 'UTC'),
    received_at     DateTime64(3, 'UTC'),
    ingest_time     DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC'),
    class_uid       UInt32,
    category_uid    UInt16,
    activity_id     UInt16,
    type_uid        UInt64,
    severity_id     UInt8,
    status_id       UInt8,
    parser          LowCardinality(String),
    parser_version  LowCardinality(String),
    parse_error     LowCardinality(String),
    time_suspect    UInt8,
    user_name       String,
    src_ip          String,
    src_port        UInt16,
    dst_ip          String,
    dst_port        UInt16,
    device_hostname String,
    raw_data        String CODEC(ZSTD(3)),
    ocsf_json       String CODEC(ZSTD(3)),

    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_src_ip lower(src_ip) TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user   lower(user_name) TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host   lower(device_hostname) TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(time)
ORDER BY (toStartOfHour(time), class_uid, time)
TTL toDateTime(ingest_time) + INTERVAL 90 DAY
SETTINGS non_replicated_deduplication_window = 10000,
         fsync_after_insert = 1,
         fsync_part_directory = 1,
         ttl_only_drop_parts = 1;
```

| Chọn | Vì sao |
|---|---|
| Phân vùng theo **tháng** | Đã thử: phân vùng theo ngày, một INSERT trải 365 ngày bị từ chối với lỗi 252 `TOO_MANY_PARTS` mỗi lần thử lại, tức 503 mãi mãi. Theo tháng thì nhiều nhất 14 phân vùng |
| TTL theo `ingest_time` | Nạp log cũ một tháng không bị xoá sớm một tháng |
| `ingest_time` do ClickHouse điền | Bộ lập lịch so nó với giờ của chính ClickHouse, không dính lệch đồng hồ (ADR-0018). Đã thử: một giá trị cho cả câu INSERT |
| `fsync_after_insert` | Mặc định là 0: ClickHouse trả lời khi dữ liệu mới ở bộ đệm của hệ điều hành |
| `src_ip` là `String` | Giá trị rỗng nghĩa là thiếu, khớp quy tắc "thiếu bằng rỗng". Ghi ở dạng chuẩn `netip.Addr.Unmap().String()` |
| Chỉ mục trên `lower(cột)` | So chữ không phân biệt hoa thường; chỉ mục trên cột trần sẽ không được dùng |
| Không có cột `process_*`, `http_*` | Chưa parser nào điền. Thêm cùng parser cần nó |

### 7.2 Tài khoản

`accounts.sql` (chạy lại mỗi lần `migrate up`, giữ cách `CREATE … IF NOT EXISTS` rồi `ALTER` hiện có) và `0002_access.up.sql`. Phần cốt lõi:

```sql
-- ddl:clickhouse-access
CREATE SETTINGS PROFILE IF NOT EXISTS siem_writer SETTINGS
    async_insert = 0 CONST,
    deduplicate_insert = 'enable' CONST,
    max_execution_time = 30 CONST;
CREATE SETTINGS PROFILE IF NOT EXISTS siem_reader SETTINGS
    readonly = 2 CONST,
    max_execution_time = 30,
    max_rows_to_read = 2000000000,
    max_memory_usage = 4000000000,
    max_result_rows = 1000001,
    result_overflow_mode = 'throw' CONST;
GRANT INSERT ON events TO siem_writer;
GRANT SELECT ON events TO siem_reader;
```

`result_overflow_mode` cũ là `break`: ClickHouse cắt kết quả mà không báo, luật đếm thiếu mà không ai biết. `throw` cho lỗi 396, đúng INV-10. `CONST` để phiên không đổi lại được. Đã thử: writer không đọc được, reader không ghi được, cả hai lỗi 497.

### 7.3 `chstore.Store`

`internal/storage/chstore` cài ba interface nhỏ mà nơi dùng tự khai (ADR-0014). Tên cột ClickHouse chỉ có ở đây.

**`Append`** (`ingest.Appender`). Trả nil chỉ khi mọi sự kiện đã bền.

1. `toRow` kiểm từng sự kiện: số vừa kiểu cột, IP đọc được, thời gian trong miền của `DateTime64`. Sự kiện không qua thì thành Base Event `store_rejected` giữ nguyên `raw_data`, `event_id`, `source_id`.
2. Một INSERT, `insert_deduplication_token = batchID`.
3. Lỗi nhóm Data: chia đôi, ghi từng nửa với token `batchID/đầu-cuối` (chỉ số dòng), đệ quy tới khi còn một dòng. Dòng đó thành `store_rejected` và ghi lại.
4. Lỗi khác: trả về; bộ gom lô quyết định thử lại.

```text
Lô 8 dòng, dòng 5 bị ClickHouse từ chối (đếm từ 0)
  b/      0-7  lỗi Data     → chia
  b/0-3        ghi xong
  b/4-7        lỗi Data     → chia
  b/4-5        lỗi Data     → chia
  b/4-4        ghi xong
  b/5-5        lỗi Data     → còn một dòng: đổi thành store_rejected, token b/5-5/rejected, ghi xong
  b/6-7        ghi xong     → đủ 8 dòng
```

Cách chia là tất định, nên gọi lại `Append` cùng `batchID` đi đúng các token cũ và không nhân đôi.

**`Scan`** (`query.Scanner`): mục 8.4. **`Now`, `Touched`** (thêm trong `detect.EventStore`): mục 9.3.

**Lỗi khi đọc** phải là `chquery.Error` có nhóm, như lỗi khi ghi; hiện `Query` chỉ bọc bằng `fmt.Errorf` nên mọi lỗi đọc bị coi là Bug. Thêm hai mã cho đường đọc, cả hai thuộc nhóm Data vì chạy lại vẫn lỗi y hệt: 396 `TOO_MANY_ROWS_OR_BYTES` và 158 `TOO_MANY_ROWS`.

## 8. Truy vấn

Gói `internal/query`. Không I/O, không biết ClickHouse.

```go
// Compile phân tích và kiểm câu truy vấn. Lỗi luôn là *SyntaxError có vị trí (byte) trong câu.
func Compile(src string) (*Plan, error)

// Run quét, lọc lại, rồi chạy các lệnh. Trần nào bị chạm thì trả *LimitError, không trả kết quả thiếu.
func Run(ctx context.Context, s Scanner, p *Plan, r TimeRange, l Limits) (Table, error)

// TimeRange là nửa khoảng [From, To) theo thời gian sự kiện.
type TimeRange struct{ From, To time.Time }

// Table là kết quả: tên cột và các dòng, mọi giá trị là chuỗi.
type Table struct {
    Columns []string
    Rows    [][]string
}
```

### 8.1 Cú pháp

```ebnf
query     = filter { "|" command } ;
filter    = "*" | and_expr ;
and_expr  = or_expr { [ "AND" ] or_expr } ;
or_expr   = unary { "OR" unary } ;
unary     = "NOT" unary | "(" and_expr ")" | compare ;
compare   = field op value ;
op        = "=" | "!=" | ">" | ">=" | "<" | "<=" ;
field     = ident { "." ident } ;
value     = number | bareword | string ;
command   = stats | where ;
stats     = "stats" "count" "(" ")" [ "as" ident ] [ "by" field { "," field } ] ;
where     = "where" and_expr ;
```

- Từ khoá không phân biệt hoa thường; tên trường thì có, luôn viết thường.
- `ident`: `[a-z_][a-z0-9_]*`. `bareword`: chữ, số, và `_ . : / @ -`, bắt đầu bằng chữ hoặc số. Vì vậy `45.9.1.2` và `2001:db8::1` viết không cần ngoặc.
- `string` nằm trong `"…"`, chỉ có hai dãy thoát `\"` và `\\`.
- `*` hoặc `?` trong từ trần là lỗi "chưa hỗ trợ ký tự đại diện". Bước 2 thêm chúng; báo lỗi từ bây giờ thì sau này không câu nào đổi nghĩa. Trong ngoặc kép chúng luôn là chữ thường.
- Một từ đứng một mình (`root`) là lỗi; tìm toàn văn là việc của bước 2.

**`OR` gắn chặt hơn `AND`**, ngược với SQL:

```text
class_uid=3002 user.name=root OR user.name=admin status_id=2
→ class_uid=3002 AND (user.name=root OR user.name=admin) AND status_id=2
```

AST là một tập đóng bốn kiểu: `And{Terms}`, `Or{Terms}`, `Not{X}`, `Compare{Field, Op, Value}`.

### 8.2 Trường

| Trường | Kiểu | Cột ClickHouse |
|---|---|---|
| `class_uid`, `category_uid`, `activity_id`, `type_uid`, `severity_id`, `status_id` | số | cùng tên |
| `src_endpoint.port`, `dst_endpoint.port` | số, 0 là thiếu | `src_port`, `dst_port` |
| `src_endpoint.ip`, `dst_endpoint.ip` | chữ | `src_ip`, `dst_ip` |
| `user.name`, `device.hostname` | chữ | `user_name`, `device_hostname` |
| `source_id`, `parser`, `parse_error`, `raw_data` | chữ | cùng tên |
| `event_id` | chữ, 32 ký tự hex | `lower(hex(event_id))` |

`device.hostname` lấy từ `device`, không có thì từ `dst_endpoint.hostname`, như hiện nay. Trường không có trong bảng là lỗi biên dịch kèm gợi ý tên gần nhất. `time` không dùng được trong bộ lọc: khoảng thời gian là tham số riêng, để không câu nào quét cả kho vì quên nó.

### 8.3 Ngữ nghĩa

Mọi giá trị là chuỗi; trường số thành chuỗi thập phân. **Số** là chuỗi khớp `-?[0-9]+(\.[0-9]+)?` có tối đa 15 chữ số.

| Biểu thức | Giá trị trong sự kiện | Kết quả | Vì sao |
|---|---|---|---|
| `user.name=ROOT` | `root` | đúng | Gập `A–Z` |
| `user.name="đặng"` | `Đặng` | sai | Chỉ gập ASCII |
| `user.name=7` | `007` | đúng | Hai vế là số |
| `user.name=1234567890123456` | `1234567890123457` | sai | 16 chữ số: so như chữ |
| `user.name=""` | không có trường | đúng | Thiếu bằng rỗng |
| `user.name!=root` | không có trường | đúng | `!=` là `NOT (=)` |
| `src_endpoint.port<1024` | thiếu | sai | So thứ tự cần hai vế là số |
| `src_endpoint.port=0` | thiếu | sai | Thiếu là rỗng, không phải 0 |
| `class_uid=abc` | | lỗi biên dịch | Trường số so với hằng không phải số |

`stats count() as lan by a, b` gộp theo giá trị nguyên văn (`Root` và `root` là hai nhóm), thêm cột `lan`, sắp theo các cột `by` tăng dần. Không có `as` thì cột tên `count`. Không có `by` thì luôn ra một dòng, kể cả khi đếm được 0. Sau `stats`, `where` chỉ thấy các cột của nó.

Truy vấn không có `stats` trả các cột `time`, `event_id`, `source_id`, `class_uid`, `user.name`, `src_endpoint.ip`, `raw_data`, sắp theo `time` rồi `event_id`.

### 8.4 Quét và đẩy điều kiện

```go
type ScanPlan struct {
    Range   TimeRange
    Filter  Expr    // gợi ý: kho được bỏ qua một phần, không được làm chặt hơn
    Fields  []Field // các trường cần đọc, theo thứ tự này
    MaxRows int     // kho được dừng sau MaxRows + 1 dòng
}

// Row là một dòng: Values theo đúng thứ tự ScanPlan.Fields.
type Row struct {
    Time   time.Time
    Values []string
}
```

`Run` lọc lại **mọi** dòng bằng cùng một hàm Go. Vì vậy kho chỉ phải giữ một lời hứa: không bỏ sót.

| Phần của bộ lọc | Đẩy xuống SQL | Lý do |
|---|---|---|
| Trường số, `= > >= < <=`, hằng số | `cột op {p:Float64}` | |
| Trường chữ, `=`, hằng **không** phải số | `lower(cột) = lower({p:String})` | `lower` của ClickHouse chỉ gập ASCII, khớp mục 8.3 |
| Trường chữ, `=`, hằng là số | Không | `007` phải khớp `7` |
| Mọi `!=` | Không | Cổng thiếu lưu là 0. `port != 0` ở SQL bỏ đúng những dòng mà Go giữ |
| `NOT x` | Không | Phủ định của "được trả thừa" là "bị trả thiếu" |
| `AND` | Đẩy các nhánh đẩy được | Bỏ bớt điều kiện chỉ làm thừa dòng |
| `OR` | Chỉ khi mọi nhánh đẩy được | Bỏ một nhánh là làm thiếu dòng |

```text
class_uid=3002 status_id=2 user.name!=root
→ SELECT … FROM events
  WHERE time >= {from:DateTime64(3, 'UTC')} AND time < {to:DateTime64(3, 'UTC')}
    AND class_uid = {p0:Float64} AND status_id = {p1:Float64}      -- user.name!=root để Go lọc
  LIMIT {max:UInt64}                                               -- MaxRows + 1
```

Hằng luôn là tham số phía máy chủ, không bao giờ ghép vào SQL. Test phải có hằng chứa `'`, `\`, tab và xuống dòng: tham số chuỗi của ClickHouse có quy tắc thoát riêng.

### 8.5 Trần

| Trần | Giá trị |
|---|---|
| Độ dài câu | 8 KiB |
| Độ sâu lồng nhau; số nút AST | 64; 256 |
| Số lệnh; số trường `by` | 8; 4 |
| Dòng quét được | 1.000.000 |
| Nhóm của `stats` | 100.000 |
| Thời gian một truy vấn | 30 s |

Ba dòng đầu là `*SyntaxError`, ba dòng sau là `*LimitError` (nhóm Data; riêng hết giờ là Transient).

## 9. Luật và cửa sổ

Gói `internal/detect`, target `jobs`.

### 9.1 Tệp luật

`content/rules/ssh-bruteforce.yaml`; thư mục đặt ở `detect.rules_dir`.

```yaml
id: ssh-bruteforce            # khoá của mốc và của cảnh báo; đổi id là một luật mới
version: 1
name: Dò mật khẩu SSH
severity: 4                   # 1 thông tin, 2 thấp, 3 vừa, 4 cao, 5 nghiêm trọng
window: 5m
entity: src_endpoint.ip       # cột làm thực thể của cảnh báo
count: lan                    # cột làm event_count
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= 10
```

Đọc nghiêm ngặt lúc khởi động: khoá lạ, thiếu khoá, trùng `id`, truy vấn không biên dịch được, `window` ngoài 1 phút – 24 giờ, `stats` không gộp theo đúng một mình `entity`, hoặc thiếu cột `count` thì tiến trình không khởi động và nói rõ tệp nào, vì sao. Thư mục không có luật nào cũng là lỗi. Không nạp lại khi đang chạy (bước 3).

### 9.2 Cửa sổ

Cửa sổ rời nhau, căn theo epoch: `start = ⌊time / window⌋ × window`. Với 5 phút là 09:00, 09:05, 09:10…

### 9.3 Một nhịp

Mỗi `detect.interval` (mặc định 60 s, nhịp đầu chạy ngay khi khởi động), lần lượt từng luật. Mốc `ingest_mark` nằm ở `siem.rule_state`, tính theo giờ ClickHouse.

```text
now   = store.Now()                                    giờ của ClickHouse
chưa có mốc            → ghi mốc = now, xong           luật mới không xét log cũ
now < mốc              → log WARN, bỏ nhịp             đồng hồ ClickHouse bị lùi
floor = now − 24 giờ
mốc < floor            → khoảng hở ingest_range [mốc, floor), reason "catch_up_limit"
from  = max(mốc − 2 phút, floor)
wins  = store.Touched(filter, from, now, window)       các cửa sổ có dòng mới, tăng dần
các cửa sổ đóng trước now − 72 giờ                     → gộp thành MỘT khoảng hở event_window, reason "too_old"
với mỗi cửa sổ còn lại: evaluate                       query.Run trên cả cửa sổ, rồi upsert từng dòng
tất cả xong            → mốc = greatest(mốc, now)
```

`Touched` hỏi kho "dòng vào trong `[from, now)` thuộc cửa sổ nào":

```sql
SELECT DISTINCT intDiv(toUnixTimestamp64Milli(time), {size:Int64}) * {size:Int64} AS w
FROM events
WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')}
  AND class_uid = {p0:Float64} AND status_id = {p1:Float64}
ORDER BY w;
```

Điều kiện là phần đẩy được của bộ lọc đầu, nên có thể thừa cửa sổ. Tính thừa một cửa sổ không hại gì.

```go
// EventStore là phần kho mà bộ lập lịch cần, ngoài việc quét của query.
type EventStore interface {
    query.Scanner
    Now(ctx context.Context) (time.Time, error)
    Touched(ctx context.Context, filter query.Expr, from, to time.Time, size time.Duration) ([]time.Time, error)
}
```

**Ví dụ.** Đợt tấn công từ 09:01:00 tới 09:01:20, 31 lần, cộng một dòng tới muộn. Nhịp 60 s.

```text
09:01:05  nhịp 1  mốc 09:00:05 → from 08:58:05   chạm {09:00}   đếm 6   < 10    không cảnh báo   mốc 09:01:05
09:02:05  nhịp 2  from 08:59:05                  chạm {09:00}   đếm 31          TẠO cảnh báo 31  mốc 09:02:05
09:03:05  nhịp 3  from 09:00:05                  chạm {09:00}   đếm 31          upsert, không đổi
09:04:05  nhịp 4  from 09:01:05                  chạm {09:00}   đếm 31          upsert, không đổi
09:05:05  nhịp 5  from 09:02:05                  chạm {}                        không làm gì
09:40:00  một dòng ghi giờ 09:01:15 tới muộn
09:40:05  nhịp    from 09:37:05                  chạm {09:00}   đếm 32          event_count 32, cùng cảnh báo
```

Nhịp 3 và 4 làm lại việc cũ vì khoảng lùi 2 phút. Đó là giá của việc không cần theo dõi lô đang ghi.

### 9.4 Lỗi trong một nhịp

| Lỗi khi tính một cửa sổ | Làm gì |
|---|---|
| Transient (kho, PostgreSQL, hết giờ) | Dừng luật này, **giữ mốc**, nhịp sau làm lại từ đầu. Cảnh báo đã ghi thì ghi lại không hại |
| Data (vượt trần dòng, nhóm) | Khoảng hở `event_window`, reason `limit`, tính cửa sổ kế tiếp |
| Bug, panic | Giữ mốc, log ERROR kèm stack. Luật khác vẫn chạy (T-16, NFR-17) |
| Ra hơn 100 dòng | Ghi 100 dòng có số đếm lớn nhất, khoảng hở reason `too_many_results` |

Luật lỗi mãi thì mốc đứng yên, `siem_detect_mark_age_seconds` tăng, và quá 24 giờ thì thành khoảng hở. Không có đường nào mất độ phủ mà im lặng (INV-06).

`/readyz` của `jobs` chỉ xanh sau khi nhịp đầu tiên chạy xong. Test E2E chờ điều đó rồi mới gửi log, vì luật mới không xét log có trước mốc.

Nhiều tiến trình `jobs` chạy cùng lúc thì tốn công gấp đôi nhưng không sai: mọi bước ghi đều lặp được. Khoá để chia việc thêm ở bước 3.

## 10. Cảnh báo

Gói `internal/alert` (SQL lên `siem.alerts`) và `internal/api` (REST, target `api`, mặc định `127.0.0.1:8086`).

### 10.1 Ghi

```sql
INSERT INTO siem.alerts AS a
    (alert_id, rule_id, rule_version, rule_name, severity, entity_field, entity_value,
     window_start, window_end, event_count)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (alert_id) DO UPDATE
    SET event_count = excluded.event_count, revision = a.revision + 1, updated_at = now()
    WHERE excluded.event_count > a.event_count
RETURNING revision;
```

| Kết quả | Nghĩa | Đã thử với số đếm 12, 31, 31, 20 |
|---|---|---|
| `revision = 1` | Tạo mới | 12 → 1 |
| `revision > 1` | Số đếm tăng | 31 → 2 |
| Không có dòng nào | Không đổi | 31, 20 → không dòng |

- **Số đếm chỉ tăng.** Hai tiến trình tính cùng cửa sổ, bên chậm hơn không kéo số đếm lùi.
- **Khoá không gồm phiên bản luật.** Cảnh báo giữ phiên bản, tên và mức của lần tạo.
- **Cảnh báo đã đóng không tự mở lại**; số đếm vẫn tăng.
- **Bảng `alert_signals` cũ bị bỏ.** Nó bỏ qua mọi lần phát có `signal_id` đã thấy, mà `signal_id` chỉ gồm đầu cửa sổ, nên số đếm sẽ đứng yên ở lần đầu.
- `entity_value` thay NUL và byte không phải UTF-8 bằng U+FFFD trước khi ghi, vì PostgreSQL từ chối chúng (T-26). `alert_id` tính trên giá trị gốc.
- Thực thể rỗng (sự kiện thiếu trường) vẫn thành cảnh báo với `entity_value = ""`.

### 10.2 Trạng thái

```mermaid
stateDiagram-v2
    [*] --> new
    new --> acknowledged: ack
    new --> closed: close kèm kết luận
    acknowledged --> closed: close kèm kết luận
    closed --> [*]
```

### 10.3 API

Xác thực: đúng một header `Authorization: Bearer <api.token>`, so băm trong thời gian không đổi, **trước** định tuyến. Đường dẫn lạ mà không có token cũng là 401.

| Yêu cầu | Trả |
|---|---|
| `GET /v1/alerts?status=&limit=&cursor=` | `{"alerts":[…],"next_cursor":""}`, mới nhất trước. `limit` 1–500, mặc định 50 |
| `GET /v1/alerts/{id}` | Một cảnh báo, hoặc 404 |
| `POST /v1/alerts/{id}/ack` | Cảnh báo sau khi nhận. Đã nhận rồi: 200, không đổi. Đã đóng: 409 `conflict` |
| `POST /v1/alerts/{id}/close` với `{"verdict":"true_positive","note":"…"}` | Cảnh báo sau khi đóng. Đã đóng với cùng kết luận và ghi chú: 200. Khác: 409 |

`verdict` là `true_positive`, `false_positive` hoặc `benign`, bắt buộc. `note` tối đa 2.000 ký tự. Thân tối đa 16 KiB, khoá lạ là 400 `invalid-parameter`. Tham số truy vấn lạ cũng là 400: `?stauts=new` mà bị bỏ qua thì người gọi tưởng đã lọc.

```json
{
  "alert_id": "d9211c981325f145d75e86b03ff95a00211db1f782584b9e9a6285511daf6c3c",
  "rule_id": "ssh-bruteforce",
  "rule_version": 1,
  "rule_name": "Dò mật khẩu SSH",
  "severity": "high",
  "entity": {"field": "src_endpoint.ip", "value": "45.9.1.2"},
  "window_start": "2026-12-22T09:00:00Z",
  "window_end": "2026-12-22T09:05:00Z",
  "event_count": 31,
  "status": "new",
  "verdict": null,
  "note": "",
  "revision": 2,
  "created_at": "2026-12-22T09:02:05.113Z",
  "updated_at": "2026-12-22T09:03:05.090Z",
  "acknowledged_at": null,
  "closed_at": null
}
```

`severity` theo số 1–5: `info`, `low`, `medium`, `high`, `critical`. Con trỏ phân trang giữ cách làm hiện có (ký HMAC, hạn một giờ, khoá sinh theo tiến trình); chuỗi được ký đổi từ tenant sang giá trị của `status`, để con trỏ của bộ lọc này không dùng được cho bộ lọc kia.

## 11. PostgreSQL

Bootstrap tạo role `siem_migrate` (không đăng nhập, sở hữu mọi thứ), `siem_app` (đăng nhập) và schema `siem`. Một tệp migration `migrations/postgres/siem/00001_lat_cat_dau.sql`:

```sql
-- ddl:postgres
CREATE TABLE siem.sources (
    source_id  text PRIMARY KEY
               CHECK (source_id ~ '^[a-z][a-z0-9-]{1,62}$' AND source_id NOT IN ('audit', 'findings')),
    parser     text NOT NULL,
    timezone   text NOT NULL DEFAULT 'UTC',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE siem.source_tokens (
    token_sha256 bytea PRIMARY KEY CHECK (octet_length(token_sha256) = 32),
    source_id    text NOT NULL REFERENCES siem.sources,
    created_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz
);
CREATE INDEX source_tokens_source_idx ON siem.source_tokens (source_id);

CREATE TABLE siem.rule_state (
    rule_id      text PRIMARY KEY,
    ingest_mark  timestamptz NOT NULL,
    succeeded_at timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE siem.rule_gaps (
    gap_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id    text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('ingest_range', 'event_window')),
    from_time  timestamptz NOT NULL,
    to_time    timestamptz NOT NULL,
    reason     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (rule_id, kind, from_time, reason),
    CHECK (from_time < to_time)
);

CREATE TABLE siem.alerts (
    alert_id        text PRIMARY KEY CHECK (alert_id ~ '^[0-9a-f]{64}$'),
    rule_id         text NOT NULL,
    rule_version    integer NOT NULL,
    rule_name       text NOT NULL,
    severity        smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    entity_field    text NOT NULL,
    entity_value    text NOT NULL,
    window_start    timestamptz NOT NULL,
    window_end      timestamptz NOT NULL,
    event_count     bigint NOT NULL,
    status          text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'acknowledged', 'closed')),
    verdict         text CHECK (verdict IN ('true_positive', 'false_positive', 'benign')),
    note            text NOT NULL DEFAULT '',
    revision        integer NOT NULL DEFAULT 1,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    acknowledged_at timestamptz,
    closed_at       timestamptz,
    CHECK ((status = 'closed') = (verdict IS NOT NULL)),
    CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX alerts_recent_idx ON siem.alerts (created_at DESC, alert_id DESC);
CREATE INDEX alerts_status_idx ON siem.alerts (status, created_at DESC, alert_id DESC);
```

Khoảng hở ghi bằng `ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(rule_gaps.to_time, excluded.to_time)`, vì cùng một khoảng được thấy lại ở vài nhịp liền nhau.

`siem_app` được `SELECT, INSERT, UPDATE, DELETE`, đặt bằng `ALTER DEFAULT PRIVILEGES` như hiện có.

## 12. Cấu hình và lệnh

### 12.1 Cấu hình

Cách nạp giữ nguyên: mặc định, tệp YAML, rồi biến `SIEM_*`.

| Khoá | Biến | Mặc định | Cần cho |
|---|---|---|---|
| `admin.addr` | `SIEM_ADMIN_ADDR` | `127.0.0.1:9464` | mọi target |
| `log.level` | `SIEM_LOG_LEVEL` | `info` | mọi target |
| `shutdown_timeout` | `SIEM_SHUTDOWN_TIMEOUT` | `30s` | mọi target |
| `postgres.dsn` | `SIEM_POSTGRES_DSN` | không có | mọi target |
| `clickhouse.addr`, `clickhouse.database` | `SIEM_CLICKHOUSE_ADDR`, `_DATABASE` | không có, `siem` | `ingest`, `jobs` |
| `clickhouse.write_user`, `clickhouse.write_password` | `SIEM_CLICKHOUSE_WRITE_USER`, `_WRITE_PASSWORD` | `siem_writer`, không có | `ingest` |
| `clickhouse.read_user`, `clickhouse.read_password` | `SIEM_CLICKHOUSE_READ_USER`, `_READ_PASSWORD` | `siem_reader`, không có | `jobs`; `siemctl health`, `retention`, `smoke` (`siemctl query` thôi đọc kho từ giai đoạn 3A, LLD 08) |
| `ingest.listen_addr` | `SIEM_INGEST_LISTEN_ADDR` | `127.0.0.1:8444` | `ingest` |
| `api.listen_addr` | `SIEM_API_LISTEN_ADDR` | `127.0.0.1:8086` | `api` |
| `api.token` | `SIEM_API_TOKEN` | không có, ≥ 32 ký tự | `api` |
| `detect.rules_dir` | `SIEM_DETECT_RULES_DIR` | không có | `jobs` |
| `detect.interval` | `SIEM_DETECT_INTERVAL` | `60s`, tối thiểu `1s` | `jobs` |

Các trần ở mục 4, 5, 8, 9 là hằng trong mã, không phải cấu hình. Chưa ai cần đổi chúng, và mỗi núm vặn là một tổ hợp phải test.

ClickHouse hay PostgreSQL chưa lên lúc khởi động thì tiến trình vẫn chạy, `/readyz` trả 503 và thử lại. Cấu hình sai thì thoát mã 2.

### 12.2 `siemctl`

| Lệnh | Việc |
|---|---|
| `migrate up`, `migrate down` | Như hiện có, với một schema |
| `source create <id> -parser <tên> [-tz <múi giờ>]`, `source list` | Khai báo và liệt kê nguồn |
| `token create <nguồn>` | Token ra stdout, mã token ra stderr |
| `token revoke <mã token>` | Thu hồi, có hiệu lực ở yêu cầu kế tiếp |
| `query -from <t> [-to <t>] '<truy vấn>'` | Bảng ngăn bởi tab. `<t>` là RFC 3339 hoặc `-15m`. In tối đa 100 dòng, còn thừa thì nói ở stderr |

`make migrate` và `make run` đặt sẵn biến của lab.

### 12.3 `loggen`

- `-http-url`, `-token-file`: gửi HTTP thay cho `-out`. Token đọc từ tệp, vì cờ dòng lệnh hiện trong danh sách tiến trình.
- Gửi lô 100 dòng hoặc 200 ms, kèm `Expect: 100-continue`. Gặp 429 hoặc 503 thì chờ theo `Retry-After` rồi gửi lại **đúng lô đó**; mã 4xx khác thì dừng với lỗi.
- `-scenario-once <tên> -scenario-start <RFC 3339>`: phát đúng một kịch bản với giờ bắt đầu cố định, không nhiễu nền, gửi ngay không chờ giờ. Cùng `-seed` cho cùng log.
- Tệp đáp án thêm `src_ip`, bỏ `tenant`.
- Bỏ tenant khỏi STRUCTURED-DATA, trả TD-02.

Kịch bản `ssh-bruteforce` dài nhất 41 giây, nên bắt đầu ở đầu phút thì luôn nằm gọn trong một cửa sổ 5 phút. Seed có dòng `Accepted` thì số đếm vẫn chỉ gồm dòng `Failed`.

## 13. Quan sát

| Metric | Loại | Trả lời câu gì |
|---|---|---|
| `siem_ingest_requests_total{code}` | counter | Client đang nhận mã gì |
| `siem_ingest_events_total{source_id,result}` | counter | `result`: `parsed`, `unparsed`. Nguồn nào gửi rác |
| `siem_ingest_inflight_bytes` | gauge | Còn bao nhiêu chỗ |
| `siem_ingest_append_seconds`, `siem_ingest_batch_rows` | histogram | Ghi chậm không, gom có hiệu quả không |
| `siem_store_rejected_rows_total` | counter | Dòng bị kho từ chối. Khác 0 là phải xem |
| `siem_record_panics_total{stage}` | counter | `stage`: `parser`, `rule`. Khác 0 là có lỗi phải sửa |
| `siem_detect_windows_total{rule,result}` | counter | `result`: `ok`, `transient`, `limit`, `bug` |
| `siem_detect_mark_age_seconds{rule}` | gauge | Luật trễ bao lâu. Quá 180 là có vấn đề |
| `siem_detect_gaps_total{rule,reason}` | counter | Mất độ phủ |
| `siem_alerts_total{rule,outcome}` | counter | `outcome`: `created`, `updated`, `unchanged` |
| `siem_api_request_seconds{route,code}` | histogram | `route` là mẫu đường dẫn, không phải đường dẫn thật |

Nhãn chỉ nhận giá trị từ tập do người vận hành đặt (nguồn, luật) hoặc hằng trong mã, không bao giờ từ nội dung log. Tên nguồn chỉ thành nhãn sau khi xác thực.

Log: một dòng INFO mỗi yêu cầu (`request_id`, `source_id`, mã, số dòng, thời lượng) và mỗi nhịp luật có cảnh báo mới. `alert_id` được ghi; giá trị thực thể thì không, vì nó là nội dung log (T-17).

## 14. Khi lỗi

Hành vi theo từng phụ thuộc ở [kien-truc.md mục 5](../kien-truc.md#5-khi-một-phần-chết). Phần riêng của lát cắt:

| Tình huống | Client thấy | Trong kho |
|---|---|---|
| Client ngắt trước khi lô được gửi | | Không ghi |
| Client ngắt khi INSERT đang chạy | | Có thể đã ghi |
| INSERT lần 1 hết giờ nhưng thật ra đã xong, lần 2 cùng token | 200 | Không trùng |
| Cả 3 lần hết giờ | 503 | Có thể đã ghi |
| Một dòng trong lô bị kho từ chối | 200 | Dòng đó là `store_rejected`, các dòng khác bình thường |
| `ingest` bị `kill -9` khi client đang chờ | Mất kết nối | Có thể đã ghi |
| `ingest` bị `kill -9` sau 200 | Đã có 200 | Đủ dòng |
| `jobs` bị `kill -9` giữa nhịp | | Cảnh báo đã ghi vẫn còn; mốc chưa tiến; nhịp sau ghi lại, không trùng |

## 15. Chuyển đổi từ mã hiện có

Nguồn: báo cáo mục 5. Nguyên tắc: mỗi ticket để lại cây mã xanh. Ticket 01–03 không thêm hành vi mới, nên test hiện có là lưới đỡ.

| Mã | Việc | Ticket |
|---|---|---|
| `platform/kafkax`; `ingest/{gateway,conn}.go`, `ingest/{publish,envelope,identity}`; `normalize/service.go`; `sink/{service,dependencies,metrics}.go`, `sink/{batch,watermark,writer}`; `alertcase/{service.go,consume}` | Xoá. Ca test của sink và gateway đã chép vào bước 4 của kế hoạch cũ | 01 |
| Nhánh Kafka trong `errclass`, `testkit`, `config`; ba broker trong Compose; `lab-topics.sh`; phần Kafka của `lab-check.sh` | Xoá; `depguard` cấm mọi client Kafka | 01 |
| `app/targets.go` | Bảng target mới `ingest`, `jobs`, `api`, tạm thời không làm gì | 01 |
| `normalize/normalize.go` | `Process` theo mục 6.1; giữ chặn panic, Base Event giữ phần đọc được, xoá khoá dành riêng | 02 |
| `normalize/ocsf` → `ocsf`; `ids` | Mục 6.2, 6.3 | 02 |
| `normalize/{catalog,retention}` | Xoá; giữ luật "thời gian đáng ngờ" và việc nhúng `time/tzdata` | 02 |
| `sink/row` → `storage/chstore` | Kiểm miền giá trị và xếp cột, nhận `ocsf.Event` | 02 |
| `gen/`, `api/proto/`, `buf`, `scripts/proto-check.sh`, target `proto` | Xoá | 02 |
| `loggen/encode.go`, `stream.go` | Bỏ tenant, thêm IP nguồn vào đáp án | 02 |
| `migrations/*`, `siemctl migrate`, `pgmigrate`, `chquery.Query` | Lược đồ mới; `Query` bỏ tenant và phân loại lỗi đọc | 03 |
| `alertcase/{store,api}` → `alert`, `api` | Bỏ tenant, thêm trạng thái; định tuyến bằng `ServeMux`. Schema `alertcase` cũ giữ tới ticket này | 11 |
| `tenant` | Xoá | 11 |
| Giữ nguyên | `ingest/framing`, `normalize/parsers/*`, `chquery/insert*.go`, `chmigrate`, `chconn`, `platform/{health,logging,pgdb}`, `errclass/outage.go`, `testkit/pki.go`, `app/app.go`, `loggen` trừ phần trên | |

`ingest/framing`, `testkit/pki.go` và `loggen/tlsconn.go` chưa có ai dùng ở lát cắt này. Giữ lại vì có test riêng, không kéo theo phụ thuộc, và bước 4 cần đúng như vậy.

## 16. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| INV-01, NFR-05 | `TestE2E_KillAfter200_INV01`: tiến trình thật, `kill -9`, đếm dòng bằng số đã 200 | 14 |
| INV-01, không có 200 giả | `TestE2E_StoreOutage_INV01`: cắt ClickHouse bằng proxy TCP nằm trong test | 14 |
| INV-03 | `TestIngest_BodyCannotChooseSource_INV03_T01` | 06 |
| INV-04 | `TestIngest_GarbageIsKept_INV04`, `TestAppend_BisectsRejectedRow_INV04` | 05, 06 |
| INV-05 | `TestRun_SameWindowTwice_INV05`; số đếm tăng khi có log muộn | 12 |
| INV-06 | `TestTick_GapAfter24h_INV06`, `TestTick_TooOldWindow_INV06_T28` | 13 |
| INV-07, INV-02 | `TestTick_TransientKeepsMark_INV07`; kho lỗi thì không có cảnh báo | 13 |
| INV-08 | Bảng ngữ nghĩa mục 8.3; `TestScan_PushdownNeverLosesRows_INV08` so hai cách chạy trên dữ liệu sinh ngẫu nhiên có seed | 09, 10 |
| INV-09 | `TestIngest_RevokedTokenNextRequest_INV09` | 06 |
| INV-10 | Mỗi dòng trong các bảng trần một ca | 06, 08–10, 13 |
| T-16, NFR-17 | Một luật panic, luật kia vẫn ra cảnh báo | 13 |
| T-17 | F-11: chuỗi đánh dấu gửi qua mọi đường lỗi, không thấy trong log và `/metrics` | 15 |
| NFR-13, F-07 | `TestE2E_BruteforceOneAlert_NFR13`: đúng một cảnh báo, đúng IP trong tệp đáp án, đúng số đếm | 14 |
| Bộ gom lô, bộ lập lịch | `testing/synctest`: thời gian giả, không `Sleep` | 08, 13 |
| Parser truy vấn, tách dòng | Fuzz; bộ mẫu commit trong `testdata/fuzz` | 06, 09 |

Mỗi test tích hợp dùng database tên ngẫu nhiên trên lab, theo `testkit` hiện có. Test E2E chạy cùng `make test-integration`, đặt `detect.interval` 1 s.

## 17. Phương án đã loại ở mức chi tiết

| Chọn | Đã loại | Vì sao |
|---|---|---|
| Handler chuẩn hoá rồi mới gom lô | Gom byte thô, chuẩn hoá ở goroutine gom | Chuẩn hoá tận dụng mọi CPU; một goroutine thành cổ chai |
| Một INSERT tại một lúc | Nhiều INSERT song song | Lúc tải cao, lô tự to ra khi chờ, đúng thứ ClickHouse cần. Đo thấy thiếu mới thêm |
| Từ chối 429 trước khi đọc thân | Để client chờ | Client biết ngay để chậm lại; bộ nhớ có trần |
| Mọi giá trị là chuỗi khi chạy truy vấn | Kiểu tổng (số, chữ, danh sách) | Ngữ nghĩa vốn dựa trên chuỗi; ít mã hơn. Xem lại ở bước 2 nếu benchmark cho thấy cần |
| Luật đọc từ tệp | Luật trong PostgreSQL | Vòng đời luật là nội dung của bước 3 |
| Xoá hẳn gateway syslog và Event Sink | Giữ lại, không nối | Mã không chạy thì mục dần, và giữ nó phải giữ cả Kafka. Ca test đã chép vào kế hoạch bước 4 |

## 18. Nợ và việc còn mở

Nợ sinh ra, ghi vào [sổ nợ](../no-ky-thuat.md) ở ticket tương ứng: **TD-14** gửi lại có thể nhân đôi (06); **TD-15** đợt tấn công vắt qua ranh giới cửa sổ (13); **TD-16** luật "ít hơn N" sai trên cửa sổ đang mở (13).

Còn mở, không chặn mã:

1. Bộ nhớ thật khi 32 MiB đang giữ. Ticket 08 đo.
2. Số part của ClickHouse khi ít log nhưng gửi đều: mỗi 200 ms một INSERT là 5 part mỗi giây. Ticket 08 chạy 10 phút và xem `system.parts`; nếu gần ngưỡng thì tăng thời gian gom.
3. Tổng thời gian của test E2E trong CI. Ticket 14 ghi lại.

## 19. Cần ddevtk xem

Những chỗ người viết tự chọn. Đổi bất kỳ dòng nào thì sửa LLD hoặc ADR trước khi có mã.

| # | Chọn | Hệ quả dễ nhận ra |
|---|---|---|
| 1 | Xoá hẳn gateway syslog và Event Sink ở ticket 01 (mục 17). Khác đề xuất ở mục 5.3 của báo cáo | Tới bước 4 mới có lại syslog |
| 2 | `a OR b` gắn chặt hơn `AND`, kể cả `AND` viết rõ | Ngược với SQL |
| 3 | So chữ chỉ gập `A–Z` | `đặng` không khớp `Đặng` |
| 4 | Tên trường lạ là lỗi, không phải "trường thiếu" | Khác nano; gõ sai trong luật thì biết ngay |
| 5 | Số dài hơn 15 chữ số so như chữ | |
| 6 | Token tra PostgreSQL mỗi yêu cầu, không cache | PostgreSQL chết thì không nhận log |
| 7 | Chỉ nghe loopback tới khi có TLS | Chưa gửi log từ máy khác được |
| 8 | Phân vùng theo tháng, giữ 90 ngày theo lúc nhận, bật fsync | Ghi chậm hơn, đổi lấy độ bền thật |
| 9 | Khoá cảnh báo không gồm phiên bản luật | Sửa luật không sinh lại cảnh báo cho cửa sổ cũ |
| 10 | Đọc lùi 2 phút thay cho bộ theo dõi lô | Mỗi cửa sổ được tính lại hai, ba lần |
| 11 | Chạy bù tối đa 24 giờ; cửa sổ đóng quá 72 giờ không tính | Phần bỏ qua thành khoảng hở nhìn thấy được |
| 12 | Cảnh báo đã đóng không tự mở lại | |
| 13 | Thêm `siemctl query`, không có trong phạm vi gốc | Cách duy nhất để nhìn vào kho trước bước 2 |
| 14 | Các trần là hằng trong mã, không cấu hình được | |
