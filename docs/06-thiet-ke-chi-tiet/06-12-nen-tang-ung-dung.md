# 06-12. Nền tảng ứng dụng: target, platform, tenant, ids

**HLD cha:** [03 mục 7, 14, 17, 18](../03-kien-truc-backend.md#18-tổ-chức-mã-go); [ADR-0005](../adr/0005-mot-binary-nhieu-target.md); [quy-tac-code.md](../quy-tac-code.md) mục 3–8, 10, 11.

**Trạng thái:** Đã duyệt (ddevtk, 12/12/2026), gồm mục 7 và các seam ở mục 8.1.

**Thay đổi 22/12/2026 (2):** `errclass` với lỗi mở kết nối PostgreSQL (mục 3): mã máy chủ trả quyết định, không lấy nhóm nặng nhất của các lần thử. Thấy khi trả TD-12: DSN không ghi `sslmode` và PostgreSQL không bật TLS thì một lần PostgreSQL khởi động lại bị xếp là `Bug`. Sửa theo: TD-12 trong `docs/no-ky-thuat.md`.

**Thay đổi 22/12/2026:** ticket 07 thêm vào nền tảng, trước mã: gói `errclass` với `Of` và `OutageTracker` (mục 3, việc mở 1 đóng); `kafkax.Consumer` thêm `PollHeld`, `CommitPositions`, `Committed` và lỗi `ErrFenced` (mục 3) cho consumer khai báo lô trong metadata của offset (06-5 mục 3.4); `Deps.InstanceID` để `sink_instance_id` trùng `instance_id` trong log; cấu hình `clickhouse.*`, `sink.*` (mục 4.1). Sửa theo: ticket `.scratch/phase-1/issues/07-event-sink-va-watermark.md`.

**Thay đổi 22/12/2026:** ticket 09 thêm vào nền tảng: `tenant.FromAPIToken` (mục 2.3); `kafkax.RegisterLag`, metric lag của consumer group do chính target xuất (mục 3, 6) thay cho exporter riêng mà HLD mục 14 nêu; phần cấu hình `alertcase.*` (mục 4.1). Test `-target=all` với target thật chuyển sang build tag `integration` vì `alert-case` cần PostgreSQL lúc khởi động. Phần thêm này chờ ddevtk duyệt. Sửa theo: ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`.

**Thay đổi 13/12/2026 (6):** ticket 04 thêm vào nền tảng: `tenant.FromPeerCertificate` (mục 2.3); `kafkax.Producer.Produce` không chờ kèm callback và `Flush`, producer nén zstd, linger 5 ms (HLD mục 9, 06-4 mục 3); phần cấu hình `ingest.*` (mục 4.1); khoá log `source_id`, `reason`, `fingerprint`; `testkit.NewPKI` sinh CA tạm cho test mTLS. Test `-target=all` với target thật không còn chạy trong synctest vì `ingest-gateway` nghe socket thật. Việc mở 1 (`errclass`) dời sang ticket 07: gateway không tự quyết thử lại (franz-go thử lại lỗi tạm thời, callback chỉ nhận lỗi vĩnh viễn). Sửa theo: ticket `.scratch/phase-1/issues/04-ingest-gateway.md`.

**Thay đổi 13/12/2026 (5):** sửa theo code-review ticket 02: `Service.Close(ctx)` và `Close` nằm trong hạn tắt; cổng quản trị có chủ, chết thì tiến trình tắt; mốc stopped ghi thời lượng tắt; không log ERROR khi đã trả lỗi; `logging.New` bỏ tham số target (khoá target từng bị gắn hai lần); `SIEM_KAFKA_BROKERS` tách theo dấu phẩy (trước đó thành một phần tử); `Poll` không bỏ bản ghi tốt khi một partition lỗi; `Consumer.Close(ctx)`; chính sách `AtStart`; luật depguard cho mọi gói container. Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026 (4):** commit thứ hai của ticket 02: `kafkax.Consumer.Close` gỡ chặn rebalance trước khi rời nhóm; `pgdb` bọc lỗi phân tích của pgx; golangci-lint chạy với build tag `integration`; job CI `integration` dựng lab trên runner; `make test-integration`. Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026 (3):** khớp mã commit đầu của ticket 02: tên hàm `NewSignalID`, `NewAlertID`, giá trị hex fixture `signal_id`; `MarshalJSON` che `RawLine`, `Secret` trong struct; `-list-targets`; `NewChecker(onReady)`. Sửa theo: 06-10 mục 2.4 (thêm cột hex); ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026 (2):** ddevtk duyệt; việc mở 5 chốt: ticket 02 thêm job CI chạy test `integration` trên lab dựng ở runner. Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026:** bản đầu, trước mã của ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`. Sửa theo: quy-trinh-ky-thuat.md mục 3.1 (`testkit` dùng lab thay testcontainers, gói `pgdb`), plan.md mục 7 (cổng quản trị), mục 8 (thư viện test tích hợp).

## Tiêu chí đủ thiết kế

- [x] 1. Vấn đề, mục tiêu, không phải mục tiêu; NFR bị ảnh hưởng (mục 1)
- [x] 2. Phương án đã cân nhắc (mục 1.3)
- [x] 3. Hợp đồng có bản nháp chạy được lint: phần này không có hợp đồng ngoài; công thức định danh lấy từ 06-1 mục 3, 06-10 mục 2.4, fixture đã tính lại bằng `sha256sum` (mục 4.3)
- [x] 4. Trình tự có nhánh lỗi; khi Kafka, PostgreSQL chết hoặc chậm (mục 2, 5)
- [x] 5. Tenant lấy từ đâu, kiểm ở đâu; T-xx mới: không có, phần này không mở biên tin cậy mới; cổng quản trị chỉ nghe trong cụm (mục 2.3, 4.2)
- [x] 6. Rollout và rollback (mục 7)
- [x] 7. Quan sát (mục 6)
- [x] 8. Kế hoạch test (mục 8)
- [x] 9. Dung lượng (mục 7)
- [x] 10. Câu hỏi còn mở không chặn mã (mục 9)
- [x] 11. Người duyệt thiết kế đã ký; người duyệt vận hành đã ký mục 7 (ddevtk, 12/12/2026)

## 1. Mục tiêu và ranh giới

### 1.1 Làm gì

Mọi target của binary `mini-siem` dựng trên cùng một nền, để mỗi target chỉ viết phần nghiệp vụ của nó:

- **Khởi động và tắt** theo đúng thứ tự của quy-tac-code mục 6, với `-target=<tên>` hoặc `-target=all` (ADR-0005).
- **Cấu hình** đọc một lần, kiểm trước khi mở cổng.
- **Log** an toàn theo kiểu dữ liệu (T-17), **metric** theo tiến trình, **cổng quản trị** `/healthz`, `/readyz`, `/metrics`.
- **`tenant.ID`** không tạo được từ chuỗi tuỳ ý.
- **Định danh tất định** `event_id`, `signal_id`, `alert_id` đúng công thức đã duyệt.
- **Client Kafka và PostgreSQL** mang sẵn chính sách của thiết kế: produce chờ `acks=all`, không tự commit offset, pool có timeout.
- **`testkit`** cho test `integration` dựng topic, schema tên ngẫu nhiên trên lab và dọn sau test.

### 1.2 Không làm

- Không có target nghiệp vụ: Phase 1 đăng ký tên năm target với thân rỗng (sẵn sàng rồi chờ tắt); ticket 04–09 viết thân.
- Không có nhóm target `ingest`, `pipeline`, `control` (ADR-0005): chỉ cần cho bản tại chỗ, thêm ở Phase 7. Phase 1 có tên từng target và `all`.
- Không có trace OpenTelemetry, mTLS nội bộ: thêm ở ticket đầu tiên cần chúng (mục 9).
- Không có xác thực Kafka (SASL, mTLS) và ACL theo topic: lab Phase 1 nghe plaintext trên 127.0.0.1; thêm ở Phase 7 (HLD mục 9 cột ACL).

NFR bị ảnh hưởng: NFR về tắt êm và không mất sau Ack (F-04) dựa trên thứ tự tắt ở mục 2.2; T-17 dựa trên kiểu che ở mục 4.2.

### 1.3 Phương án đã cân nhắc

| Chỗ | Chọn | Đã loại | Vì sao loại |
|---|---|---|---|
| Đăng ký target | Bảng target khai báo tường minh trong `internal/app` | `init()` tự đăng ký trong từng gói | quy-tac-code mục 6 cấm `init()`; bảng tường minh cho thấy đủ target ở một chỗ và F-10 đọc được |
| Chặn tạo `tenant.ID` sai | Struct có trường không xuất | Kiểu `type ID string` cộng linter cấm chuyển kiểu | Trình biên dịch chặn, không phụ thuộc linter; test ở gói khác dùng `tenanttest` |
| Metric | Registry Prometheus riêng mỗi tiến trình | Registry toàn cục | Toàn cục giữ trạng thái giữa các test và che lỗi trùng tên metric khi `-target=all` |
| Test tích hợp | Lab Compose đang chạy (ddevtk chốt 12/12/2026) | testcontainers-go | Chậm hơn, thêm phụ thuộc; lab đã được kiểm đúng thiết kế ở Phase 0 |
| Tên gói PostgreSQL | `pgdb` | `pgx` như cây thư mục cũ | Trùng tên với `github.com/jackc/pgx/v5` mà mọi gói gọi cũng import (`pgx.Rows`, `pgx.ErrNoRows`) |

## 2. Trình tự

### 2.1 Khởi động

```mermaid
sequenceDiagram
    participant M as main
    participant A as app.Run
    participant C as config
    participant T as Target
    participant Q as Cổng quản trị
    M->>A: Run(ctx, args, env)
    A->>A: Chọn target theo -target
    A->>C: Load(env, tệp)
    C-->>A: Config hoặc lỗi
    A->>A: Logger, Registry metric
    A->>T: New(ctx, Deps)
    T-->>A: Service hoặc lỗi
    A->>Q: Mở /healthz /readyz /metrics
    A->>T: Run(ctx, Probe)
    T->>Q: Probe.SetReady(true)
```

| # | Bước | Lỗi thì |
|---|---|---|
| 1 | `main` gọi `app.Run(ctx, args, env)`; `ctx` bị huỷ khi nhận SIGTERM hoặc SIGINT | |
| 2 | Chọn target theo cờ `-target` (bắt buộc) | Tên lạ: lỗi dùng sai kèm danh sách target hợp lệ, mã thoát 2 |
| 3 | Đọc cấu hình: tệp `-config` nếu có, rồi biến môi trường `SIEM_*` đè lên; kiểm hợp lệ | Thiếu hoặc sai: lỗi liệt kê mọi trường sai, mã thoát 2, chưa mở cổng nào |
| 4 | Tạo logger JSON (thuộc tính `target`, `instance_id`) và registry metric của tiến trình | |
| 5 | Gọi `New` của từng target đã chọn; mỗi target tự mở kết nối nó cần (ADR-0005: không target nào mở kết nối của target khác) | Lỗi: đóng các target đã tạo, mã thoát 1 |
| 6 | Mở cổng quản trị | Cổng bận: mã thoát 1 |
| 7 | Chạy `Run` của mọi target, mỗi target một goroutine | Một target trả lỗi khi chưa tắt: tắt cả tiến trình (mục 2.2), mã thoát 1 |
| 8 | `/readyz` trả 200 khi mọi target đã báo sẵn sàng và chưa bắt đầu tắt | |

### 2.2 Tắt

| # | Bước |
|---|---|
| 1 | Nhận SIGTERM (hoặc một target trả về, hoặc cổng quản trị chết): `/readyz` trả 503 ngay; hạn `shutdown_timeout` bắt đầu tính |
| 2 | Huỷ `ctx` của các target: target ngừng nhận việc mới |
| 3 | Target làm xong việc dở theo đúng ngữ nghĩa Ack và commit, với `context.WithoutCancel` và hạn riêng, rồi `Run` trả về |
| 4 | Đóng phụ thuộc (`Close(ctx)` của Service, `ctx` mang phần hạn còn lại), rồi đóng cổng quản trị và chờ goroutine phục vụ thoát |
| 5 | Quá `shutdown_timeout` (mặc định 30 s, tính cả bước 3 và 4) mà còn target chưa trả về hoặc chưa đóng xong: `Run` trả lỗi nêu tên target, `main` in ra stderr, mã thoát 1. Không commit thêm gì sau mốc này |

### 2.3 Tenant

Phần này không nhận dữ liệu từ ngoài. `tenant.ID` chỉ được tạo bằng các hàm `From…` của gói `tenant` (quy-tac-code mục 8). Ticket 02 có `FromRecordKey` (đọc lại khoá Kafka `tenant_id|…` do chính hệ thống ghi). Ticket 04 có `FromPeerCertificate(cs, lookup)`: chỉ nhận kết nối TLS đã xác minh chuỗi chứng chỉ, tra Registry theo vân tay SHA-256 của chứng chỉ lá; tenant không bao giờ đọc từ subject hay SAN. Ticket 09 có `FromAPIToken(token, lookup)` cho API Phase 1 (TD-04): băm token client trình trong `Authorization: Bearer`, `lookup` tra băm đó ra tenant; bỏ khi có IAM. `FromJob`, `FromClaims`, `FromIngestToken` thêm ở ticket của target dùng nó, cùng nơi danh tính được xác minh.

## 3. Module Go

```text
cmd/mini-siem/            # main: tín hiệu, gọi app.Run, chọn mã thoát
internal/app/             # bảng target, vòng đời, cổng quản trị
internal/tenant/          # ID và các hàm From…
internal/tenant/tenanttest/  # chỉ cho test: tạo ID từ chuỗi
internal/ids/             # event_id, signal_id, alert_id
internal/platform/config/   # nạp và kiểm cấu hình chung
internal/platform/logging/  # handler slog, RawLine, Secret, hằng khoá log
internal/platform/health/   # Probe, /healthz, /readyz
internal/platform/kafkax/   # producer, consumer theo chính sách
internal/platform/errclass/ # phân loại lỗi Transient, Data, Bug; OutageTracker
internal/platform/pgdb/     # pool PostgreSQL
internal/platform/testkit/  # test integration: topic, schema trên lab
```

Giao diện chính:

```go
// Service là một target đang chạy.
type Service interface {
    // Run chạy tới khi ctx bị huỷ, làm xong việc dở rồi trả về.
    // Gọi p.SetReady(true) khi sẵn sàng nhận việc; được hạ lại khi phụ thuộc chết.
    Run(ctx context.Context, p *health.Probe) error
    // Close đóng kết nối của target, gọi sau khi Run đã trả về; trả về khi ctx hết hạn.
    Close(ctx context.Context) error
}

// Target là một dòng trong bảng target.
type Target struct {
    Name string // tên kebab, khớp thuộc tính "target" trong workspace.dsl (F-10)
    New  func(ctx context.Context, d Deps) (Service, error)
}

// Deps là phần dùng chung mà app trao cho target.
type Deps struct {
    Config  config.Config
    Logger  *slog.Logger
    Metrics *prometheus.Registry
    // InstanceID là UUIDv7 của tiến trình, cùng giá trị với instance_id trong log.
    InstanceID string
}
```

- `kafkax.NewProducer(cfg)`: `acks=all`, producer idempotent; `ProduceSync(ctx, recs...)` trả lỗi đầu tiên và chỉ trả `nil` khi mọi bản ghi đã được xác nhận.
- `kafkax.NewConsumer(cfg, group, topics)`: không tự commit; nhóm chưa có offset đọc từ đầu topic (`AtStart`), vì bỏ qua bản ghi cũ là mất sự kiện; `Poll` chặn rebalance tới khi người gọi `Commit` hoặc `AllowRebalance`, để rebalance không cắt giữa một lô đang xử lý. `Poll` trả cả bản ghi đọc được lẫn lỗi fetch của partition hỏng: bỏ bản ghi là mất dữ liệu, vì client đã đẩy vị trí đọc qua chúng. `Close(ctx)` gỡ chặn rồi rời nhóm trong hạn của `ctx`: rời nhóm cũng là rebalance, nên `Close` sau một `Poll` chưa commit treo mãi nếu không gỡ (test integration bắt được, 12/12/2026). Không có broker thì `NewProducer`, `NewConsumer` trả `ErrNoBrokers`.
- `kafkax` cho consumer gom lô qua nhiều lần đọc (Event Sink, 06-5 mục 3.4, 3.5): `PollHeld(ctx)` như `Poll` nhưng hết hạn `ctx` vẫn giữ rebalance và không coi là lỗi, vì người gọi còn bản ghi chưa xử lý; `CommitPositions(ctx, []Position)` ghi offset kèm metadata và **không** cho phép rebalance; `Committed(topic, partition)` trả vị trí đã commit gần nhất kèm metadata, lấy lúc được giao partition. Commit bị nhóm từ chối vì không còn là thành viên thì lỗi bọc `ErrFenced`: người gọi phải bỏ mọi thứ đang giữ, đóng consumer và mở lại.
- `errclass.Of(err)` trả `Transient`, `Data`, `Bug` (quy-tac-code mục 3). `platform` không import `clickhouse-go`, nên lỗi của `chquery` tự khai nhóm qua interface `errclass.Classifier`; PostgreSQL theo SQLSTATE, Kafka theo `kerr`, mạng theo `net.Error`. Lỗi không nhận ra là `Bug`. `errors.Join` lấy nhóm nặng nhất, trừ lỗi mở kết nối PostgreSQL (`pgconn.ConnectError`): pgx nối lỗi của từng địa chỉ và của cả lần thử có TLS lẫn không TLS, là các đường thay thế nhau. Máy chủ đã trả SQLSTATE thì mã đó quyết định, không thì lấy nhóm nhẹ nhất. `OutageTracker` trả về việc cần log (thử lại, sự cố kéo dài, hồi phục), không tự log.
- `kafkax.RegisterLag(reg, cfg, group)`: đăng ký collector đọc lag của group từ broker (offset đã commit so với cuối partition) mỗi lần Prometheus scrape. Đọc từ broker thay vì từ consumer, vì consumer đang kẹt thử lại thì không biết topic đã dài thêm. Broker không trả lời trong 5 s thì lần scrape đó không có mẫu lag, các metric khác vẫn ra. Trả hàm `stop` gỡ metric và đóng kết nối; mỗi group một collector nên `-target=all` đăng ký được nhiều group.
- `pgdb.Open(ctx, dsn logging.Secret)`: pool `pgxpool`, ping với timeout khi mở. Lỗi phân tích DSN của pgx đã thay mật khẩu bằng `xxxxx` nên được bọc nguyên; test T-17 đỏ nếu bản pgx sau thôi che. DSN trống thì trả `ErrNoDSN`.
- `mini-siem -list-targets` in tên target đã đăng ký, mỗi dòng một tên, không cần cấu hình; `scripts/c4-check.sh` dùng nó cho F-10.
- `health.NewChecker(onReady)`: `onReady` chạy đúng một lần khi mọi target đã sẵn sàng, để log mốc "ready"; mọi probe đăng ký trước khi target nào chạy, nếu không `/readyz` bật sớm.
- Biên gói (depguard, F-01): mỗi gói container trong cây quy-trinh-ky-thuat mục 3.1 có một luật chỉ cho import chính nó, `tenant`, `ids`, `contract`, `platform`, `gen` (và `storage/chquery` với container đọc ghi ClickHouse), nên chỉ `internal/app` ghép được các container; `tenanttest` và `testkit` chỉ được import từ tệp `_test.go`; `platform`, `tenant`, `ids` chỉ import lẫn nhau.
- `logging.New(w, level, instanceID)` chỉ gắn `instance_id`; `app` gắn `target` bằng `With` đúng một lần cho mỗi logger (dòng của tiến trình mang giá trị `-target`, dòng của target mang tên target), vì slog không gộp khoá trùng.

## 4. Dữ liệu

### 4.1 Cấu hình chung

| Trường | Biến môi trường | Mặc định | Ý nghĩa, sai thì |
|---|---|---|---|
| `admin.addr` | `SIEM_ADMIN_ADDR` | `127.0.0.1:9464` | Cổng quản trị; trong Compose đặt `:9464` vì mỗi container một cổng. Bận thì không khởi động |
| `log.level` | `SIEM_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`; giá trị khác là lỗi cấu hình |
| `shutdown_timeout` | `SIEM_SHUTDOWN_TIMEOUT` | `30s` | Hạn tắt, phải nhỏ hơn hạn chờ của nền tảng chạy; ≤ 0 là lỗi |
| `kafka.brokers` | `SIEM_KAFKA_BROKERS` | không có | Danh sách `host:port` ngăn bởi dấu phẩy; target cần Kafka mà trống thì lỗi ở `New` |
| `postgres.dsn` | `SIEM_POSTGRES_DSN` | không có | Kiểu `logging.Secret`; target cần PostgreSQL mà trống thì lỗi ở `New` |
| `ingest.*` | `SIEM_INGEST_*` | xem 06-4 mục 7 | Phần của `ingest-gateway` (ticket 04) |
| `clickhouse.addr` | `SIEM_CLICKHOUSE_ADDR` | không có | Danh sách `host:port` native ngăn bởi dấu phẩy, cùng biến với `siemctl migrate`; target cần ClickHouse mà trống thì lỗi ở `New` |
| `clickhouse.database` | `SIEM_CLICKHOUSE_DATABASE` | `siem` | Database chứa bảng sự kiện |
| `sink.clickhouse_user` | `SIEM_SINK_CLICKHOUSE_USER` | `siem_sink` | Tài khoản của `event-sink` (06-1 mục 6.4); mỗi target có tài khoản riêng nên không nằm ở phần chung |
| `sink.clickhouse_password` | `SIEM_SINK_CLICKHOUSE_PASSWORD` | không có | Kiểu `logging.Secret`; sai thì `event-sink` thoát mã 1 ở lần nối đầu tiên |
| `alertcase.*` | `SIEM_ALERTCASE_*` | xem 06-7 mục 3.3 | Phần của `alert-case` (ticket 09) |

Mỗi target thêm phần cấu hình của nó dưới khoá riêng (`ingest.*`, `sink.*`…) ở ticket của nó. Biến môi trường đè tệp, để triển khai đổi một giá trị mà không sửa tệp. Tóm tắt cấu hình được log INFO khi khởi động; `Secret` tự che.

### 4.2 Log

Theo quy-tac-code mục 4: handler JSON ra stdout; `RawLine`, `Secret` che cả khi nằm trong struct đi qua `encoding/json` (`MarshalJSON`), vì `slog.Any` của một struct không gọi `LogValue` của trường con (test đỏ trước khi sửa: DSN lộ nguyên văn, `RawLine` lộ dạng base64); khoá là hằng trong `logging` (`target`, `instance_id`, `tenant_id`, `error`…); `RawLine` và `Secret` tự che bằng `slog.LogValuer`, `Secret` che cả khi in bằng `fmt`. `instance_id` là UUIDv7 sinh khi khởi động.

### 4.3 Định danh

| Hàm | Công thức | Fixture |
|---|---|---|
| `ids.SyslogEventID(t, sourceID, connectionID, recordIndex)` | 16 byte đầu SHA-256 của `siem-v1\|syslog\|…` (06-1 mục 3.1) | 2 dòng syslog của 06-1 mục 3.1 |
| `ids.NewSignalID(t, ruleID, ruleVersion, entityKey, anchor)` | 16 byte đầu SHA-256 của `siem-v1\|signal\|…` (06-10 mục 2.4) | Hai đầu vào của 06-10 mục 2.4: `1d681e0a9e21b93c6de8bfd7256392a7`, `c38bf2659d5989cf85186e659dbd2abb` |
| `ids.NewAlertID(t, ruleID, ruleVersion, entityKey, windowStart)` | SHA-256 hex 64 ký tự của `siem-v1\|alert\|…` (06-1 mục 3.3) | `b2112e34…eac352b` |

- Mọi fixture của 06-1 mục 3.1 (cả http, seq, ext-cef) được kiểm qua hàm băm chung trong test cùng gói, để công thức cắt 16 byte đúng cho mọi kênh; hàm dựng cho kênh khác thêm ở ticket của kênh đó.
- Thành phần chứa `|` thì hàm trả lỗi, không băm: chuỗi ghép phải không mơ hồ.
- Kiểu `EventID`, `SignalID` là `[16]byte`, `String()` cho hex chữ thường. Hàm dựng tên `New…` vì tên `SignalID` đã là tên kiểu.

## 5. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Cấu hình sai | Dừng trước khi mở cổng, liệt kê mọi trường sai, mã 2 | Test `app.Run` |
| `SIEM_KAFKA_BROKERS` có phần tử rỗng (`a:1,,b:2`) | Lỗi cấu hình, mã 2 | Test `config.Load` |
| Kafka không tới được khi `New` | Producer, consumer của franz-go tạo được mà chưa kết nối; target báo chưa sẵn sàng tới khi produce hoặc poll đầu tiên thành công | `/readyz` 503, log WARN |
| Kafka mất khi đang chạy | `ProduceSync` trả lỗi có thể thử lại; target quyết định (ticket của nó) | Lỗi trả về, metric của target |
| PostgreSQL không tới được khi `Open` | `Open` trả lỗi sau timeout (mặc định 5 s); target trả lỗi ở `New`, tiến trình thoát mã 1 để nền tảng chạy khởi động lại | Log ERROR, mã thoát |
| Target treo khi tắt, hoặc `Close` treo | Quá `shutdown_timeout` thì `Run` trả lỗi nêu tên target, mã 1 | stderr, mã thoát |
| Cổng quản trị chết khi đang chạy | Tắt như khi một target hỏng: không chạy tiếp khi bộ điều phối không còn thấy `/readyz` | stderr, mã thoát 1 |
| Hai target đăng ký trùng tên metric | Panic của client_golang ở `New` khi chạy `-target=all` | Test khởi động `-target=all` |

## 6. Vận hành

- Metric của nền tảng: `siem_build_info{version, target}`, collector Go và tiến trình của client_golang; `siem_kafka_consumer_lag_records{group, topic, partition}` ở target có gọi `kafkax.RegisterLag`. Nhiều bản cùng group xuất cùng con số, nên dashboard lấy `max by (group, topic, partition)`.
- `/healthz` trả 200 khi tiến trình còn chạy vòng chính; `/readyz` theo mục 2.1 bước 8 và mục 2.2 bước 1.
- Log INFO đúng ba mốc vòng đời: khởi động (kèm tóm tắt cấu hình đã che), sẵn sàng, đã tắt (kèm thời lượng tắt, tính từ lúc bắt đầu tắt). Lỗi làm tiến trình dừng không log thêm ở mức ERROR: `Run` trả lỗi, `main` in ra stderr (quy-tac-code mục 3).

## 7. Sẵn sàng vận hành

| Câu hỏi | Trả lời |
|---|---|
| Bật, tắt, rollback thế nào? | Thay image; không có trạng thái riêng của nền tảng. Rollback không mất dữ liệu vì thứ tự tắt không commit việc chưa xong |
| Metric nào báo phải rollback? | Số lần khởi động lại của container; `/readyz` 503 kéo dài |
| SLI và SLO bị ảnh hưởng? | Gián tiếp: thời gian tắt cộng vào thời gian cập nhật; độ trễ Ack khi gateway cập nhật |
| Khi Kafka, PostgreSQL chết hoặc chậm? | Mục 5 |
| Tài nguyên nào cạn trước ở 50k EPS? | Không phải phần này; nền tảng không nằm trên đường nóng ngoài `ids` (một SHA-256 mỗi bản ghi, có benchmark) |
| Bản N và N−1 chạy cùng lúc? | Cấu hình thêm trường mới có mặc định; trường bị bỏ thì bản mới báo lỗi trường lạ ở bản kế tiếp, không ngay |
| Ai bị cảnh báo, runbook nào? | Chưa có ở Phase 1; runbook "tiến trình khởi động lại liên tục" ở Phase 7 |

## 8. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Seam test | ddevtk đã duyệt các seam ở mục 8.1 |
| Định danh | `TestEventIDFixtures` ra đúng năm giá trị của 06-1 mục 3.1; `AlertID` ra đúng fixture 06-1 mục 3.3 |
| Tắt êm | Test `synctest`: SIGTERM khi target đang làm việc dở → `/readyz` 503 trước khi target trả về; target treo → thoát sau đúng `shutdown_timeout` |
| T-17 | `RawLine`, `Secret` không xuất hiện trong đầu ra log JSON hay `fmt` |
| F-10 | Mọi target đăng ký có thuộc tính `target` cùng tên trong `workspace.dsl`; khi đủ target ở 1.0, so bằng nhau thay vì tập con |

### 8.1 Seam test

| Seam | Bắt được | Bỏ sót |
|---|---|---|
| `app.Run(ctx, args, env)` với target giả | Chọn target, cấu hình sai dừng trước khi mở cổng, `/healthz` `/readyz` `/metrics`, thứ tự tắt và hạn tắt, `-target=all` không trùng metric | Hành vi của target thật |
| Đầu ra JSON của logger | Che `RawLine`, `Secret`; khoá chuẩn | Log do thư viện ngoài tự ghi |
| `tenant.FromRecordKey` | Slug hợp lệ, khoá thiếu phần, ký tự lạ | Các hàm `From…` của ticket sau |
| `ids` | Công thức và fixture độc lập (tính bằng `sha256sum`) | |
| `kafkax` trên lab (`integration`) | Produce chờ xác nhận; consumer đọc lại từ offset đã commit sau khi khởi động lại, không đọc lại bản đã commit; metadata của offset sống qua khởi động lại; hai thành viên và thành viên bị loại (ticket 07) | |
| `errclass` (đơn vị) | Từng mã lỗi thật của PostgreSQL, Kafka, mạng; lỗi mở kết nối thật của pgx tới một máy chủ giả không có TLS; lỗi lạ là `Bug`; ba mốc của `OutageTracker` (`synctest`) | Mã ClickHouse: test trong `chquery` |
| `pgdb` trên lab (`integration`) | Mở, ping, đóng; DSN sai trả lỗi trong hạn | |

## 9. Việc còn mở

1. ~~`errclass` và `OutageTracker` (quy-tac-code mục 3, 4).~~ Làm ở ticket 07 (mục 3).
2. Trace OpenTelemetry tới Jaeger lab: thêm ở ticket đầu tiên có span; ticket 13 (T-17) kiểm span nên phải có trước ticket 13.
3. Nhóm target `ingest`, `pipeline`, `control`: Phase 7.
4. Xác thực Kafka và ACL theo topic: Phase 7.
5. ~~Chạy test `integration` trong CI.~~ Chốt 12/12/2026: ticket 02 thêm job riêng dựng lab trên runner.
