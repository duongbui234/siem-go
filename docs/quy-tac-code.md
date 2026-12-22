# Quy tắc code mini-siem

**Trạng thái:** Bản 1.0, Chấp nhận (ddevtk, 12/12/2026). Lựa chọn ghi **(tạm)** và bảng Việc còn mở vẫn chờ quyết định riêng.

**Thay đổi 22/12/2026:** mục 12 đồng bộ lại `.golangci.yml`: thêm luật `chmigrate` (sót từ ticket 06), `testonly` có `chtest`, `clickhouse` cấm cả `ch-go`. Sửa theo: ticket `.scratch/phase-1/issues/07-event-sink-va-watermark.md`.

**Thay đổi 22/12/2026:** mục 8 thêm `tenant.FromAPIToken` vào danh sách hàm tạo `tenant.ID` (token tĩnh của API Phase 1, TD-04, bỏ khi có IAM). Sửa theo: LLD 06-12 mục 2.3, ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`.

**Thay đổi 13/12/2026 (7):** mục 8 cách chặn tạo `tenant.ID` sai là struct có trường không xuất thay cho analyzer `tenantconv`, đóng mục 13 việc 2; mục 12 đồng bộ lại `.golangci.yml` (luật depguard cho từng container, `testonly`, `platform`, build tag `integration`), bản nhúng đã lệch từ commit `18d441e`. Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md` (code-review).

**Thay đổi 12/12/2026 (6):** ddevtk duyệt, lên bản 1.0. Sửa theo: ticket `.scratch/phase-0/issues/13-khuon-lld-rfc-va-security.md`.

**Thay đổi 12/12/2026 (5):** mục 7 chốt chuỗi lỗi và thông điệp log viết tiếng Anh, đóng mục 13 việc 1; `loggen` đổi theo. Sửa theo: ddevtk trả lời ngày 12/12/2026.

**Thay đổi 12/12/2026 (4):** mục 12 thay bản mẫu bằng `.golangci.yml` thật của repo (thêm `exclusions.rules` cho `cmd/`, `loggen`, `fmt.Sprintf`); mục 13 việc 3 gần xong. Sửa theo: việc 0.7, ticket `.scratch/phase-0/issues/07-ci-va-make-check.md`.

**Thay đổi 12/12/2026 (3):** mục 1 thêm module công cụ `tools/`, cách nâng Go và công cụ; repo đã ở Go 1.27.0, toolchain go1.27.5. Sửa theo: việc 0.11, ticket `.scratch/phase-0/issues/11-go-1-27.md`.

**Thay đổi 12/12/2026 (2):** mục 3 thêm phân loại lỗi `internal/platform/errclass`; mục 4 thêm `OutageTracker` cho sự cố tạm thời; mục 8 thêm `tenant.FromJob` và quy tắc tenant của kết quả luật (T-20); mục 13 thêm việc mở cho khuyến nghị nano ngoài phạm vi Phase 0. Sửa theo: [báo cáo nano](nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-18, K-20, K-37).

**Thay đổi 12/12/2026:** bản đầu, rút từ báo cáo [quy trình kỹ thuật và ràng buộc](nghien-cuu/2026-12-11-quy-trinh-ky-thuat-va-rang-buoc.md) (NC-4) mục 2 và phần "Đề xuất" B. Chưa sửa theo: `CLAUDE.md` mục "Quy ước code" (trỏ tới tài liệu này); `go.mod` vẫn là Go 1.25 (việc 0.11 trong [07](07-ke-hoach-trien-khai.md)); `.golangci.yml` chưa có trong repo (mục 12 là bản mẫu).

**Vị trí:** tài liệu này chỉ ghi phần **riêng của mini-siem** và các chỗ chọn giữa nhiều cách. Phần còn lại theo nguồn ở mục 2. Quy trình (khi nào viết tài liệu, test theo kích cỡ, phát hành) ở [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md).

---

## Mục lục

1. [Phiên bản Go và toolchain](#1-phiên-bản-go-và-toolchain)
2. [Nguồn quy tắc và thứ bậc](#2-nguồn-quy-tắc-và-thứ-bậc)
3. [Lỗi, panic và thoát chương trình](#3-lỗi-panic-và-thoát-chương-trình)
4. [Log](#4-log)
5. [Context, goroutine và đồng thời](#5-context-goroutine-và-đồng-thời)
6. [Cấu hình, khởi động và tắt](#6-cấu-hình-khởi-động-và-tắt)
7. [Tên, gói và comment](#7-tên-gói-và-comment)
8. [Tenant trong mã](#8-tenant-trong-mã)
9. [Dữ liệu và hợp đồng](#9-dữ-liệu-và-hợp-đồng)
10. [Metric và trace](#10-metric-và-trace)
11. [Test](#11-test)
12. [Linter](#12-linter)
13. [Việc còn mở](#13-việc-còn-mở)

---

## 1. Phiên bản Go và toolchain

| Quy tắc | Chi tiết |
|---|---|
| Phiên bản hiện tại | Go 1.27: `go 1.27.0` và `toolchain go1.27.5` trong `go.mod` và `tools/go.mod` |
| Ba chỗ đi cùng nhau | Dòng `toolchain` của `go.mod`, của `tools/go.mod`, và image build trong `Dockerfile`; CI báo lỗi khi ba chỗ lệch nhau |
| Chỉ dùng bản còn hỗ trợ | Go hỗ trợ mỗi bản chính tới khi có hai bản chính mới hơn (NC-4 mục 2.7). Go 1.25 đã hết hỗ trợ từ 19/08/2026, nên repo phải nâng |
| Nâng bản chính | Trong 3 tháng sau khi bản chính mới phát hành, sau bản vá `.1` hoặc `.2`; một commit riêng, chạy đủ bộ benchmark so với bản cũ |
| Nâng bản vá | Trong 7 ngày khi bản vá có sửa lỗi bảo mật mà `govulncheck` báo chạm tới mã của repo; các bản vá khác gom vào lần nâng kế tiếp |
| Kiểm trong CI | Job `toolchain-check` đọc danh sách bản phát hành chính thức và báo lỗi khi `toolchain` không thuộc hai bản chính mới nhất |
| Không tự tải toolchain | CI và Dockerfile đặt `GOTOOLCHAIN=local`; máy dev để mặc định `auto` |

**Module công cụ `tools/`:** công cụ Go dùng ở CI và máy dev được ghim bằng chỉ thị `tool` trong `tools/go.mod`, chạy bằng `go tool -modfile=tools/go.mod <tên>` (hiện có golangci-lint, govulncheck, actionlint). Mọi công cụ trong module phải build được cùng nhau theo MVS; công cụ nào kéo phụ thuộc xung đột (gitleaks) hoặc không viết bằng Go (zizmor, markdownlint, mermaid-cli, Structurizr) thì chạy bằng image chính thức ghim theo digest.

**Cách nâng Go:** `go mod edit -go=1.X.0 -toolchain=go1.X.Y` ở gốc và trong `tools/`, `go mod tidy` ở cả hai, `make check`, rồi một commit riêng. Nâng công cụ: `go get -tool <đường dẫn>@<phiên bản>` trong `tools/` rồi `go mod tidy`. Makefile gọi `gofmt` của toolchain đang chọn, không gọi bản trên PATH.

Dùng tính năng của bản Go mới chỉ khi `toolchain` đã nâng. Linter `modernize` gợi ý chỗ có thể dùng API mới của thư viện chuẩn.

## 2. Nguồn quy tắc và thứ bậc

Thứ tự áp dụng, bên trên thắng bên dưới khi mâu thuẫn:

1. Tài liệu này (chỉ ở chỗ nó nói rõ).
2. [Google Go Style Guide](https://google.github.io/styleguide/go/): Style Guide và Style Decisions là chuẩn mực; Best Practices là hướng dẫn.
3. [Uber Go Style Guide](https://github.com/uber-go/guide/blob/master/style.md) cho các bẫy cụ thể mà Google không nói tới: sao chép slice và map ở biên, kênh kích thước 0 hoặc 1, enum bắt đầu từ 1, không bắn goroutine rồi bỏ mặc, kiểm tuân thủ interface lúc biên dịch.
4. Effective Go và Go Code Review Comments.

Chỗ không theo Uber: dùng kiểu atomic của thư viện chuẩn (`atomic.Int64`, `atomic.Pointer[T]`), không dùng `go.uber.org/atomic`.

## 3. Lỗi, panic và thoát chương trình

**Lỗi:**

- Kiểm mọi lỗi (`errcheck`). Bỏ qua có chủ đích thì gán `_ =` kèm comment vì sao.
- Bọc lỗi bằng `fmt.Errorf("đọc chứng chỉ nguồn %s: %w", sourceID, err)`: `%w` ở cuối, chỉ thêm ngữ cảnh mới, không viết "failed to", "unable to", "lỗi khi".
- Chuỗi lỗi viết thường, không dấu chấm cuối, vì nó được nối vào chuỗi lỗi khác.
- Dùng `%w` khi người gọi cần kiểm loại lỗi; dùng `%v` ở biên hệ thống (handler REST, gRPC) để kiểu lỗi nội bộ không thành một phần hợp đồng.
- So lỗi bằng `errors.Is`, `errors.As` (`errorlint`), không so chuỗi.
- Lỗi cố định là biến `ErrXxx` của gói; lỗi mang dữ liệu là kiểu riêng.
- **Không vừa log vừa trả lỗi.** Nơi xử lý lỗi (quyết định thử lại, bỏ, trả về client) là nơi log.
- Lỗi trả ra API công khai dùng mã ổn định trong `internal/contract` (ví dụ `TENANT_QUOTA_EXCEEDED`), không trả chuỗi lỗi nội bộ.

**Phân loại lỗi:**

Mọi nơi quyết định thử lại, bỏ qua hay dừng đều hỏi cùng một hàm, `errclass.Of(err)` trong `internal/platform/errclass`, thay vì tự đoán. Nhóm quyết định hành vi; mục "Hành vi khi lỗi" của mỗi LLD viết theo các nhóm này.

| Nhóm | Gồm | Hành vi chuẩn |
|---|---|---|
| `Transient` | Mất kết nối, timeout, `context.DeadlineExceeded` của lời gọi ra ngoài, pool cạn; PostgreSQL SQLSTATE lớp 08, 40, 53, 57 và 58; lỗi mạng hoặc server quá tải của clickhouse-go, franz-go (lỗi Kafka có `Retriable() == true`) | Giữ dữ liệu, không tiến watermark hay offset, thử lại có backoff không giới hạn số lần; theo dõi bằng `OutageTracker` (mục 4) |
| `Data` | PostgreSQL SQLSTATE lớp 22 và 54; ClickHouse từ chối giá trị của một dòng; giải mã protobuf hay JSON của một bản ghi thất bại | Xử lý riêng bản ghi đó (Base Event, DLQ hoặc dòng bỏ qua có ghi lý do), đi tiếp với phần còn lại. Thử lại vô ích vì cùng byte sẽ lỗi y hệt |
| `Bug` | Mọi lỗi còn lại: SQL sai, lược đồ lệch, bất biến bị vi phạm | Dừng đơn vị việc (partition, việc phát hiện), log ERROR, không tự bỏ qua |

- Phân loại theo **kiểu** bằng `errors.As` (`*pgconn.PgError`, `*clickhouse.Exception`, `net.Error`, `kerr.Error`), không bao giờ theo chuỗi thông điệp: thông điệp đổi theo phiên bản thư viện và theo ngôn ngữ của máy chủ.
- Lỗi không nhận ra rơi vào `Bug`, không rơi vào `Transient`: thử lại vô hạn một lỗi lập trình che mất lỗi đó.
- Bảng ánh xạ mã lỗi có test table-driven, mỗi dòng một mã thật lấy từ tài liệu của PostgreSQL, ClickHouse, Kafka.

**Panic:**

- Chỉ panic khi chương trình sai (trạng thái không thể xảy ra), không bao giờ vì dữ liệu đầu vào.
- Không `recover` để che lỗi. **Ngoại lệ của mini-siem:** vòng xử lý từng bản ghi của Normalizer và Matcher `recover` panic của **một** bản ghi, chuyển bản ghi đó vào DLQ với `stage` có hậu tố `-panic`, log ERROR kèm stack, tăng `siem_record_panics_total{stage}`, rồi xử lý tiếp. Lý do: một dòng log lạ của một tenant không được làm dừng xử lý của mọi tenant khác (NFR-17). Mỗi lần metric này tăng là một lỗi phải sửa và một ca fuzz phải thêm.
- Panic không được lọt qua biên gói: hàm công khai trả lỗi.

**Thoát chương trình:**

- `os.Exit`, `log.Fatal` chỉ ở `cmd/<binary>/main.go` (`forbidigo`).
- `main` gọi một hàm `run(ctx) error`, và chỉ `main` quyết định mã thoát.

## 4. Log

**Thư viện và cách gọi:**

- `log/slog`, handler JSON, ghi ra stdout. Logger được truyền vào qua tham số hoặc struct; mã trong `internal/` không gọi `slog.Info` (logger toàn cục) (`sloglint` `no-global: all`).
- Có `ctx` thì dùng `InfoContext`, `ErrorContext`… để handler thêm `trace_id` (`sloglint` `context: scope`).
- Thông điệp là hằng, không ghép biến vào thông điệp (`static-msg`); dữ liệu đi vào thuộc tính.
- Thuộc tính dạng cặp khoá-giá trị, khoá `snake_case`, lấy từ hằng trong `internal/platform/logging` (`key-naming-case: snake`, `no-raw-keys`), để tra cứu log của chính mini-siem không gặp `tenantId` ở chỗ này, `tenant` ở chỗ khác.

**Mức:**

| Mức | Dùng cho | Không dùng cho |
|---|---|---|
| ERROR | Việc cần người xử lý, hoặc một lỗi lập trình. Mỗi loại ERROR có cảnh báo vận hành hoặc là bug | Lỗi đã tự thử lại thành công |
| WARN | Hệ thống tự hồi phục nhưng đang suy giảm: thử lại, dùng bản cache cũ, Kafka chậm | |
| INFO | Vòng đời (khởi động, sẵn sàng, tắt), tóm tắt cấu hình (đã che bí mật), thống kê lô theo chu kỳ | Một dòng cho mỗi bản ghi |
| DEBUG | Chẩn đoán, tắt ở production | |

**Sự cố tạm thời không thành bão log:** vòng nền thử lại (Event Sink, Detection, Registry watch, outbox) dùng `OutageTracker` của `internal/platform/errclass` cho mỗi phụ thuộc. Một sự cố là khoảng từ lỗi `Transient` đầu tiên tới lần thành công kế tiếp.

- Mỗi lần thử lại lỗi: WARN.
- Sự cố kéo dài quá 5 phút (cấu hình được): ERROR **đúng một lần**, kèm số lần lỗi và thời lượng; đây là dòng có cảnh báo vận hành.
- Hồi phục: INFO kèm tổng thời lượng.
- Tracker không tự log; nơi gọi log tại chỗ của nó để vết log trỏ đúng vòng nào bị ảnh hưởng.

Lý do: một lần Kafka hay ClickHouse khởi động lại mất một phút không được sinh hàng chục dòng ERROR và hàng chục cảnh báo (nano đếm được khoảng 48 sự kiện lỗi cho một lần ClickHouse khởi động lại, báo cáo nano mục 8).

**Thuộc tính bắt buộc** (handler thêm tự động khi có): `target`, `instance_id`, `trace_id`, `tenant_id` (khi thao tác thuộc một tenant).

**Không bao giờ ghi vào log, metric hay trace** (T-17): nội dung log của tenant, token, mật khẩu, khoá riêng, giá trị trường nhạy cảm (06-1 mục che). Cách bảo đảm là kiểu dữ liệu, không phải sự cẩn thận: mọi giá trị nhạy cảm có kiểu riêng triển khai `slog.LogValuer` tự che.

```go
// Package logging: phần dùng chung để log an toàn.
package logging

import "log/slog"

// RawLine là nội dung một bản ghi log của tenant, đúng như nguồn gửi.
// Mọi chỗ giữ nội dung log của khách phải dùng kiểu này thay vì []byte,
// để một lệnh log vô tình đưa cả bản ghi vào cũng không làm rò dữ liệu (T-17).
type RawLine []byte

// LogValue được slog gọi khi RawLine xuất hiện trong một lệnh log.
// Nó trả về độ dài thay cho nội dung, đủ để chẩn đoán "bản ghi quá dài"
// mà không lộ dữ liệu khách.
func (r RawLine) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("len", len(r)),              // độ dài byte của bản ghi
		slog.String("content", "[redacted]"), // nội dung luôn bị che
	)
}

// Secret là một giá trị bí mật (token, mật khẩu) đọc từ cấu hình.
// String và LogValue đều che, để cả fmt.Printf("%v") lẫn slog đều không in ra.
type Secret string

// String che giá trị khi Secret bị in bằng gói fmt.
func (Secret) String() string { return "[redacted]" }

// LogValue che giá trị khi Secret bị đưa vào slog.
func (Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// Reveal trả giá trị thật. Chỉ gọi ở đúng chỗ cần dùng bí mật
// (dựng header Authorization, mở kết nối), không truyền kết quả đi xa hơn.
func (s Secret) Reveal() string { return string(s) }
```

**Test T-17** (`test/integration/logleak_test.go`): chạy cả đường ống với `-target=all`, gửi bản ghi chứa một chuỗi đánh dấu ngẫu nhiên và một token giả, thu toàn bộ log mức INFO trở lên, metric và span xuất ra; test đỏ nếu chuỗi đánh dấu hay token xuất hiện ở bất kỳ đâu.

## 5. Context, goroutine và đồng thời

- `ctx context.Context` là tham số đầu tiên của mọi hàm có I/O hoặc có thể chặn. Không lưu `ctx` trong struct, không truyền `nil`; `context.TODO()` chỉ ở mã chuyển tiếp và kèm mục nợ TD-xx.
- Mọi thao tác chặn đều huỷ được: dùng API nhận `ctx`; vòng `for`/`select` có nhánh `<-ctx.Done()`.
- **Mọi goroutine có chủ**, chủ dừng được và chờ được nó: `errgroup.WithContext`, hoặc `sync.WaitGroup.Go` cùng một `ctx` bị huỷ khi tắt. Không `go f()` rồi bỏ mặc.
- Kênh không đệm hoặc kích thước 1. Kích thước khác phải có comment nói con số lấy từ đâu.
- Mutex là trường không tên `mu sync.Mutex` đặt ngay trên các trường nó bảo vệ, comment `// mu bảo vệ các trường dưới`. Không nhúng `sync.Mutex` vào struct công khai.
- Slice và map nhận từ bên ngoài mà struct giữ lại thì sao chép; trả ra ngoài phần trạng thái nội bộ thì cũng sao chép.
- Thời gian: `time.Time` và `time.Duration`, không dùng số nguyên cho thời lượng. Lưu và truyền theo UTC.
- Mã có thời gian (lập lịch, watermark, SLA, retry, hạn mức, suppression hết hạn) test bằng `testing/synctest`. Hàm tính toán so sánh "bây giờ" với thời gian từ dữ liệu (watermark, cửa sổ luật) nhận `now time.Time` qua tham số thay vì tự gọi `time.Now()`, để test được ca lệch đồng hồ.

## 6. Cấu hình, khởi động và tắt

- Cấu hình đọc **một lần** ở `internal/app` (koanf: biến môi trường `SIEM_*`, rồi tệp nếu có), kiểm hợp lệ **trước khi mở bất kỳ cổng nào**, rồi truyền xuống bằng struct. Không biến toàn cục có thể đổi, không `init()` (trừ đăng ký mã sinh).
- Mỗi trường cấu hình có comment: điều khiển gì, đơn vị, giá trị mặc định, sai thì hỏng thế nào.
- Thứ tự khởi động: đọc và kiểm cấu hình → log, metric, trace → kết nối phụ thuộc có timeout → mở cổng quản trị (`/healthz`, `/metrics`) → mở cổng dịch vụ → `MarkReady()`.
- Thứ tự tắt khi nhận SIGTERM: `/readyz` trả 503 → ngừng nhận việc mới → làm xong việc dở theo đúng ngữ nghĩa Ack và commit (không Ack cái chưa ghi, không commit offset cái chưa INSERT) → đóng phụ thuộc. Tổng thời gian tắt có hạn (mặc định 30 s), nhỏ hơn thời gian chờ của nền tảng chạy.
- Hàm khởi tạo nhiều tham số tuỳ chọn dùng functional options; tham số bắt buộc là tham số vị trí.

## 7. Tên, gói và comment

- **Mã viết bằng tiếng Anh** (tên, chuỗi lỗi, thông điệp log, thông báo lỗi API); **comment viết tiếng Việt**, giải thích vì sao (`CLAUDE.md`). ddevtk chốt ngày 12/12/2026: log của chính mini-siem được tra cứu bằng công cụ và luật viết theo tiếng Anh, và người vận hành bên ngoài đọc được. Thông điệp lỗi trong test (`t.Errorf`) được viết tiếng Việt. Ví dụ ở mục 3 dùng chuỗi lỗi tiếng Việt chỉ để minh hoạ cách bọc; mã thật viết `fmt.Errorf("read source certificate %s: %w", sourceID, err)` (mục 13 việc mở 1).
- Tên gói: danh từ ngắn, chữ thường, không `util`, `common`, `helper`, `base`, `misc`. Tên trong gói không lặp tên gói: `registry.Service`, không `registry.RegistryService`.
- Interface khai báo ở gói **dùng** nó, nhỏ (một vài phương thức); hàm trả kiểu cụ thể.
- Kiểm tuân thủ interface lúc biên dịch: `var _ detect.Emitter = (*emitter)(nil)`.
- Enum Go bắt đầu từ 1, giá trị 0 là "chưa đặt", khớp quy ước `_UNSPECIFIED = 0` của protobuf. `switch` trên enum phải đủ nhánh (`exhaustive`).
- Mỗi định danh công khai có doc comment bắt đầu bằng tên của nó.
- **Mọi hàm đều có comment đầy đủ** (ddevtk, 22/12/2026), kể cả hàm riêng, hàm test và hàm trợ giúp. Comment nói: hàm làm gì và dùng ở bước nào của luồng; vì sao làm cách này; tham số, kết quả và lỗi trả về khi không hiển nhiên; có chặn, có dùng chung giữa nhiều goroutine được không. Mục tiêu là ddevtk đọc hiểu hàm mà không cần mở hàm khác. Mỗi trường cấu hình nói nó điều khiển gì; mỗi dòng không hiển nhiên nói vì sao.

## 8. Tenant trong mã

Tenant sai là sự cố nặng nhất của sản phẩm (F-03), nên luật ở đây chặt hơn phần còn lại.

- `tenant.ID` là kiểu riêng trong `internal/tenant`. Giá trị chỉ được tạo từ danh tính đã xác minh: `tenant.FromPeerCertificate`, `tenant.FromIngestToken` (Ingest Gateway), `tenant.FromClaims` (API), `tenant.FromAPIToken` (API Phase 1, token tĩnh, TD-04), `tenant.FromRecordKey` (đọc lại khoá Kafka do chính hệ thống ghi), `tenant.FromJob` (việc phát hiện đã nhận, 06-6 mục 3.1). `tenant.ID` là struct có trường không xuất, nên ngoài `internal/tenant` không có cách viết nào tạo ra giá trị khác rỗng: trình biên dịch chặn, không cần analyzer (LLD 06-12 mục 1.3). Test lấy `tenant.ID` qua `tenanttest.New`, gói mà depguard chỉ cho import từ tệp `_test.go`.
- Hàm truy cập dữ liệu của một tenant nhận `tenant.ID` ngay sau `ctx`: `func (s *Store) ListAlerts(ctx context.Context, t tenant.ID, q Query) ([]Alert, error)`.
- Truy vấn ClickHouse chỉ qua `internal/storage/chquery`, bắt buộc `tenant.ID` (F-02); truy vấn chéo tenant chỉ qua hàm riêng có tên `CrossTenant…`, yêu cầu quyền nền tảng và ghi kiểm toán.
- Truy vấn PostgreSQL trên bảng có `tenant_id` luôn có `tenant_id = $1` trong điều kiện; test property kiểm mọi câu SQL sinh ra (quy-trinh-ky-thuat.md mục 4.2).
- Khoá Kafka luôn bắt đầu bằng `tenant_id|` (HLD mục 9).
- Kết quả của truy vấn luật không bao giờ là nguồn của tenant (T-20): tín hiệu và cảnh báo lấy tenant bằng `tenant.FromJob`, nguồn lấy từ cột hệ thống của sự kiện gốc. Cột `tenant_id` trong dòng kết quả chỉ dùng để so; lệch thì bỏ dòng (06-6 mục 3.5).

## 9. Dữ liệu và hợp đồng

- Mã trong `gen/` không sửa tay. Trường protobuf bỏ đi thì `reserved` số và tên.
- SQL chỉ dùng tham số (`$1` với PostgreSQL, `{name:Type}` với ClickHouse); không ghép chuỗi (`forbidigo` cấm `fmt.Sprintf` trong gói truy vấn).
- Thay đổi lược đồ chỉ qua tệp migration trong `migrations/`, theo expand → migrate → contract.
- Định danh bản ghi nội bộ là UUIDv7. Định danh tất định (`event_id`, `alert_id`, `signal_id`) tính đúng công thức của 06-1 mục 3 và 06-10 mục 2.4, có test fixture.
- Thời gian: `DateTime64(3, 'UTC')` ở ClickHouse, `timestamptz` ở PostgreSQL, `google.protobuf.Timestamp` trên bus, RFC 3339 UTC ở REST.
- Tên trường JSON của REST công khai là `snake_case`, khớp OpenAPI.

## 10. Metric và trace

- Tên metric `siem_<thành phần>_<đại lượng>_<đơn vị>`, đơn vị cơ bản: `_seconds`, `_bytes`, bộ đếm kết thúc bằng `_total`.
- Nhãn có số giá trị giới hạn. Nhãn `tenant` chỉ dùng trên các metric HLD mục 14 cho phép; không bao giờ dùng định danh sự kiện, người dùng, địa chỉ IP, `source_id` làm nhãn.
- Span OpenTelemetry tên `<thành phần>.<thao tác>`; thuộc tính không chứa nội dung log của tenant (T-17).
- Mỗi target đăng ký metric khi khởi tạo; chạy `-target=all` không được trùng tên metric giữa các target.

## 11. Test

- Chỉ dùng thư viện chuẩn `testing` và `github.com/google/go-cmp/cmp` để so sánh; không dùng thư viện assert (Google Style Guide). Thông điệp lỗi theo mẫu `Hàm(đầu vào) = nhận được, muốn mong đợi` hoặc diff `(-muốn +nhận)`.
- Test dạng bảng, mỗi ca có trường `name`, chạy bằng `t.Run`; `t.Parallel()` khi ca không dùng chung trạng thái.
- `t.Fatalf` khi bước sau phụ thuộc bước trước; `t.Errorf` để báo hết sai khác trong một lần chạy.
- Hàm trợ giúp gọi `t.Helper()`; dọn dẹp bằng `t.Cleanup`, không `defer` trong hàm trợ giúp.
- Test medium có build tag `integration` và dùng `internal/platform/testkit` để dựng phụ thuộc thật; không mock cơ sở dữ liệu.
- Test chứa mã yêu cầu hoặc mối đe doạ trong tên hoặc comment: `TestQuery_RejectsMissingTenant_F03`.
- Không `time.Sleep` để chờ; dùng `synctest` hoặc thăm dò có hạn.

## 12. Linter

golangci-lint v2, bộ linter lấy từ Prometheus và Mimir (NC-4 mục 2.6). Mỗi luật `depguard`, `forbidigo` kèm thông điệp nói vì sao và mã ADR hoặc T-xx. Bản mẫu dưới đây đã chạy thử ngày 12/12/2026 với golangci-lint v2.15.0 trên một module mẫu: `config verify` qua, và mọi luật `depguard`, `forbidigo`, `sloglint` ở đây bắt được vi phạm cài sẵn. Luật `depguard` cho từng container viết theo mẫu `ingest` khi tạo container đó.

```yaml
# .golangci.yml: cấu hình golangci-lint v2. Chạy: make lint.
version: "2"

run:
  build-tags: [integration]    # lint cả test integration, dù `make test` không biên dịch chúng

linters:
  default: standard            # errcheck, govet, ineffassign, staticcheck, unused
  enable:
    - bodyclose                # quên đóng thân HTTP response gây rò kết nối
    - copyloopvar              # sao chép biến vòng lặp thừa từ trước Go 1.22
    - depguard                 # ranh giới container và thư viện bị cấm (F-01, F-02)
    - errorlint                # so lỗi bằng errors.Is/As
    - exhaustive               # switch trên enum phải đủ nhánh
    - forbidigo                # hàm bị cấm kèm lý do
    - gocritic                 # lỗi và mùi mã thường gặp
    - gosec                    # lỗi bảo mật thường gặp
    - misspell
    - modernize                # gợi ý API mới của thư viện chuẩn
    - nilnesserr               # trả nil thay vì lỗi vừa kiểm
    - noctx                    # HTTP, SQL phải có context
    - revive
    - sloglint                 # quy tắc slog ở quy-tac-code.md mục 4
    - unconvert
    - usestdlibvars

  settings:
    sloglint:
      no-mixed-args: true      # không trộn cặp khoá-giá trị với slog.Attr
      kv-only: true            # chỉ dùng cặp khoá-giá trị
      no-global: all           # không gọi logger toàn cục trong internal/
      context: scope           # có ctx trong phạm vi thì dùng hàm ...Context
      static-msg: true         # thông điệp là hằng
      no-raw-keys: true        # khoá là hằng trong internal/platform/logging
      key-naming-case: snake

    forbidigo:
      analyze-types: true
      forbid:
        - pattern: ^os\.Exit$
          msg: "chỉ thoát trong cmd/<binary>/main.go (quy-tac-code.md mục 3)"
        - pattern: ^log\.(Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln)$
          msg: "chỉ thoát trong main; dùng slog và trả lỗi (quy-tac-code.md mục 3)"
        - pattern: ^fmt\.Sprintf$
          pkg: ^fmt$
          msg: "không dựng SQL bằng Sprintf; dùng tham số đặt tên, để không tiêm được SQL hay bỏ mất vị từ tenant (T-02)"

    depguard:
      rules:
        all:
          files: ["$all"]
          list-mode: lax
          deny:
            - pkg: github.com/stretchr/testify
              desc: "dùng testing và go-cmp (quy-tac-code.md mục 11)"
            - pkg: go.uber.org/atomic
              desc: "dùng sync/atomic của thư viện chuẩn (quy-tac-code.md mục 2)"
            - pkg: github.com/dlclark/regexp2
              desc: "regex của parser phải là RE2, thời gian tuyến tính (T-09)"
            - pkg: github.com/elastic/go-elasticsearch
              desc: "ClickHouse là kho sự kiện duy nhất (ADR-0001)"
            - pkg: github.com/opensearch-project/opensearch-go
              desc: "ClickHouse là kho sự kiện duy nhất (ADR-0001)"
            - pkg: github.com/IBM/sarama
              desc: "client Kafka duy nhất là franz-go (ADR-0004)"
            - pkg: github.com/confluentinc/confluent-kafka-go
              desc: "client Kafka duy nhất là franz-go (ADR-0004)"
        rand:
          files: ["$all", "!$test", "!**/cmd/loggen/**", "!**/internal/loggen/**"]
          list-mode: lax
          deny:
            - pkg: math/rand
              desc: "token, khoá, định danh phải không đoán được; dùng crypto/rand"
            - pkg: math/rand/v2
              desc: "token, khoá, định danh phải không đoán được; dùng crypto/rand"
        testonly:
          files: ["$all", "!$test", "!**/internal/storage/chquery/chtest/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal/tenant/tenanttest
              desc: "chỉ dùng trong test; mã sản phẩm lấy tenant.ID từ danh tính đã xác minh (quy-tac-code.md mục 8)"
            - pkg: github.com/duongbui234/mini-siem/internal/platform/testkit
              desc: "chỉ dùng trong test integration (LLD 06-12 mục 3)"
            - pkg: github.com/duongbui234/mini-siem/internal/storage/chquery/chtest
              desc: "chỉ dùng trong test integration (LLD 06-13 mục 3)"
        platform:
          files: ["**/internal/platform/**", "**/internal/tenant/**", "**/internal/ids/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "nền tảng dùng chung không phụ thuộc vòng đời, target hay nghiệp vụ (F-01, LLD 06-12 mục 3)"
          allow:
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
        clickhouse:
          files: ["$all", "!**/internal/storage/chquery/**"]
          list-mode: lax
          deny:
            - pkg: github.com/ClickHouse/clickhouse-go
              desc: "mọi truy vấn ClickHouse qua internal/storage/chquery để bắt buộc tenant (F-02)"
            - pkg: github.com/ClickHouse/ch-go
              desc: "giao thức thô của ClickHouse, cùng lý do với clickhouse-go (F-02)"
        chmigrate:
          files: ["$all", "!**/internal/siemctl/**", "!**/internal/storage/chquery/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal/storage/chquery/chmigrate
              desc: "chmigrate chạy DDL bằng tài khoản quản trị; chỉ siemctl dùng (LLD 06-13 mục 3)"
        # Mỗi container chỉ import gói của chính nó và phần dùng chung; chỉ internal/app ghép
        # các container lại (F-01, ADR-0005). Thêm container mới thì thêm một luật cùng dạng.
        ingest:
          files: ["**/internal/ingest/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Ingest Gateway không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/ingest
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        normalize:
          files: ["**/internal/normalize/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Normalizer không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/normalize
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        sink:
          files: ["**/internal/sink/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Event Sink không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/sink
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/internal/storage/chquery
            - github.com/duongbui234/mini-siem/gen
        detect:
          files: ["**/internal/detect/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Detection không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/detect
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/internal/storage/chquery
            - github.com/duongbui234/mini-siem/gen
        alertcase:
          files: ["**/internal/alertcase/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Alert & Case không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/alertcase
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        search:
          files: ["**/internal/search/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Event Search không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/search
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/internal/storage/chquery
            - github.com/duongbui234/mini-siem/gen
        registry:
          files: ["**/internal/registry/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Registry không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/registry
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        content:
          files: ["**/internal/content/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Content Service không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/content
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        iam:
          files: ["**/internal/iam/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Identity & Access không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/iam
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        integration:
          files: ["**/internal/integration/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Integration không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/integration
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen
        archive:
          files: ["**/internal/archive/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Archiver không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/archive
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/internal/storage/chquery
            - github.com/duongbui234/mini-siem/gen
        monitor:
          files: ["**/internal/monitor/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Platform Monitor không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/monitor
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/internal/storage/chquery
            - github.com/duongbui234/mini-siem/gen
        fleet:
          files: ["**/internal/fleet/**"]
          list-mode: lax
          deny:
            - pkg: github.com/duongbui234/mini-siem/internal
              desc: "Fleet Manager không import mã của container khác; giao tiếp qua Kafka, gRPC (F-01, ADR-0005)"
          allow:
            - github.com/duongbui234/mini-siem/internal/fleet
            - github.com/duongbui234/mini-siem/internal/tenant
            - github.com/duongbui234/mini-siem/internal/ids
            - github.com/duongbui234/mini-siem/internal/contract
            - github.com/duongbui234/mini-siem/internal/platform
            - github.com/duongbui234/mini-siem/gen

  exclusions:
    generated: strict          # bỏ qua tệp có dòng "Code generated ... DO NOT EDIT"
    paths:
      - ^gen/
    rules:
      # Chỉ main mới được thoát tiến trình (quy-tac-code.md mục 3).
      - path: ^cmd/
        linters: [forbidigo]
        text: "os\\.Exit|log\\.(Fatal|Panic)"
      # Luật cấm Sprintf chỉ nhằm mã dựng SQL (mục 13 việc mở 3).
      # loggen sinh dữ liệu giả cần tái lập theo seed, nên dùng math/rand là đúng.
      - path: (^|/)(internal|cmd)/loggen/
        linters: [gosec]
        text: "G404"
      - path-except: (^|/)internal/storage/|(^|/)internal/[^/]+/store/
        linters: [forbidigo]
        text: "Sprintf"

issues:
  uniq-by-line: false          # mặc định chỉ báo một lỗi mỗi dòng, che mất lỗi thứ hai
  max-issues-per-linter: 0     # 0: không giới hạn, CI báo đủ
  max-same-issues: 0

formatters:
  enable:
    - gci
    - gofumpt
  settings:
    gci:
      sections: [standard, default, localmodule]
```

Bản ở trên chính là `.golangci.yml` của repo (golangci-lint v2.16.0, ghim trong `tools/go.mod`). Luật `fmt.Sprintf` chỉ áp trong `internal/storage/` và các gói `store` của container nhờ `exclusions.rules`; `loggen` được miễn luật `math/rand` (depguard `rand`, gosec G404) vì dữ liệu giả cần tái lập theo seed. Thử ngày 12/12/2026: thêm import `github.com/IBM/sarama` (đã có trong `go.mod`) thì `depguard` báo đúng thông điệp ADR-0004.

Ngoài golangci-lint, CI chạy `govulncheck ./...` và `go test -race`; job `integration` chạy `make test-integration` trên lab dựng ngay trên runner. Golangci-lint chạy với build tag `integration` để lint cả test integration.

## 13. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | ~~Chuỗi lỗi và thông điệp log viết tiếng Anh hay tiếng Việt.~~ Đã chốt 12/12/2026: tiếng Anh (mục 7) | Xong |
| 2 | ~~Viết analyzer `tenantconv`.~~ Không cần: `tenant.ID` là struct có trường không xuất, trình biên dịch chặn tạo từ chuỗi (LLD 06-12, ddevtk duyệt 12/12/2026) | Xong |
| 3 | Luật `forbidigo` `fmt.Sprintf` đã giới hạn vào gói truy vấn bằng `exclusions.rules` (12/12/2026); còn thử trên mã truy vấn thật | Phase 1 |
| 4 | Ngưỡng và cấu hình `gosec`, `revive`, `gocritic` (luật nào tắt, vì sao) chốt sau khi chạy trên mã Phase 1 | Phase 1 |
| 5 | Leader bằng PostgreSQL advisory lock phải mở trên kết nối riêng `pgx.Connect`, không lấy từ `pgxpool`; mất lease thì dừng và chờ việc của leader xong rồi mới thả kết nối (K-36 của [báo cáo nano](nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md)) | Khi có thành phần đầu tiên cần leader |
| 6 | Cắt chuỗi đến từ bên ngoài (log, preview) theo ranh giới rune, không theo byte, để không sinh UTF-8 hỏng (K-44) | Phase 1 |
| 7 | Từ chối khởi động khi bí mật bằng giá trị mẫu đã công khai trong repo (K-43). Danh sách `config/known-public-secrets.txt` đã có (mật khẩu lab, 12/12/2026); còn mã kiểm khi khởi động ở profile khác Lab | Phase 1 |
