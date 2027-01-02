# Quy tắc code siem-go

**Trạng thái:** bản 1.0 được ddevtk chấp nhận ngày 12/12/2026. Các sửa theo ADR-0011 đến 0019 được ddevtk chấp nhận ngày 22/12/2026; các sửa theo ADR-0020 đến 0031 (mục 8, 9, 12) được ddevtk chấp nhận ngày 23/12/2026.

**Thay đổi 22/12/2026 (2):** Kafka và protobuf ở lại; mục 8, 9, 12 sửa theo.

**Thay đổi 22/12/2026:** bỏ phần đa tenant, Kafka, protobuf; mục 8 từ "tenant" thành "danh tính và ranh giới"; mục 12 trỏ tới `.golangci.yml` thay vì chép lại nó. Số mục giữ nguyên vì comment trong mã và linter trỏ tới chúng.

**Vị trí:** tài liệu này chỉ ghi phần riêng của siem-go và các chỗ phải chọn giữa nhiều cách. Phần còn lại theo nguồn ở mục 2. Cách làm việc (khi nào viết tài liệu, test, commit) ở [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md). NC-4 là [báo cáo quy trình kỹ thuật](nghien-cuu/2026-12-11-quy-trinh-ky-thuat-va-rang-buoc.md).

---

## Mục lục

1. [Phiên bản Go và toolchain](#1-phiên-bản-go-và-toolchain)
2. [Nguồn quy tắc và thứ bậc](#2-nguồn-quy-tắc-và-thứ-bậc)
3. [Lỗi, panic và thoát chương trình](#3-lỗi-panic-và-thoát-chương-trình)
4. [Log](#4-log)
5. [Context, goroutine và đồng thời](#5-context-goroutine-và-đồng-thời)
6. [Cấu hình, khởi động và tắt](#6-cấu-hình-khởi-động-và-tắt)
7. [Tên, gói và comment](#7-tên-gói-và-comment)
8. [Danh tính và ranh giới](#8-danh-tính-và-ranh-giới)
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
| Chỉ dùng bản còn hỗ trợ | Go hỗ trợ mỗi bản chính tới khi có hai bản chính mới hơn (NC-4 mục 2.7). Go 1.25 đã hết hỗ trợ từ 19/08/2026 |
| Nâng bản chính | Trong 3 tháng sau khi bản chính mới phát hành, sau bản vá `.1` hoặc `.2`; một commit riêng, chạy đủ bộ benchmark so với bản cũ |
| Nâng bản vá | Trong 7 ngày khi bản vá có sửa lỗi bảo mật mà `govulncheck` báo chạm tới mã của repo; các bản vá khác gom vào lần nâng kế tiếp |
| Kiểm trong CI | Job `toolchain-check` đọc danh sách bản phát hành chính thức và báo lỗi khi `toolchain` không thuộc hai bản chính mới nhất |
| Không tự tải toolchain | CI và Dockerfile đặt `GOTOOLCHAIN=local`; máy dev để mặc định `auto` |

**Module công cụ `tools/`:** công cụ Go dùng ở CI và máy dev được ghim bằng chỉ thị `tool` trong `tools/go.mod`, chạy bằng `go tool -modfile=tools/go.mod <tên>` (hiện có golangci-lint, govulncheck, actionlint). Mọi công cụ trong module phải build được cùng nhau theo MVS; công cụ nào kéo phụ thuộc xung đột (gitleaks) hoặc không viết bằng Go (zizmor, markdownlint, mermaid-cli) thì chạy bằng image chính thức ghim theo digest.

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
- Bọc lỗi bằng `fmt.Errorf("read rule file %s: %w", path, err)`: `%w` ở cuối, chỉ thêm ngữ cảnh mới, không viết "failed to", "unable to", "lỗi khi".
- Chuỗi lỗi viết thường, không dấu chấm cuối, vì nó được nối vào chuỗi lỗi khác.
- Dùng `%w` khi người gọi cần kiểm loại lỗi; dùng `%v` ở biên hệ thống (handler HTTP) để kiểu lỗi nội bộ không thành một phần hợp đồng.
- So lỗi bằng `errors.Is`, `errors.As` (`errorlint`), không so chuỗi.
- Lỗi cố định là biến `ErrXxx` của gói; lỗi mang dữ liệu là kiểu riêng.
- **Không vừa log vừa trả lỗi.** Nơi xử lý lỗi (quyết định thử lại, bỏ, trả về client) là nơi log.
- Lỗi trả ra API công khai dùng mã ổn định trong `internal/contract` (ví dụ `urn:siem:problem:overloaded`), không trả chuỗi lỗi nội bộ.

**Phân loại lỗi:**

Mọi nơi quyết định thử lại, bỏ qua hay dừng đều hỏi cùng một hàm, `errclass.Of(err)` trong `internal/platform/errclass`, thay vì tự đoán. Nhóm quyết định hành vi; mục "Hành vi khi lỗi" của mỗi LLD viết theo các nhóm này.

| Nhóm | Gồm | Hành vi chuẩn |
|---|---|---|
| `Transient` | Mất kết nối, timeout, `context.DeadlineExceeded` của lời gọi ra ngoài, pool cạn; PostgreSQL SQLSTATE lớp 08, 40, 53, 57 và 58; lỗi mạng hoặc máy chủ quá tải của clickhouse-go | Không báo thành công, không tiến mốc. Vòng nền thử lại mãi, có backoff, theo dõi bằng `OutageTracker` (mục 4). Yêu cầu HTTP thử lại có hạn rồi trả 503 |
| `Data` | PostgreSQL SQLSTATE lớp 22 và 54; ClickHouse từ chối giá trị của một dòng; truy vấn vượt trần | Xử lý riêng bản ghi hay cửa sổ đó (Base Event, khoảng hở có lý do), đi tiếp với phần còn lại. Thử lại vô ích vì cùng byte sẽ lỗi y hệt |
| `Bug` | Mọi lỗi còn lại: SQL sai, lược đồ lệch, bất biến bị vi phạm | Dừng đơn vị việc (yêu cầu, luật), log ERROR, không tự bỏ qua |

- Phân loại theo **kiểu** bằng `errors.As` (`*pgconn.PgError`, `*clickhouse.Exception`, `net.Error`), không bao giờ theo chuỗi thông điệp: thông điệp đổi theo phiên bản thư viện và theo ngôn ngữ của máy chủ.
- Lỗi không nhận ra rơi vào `Bug`, không rơi vào `Transient`: thử lại vô hạn một lỗi lập trình che mất lỗi đó.
- Bảng ánh xạ mã lỗi có test table-driven, mỗi dòng một mã thật lấy từ tài liệu của PostgreSQL, ClickHouse.

**Panic:**

- Chỉ panic khi chương trình sai (trạng thái không thể xảy ra), không bao giờ vì dữ liệu đầu vào.
- Không `recover` để che lỗi. **Ba ngoại lệ của siem-go:** `normalize` chặn panic của **một** bản ghi và biến nó thành Base Event `panic`; bộ lập lịch chặn panic của **một** luật theo lịch và giữ mốc của luật đó; `matcher` chặn panic của **một** luật tức thời và ngắt riêng luật đó. Cả ba log ERROR kèm stack (không kèm giá trị panic). `normalize` và `matcher` tăng `siem_record_panics_total{stage}`, bộ lập lịch đếm vào `siem_detect_runs_total{result="panic"}`. Lý do: một dòng log lạ hay một luật hỏng không được làm dừng phần còn lại (NFR-17). Mỗi lần các số này tăng là một lỗi phải sửa và một ca fuzz phải thêm.
- Panic không được lọt qua biên gói: hàm công khai trả lỗi.

**Thoát chương trình:**

- `os.Exit`, `log.Fatal` chỉ ở `cmd/<binary>/main.go` (`forbidigo`).
- `main` gọi một hàm `run(ctx) error`, và chỉ `main` quyết định mã thoát.

## 4. Log

**Thư viện và cách gọi:**

- `log/slog`, handler JSON, ghi ra stdout. Logger được truyền vào qua tham số hoặc struct; mã trong `internal/` không gọi `slog.Info` (logger toàn cục) (`sloglint` `no-global: all`).
- Có `ctx` thì dùng `InfoContext`, `ErrorContext`… để handler thêm `trace_id` (`sloglint` `context: scope`).
- Thông điệp là hằng, không ghép biến vào thông điệp (`static-msg`); dữ liệu đi vào thuộc tính.
- Thuộc tính dạng cặp khoá-giá trị, khoá `snake_case`, lấy từ hằng trong `internal/platform/logging` (`key-naming-case: snake`, `no-raw-keys`), để tra cứu log của chính siem-go không gặp `sourceId` ở chỗ này, `source` ở chỗ khác.

**Mức:**

| Mức | Dùng cho | Không dùng cho |
|---|---|---|
| ERROR | Việc cần người xử lý, hoặc một lỗi lập trình. Mỗi loại ERROR có một báo động hoặc là bug | Lỗi đã tự thử lại thành công |
| WARN | Hệ thống tự hồi phục nhưng đang suy giảm: thử lại, ClickHouse chậm, có khoảng hở | |
| INFO | Vòng đời (khởi động, sẵn sàng, tắt), tóm tắt cấu hình (đã che bí mật), thống kê lô theo chu kỳ | Một dòng cho mỗi bản ghi |
| DEBUG | Chẩn đoán, tắt ở production | |

**Sự cố tạm thời không thành bão log:** vòng nền thử lại (bộ gom lô, bộ lập lịch, sau này là outbox) dùng `OutageTracker` của `internal/platform/errclass` cho mỗi phụ thuộc. Một sự cố là khoảng từ lỗi `Transient` đầu tiên tới lần thành công kế tiếp.

- Mỗi lần thử lại lỗi: WARN.
- Sự cố kéo dài quá 5 phút (cấu hình được): ERROR **đúng một lần**, kèm số lần lỗi và thời lượng; đây là dòng có cảnh báo vận hành.
- Hồi phục: INFO kèm tổng thời lượng.
- Tracker không tự log; nơi gọi log tại chỗ của nó để vết log trỏ đúng vòng nào bị ảnh hưởng.

Lý do: một lần ClickHouse khởi động lại mất một phút không được sinh hàng chục dòng ERROR và hàng chục cảnh báo (nano đếm được khoảng 48 sự kiện lỗi cho một lần ClickHouse khởi động lại, báo cáo nano mục 8).

**Thuộc tính bắt buộc** (handler thêm tự động khi có): `target`, `instance_id`, `request_id` và `source_id` (khi thao tác thuộc một yêu cầu, một nguồn).

**Không bao giờ ghi vào log, metric hay trace** (T-17): nội dung log (gồm tên đăng nhập, địa chỉ IP trong log), token, mật khẩu, khoá riêng. Cách bảo đảm là kiểu dữ liệu, không phải sự cẩn thận: mọi giá trị nhạy cảm có kiểu riêng triển khai `slog.LogValuer` tự che.

```go
// Package logging: phần dùng chung để log an toàn.
package logging

import "log/slog"

// RawLine là nội dung một bản ghi log, đúng như nguồn gửi.
// Mọi chỗ giữ nội dung log phải dùng kiểu này thay vì []byte,
// để một lệnh log vô tình đưa cả bản ghi vào cũng không làm rò dữ liệu (T-17).
type RawLine []byte

// LogValue được slog gọi khi RawLine xuất hiện trong một lệnh log.
// Nó trả về độ dài thay cho nội dung, đủ để chẩn đoán "bản ghi quá dài"
// mà không lộ nội dung.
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

**Test T-17 (F-11):** chạy cả đường ống với `-target=all`, gửi bản ghi chứa một chuỗi đánh dấu ngẫu nhiên qua mọi đường lỗi, thu log, metric và thân phản hồi lỗi; test đỏ nếu chuỗi đánh dấu hay token xuất hiện ở bất kỳ đâu (ticket 15 của lát cắt đầu).

## 5. Context, goroutine và đồng thời

- `ctx context.Context` là tham số đầu tiên của mọi hàm có I/O hoặc có thể chặn. Không lưu `ctx` trong struct, không truyền `nil`; `context.TODO()` chỉ ở mã chuyển tiếp và kèm mục nợ TD-xx.
- Mọi thao tác chặn đều huỷ được: dùng API nhận `ctx`; vòng `for`/`select` có nhánh `<-ctx.Done()`.
- **Mọi goroutine có chủ**, chủ dừng được và chờ được nó: `errgroup.WithContext`, hoặc `sync.WaitGroup.Go` cùng một `ctx` bị huỷ khi tắt. Không `go f()` rồi bỏ mặc.
- Kênh không đệm hoặc kích thước 1. Kích thước khác phải có comment nói con số lấy từ đâu.
- Mutex là trường không tên `mu sync.Mutex` đặt ngay trên các trường nó bảo vệ, comment `// mu bảo vệ các trường dưới`. Không nhúng `sync.Mutex` vào struct công khai.
- Slice và map nhận từ bên ngoài mà struct giữ lại thì sao chép; trả ra ngoài phần trạng thái nội bộ thì cũng sao chép.
- Thời gian: `time.Time` và `time.Duration`, không dùng số nguyên cho thời lượng. Lưu và truyền theo UTC.
- Mã có thời gian (lập lịch, gom lô, thử lại, hết hạn) test bằng `testing/synctest`. Hàm tính toán so sánh "bây giờ" với thời gian từ dữ liệu (mốc, cửa sổ luật) nhận `now time.Time` qua tham số thay vì tự gọi `time.Now()`, để test được ca lệch đồng hồ.

## 6. Cấu hình, khởi động và tắt

- Cấu hình đọc **một lần** ở `internal/app` (koanf: biến môi trường `SIEM_*`, rồi tệp nếu có), kiểm hợp lệ **trước khi mở bất kỳ cổng nào**, rồi truyền xuống bằng struct. Không biến toàn cục có thể đổi, không `init()` .
- Bí mật vào bằng biến môi trường, hay bằng tệp cùng tên trong thư mục `SIEM_SECRETS_DIR` (container dùng cách này, vì `docker inspect` in ra biến môi trường). Có ở cả hai nơi là lỗi.
- Kiểu cài khác `lab` mà một bí mật của cấu hình chứa giá trị trong `config/known-public-secrets.txt` thì `siem-go` không khởi động, mã 2. Thêm mật khẩu mẫu vào repo thì thêm nó vào tệp đó. Mật khẩu quản trị mà chỉ `siemctl` đọc thì chưa kiểm, vì bài integration cài thử kiểu `single` lên kho của lab.
- Mỗi trường cấu hình có comment: điều khiển gì, đơn vị, giá trị mặc định, sai thì hỏng thế nào.
- Thứ tự khởi động: đọc và kiểm cấu hình → log, metric, trace → kết nối phụ thuộc có timeout → mở cổng quản trị (`/healthz`, `/metrics`) → mở cổng dịch vụ → `MarkReady()`.
- Thứ tự tắt khi nhận SIGTERM: `/readyz` trả 503 → `ingest` và `api` ở kiểu cài nhiều bản vẫn nhận thêm 8 giây (`shutdown_drain_delay`), để máy cân bằng tải kịp thôi gửi tới → ngừng nhận việc mới → làm xong việc dở (không trả 200 cho cái chưa bền, không tiến mốc khi cửa sổ chưa xong) → đóng phụ thuộc. Tổng thời gian tắt có hạn (mặc định 30 s), nhỏ hơn thời gian chờ của nền tảng chạy.
- Hàm khởi tạo nhiều tham số tuỳ chọn dùng functional options; tham số bắt buộc là tham số vị trí.

## 7. Tên, gói và comment

- **Mã viết bằng tiếng Anh** (tên, chuỗi lỗi, thông điệp log, thông báo lỗi API); **comment viết tiếng Việt**, giải thích vì sao (`CLAUDE.md`). ddevtk chốt ngày 12/12/2026: log của chính siem-go được tra cứu bằng công cụ và luật viết theo tiếng Anh, và người vận hành bên ngoài đọc được. Thông điệp lỗi trong test (`t.Errorf`) được viết tiếng Việt.
- Tên gói: danh từ ngắn, chữ thường, không `util`, `common`, `helper`, `base`, `misc`. Tên trong gói không lặp tên gói: `source.Store`, không `source.SourceStore`.
- Interface khai báo ở gói **dùng** nó, nhỏ (một vài phương thức); hàm trả kiểu cụ thể.
- Kiểm tuân thủ interface lúc biên dịch: `var _ query.Scanner = (*Store)(nil)`.
- Enum Go bắt đầu từ 1, giá trị 0 là "chưa đặt", để quên gán thì lộ ra ngay. `switch` trên enum phải đủ nhánh (`exhaustive`).
- Mỗi định danh công khai có doc comment bắt đầu bằng tên của nó.
- **Mọi hàm đều có comment đầy đủ** (ddevtk, 22/12/2026), kể cả hàm riêng, hàm test và hàm trợ giúp. Comment nói: hàm làm gì và dùng ở bước nào của luồng; vì sao làm cách này; tham số, kết quả và lỗi trả về khi không hiển nhiên; có chặn, có dùng chung giữa nhiều goroutine được không. Mục tiêu là ddevtk đọc hiểu hàm mà không cần mở hàm khác. Mỗi trường cấu hình nói nó điều khiển gì; mỗi dòng không hiển nhiên nói vì sao.

## 8. Danh tính và ranh giới

Hai loại lỗi ở đây không tự lộ ra: log của nguồn này đội tên nguồn khác, và hai phần của chương trình lặng lẽ dính vào nhau. Vì vậy luật chặt hơn phần còn lại.

**Danh tính** ([ADR-0023](adr/0023-ban-chup-nguon-va-token.md)):

- Nguồn của một sự kiện chỉ đến từ một hàm tra danh tính kết nối trong bản chụp. Không hàm nào khác tạo ra nguồn để gắn vào sự kiện.
- `parsers.Input` không mang nguồn, định danh hay trường hệ thống nào: parser không có chỗ để ghi sai (T-19). Trường hệ thống ghi **sau** khi parser chạy.
- Giá trị đọc lên từ kho vẫn là nội dung log, vẫn không tin: thoát ký tự khi hiển thị, thay NUL và UTF-8 hỏng trước khi ghi PostgreSQL (T-26).

**Ranh giới** ([kien-truc.md mục 3.3](kien-truc.md#33-chiều-phụ-thuộc)):

- Chỉ `internal/storage/chquery` import thư viện ClickHouse, chỉ `internal/platform/kafkax` import `franz-go`, gói khác dùng `kafkax.Record` (F-02; ngoại lệ là `errclass` và mã test). Chỉ `internal/platform/s3x` import `minio-go`, không ngoại lệ cho test. Tên cột ClickHouse chỉ có trong `internal/storage`.
- `ingest` không import `pgx`, `source` hay `storage` (INV-15, F-20): đường nhận log không được chết theo PostgreSQL hay ClickHouse.
- `sink`, `detect`, `api`, `reconcile`, `archive` khai interface nhỏ của mình và không import `storage`. `internal/app` là nơi duy nhất ghép mọi thứ.
- Mỗi bảng PostgreSQL có đúng một gói viết SQL lên nó.
- Commit offset Kafka **sau** khi kết quả đã bền, không bao giờ trước. Chỗ nào commit thì comment nói rõ "cái gì đã bền ở đâu".
- Ghi trạng thái của một việc có quyền chạy thì câu `UPDATE` phải có điều kiện thế hệ (INV-14).

## 9. Dữ liệu và hợp đồng

Hợp đồng là thứ mà đổi đi thì dữ liệu cũ hoặc người gọi cũ hỏng: API nhận log, REST `/v1`, protobuf trong `api/proto`, tên topic và khoá Kafka, `ocsf_json`, lược đồ database, công thức định danh, cú pháp truy vấn, tệp luật.

- SQL chỉ dùng tham số (`$1` với PostgreSQL, `{name:Type}` với ClickHouse); không ghép chuỗi (`forbidigo` cấm `fmt.Sprintf` trong gói truy vấn).
- Thay đổi lược đồ chỉ qua tệp migration trong `migrations/`. Migration đã vào `main` và đã chạy trên dữ liệu muốn giữ thì không sửa, thêm tệp mới.
- Mã yêu cầu, và mã lô do cửa nhận tự sinh, là UUIDv7. Định danh tất định (`event_id`, khoá cảnh báo, token khối ghi) tính đúng công thức ở [ADR-0024](adr/0024-dinh-danh-on-dinh-va-doi-soat.md), có test với giá trị mẫu. Đổi công thức thì tăng tiền tố phiên bản.
- Protobuf chỉ thêm trường, không đổi số, không dùng lại số đã xoá; `buf breaking` canh (F-08).
- Thời gian: `DateTime64(3, 'UTC')` ở ClickHouse, `timestamptz` ở PostgreSQL, RFC 3339 UTC ở JSON.
- Tên trường JSON là `snake_case`. Phản hồi của API có golden test (F-08).
- Chuỗi từ log mà phải cắt ngắn thì cắt theo ranh giới rune; riêng `raw_data` giữ từng byte.

## 10. Metric và trace

- Tên metric `siem_<thành phần>_<đại lượng>_<đơn vị>`, đơn vị cơ bản: `_seconds`, `_bytes`, bộ đếm kết thúc bằng `_total`.
- Nhãn có số giá trị giới hạn: hằng trong mã, hoặc tên do người vận hành đặt (`source_id`, `rule`). `source_id` chỉ thành nhãn sau khi xác thực. Không bao giờ dùng định danh sự kiện, người dùng, địa chỉ IP hay đường dẫn thật của yêu cầu.
- Span OpenTelemetry tên `<thành phần>.<thao tác>`; thuộc tính không chứa nội dung log (T-17). Chưa giai đoạn nào cần trace; thêm khi có câu hỏi mà metric và log không trả lời được.
- Mỗi target đăng ký metric khi khởi tạo; chạy `-target=all` không được trùng tên metric giữa các target.

## 11. Test

- Chỉ dùng thư viện chuẩn `testing` và `github.com/google/go-cmp/cmp` để so sánh; không dùng thư viện assert (Google Style Guide). Thông điệp lỗi theo mẫu `Hàm(đầu vào) = nhận được, muốn mong đợi` hoặc diff `(-muốn +nhận)`.
- Test dạng bảng, mỗi ca có trường `name`, chạy bằng `t.Run`; `t.Parallel()` khi ca không dùng chung trạng thái.
- `t.Fatalf` khi bước sau phụ thuộc bước trước; `t.Errorf` để báo hết sai khác trong một lần chạy.
- Hàm trợ giúp gọi `t.Helper()`; dọn dẹp bằng `t.Cleanup`, không `defer` trong hàm trợ giúp.
- Test medium có build tag `integration` và dùng `internal/platform/testkit` để dựng phụ thuộc thật; không mock cơ sở dữ liệu.
- Test chứa mã yêu cầu hoặc mối đe doạ trong tên hoặc comment: `TestIngest_BodyCannotChooseSource_INV03_T01`.
- Không `time.Sleep` để chờ; dùng `synctest` hoặc thăm dò có hạn.

## 12. Linter

Cấu hình là [`.golangci.yml`](../.golangci.yml), phiên bản golangci-lint ghim trong `tools/go.mod`. Tài liệu này không chép lại nó: hai bản sẽ lệch nhau.

| Nhóm luật | Giữ điều gì |
|---|---|
| `depguard` | Ranh giới gói (F-01, F-02), thư viện bị cấm, `math/rand` ngoài `loggen` |
| `forbidigo` | Chỉ `main` được thoát tiến trình; không dựng SQL bằng `fmt.Sprintf` |
| `sloglint` | Quy tắc log ở mục 4 |
| `errorlint`, `nilnesserr`, `errcheck` | Quy tắc lỗi ở mục 3 |
| `exhaustive` | `switch` trên enum đủ nhánh |
| `noctx`, `bodyclose` | Lời gọi HTTP, SQL có `ctx`, thân phản hồi được đóng |

Mỗi luật `depguard` và `forbidigo` có thông điệp nói vì sao, kèm mã ADR hoặc T-xx. Thêm gói mới thì thêm luật của nó. Bỏ qua một cảnh báo bằng `//nolint:tên // lý do`, không bao giờ `//nolint` trống.

Luật theo gói trong tệp đó còn theo kiến trúc cũ; giai đoạn 0 sửa thông điệp, và mỗi gói mới thêm luật của nó cùng commit.

Golangci-lint chạy với build tag `integration` để lint cả test tích hợp. Ngoài nó, CI chạy `govulncheck ./...`, `go test -race`, và `make test-integration` trên lab dựng ngay trên runner.

## 13. Việc còn mở

| # | Việc | Khi nào |
|---|---|---|
| 1 | Luật nào của `gosec`, `revive`, `gocritic` cần tắt, vì sao | Khi gặp cảnh báo sai lặp lại |
