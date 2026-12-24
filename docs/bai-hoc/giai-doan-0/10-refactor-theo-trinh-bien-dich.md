# Bài 10: Đổi chữ ký ở gói dưới cùng rồi đi theo lỗi biên dịch

> Từ ticket 17 của giai đoạn 1, `Params` không còn là `map[string]string` mà là struct chỉ đặt được qua phương thức ([bài 17 giai đoạn 1](../giai-doan-1/17-tham-so-phia-may-chu.md)). Chữ ký trong bài này là của lúc đó.

## 1. Ticket này làm gì

Kho ClickHouse giờ có **một** bảng `siem.events` (trước đây là bảng Null, view, bảng local, bảng Distributed), nhân bản và fsync ngay cả khi một máy, với Keeper chạy ngay trong ClickHouse. Năm tài khoản còn hai: `siem_writer` chỉ ghi, `siem_reader` chỉ đọc. Đọc kho không còn tham số tenant.

```sh
make lab-down && make lab-up    # cấu hình máy chủ và bảng đổi hẳn, không chuyển dữ liệu cũ
go test -count=1 -v -tags integration -run 'T12|INV11' ./internal/storage/chquery/
```

`TestStoreAccounts_T12` in ra từng việc mỗi tài khoản làm được và không làm được.

## 2. Đi theo một đầu vào

Đầu vào: một khối 8 dòng, nửa đầu nhận hôm nay, nửa sau nhận hôm qua, chia hai lớp thời hạn. Máy chủ chết khi mới ghi xong phần của hôm nay, `event-sink` gửi lại cả khối.

`PARTITION BY (storage_class, toDate(received_at))`, nên khối này rơi vào 4 phân vùng. ClickHouse ghi mỗi phân vùng một mảnh, và không có giao dịch nào bọc cả 4.

```go
ins.Insert(ctx, "events", "token", head(block, 4))  // giả cảnh chết giữa chừng: 2 phân vùng hôm nay
// system.parts: (0,'2026-12-23') 2 dòng, (1,'2026-12-23') 2 dòng

ins.Insert(ctx, "events", "token", block)           // gửi lại cả khối, cùng token
// (0,'2026-12-22') 2   ← mới
// (0,'2026-12-23') 2   ← đã có, máy chủ bỏ phần này
// (1,'2026-12-22') 2   ← mới
// (1,'2026-12-23') 2   ← đã có
```

Máy chủ nhớ trong Keeper một mục cho **mỗi (phân vùng, token)**:

```text
/clickhouse/tables/01/<db>/events/deduplication_hashes/
  0-20261222_15825985649414696828_13146646940226641229
  0-20261223_15825985649414696828_13146646940226641229
  1-20261222_15825985649414696828_13146646940226641229
  1-20261223_15825985649414696828_13146646940226641229
  └ phân vùng ┘└──────────── băm của token ─────────────┘
```

Đuôi giống nhau vì cùng token; đầu khác vì khác phân vùng. Nhờ vậy gửi lại chỉ ghi phần còn thiếu, không trùng, không thiếu. Cửa sổ nhớ là 50.000 khối và 4 giờ (`replicated_deduplication_window…` trong `0001_events.up.sql`).

## 3. Khái niệm Go mới

### Trình biên dịch làm danh sách việc

Đổi một hàm ở gói dưới cùng thì mọi chỗ gọi sai kiểu đều thành lỗi biên dịch. Ticket này bỏ `tenant.ID` khỏi `chquery.Query`:

```go
func (c *Client) Query(ctx context.Context, t tenant.ID, sql string, p Params) (Rows, error) // cũ
func (c *Client) Query(ctx context.Context, sql string, p Params) (Rows, error)              // mới
```

Chép riêng tệp mới vào mã cũ rồi chạy, được đúng danh sách phải sửa:

```text
$ go build ./...
(không lỗi)

$ go vet -tags integration ./...
internal/storage/chquery/chquery_test.go:33:57: too many arguments in call to c.Query
	have (context.Context, tenant.ID, string, Params)
	want (context.Context, string, Params)
internal/sink/row/row_integration_test.go:119:68: too many arguments in call to c.Query
internal/sink/service_integration_test.go:236:88: too many arguments in call to w.search.Query
internal/e2e/e2e_test.go:312:88: too many arguments in call to r.search.Query
…
```

Hai điều đáng nhớ:

- **`go build` không biên dịch tệp `_test.go`.** Ở đây mọi chỗ gọi đều nằm trong test, nên `go build` xanh mà còn bốn gói hỏng. Dùng `go vet`, nó biên dịch cả test.
- **Tệp có build tag cần đúng tag.** Không có `-tags integration` thì ba trong bốn tệp trên không được nhìn tới.

TypeScript cũng làm được việc này bằng `tsc --noEmit`, nhưng chỉ cho tệp nằm trong `tsconfig`; Go thì theo gói và tag.

**Cái trình biên dịch không thấy được: chuỗi SQL.** Đổi tên bảng `events_raw_local` thành `events` hay bỏ cột `tenant_id` thì mã vẫn biên dịch, hỏng lúc chạy. Cho phần đó:

- tên bảng nằm ở một hằng (`row.Table`), đổi một chỗ;
- `TestColumns_RoundTrip` so danh sách cột của `row.Columns` với `system.columns` của bảng thật: thừa, thiếu hay sai thứ tự đều đỏ;
- `grep` cho phần còn lại.

### Kiểu lỗi của thư viện: lấy mã của máy chủ

`clickhouse-go` trả lỗi máy chủ dưới kiểu `*clickhouse.Exception` có mã số. `TestStoreAccounts_T12` đòi **đúng mã**, không chỉ "có lỗi":

```go
var code int32
if ex, ok := errors.AsType[*clickhouse.Exception](err); ok {
	code = ex.Code // 497 ACCESS_DENIED, 164 READONLY, 452 vi phạm ràng buộc setting
}
```

Bản đầu của test chỉ hỏi "có lỗi không". Dòng `file('/etc/hostname')` xanh, nhưng in lỗi ra thì là mã 291 "tệp nằm ngoài `user_files`": tài khoản quản trị chạy câu đó cũng lỗi, nên test chẳng chứng minh gì về quyền. Sửa thành đọc một tên tệp hợp lệ và đòi mã 497.

## 4. Vì sao không làm cách khác

**Giữ `MergeTree` thường khi chỉ có một máy.** Đỡ phải chạy Keeper. Nhưng thêm bản sao sau này là đổi engine, tức tạo bảng mới và chép dữ liệu; và hai engine khử trùng khối theo hai cách khác nhau, nên phải thử hai lần.

**Cắt khối theo ngày nhận trước khi ghi**, để mỗi INSERT chỉ chạm một phân vùng theo ngày. Không cần: khử trùng tính riêng từng phân vùng (mục 2), nên gửi lại cả khối đã đúng.

**Để tên tenant trong `Query` thêm một thời gian.** Mọi người đọc sẽ phải tự nghĩ ra một tenant để truyền vào, và row policy lọc theo nó; bảng mới không có cột để lọc.

## 5. Thử phá

Đã chạy thử, rồi trả mã về như cũ.

1. Trong `TestEvents_RetryAcrossMidnight_INV11`, đổi token của lần gửi lại thành `"token-2"`. Máy chủ coi là khối khác: 12 dòng thay vì 8.
2. Trong `accounts.sql`, bỏ `MIN 1` của `max_execution_time` cho `siem_reader`, rồi chạy `T12`. Dòng "đọc: không bỏ trần thời gian" đỏ: đặt 0 là bỏ trần.
3. Trong `0001_events.up.sql`, bỏ `fsync_after_insert = 1`. `TestTablesReplicatedAndSynced_INV01` đỏ và nêu tên bảng.

## 6. Tự kiểm

1. Vì sao `go build ./...` xanh dù chữ ký đã đổi?

<details><summary>Đáp án</summary>Mọi chỗ gọi <code>Query</code> nằm trong tệp <code>_test.go</code>, mà <code>go build</code> bỏ qua tệp đó. <code>go vet</code> và <code>go test</code> mới biên dịch chúng.</details>

2. Hai INSERT cùng token nhưng nội dung khác nhau, cùng phân vùng. Chuyện gì xảy ra?

<details><summary>Đáp án</summary>Lần hai bị bỏ: máy chủ so theo token, không theo nội dung. Vì vậy token phải tính từ thứ xác định đúng nội dung khối (topic, partition, dải offset), xem bài 07.</details>

3. Vì sao `siem_writer` không được `SELECT` bảng `events`?

<details><summary>Đáp án</summary>Lộ mật khẩu ghi thì kẻ có nó chèn được dòng giả nhưng không đọc được log của tổ chức. Nó cũng không cần đọc: khử trùng là việc của máy chủ theo token.</details>

4. Vì sao đường dẫn Keeper chứa tên database?

<details><summary>Đáp án</summary>Hai bảng cùng đường dẫn là hai bản sao của <b>một</b> bảng. Mỗi database (mỗi bản cài, mỗi test) phải có đường dẫn riêng.</details>
