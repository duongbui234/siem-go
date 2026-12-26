# Bài 39. Bài test đọc chính mã của mình

## 1. Ticket này làm gì

siem-go giờ có 28 báo động. Ba thứ phải khớp nhau: báo động trong mã, bài làm nó kêu, và bảng mà người vận hành đọc lúc ba giờ sáng. Người ta thêm báo động thứ 29 rồi quên bảng, đổi tên một số đo rồi quên ô Grafana, thêm một khoá cấu hình rồi quên nối. Không gì hỏng ngay cả. Ticket thêm ba bài test đọc mã nguồn để bắt những chỗ quên đó:

- `TestAlarms_EveryOneCanFire`: mỗi khoá sự cố có ít nhất một bài nêu nó, một kịch bản diễn tập chờ tin của nó (mục 7), và một dòng trong [bao-dong.md](../../van-hanh/bao-dong.md).
- `TestDashboards_MetricsExist`: mỗi số đo trong bảng Grafana có trong mã.
- `TestConfig_EveryKeyIsRead`: mỗi khoá cấu hình có chỗ dùng.

Lab có thêm một bảng Grafana, một tệp luật Prometheus mẫu, và bỏ Jaeger, thứ chưa ai gửi gì vào.

## 2. Đi theo một đầu vào

Tệp `internal/detect/check.go` có dòng:

```go
late = append(late, lease.Problem{Key: "rule-late:" + s.ID, Urgent: …})
```

`parser.ParseFile` biến nó thành cây. `ast.Inspect` đi qua từng nút:

```go
n                         // *ast.CompositeLit, Type là lease.Problem
isProblem(lit.Type)       // *ast.SelectorExpr: X = "lease", Sel = "Problem" → true
kv.Key                    // *ast.Ident "Key"
kv.Value                  // *ast.BinaryExpr: X = "rule-late:", Y = s.ID
resolve(kv.Value, names)  // X là hằng → "rule-late:"; Y là biến → dừng ở đó
out["rule-late:"] = "internal/detect/check.go"
```

Rồi bài tìm `rule-late:` ở ba chỗ: trong mọi hằng chuỗi của các tệp `_test.go` (trừ `drill_test.go`), trong các chuỗi mà `drill_test.go` đưa cho `waitSent`, và trong cột đầu của bảng. Đủ cả ba thì qua.

Lần chạy đầu tiên bài bắt được hai khoá, `archive-nearly-full` và `restore-verify-late`: có bài làm chúng kêu, nhưng không bài nào so khoá. Đổi nhầm khoá của chúng thì trước đó không ai biết.

## 3. Khái niệm mới

**`go/parser` và `go/ast` nằm trong thư viện chuẩn.** Trình biên dịch Go được viết bằng Go, và phần đọc mã của nó ai cũng dùng được. Tương đương trong TypeScript là `ts.createSourceFile`, nhưng phải kéo cả gói `typescript` về.

**Cây cú pháp không biết kiểu.** Với `go/ast`, `lease.Problem` chỉ là hai cái tên nối bằng dấu chấm. Nó không biết `lease` là gói nào. Muốn biết thật thì dùng `go/types`, nặng hơn nhiều. Ở đây hai cái tên là đủ, và chỗ nào không đủ thì bài **đỏ và đòi khai tay** (`indirect`), chứ không lặng lẽ bỏ qua.

**Bộ phân tích không nhìn build tag.** `//go:build integration` là một dòng chú thích với nó. Nhờ vậy bài này, chạy không cần lab, vẫn đọc được mọi bài integration.

**`reflect` cho cái đang chạy, `go/ast` cho cái đã viết.** `TestConfig_EveryKeyIsRead` cần cả hai: `reflect` liệt kê trường của `Config`, `go/ast` tìm xem mã có viết `.TênTrường` ở đâu không.

**Bài đọc mã phải tự nghi ngờ mình.** Cả ba bài đếm xem mình thấy được bao nhiêu thứ, và đỏ khi quá ít. Không có dòng đó thì đổi tên thư mục là bài tìm thấy 0 báo động, và 0 báo động thì cái nào cũng đạt.

## 4. Vì sao không làm cách khác

- **Một danh sách khai tay trong mã.** Thêm một chỗ nữa để quên.
- **`grep` trong một script shell.** Tìm được chữ, không phân biệt được chú thích với mã, và không ghép được `prefix + "many"`.
- **Sinh bảng từ mã.** Bảng cần "làm gì tiếp" và "cho kêu thử thế nào", thứ không có trong mã. Bài chỉ giữ cho nó không thiếu dòng.
- **Viết thành một linter riêng.** Ba bài test chạy trong một phần mười giây, và ai cũng biết cách đọc một bài test.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Thêm một `lease.Problem` mới, quên bài và bảng | `TestAlarms_EveryOneCanFire`: nêu tên khoá và cả hai thứ còn thiếu |
| Thêm một dòng vào bảng cho báo động không có thật | Cùng bài |
| Đổi tên số đo `siem_unstored_age_seconds` | `TestDashboards_MetricsExist`: nêu hai tệp đang dùng tên cũ |
| Thêm khoá `notify.quiet_hours` mà không nối | `TestConfig_EveryKeyIsRead` |
| Trong `drill_test.go`, đổi `waitSent(…, "reconcile-stuck")` thành khoá khác | `TestAlarms_EveryOneCanFire`: `reconcile-stuck` không có kịch bản nào chờ tin (thử ngày 27/12/2026) |

## 6. Tự kiểm

1. Một bài nêu đúng khoá trong một câu `t.Errorf` mà không làm nó kêu. `TestAlarms_EveryOneCanFire` có bị lừa không?
   <details><summary>Đáp</summary>Có. Nó tìm chữ, không tìm hành vi. Nó bắt được "quên", không bắt được "cố tình viết cho có". Phần kêu thật nằm ở bài diễn tập (mục 7): chạy nó thì mỗi khoá phải thành một tin thật.</details>
2. Vì sao `parseRepo` dùng `parser.SkipObjectResolution`?
   <details><summary>Đáp</summary>Mặc định bộ phân tích còn nối mỗi tên với chỗ khai của nó trong cùng tệp. Bài này không dùng, và bỏ đi thì nhanh hơn. Tài liệu của gói cũng khuyên bỏ.</details>
3. `TestConfig_EveryKeyIsRead` so theo tên trường. Hai mục cùng có trường `Bucket`, và một cái không ai đọc. Bài có bắt được không?
   <details><summary>Đáp</summary>Không: cái được đọc che cho cái kia. Muốn chính xác thì phải có <code>go/types</code>. Đánh đổi này ghi ngay trên hàm.</details>

## 7. Bài diễn tập: làm mọi báo động kêu thật

Ba bài trên chỉ đọc chữ. [`drill_test.go`](../../../internal/e2e/drill_test.go) làm phần còn lại: mỗi kịch bản dựng một bản cài riêng, làm hỏng một thứ, rồi chờ tới khi tin được đánh dấu đã gửi. `make alarm-drill` chạy cả bộ với máy nhận giả; thêm `SIEM_DRILL_MAIL` thì ra thư thật.

Đi theo kịch bản `chua-vao-kho`:

```go
store, restore := d.cut()                       // Dialer cắt được; chưa cắt gì
logs, _ := d.run("all", nil, app.WithClickHouseDial(store.Dial)) // cả siem-go trong một goroutine, nối ClickHouse qua Dialer đó
restore()                                       // t.Cleanup(store.Restore), đăng ký SAU run nên chạy TRƯỚC lúc tắt
d.noneYet("store-late")                         // 0 sự cố mang khoá này → đi tiếp; đã có thì Fatalf "kết quả giả"
store.Cut()                                     // từ đây ClickHouse không nối được
d.send(listenAddr(d.t, logs.String(), "http ingest listening"), 20) // 20 dòng, cửa nhận trả 200: đã nằm trong Kafka
d.waitSent(20*time.Minute, "store-late")        // hỏi siem.outbox mỗi 5 giây; tin đi sau khoảng 6 phút thì trả về
```

**Method expression.** Bảng kịch bản là `map[string]func(*drill)` và giá trị viết `(*drill).storeLate`. Đó là phương thức được lấy ra như một hàm thường, đối tượng nhận thành tham số đầu: `play(newDrill(t))` chính là `newDrill(t).storeLate()`. Gần với `Drill.prototype.storeLate.call(d)` trong TypeScript, nhưng có kiểm kiểu.

**Struct nhúng.** `type drill struct { *install; … }` cho `d.chDB`, `d.siemctl(…)` dùng thẳng như của `drill`. Đây là ghép, không phải kế thừa: phương thức của `install` không biết nó đang nằm trong `drill`.

**`t.Cleanup` chạy ngược thứ tự đăng ký.** Database được dựng trước nên bị xoá sau cùng; tiến trình siem-go bật sau nên tắt trước khi database mất; `restore` đăng ký sau nữa nên nối lại mạng trước khi tắt, để việc tắt không kẹt vào một ClickHouse đang bị cắt.

**`sync.OnceFunc`.** Hàm tắt mà `run` trả về vừa được kịch bản gọi giữa chừng (đổi cấu hình rồi bật lại), vừa được `t.Cleanup` gọi lần nữa. `OnceFunc` làm lần thứ hai không làm gì.

**Chốt `noneYet`.** Lượt nháp đầu, `ingest-failing` "đạt" sau 0 giây: URL của sự kiện thử thiếu đuôi `/ingest` nên nó đã kêu từ trước khi bài cắt Kafka. Một bài chỉ chờ tin thì không phân biệt được hai trường hợp đó.

Không phải dòng nào cũng hỏng thật:

| Cách dựng | Khoá |
|---|---|
| Hỏng thật (cắt kết nối, xoá dữ liệu, đổi TTL, phá tệp, ổ nhỏ, lệnh lưu WAL hỏng, kênh trỏ vào cổng chết) | phần lớn |
| Tiêm ở mã: bộ đánh giá luật trả lỗi hết giờ | `rule-disabled:` |
| Ghi thẳng mốc hay dòng cũ vào PostgreSQL, vì chờ thật mất nhiều ngày hay cần hàng vạn bản ghi hỏng | `rule-gap:`, `backup-late`, `backup-nearly-full`, `restore-verify-late`, `reconcile-excused-`; `archive-late` mất sự kiện thật nhưng giả mốc ba ngày |

Hai thứ bài này dạy về chính siem-go:

- Kafka nén cả lô. Lượt nháp của `queue-filling:` gửi 30 MB toàn chữ `A` và hàng đợi đầy 0,3%. Muốn lấp thật thì phải gửi byte ngẫu nhiên.
- Kho đối tượng không tới được thì tin là `job-late:archive`, không phải `archive-late`: độ trễ chỉ được tính ở một lượt xuất chạy xong.
