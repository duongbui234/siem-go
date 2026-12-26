# Bài 39. Bài test đọc chính mã của mình

## 1. Ticket này làm gì

siem-go giờ có 29 báo động. Ba thứ phải khớp nhau: báo động trong mã, bài làm nó kêu, và bảng mà người vận hành đọc lúc ba giờ sáng. Người ta thêm báo động thứ 30 rồi quên bảng, đổi tên một số đo rồi quên ô Grafana, thêm một khoá cấu hình rồi quên nối. Không gì hỏng ngay cả. Ticket thêm ba bài test đọc mã nguồn để bắt những chỗ quên đó:

- `TestAlarms_EveryOneCanFire`: mỗi khoá sự cố có ít nhất một bài nêu nó, một kịch bản diễn tập chờ tin của nó, và một dòng trong [bao-dong.md](../../van-hanh/bao-dong.md).
- `TestDashboards_MetricsExist`: mỗi số đo trong bảng Grafana có trong mã.
- `TestConfig_EveryKeyIsRead`: mỗi khoá cấu hình có chỗ dùng.

Đọc chữ thì không chứng minh được báo động kêu. Phần đó là bài diễn tập [`drill_test.go`](../../../internal/e2e/drill_test.go): mỗi kịch bản dựng một bản cài riêng, làm hỏng một thứ, rồi chờ tới khi tin được đánh dấu đã gửi. `make alarm-drill` chạy cả bộ với máy nhận giả (khoảng 20 phút); thêm `SIEM_DRILL_MAIL` thì ra thư thật.

Lab có thêm một bảng Grafana, một tệp luật Prometheus mẫu, và bỏ Jaeger, thứ chưa ai gửi gì vào.

Báo động thứ 29, `reconcile-late`, thêm sau cùng: [`watermark.go`](../../../internal/reconcile/watermark.go) đọc mốc đối soát trong PostgreSQL mỗi phút và kêu khi một partition đứng quá một giờ siem-go chạy.

## 2. Đi theo một đầu vào

Đầu vào là khoá `rule-late:`. Tệp `internal/detect/check.go` có dòng:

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

Cùng khoá đó trong bài diễn tập, hàm `storeCutForJobs`:

```go
store, _ := d.runCuttable("jobs", app.WithClickHouseDial) // jobs trong một goroutine, nối ClickHouse qua một Dialer cắt được
d.waitFor(5*time.Minute, "xét mỗi luật được một lần", …)  // hỏi siem.rule_state mỗi 5 giây; đủ 2 luật → đi tiếp
d.noneYet("rule-late:", "job-late:")                      // 0 sự cố → đi tiếp; đã có thì Fatalf "kết quả giả"
store.Cut()                                               // từ đây jobs không nối được ClickHouse, không có log nào đang tới
d.waitSent(30*time.Minute, "rule-late:", "job-late:source-check") // hỏi siem.outbox; rule-late: đi sau khoảng 12 phút
```

Báo động thứ 29 đi một đường ngắn hơn. Hàm `watermarks`, lúc 10:00, với ba dòng trong `siem.reconcile_state`:

```go
from := now                       // partition 0: verified_time 09:58 → from = 09:58
                                  // partition 1: verified_time 08:00 → from = 08:00
                                  // partition 2: verified_time NULL, lần trước đã thấy lúc 09:30 → from = 09:30
awake := lease.UptimeSince(…)     // siem-go chạy suốt từ 07:00 → 2 phút, 2 giờ, 30 phút
if awake[i] <= lateAfter          // partition 0 và 2 chưa quá một giờ → bỏ qua; partition 1 thì không
late++; worst = i                 // một partition trễ, lâu nhất là nó
// kết quả: một sự cố reconcile-late, nhẹ (chưa tới 24 giờ), và FirstSeen còn {2: 09:30}
```

Nếu laptop mới bật lúc 09:59 thì `awake` của cả ba chỉ khoảng một phút, và không có sự cố nào.

## 3. Khái niệm mới

**`go/parser` và `go/ast` nằm trong thư viện chuẩn.** Trình biên dịch Go được viết bằng Go, và phần đọc mã của nó ai cũng dùng được. Tương đương trong TypeScript là `ts.createSourceFile`, nhưng phải kéo cả gói `typescript` về.

**Cây cú pháp không biết kiểu.** Với `go/ast`, `lease.Problem` chỉ là hai cái tên nối bằng dấu chấm. Nó không biết `lease` là gói nào. Muốn biết thật thì dùng `go/types`, nặng hơn nhiều. Ở đây hai cái tên là đủ, và chỗ nào không đủ thì bài **đỏ và đòi khai tay** (`indirect`), chứ không lặng lẽ bỏ qua.

**Bộ phân tích không nhìn build tag.** `//go:build integration` là một dòng chú thích với nó. Nhờ vậy bài này, chạy không cần lab, vẫn đọc được mọi bài integration.

**`reflect` cho cái đang chạy, `go/ast` cho cái đã viết.** `TestConfig_EveryKeyIsRead` cần cả hai: `reflect` liệt kê trường của `Config`, `go/ast` tìm xem mã có viết `.TênTrường` ở đâu không.

**Bài đọc mã phải tự nghi ngờ mình.** Cả ba bài đếm xem mình thấy được bao nhiêu thứ, và đỏ khi quá ít. Không có dòng đó thì đổi tên thư mục là bài tìm thấy 0 báo động, và 0 báo động thì cái nào cũng đạt.

**Hàm generic đọc báo cáo** (generics đã dạy ở [bài 04 của giai đoạn 1](../giai-doan-1/04-con-tro-nguyen-tu-va-generics.md)). Mỗi việc nền cất một struct riêng trong `job_state`. `reportOf[R any]` trong `watermark.go` đọc hộ cả hai kiểu mà việc canh mốc cần: `reportOf[Report](…)` cho báo cáo của đối soát, `reportOf[WatermarkReport](…)` cho trí nhớ của chính nó. Giống `function reportOf<R>()` của TypeScript, khác ở chỗ `R` có thật lúc chạy: JSON được giải vào đúng kiểu đó, sai kiểu trường thì `ok = false`.

**Method expression.** Bảng kịch bản của bài diễn tập là `map[string]func(*drill)` và giá trị viết `(*drill).storeLate`. Đó là phương thức được lấy ra như một hàm thường, đối tượng nhận thành tham số đầu: `play(newDrill(t))` chính là `newDrill(t).storeLate()`. Gần với `Drill.prototype.storeLate.call(d)` trong TypeScript, nhưng có kiểm kiểu.

**Struct nhúng.** `type drill struct { *install; … }` cho `d.chDB`, `d.siemctl(…)`, `d.postIngest(…)` dùng thẳng như của `drill`. Đây là ghép, không phải kế thừa: phương thức của `install` không biết nó đang nằm trong `drill`.

**`t.Cleanup` chạy ngược thứ tự đăng ký.** Trong `runCuttable`, `dialer.Restore` đăng ký sau `run` nên chạy trước: đường nối được trả lại rồi tiến trình mới tắt, để việc tắt không kẹt vào một ClickHouse đang bị cắt. Database dựng đầu tiên nên bị xoá sau cùng.

**`sync.OnceFunc`.** Hàm tắt mà `run` trả về vừa được kịch bản gọi giữa chừng (đổi cấu hình rồi bật lại), vừa được `t.Cleanup` gọi lần nữa. `OnceFunc` làm lần thứ hai không làm gì.

**Chờ điều kiện, không ngủ một quãng.** `waitFor` hỏi mỗi 5 giây một câu về trạng thái thật ("kho đã có 50 sự kiện chưa", "luật đã xét chưa"). Ngủ 30 giây thì máy chậm sẽ phá trước khi có gì để phá, còn máy nhanh thì đợi thừa.

Hai bẫy gặp lúc viết bài, đều là chuyện của chính siem-go:

- Kafka nén cả lô. Lượt nháp của `queue-filling:` gửi 30 MB toàn chữ `A` và hàng đợi đầy 0,3%. Muốn lấp thật thì phải gửi byte ngẫu nhiên.
- Kho đối tượng không tới được thì tin là `job-late:archive`, không phải `archive-late`: độ trễ chỉ được tính ở một lượt xuất chạy xong.

## 4. Vì sao không làm cách khác

- **Một danh sách khai tay trong mã.** Thêm một chỗ nữa để quên.
- **`grep` trong một script shell.** Tìm được chữ, không phân biệt được chú thích với mã, và không ghép được `prefix + "many"`.
- **Sinh bảng từ mã.** Bảng cần "làm gì tiếp" và "cho kêu thử thế nào", thứ không có trong mã. Bài chỉ giữ cho nó không thiếu dòng.
- **Viết thành một linter riêng.** Ba bài test chạy trong một phần mười giây, và ai cũng biết cách đọc một bài test.
- **Diễn tập bằng cách dừng dịch vụ thật của lab.** Các kịch bản không chạy song song được, vì dừng ClickHouse thì mọi kịch bản khác cũng mất kho. Cắt đường nối của một tiến trình thì được, đổi lại nó yếu hơn một lần hỏng thật. Chỗ nào yếu hơn được kê ở [bảng báo động](../../van-hanh/bao-dong.md#đã-kêu-thật-chưa).
- **Bài chỉ chờ tin, không kiểm trước lúc phá.** Lượt nháp đầu, `ingest-failing` "đạt" sau 0 giây: URL của sự kiện thử thiếu đuôi `/ingest` nên nó đã kêu từ trước khi bài cắt Kafka. Vì vậy có `noneYet`.

## 5. Thử phá

Đã tự thử ngày 26/12/2026, hai dòng cuối ngày 27/12/2026.

| Đổi | Thấy gì |
|---|---|
| Thêm một `lease.Problem` mới, quên bài và bảng | `TestAlarms_EveryOneCanFire`: nêu tên khoá và cả hai thứ còn thiếu |
| Thêm một dòng vào bảng cho báo động không có thật | Cùng bài |
| Đổi tên số đo `siem_unstored_age_seconds` | `TestDashboards_MetricsExist`: nêu hai tệp đang dùng tên cũ |
| Thêm khoá `notify.quiet_hours` mà không nối | `TestConfig_EveryKeyIsRead` |
| Trong `drill_test.go`, đổi `waitSent(…, "reconcile-stuck")` thành khoá khác | `TestAlarms_EveryOneCanFire`: `reconcile-stuck` không có kịch bản nào chờ tin |
| Viết `watermark.go` trước, chưa đụng bài diễn tập và bảng (xảy ra thật khi thêm `reconcile-late`) | `TestAlarms_EveryOneCanFire`: thiếu kịch bản và thiếu dòng trong bảng |

## 6. Tự kiểm

1. Một bài nêu đúng khoá trong một câu `t.Errorf` mà không làm nó kêu. `TestAlarms_EveryOneCanFire` có bị lừa không?
   <details><summary>Đáp</summary>Có. Nó tìm chữ, không tìm hành vi. Nó bắt được "quên", không bắt được "cố tình viết cho có". Phần kêu thật nằm ở bài diễn tập: chạy nó thì mỗi khoá phải thành một tin.</details>
2. Vì sao `parseRepo` dùng `parser.SkipObjectResolution`?
   <details><summary>Đáp</summary>Mặc định bộ phân tích còn nối mỗi tên với chỗ khai của nó trong cùng tệp. Bài này không dùng, và bỏ đi thì nhanh hơn. Tài liệu của gói cũng khuyên bỏ.</details>
3. `TestConfig_EveryKeyIsRead` so theo tên trường. Hai mục cùng có trường `Bucket`, và một cái không ai đọc. Bài có bắt được không?
   <details><summary>Đáp</summary>Không: cái được đọc che cho cái kia. Muốn chính xác thì phải có <code>go/types</code>. Đánh đổi này ghi ngay trên hàm.</details>
4. `diskLow` đã chờ được tin `disk-low`. Sao còn phải đọc câu tóm tắt của sự cố?
   <details><summary>Đáp</summary>Một khoá gộp ổ của ClickHouse và ổ của Kafka. Máy dev gần đầy thì ổ Kafka của lab làm nó kêu, và ổ 13 GB dựng cho bài chẳng thử được gì.</details>
