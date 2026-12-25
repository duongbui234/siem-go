# Bài 39. Bài test đọc chính mã của mình

## 1. Ticket này làm gì

siem-go giờ có 28 báo động. Ba thứ phải khớp nhau: báo động trong mã, bài làm nó kêu, và bảng mà người vận hành đọc lúc ba giờ sáng. Người ta thêm báo động thứ 29 rồi quên bảng, đổi tên một số đo rồi quên ô Grafana, thêm một khoá cấu hình rồi quên nối. Không gì hỏng ngay cả. Ticket thêm ba bài test đọc mã nguồn để bắt những chỗ quên đó:

- `TestAlarms_EveryOneCanFire`: mỗi khoá sự cố có ít nhất một bài nêu nó, và một dòng trong [bao-dong.md](../../van-hanh/bao-dong.md).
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

Rồi bài tìm `rule-late:` trong mọi hằng chuỗi của mọi tệp `_test.go`, và trong cột đầu của bảng. Có cả hai thì qua.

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

## 6. Tự kiểm

1. Một bài nêu đúng khoá trong một câu `t.Errorf` mà không làm nó kêu. `TestAlarms_EveryOneCanFire` có bị lừa không?
   <details><summary>Đáp</summary>Có. Nó tìm chữ, không tìm hành vi. Nó bắt được "quên", không bắt được "cố tình viết cho có". Phần kêu thật nằm ở bài thoát 7: mỗi dòng một thư thật.</details>
2. Vì sao `parseRepo` dùng `parser.SkipObjectResolution`?
   <details><summary>Đáp</summary>Mặc định bộ phân tích còn nối mỗi tên với chỗ khai của nó trong cùng tệp. Bài này không dùng, và bỏ đi thì nhanh hơn. Tài liệu của gói cũng khuyên bỏ.</details>
3. `TestConfig_EveryKeyIsRead` so theo tên trường. Hai mục cùng có trường `Bucket`, và một cái không ai đọc. Bài có bắt được không?
   <details><summary>Đáp</summary>Không: cái được đọc che cho cái kia. Muốn chính xác thì phải có <code>go/types</code>. Đánh đổi này ghi ngay trên hàm.</details>
