# Bài 17: Một lệnh kiểm chạy không cần siem-go

## 1. Ticket này làm gì

Người viết luật giờ kiểm được tệp của mình trên máy mình và trong CI, không cần PostgreSQL, ClickHouse hay Kafka. Tệp luật có thêm `author`, `license`, `kind`, và khoá `tests` thành thứ bắt buộc với luật đã rời nháp.

```bash
go run ./cmd/siemctl rule validate content/rules
# do-mat-khau-siem-go	v1	alert
# do-mat-khau	v2	alert
# thu-duong-di	v1	alert
# valid rules: 3

go run ./cmd/siemctl rule test content/rules
# RULE                 MATCH  NO_MATCH
# …
# samples: 13 passed, 0 failed
```

## 2. Đi theo một đầu vào

Lấy một bản của `do-mat-khau.yaml` viết mẫu bằng bảng trường (từ [bài 19](19-bai-thu-cua-bai-thu.md), tệp đi kèm viết mẫu bằng dòng thô; cả hai cách vẫn chạy), sửa mẫu "đăng nhập được" thành `status_id: 2` rồi chạy `rule test`:

```yaml
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= 10
tests:
  - match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2, user.name: root}
  - match: {class_uid: 3002, status_id: 2, src_endpoint.ip: "2001:db8::7"}
  - no_match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2, user.name: deploy} # sai cố ý
  - no_match: {class_uid: 3001, status_id: 2, src_endpoint.ip: 45.9.1.2}
```

`testRules` (`internal/siemctl/rule.go`):

```go
results, err := detect.ScanDir(dir, detect.ParseUntested) // đọc cả tệp, biên dịch câu, KHÔNG chạy mẫu
rules, err := detect.Collect(results)                     // tệp đúng → 1 Rule; sai thì dừng ở đây, mã thoát 2
samples, err := detect.RunSamples(r, rulesample.Runner()) // đọc lại khoá tests từ r.Source; tham số sau chạy dòng thô và bảng (bài 19)
```

`RunSamples` gọi `samplesOf`, mỗi mục một vòng:

```go
want, event, err := sample(item)   // mục 3: want=false, event={class_uid:"3002", status_id:"2", …}
got, err = plan.MatchEvent(event)  // bộ lọc là "class_uid=3002 status_id=2" → got=true
case got && !want:                 // vào nhánh này: khớp mà mục nói no_match
	err = errors.New("the filter matches this event, but the item says no_match")
// …
out[i] = Sample{Line: item.Line, Match: want}   // Line 22, Match false
out[i].Err = fmt.Errorf("item %d: %w", i+1, err) // không return: mục 4 vẫn được chạy
```

Về lại `testRules`, hai mảng đếm theo bên: `total = [2, 2]`, `ok = [2, 1]`. In ra, mã thoát 1:

```text
RULE         MATCH  NO_MATCH
do-mat-khau  2/2    1/2
do-mat-khau.yaml:22: tests: item 3: the filter matches this event, but the item says no_match
samples: 3 passed, 1 failed
```

Chạy `rule validate` trên cùng tệp thì không có bảng: `ScanDir(dir, detect.Check)` coi mẫu trượt là tệp sai, in `checked 1 files, 1 invalid`, mã thoát 2.

## 3. Khái niệm Go mới

### Truyền hàm làm "chính sách"

```go
func ScanDir(dir string, check func(file string, data []byte) (Rule, error)) ([]FileResult, error)
```

Một chỗ đi thư mục, ba phép kiểm: `detect.Parse` (web, gieo lúc `migrate up`), `detect.Check` (tệp trong Git), `detect.ParseUntested` (`rule test`). Như truyền một `(file, data) => Rule` vào hàm TypeScript. Ba hàm Go đã có đúng chữ ký thì viết tên là xong, không cần bọc.

### `io/fs.FS` và `os.DirFS`

`scan` nhận một `fs.FS`, tức "thứ mở được tệp theo tên". `os.DirFS(dir)` biến thư mục trên đĩa thành `fs.FS`; [bài 18](18-embed-va-io-fs.md) đưa vào đó các tệp nằm trong binary, cùng hàm đọc.

### Mảng làm bộ đếm hai bên

```go
var ok, total [2]int // [0] là match, [1] là no_match
```

`[2]int` là **mảng**, không phải slice: cỡ nằm trong kiểu, gán là chép cả giá trị, zero value là `[0, 0]` dùng được ngay. TypeScript không có thứ tương đương; gần nhất là tuple `[number, number]` nhưng tuple vẫn là tham chiếu.

### `cmp.Or`: giá trị đầu tiên khác zero

```go
cmp.Or(r.lines["tests"], r.lines["id"]) // không có khoá tests → r.lines["tests"] = 0 → lấy dòng của id
```

Như `??` của TypeScript, nhưng "rỗng" là zero value (`0`, `""`), không phải `null`. Cả hai đối số đều được tính trước, không ngắt sớm như `??`.

## 4. Vì sao không làm cách khác

- **Đòi mẫu ngay trong `Parse`.** `Parse` cũng chạy lúc `siemctl migrate up` gieo luật và lúc lưu trên web. Đòi ở đó là một bản cài có luật cũ không mẫu sẽ hỏng ở lượt nâng bản, và người trực không sửa được ngưỡng của luật đang canh khi chưa viết xong mẫu.
- **`rule test` dừng ở mẫu trượt đầu.** Người đang chỉnh bộ lọc cần biết mục nào đúng, mục nào sai sau **một** lần chạy.
- **Chạy luật trên log trong kho.** Đó là nút "Thử" trên web và `POST /api/v1/rules/test`. Lệnh trên máy người viết không nối tới kho nào, nên chạy được trong CI của bất kỳ ai (TD-72).

## 5. Thử phá

Đã chạy cả ba, rồi trả mã về như cũ.

1. `samples.go`, `Check`: bỏ `&& r.Plan.Filter != nil`. Luật lọc `*` bị đòi mẫu không khớp mà nó không thể có. Đỏ: `TestCheck/lọc_mọi_sự_kiện`.
2. `siemctl/rule.go`, `testRules`: đổi `detect.ParseUntested` thành `detect.Parse`. Một mẫu trượt thành "tệp sai", mất bảng, mã thoát 2. Đỏ: `TestRuleTest_Counts/một_mẫu_trượt`.
3. `samples.go`, `samplesOf`: trả về ngay ở mục trượt đầu. Đỏ: `TestRunSamples`, "trả 2 mục, muốn 4".

## 6. Tự kiểm

1. Vì sao `Check` miễn mẫu cho luật ở mức `draft`?
2. Một luật đang chạy trong PostgreSQL có mẫu đã hết đúng sau khi đổi lược đồ. Nó có còn canh không?
3. `rule test` trả mã 1 còn tệp sai trả mã 2. Phân biệt để làm gì?

<details>
<summary>Đáp án</summary>

1. Nháp không chạy theo lịch. Nó chỉ rời nháp qua một tệp hay một lần lưu, và lúc đó `rule validate` đòi mẫu.
2. Còn. `Stored.Rule` chỉ cần câu biên dịch được; mẫu chỉ được kiểm lúc lưu và lúc đọc tệp (`TestRule_StoredSourceStillRuns`).
3. CI phân biệt được "luật sai ý" (bộ lọc không làm đúng việc) với "gọi sai hay tệp hỏng" mà không phải đọc chữ.

</details>
