# Bài 16. `iter.Seq2`, interface ở phía dùng, đếm khác nhau bằng map

> **Đã đổi ở ticket 21 của giai đoạn 3A:** `aggregate` và `finish` nằm ở `aggregate.go` và `pivot.go`, chữ ký khác đoạn dưới; xem [bài 3A-21](../giai-doan-3a/21-gom-dung-khi-cham-tran.md).

## 1. Ticket này làm gì

`query.Run` chạy một câu đã biên dịch (bài 15) trên một kho bất kỳ và trả bảng: danh sách sự kiện, hoặc số đếm theo nhóm kèm bằng chứng. Đây là **định nghĩa** của ngữ nghĩa: đường ClickHouse ở ticket 17, 18 phải ra đúng như nó. Chưa có kho thật, nên cách thử là test với kho trong bộ nhớ, và một số đo:

```console
$ go test -race ./internal/query/...
ok  	github.com/duongbui234/siem-go/internal/query	1.030s
$ go test -run '^$' -bench Match ./internal/query
BenchmarkMatch-20    	 6149265	       201.1 ns/op	       0 B/op	       0 allocs/op
```

Lọc lại một dòng tốn khoảng 200 ns và không cấp phát: một triệu dòng là 0,2 giây.

## 2. Đi theo một đầu vào

Câu `* | stats count() as n by user.name | where n>=2` trên sáu dòng (dữ liệu `logins()` trong `run_test.go`). Sự kiện 1 bị gửi hai lần, vì đường ống giao ít nhất một lần:

```text
id  giờ       user.name  source_id
1   09:00:00  root       bastion
2   09:00:05  root       web-01
1   09:00:00  root       bastion     ← bản trùng
3   09:00:07  Root       bastion
4   09:00:09  admin      bastion
5   09:00:10  (không có) bastion
```

`Run` (trong `run.go`):

```go
if !r.From.Before(r.To) { … }     // 09:00 < 10:00 → không vào
r = r.millis()                    // hai mốc đã tròn → không đổi
if p.Stats == nil { … }           // có stats → không vào
if s.Aggregator != nil { … }      // test này không đưa Aggregator → không vào
groups, err := aggregate(ctx, s.Scanner, p, r, l)
return finish(p, groups, l, PathGo), nil
```

`aggregate` đưa cho `scan` một hàm `keep`, gọi một lần mỗi dòng khớp:

```go
var key [maxBy]string
for i, f := range by {                 // by = [user.name]
	key[i] = row.Values[f]             // key = ["root", "", "", ""]
}
g, ok := index[key]                    // dòng 1: chưa có → g = 0; dòng 2: có → g = 0
if !ok { … }                           // dòng 4 (Root) → nhóm 1, admin → 2, "" → 3
groups[g].see(row.Time)                // mọi dòng, kể cả bản trùng: nới giờ đầu, giờ cuối
m := member{g, row.Values[FieldEventID]}
if _, dup := seen[m]; !dup {           // dòng 3: {0, …01} đã có → không vào, không đếm lại
	seen[m] = struct{}{}
	groups[g].count(row)               // nhóm 0: Events 1 → 2, Sources [bastion] → [bastion web-01]
}
```

`finish` xếp theo số đếm rồi theo giá trị, chạy `where`, và thêm cột đếm:

```text
sau khi xếp:   root 2 · "" 1 · Root 1 · admin 1     (cùng số đếm thì theo byte: "" < "R" < "a")
where n>=2:    root giữ; ba nhóm kia rơi
```

```text
Columns:  [user.name n]
Rows:     [[root 2]]
Evidence: [{Events:2 Sources:[bastion web-01] First:09:00:00 Last:09:00:05}]
Path:     go
```

Chú ý `Root` và `root` là **hai nhóm**: nhóm theo giá trị nguyên văn. Nhưng `where user.name=ROOT` sau `stats` khớp cả hai, vì `=` gập A–Z ở mọi nơi.

**Đường lỗi.** Kho hỏng sau hai dòng: `scan` trả lỗi, `aggregate` trả `nil`, `Run` trả `Table{}` cùng lỗi. Không có "đếm được 2": một luật so số đó với ngưỡng sẽ im lặng bỏ sót.

## 3. Khái niệm Go mới

### `iter.Seq2`: range trên một hàm

Kho trả dòng bằng kiểu `iter.Seq2[Row, error]`. Nó chỉ là một **hàm**:

```go
type Seq2[K, V any] func(yield func(K, V) bool)
```

và `for … range` chạy được trên nó:

```go
for row, err := range s.Scan(ctx, plan) {
	// thân vòng lặp
}
```

Trình biên dịch gói thân vòng lặp thành hàm `yield`. Người viết iterator gọi `yield` cho từng phần tử:

```go
return func(yield func(query.Row, error) bool) {
	defer func() { m.closed = true }()   // dọn dẹp: trả kết nối, đóng rows
	for _, r := range rows {
		if !yield(r, nil) {              // false = người dùng đã break hay return
			return
		}
	}
}
```

Gần với `async function*` và `for await` của TypeScript, nhưng khác ba chỗ:

| | generator của TypeScript | `iter.Seq2` |
|---|---|---|
| Ai điều khiển | Bên dùng kéo từng phần tử (`next()`) | Iterator đẩy vào `yield` |
| `break` | Gọi ngầm `return()`, chạy `finally` | `yield` trả `false`, iterator tự `return`, chạy `defer` |
| Lỗi | `throw` | Một giá trị như mọi giá trị khác, đi qua `yield` |

**Bẫy:** quên kiểm kết quả của `yield` thì Go **panic** (`range function continued iteration after function for loop body returned false`) ngay lần gọi tiếp. Và `defer` phải nằm **trong** hàm trả về, không phải trong `Scan`: `Scan` đã trả về trước khi dòng đầu tiên được đọc.

### Interface khai ở phía dùng, và interface để trống được

`query` không import kho. Nó nói "tôi cần thế này":

```go
type Scanner interface {
	Scan(ctx context.Context, p ScanPlan) iter.Seq2[Row, error]
}
```

Kho ở ticket 17 có một phương thức đúng chữ ký là đã thoả, không cần khai `implements`. Test dùng `memStore` cùng cách đó. `Aggregator` được để `nil`: kho nào không gom được thì không phải viết gì, và `Run` hỏi `if s.Aggregator != nil`. Trong NestJS, việc này là khai một `interface` và một token DI; ở đây chỉ là một trường struct.

### Đếm khác nhau bằng `map`

Go không có `Set`. Tập hợp là map với giá trị rỗng:

```go
seen := make(map[member]struct{})
seen[m] = struct{}{}               // struct{} chiếm 0 byte
```

Khoá map được là struct hay mảng, so sánh theo **giá trị**. `member{group, id}` và `[maxBy]string` làm khoá thẳng. Trong JavaScript, `Set` so object theo tham chiếu, nên phải nối chuỗi làm khoá, rồi lo dấu nối xuất hiện trong dữ liệu. Ở đây không có dấu nối nào để lo.

## 4. Vì sao không làm cách khác

**Để `Scan` trả `[]Row`.** Gọn hơn, nhưng một câu quét một triệu dòng là giữ cả triệu dòng trong bộ nhớ trước khi dòng đầu được lọc, và câu danh sách không dừng sớm được khi đã đủ 100 dòng.

**Dùng channel.** Cần thêm một goroutine cho mỗi câu, và nếu người đọc bỏ đi giữa chừng mà không huỷ context thì goroutine đó kẹt mãi. Với iterator, `break` là đủ.

**Cắt nhóm ngay trong lúc gom khi quá 100.000.** Nhóm đang nhỏ có thể lớn lên sau; bỏ nó đi rồi thì số đếm của nó sai. Gom hết (bộ nhớ đã bị chặn bởi trần một triệu dòng), rồi mới cắt.

## 5. Thử phá

Ba thay đổi dưới đã làm thử.

1. Trong `aggregate`, đổi `if _, dup := seen[m]; !dup {` thành `… !dup || true {`, tức đếm cả bản trùng. Đỏ: năm ca của `TestRun_Stats_ADR0024`, hai ca của `TestRun_Limits_INV10` và `TestRun_DuplicateTimes_INV08`.
2. Trong `list`, chỗ `t.Partial = true`, đổi `return false` thành `return true`. Kết quả vẫn đúng 2 dòng, nhưng kho bị đọc đến hết. Đỏ: `TestRun_Limits_INV10/danh_sách_quá_trần_dòng_in_thì_dừng_đọc`.
3. Trong `equal`, đổi `equalFoldASCII` thành `strings.EqualFold`. Đỏ: đúng một ca, `TestSemantics_INV08/user.name="đặng"/Đặng`. Không có ca đó thì hai đường sẽ lệch nhau với tên tiếng Việt mà không ai biết.

## 6. Tự kiểm

1. Kho được trả thừa dòng nhưng không được trả thiếu. Vì sao một bên chấp nhận được mà bên kia không?
2. `scan` hỏi `ctx.Err()` thêm một lần sau vòng lặp. Nó bắt lỗi gì?
3. Vì sao `Limits{}` (toàn số 0) là lỗi, thay vì hiểu là "không giới hạn"?
4. Khoảng `From = 09:00:00.000000001` được giao cho kho thành mốc nào, và vì sao?
5. Trong `memStore.Scan`, chuyển `defer` ra ngoài hàm trả về thì chuyện gì xảy ra?

<details><summary>Đáp án</summary>

1. Dòng thừa bị Go lọc bỏ, nên chỉ tốn thời gian. Dòng thiếu thì không ai biết nó từng có: số đếm thấp đi, cảnh báo không lên.
2. Một kho bị huỷ context mà dừng êm, không đưa ra lỗi. Không có phép hỏi này, kết quả cụt sẽ trông như đủ.
3. Zero value là thứ có được khi **quên**. Quên đặt trần mà thành không trần thì một câu có thể ăn hết bộ nhớ.
4. `09:00:00.001`. Cột `time` chỉ tới mili giây, nên không sự kiện nào nằm giữa hai mốc đó; còn kho nhận tham số mili giây bằng cách cắt cụt, mà cắt cụt mốc `To` là mất sự kiện.
5. Nó chạy khi `Scan` trả về, tức trước khi vòng lặp đọc dòng nào: kết nối bị đóng ngay rồi mới đem ra dùng.

</details>
