# Bài 18. So hai cài đặt bằng dữ liệu ngẫu nhiên có hạt giống

> **Đã đổi ở ticket 21 của giai đoạn 3A:** câu tìm quá trần nhóm giờ giữ các nhóm có **khoá nhỏ nhất** (`ORDER BY k0, …`), chỉ luật còn xếp `n DESC`. Câu 4 ở mục 6 nói về cách cũ; lý do đổi ở [bài 3A-21](../giai-doan-3a/21-gom-dung-khi-cham-tran.md).

## 1. Ticket này làm gì

`stats` giờ được gom ngay trong ClickHouse khi điều kiện dịch đúng hẳn: chỉ các nhóm đi qua mạng, không phải từng sự kiện. Vậy là cùng một câu có hai đường tính, và `TestTwoPaths_INV08` chạy 10.000 câu ngẫu nhiên để chứng minh hai đường ra cùng bảng. Đây là bài thoát số 5 của giai đoạn 1.

```console
$ go test -tags integration -run TwoPaths -v ./internal/storage/
    twopaths_integration_test.go:388: chạy lại đúng lượt này: SIEM_TWOPATHS_SEED=16361414766542504957 SIEM_TWOPATHS_QUERIES=10000
    twopaths_integration_test.go:469: 10000 câu trong 13.249s: 8200 câu có kết quả, 4119 câu stats ClickHouse gom, 826 câu stats rơi về Go
--- PASS: TestTwoPaths_INV08 (14.07s)
```

## 2. Đi theo một đầu vào

```text
class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip
```

Năm dòng trong kho. Sự kiện 2 bị gửi hai lần, và lần sau mang giờ khác (dòng log không có giờ thì lấy giờ nhận):

```text
id  giờ   user.name  src_endpoint.ip  status_id
1   +1s   root       45.9.1.2         2
2   +2s   admin      45.9.1.2         2
2   +9s   admin      45.9.1.2         2    ← bản trùng, giờ khác
3   +3s   root       10.0.0.7         2
4   +4s   root       45.9.1.2         1    ← đăng nhập được, câu không lấy
```

`query.Run` thấy câu có `stats` và kho có `Aggregator`, nên hỏi `Events.Aggregate` (trong `aggregate.go`) trước:

```go
cond, exact := t.condition(p.Filter)
// cond  = "(class_uid = {p0:Float64} AND status_id = {p1:Float64})"
// exact = true      → đi tiếp. Với "user.name=7" thì exact = false, trả ok = false, Go gom
```

`aggregateSQL` ghép câu hai tầng (xuống dòng cho dễ đọc):

```sql
SELECT k0, count() AS n, groupUniqArray(s), min(t0), max(t1)
FROM (
    SELECT src_ip AS k0, event_id, any(source_id) AS s, min(time) AS t0, max(time) AS t1
    FROM events
    WHERE time >= {from:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({from:DateTime64(3, 'UTC')})
      AND time < {to:DateTime64(3, 'UTC')} AND toStartOfHour(time) <= toStartOfHour({to:DateTime64(3, 'UTC')})
      AND (class_uid = {p0:Float64} AND status_id = {p1:Float64})
    GROUP BY k0, event_id
)
GROUP BY k0
ORDER BY n DESC, k0
LIMIT {max:UInt64}                -- 100001
```

```text
tầng trong: một dòng mỗi (k0, event_id)
  45.9.1.2  1  bastion  +1s  +1s
  45.9.1.2  2  bastion  +2s  +9s     ← hai bản gộp làm một, giữ cả hai đầu giờ
  10.0.0.7  3  bastion  +3s  +3s
tầng ngoài: một dòng mỗi k0
  45.9.1.2  n=2  [bastion]  +1s  +9s
  10.0.0.7  n=1  [bastion]  +3s  +3s
```

Vì sao hai tầng: `count()` thẳng trên bảng đếm bản trùng thành hai, còn `uniqExact(event_id)` thì đúng số nhưng không cho `source_id` và giờ đi theo từng sự kiện.

`rowReader.row` đổi địa chỉ `::ffff:45.9.1.2` thành `45.9.1.2`, rồi `finish` (của `query`, chung cho hai đường) xếp lại và thêm cột đếm:

```text
Columns:  [src_endpoint.ip lan]
Rows:     [[45.9.1.2 2] [10.0.0.7 1]]
Evidence: [{Events:2 Sources:[bastion] First:+1s Last:+9s} {Events:1 … +3s +3s}]
Path:     clickhouse
```

Dòng `+9s` là chỗ bài so đã bắt lỗi ngay khi viết: đường Go lúc đó đọc câu quét có `LIMIT 1 BY event_id`, chỉ thấy một trong hai bản, và ra `Last` khác ClickHouse. Sửa hai chỗ: câu quét cho phép gom đọc mọi bản, và `aggregate` nới giờ đầu, giờ cuối bằng mọi dòng (`group.see`) nhưng chỉ đếm `event_id` mới (`group.count`).

### Bài so làm gì

```go
rows := genEvents(rand.New(rand.NewPCG(seed, 0)), 600)   // ~720 dòng, có trùng
insertRows(t, db, rows)                                  // vào ClickHouse thật
// rồi với mỗi câu i:
g := generator{Rand: rand.New(rand.NewPCG(seed, i+1)), ids: ids}
src, tr := g.query(), g.timeRange()
want := query.Run(ctx, query.Store{Scanner: memory(rows)}, …)                  // đáp án chuẩn
got1 := query.Run(ctx, query.Store{Scanner: events}, …)                        // Go lọc trên ClickHouse
got2 := query.Run(ctx, query.Store{Scanner: events, Aggregator: events}, …)    // ClickHouse gom
```

`memory` là kho đưa lên mọi dòng, không lọc gì, nên đáp án chuẩn chỉ do bộ tính Go quyết định. So `got1` với `got2` thôi là chưa đủ: nếu `WHERE` lọc hẹp hơn câu thì cả hai cùng thiếu và vẫn bằng nhau.

## 3. Khái niệm Go mới

### `math/rand/v2` và hạt giống

`Math.random()` của JavaScript không đặt được hạt giống. Go cho tạo bộ sinh riêng:

```go
r := rand.New(rand.NewPCG(seed, i+1))   // PCG nhận hai số 64 bit
r.IntN(3)                               // 0, 1, 2
```

Cùng hai số thì cùng dãy, mãi mãi. Bài test lấy `seed` ngẫu nhiên mỗi lần chạy (mỗi lượt CI thử câu khác nhau) nhưng **in nó ra**, nên một lượt đỏ chạy lại được y nguyên bằng `SIEM_TWOPATHS_SEED=…`.

Mỗi câu có bộ sinh riêng theo `(seed, i+1)`. Nếu tám goroutine dùng chung một bộ sinh thì câu số 500 là gì phụ thuộc goroutine nào chạy trước, và hạt giống không còn tái hiện được gì. `*rand.Rand` cũng không an toàn khi dùng chung.

`//nolint:gosec` ở đó vì linter nhắc `math/rand` không dùng cho bí mật. Token và khoá dùng `crypto/rand`; dữ liệu test thì cần lặp lại được.

### Chia việc cho goroutine bằng channel

```go
next := make(chan uint64)
for range 8 {
	wg.Go(func() {                 // Go 1.25: Add(1), go, Done() trong một lời gọi
		for i := range next {      // thoát khi channel đóng và đã cạn
			check(i)
		}
	})
}
for i := range queries { next <- i }
close(next)
wg.Wait()
```

Gần với `Promise.all` chạy có giới hạn 8 việc một lúc, nhưng không cần thư viện. `t.Errorf` gọi được từ goroutine khác; `t.Fatalf` thì **không** (nó chỉ dừng goroutine đang gọi, test vẫn chạy tiếp và có thể treo). Vì vậy `check` dùng `t.Errorf` rồi `return`.

### Bộ sinh cũng phải được kiểm

Một bộ sinh chỉ ra câu rỗng thì bài xanh mà không kiểm gì. Cuối bài có ba chốt: ít nhất một phần ba số câu có kết quả, và cả hai đường (`clickhouse` lẫn rơi về `go`) đều được đi đủ nhiều.

## 4. Vì sao không làm cách khác

**Chỉ viết ví dụ chọn tay.** `TestScan_Semantics_INV08` đã làm vậy, và nó chỉ bắt được ca người viết nghĩ tới. Lỗi giờ của bản trùng là ca không ai nghĩ tới.

**Dùng fuzz của Go (`testing.F`).** Fuzz tìm theo độ phủ của mã Go; chỗ dễ sai ở đây nằm trong ClickHouse, nó không nhìn thấy. Đầu vào byte ngẫu nhiên phần lớn là câu sai cú pháp. Bộ sinh biết ngữ pháp thì câu nào cũng chạy được. (Fuzz vẫn dùng cho lexer và parser, bài 15.)

**Thư viện property-based.** Thu nhỏ ca hỏng tự động là tiện thật, nhưng thêm một phụ thuộc cho việc `math/rand/v2` và 100 dòng làm được.

**Đẩy `stats` xuống cả khi lọc gần đúng, rồi Go trừ bớt.** Không làm được: số đã gom thì không biết dòng nào thừa.

## 5. Thử phá

Đã làm thử, mỗi lần một thay đổi, `TestTwoPaths_INV08` đỏ:

1. `Params.String` gửi chuỗi thô: một số câu lỗi `BAD_QUERY_PARAMETER (457)`, số khác **không lỗi mà ra bảng khác đáp án**.
2. Trong `compare`, đổi `if !equality || c.Value.IsNumber {` thành `if !equality {`, tức đẩy `user.name=7` xuống thành so chữ: đỏ ở những câu như `process.name!="123"`, vì kho coi `0123` khác `123`.
3. Bỏ chặn `type_uid < 1000000000000000`: đỏ ở `type_uid>"100701" | stats count() as lan`. Dữ liệu có `18446744073709551615`; Go không coi nó là số, ClickHouse thì có.
4. Trong `aggregateSQL`, thêm `time` vào `GROUP BY` của tầng trong: đỏ ngay ở `* | stats count()`, vì bản trùng khác giờ thành hai.

## 6. Tự kiểm

1. Vì sao đáp án chuẩn chạy trên kho trong bộ nhớ, không lấy đường Go trên ClickHouse làm chuẩn?
2. CI đỏ ở câu 4.812. Làm sao chạy lại đúng câu đó trên máy mình?
3. Vì sao tầng trong phải `GROUP BY event_id` kể cả khi câu không có `by`?
4. Quá 100.000 nhóm, ClickHouse cắt theo `ORDER BY n DESC, k0`. Vì sao hai đường có thể giữ khác nhóm ở ranh giới, và vì sao chấp nhận được?

<details><summary>Đáp án</summary>

1. `WHERE` sai thì đường Go trên ClickHouse và đường gom cùng nhận tập thiếu, ra hai bảng giống nhau và cùng sai.
2. `SIEM_TWOPATHS_SEED=<số đã in> go test -tags integration -run TwoPaths -v ./internal/storage/`. Câu số i chỉ phụ thuộc `(seed, i)`.
3. Để bản trùng tính một lần. Không có nhóm đó thì tầng ngoài đếm dòng, không đếm sự kiện.
4. Thứ tự của ClickHouse trên địa chỉ IP khác `netip.Compare` (IPv4 được ClickHouse xếp lẫn giữa IPv6). Chỉ khác ở các nhóm bằng số đếm ngay chỗ cắt, và bảng đã mang cờ "chưa đủ".

</details>
