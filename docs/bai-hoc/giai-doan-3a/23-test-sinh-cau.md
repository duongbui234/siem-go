# Bài 23. Để máy đặt câu hỏi

> **Đã đổi ở ticket 25:** `newAggQuery` nhận thêm phần đếm thẳng và công tắc bằng chứng; câu tìm không còn đọc `groupUniqArray(source_id)`, `min(t0)`, `max(t1)` ([bài 25](25-do-va-bao-cao-p95.md)). Khi soát đợt 2: đường Go bỏ bản cũ trước cả `where`, và câu danh sách phân thắng hai bản cùng giờ bằng `ingest_time`.

## 1. Ticket này làm gì

`stats`, `top`, `rare`, `timechart`, `chart` trên cột của kho giờ chạy trong ClickHouse ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.8). Trước đó chúng kéo từng dòng về Go và quá 1.000.000 dòng là lỗi. Mã mới: `internal/storage/aggregate.go` (dựng câu gom), `internal/query/aggregate.go` (dựng bảng từ nhóm kho trả), và một bài test tự sinh câu:

```text
$ SIEM_TWOPATHS_SEED=42 go test -tags integration -run 'TestTwoPaths_AllCommands_INV08$' -v ./internal/storage/
    10000 câu trong 11.48s: 8663 biên dịch được, 7157 có dòng;
    pushed:chart=321 pushed:list=355 pushed:rare=393 pushed:stats=805 pushed:timechart=269 pushed:top=397
--- PASS: TestTwoPaths_AllCommands_INV08 (12.37s)
```

`eval` chưa đẩy được: câu có `eval` đứng trước lệnh gom vẫn ở Go (TD-52).

## 2. Đi theo một đầu vào

```text
status_id=2 | stats count, first(user.name) by src_endpoint.ip
```

`Run` thấy trước `stats` chỉ có bộ lọc, nên đưa cho kho một `AggPlan` (lọc, khoảng, nguồn, lệnh gom). `newAggQuery` dựng:

```sql
SELECT src_ip AS k0, count() AS n, groupUniqArray(source_id), min(t0), max(t1),
       argMinIf(user_name, (time, event_id), user_name != ''),   -- first(user.name)
       countIf(user_name != '')                                  -- 0 thì kết quả là "thiếu"
FROM (SELECT event_id, t0, t1, t1 AS time, p.1 AS source_id, p.2 AS src_ip, p.3 AS user_name
      FROM (SELECT event_id, min(time) AS t0, max(time) AS t1,
                   argMax(tuple(source_id, src_ip, user_name), time) AS p   -- bản mới nhất
            FROM events WHERE time >= {from} AND … AND status_id = {p0:Float64}
            GROUP BY event_id))                                  -- mỗi sự kiện một dòng
GROUP BY k0 ORDER BY k0 LIMIT {max:UInt64}                       -- max = trần nhóm + 1
```

Giả sử sự kiện `e1` bị gửi lại: bản 02:00 có `user.name=root`, bản 02:05 (parser mới) có `user.name=admin`. Tầng trong cho một dòng `e1` với `admin`, `t0 = 02:00`, `t1 = 02:05`. Nó được đếm **một** lần, ở bản mà danh sách cũng hiện.

Ba chỗ dễ sai, và cách tránh:

- **`countIf` đi kèm.** `argMinIf` trên nhóm không có giá trị nào vẫn trả chuỗi rỗng, `sumIf` trả 0. Go thì để trống. Đếm kèm mới biết là "không có" hay "bằng 0".
- **`first` có `event_id`.** Hai sự kiện cùng mili giây mà chỉ xếp theo giờ thì ClickHouse chọn bản nào tới trước, mỗi lần một khác.
- **Ô một ngày.** ClickHouse có dữ liệu múi giờ riêng, có thể khác hệ điều hành của Go. Nên Go tính đầu từng ngày rồi gửi cả danh sách xuống:

```text
Edges(1d), múi America/Havana  →  [.. 2025-03-08 05:00Z, 2025-03-09 05:00Z, 2025-03-10 04:00Z ..]
SQL: roundDown(toUnixTimestamp64Milli(time), {p3:Array(Int64)})     -- xếp mỗi sự kiện vào mốc gần nhất phía trước
```

Ngày 9/3/2025 ở Havana dài 23 giờ, và không có 00:00 (đồng hồ nhảy từ 23:59 sang 01:00).

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Test sinh câu ngẫu nhiên.** `generator` nhúng `*rand.Rand`, ghép lệnh và hàm thành câu hợp lệ, rồi chạy câu đó hai đường:

```go
g := generator{Rand: rand.New(rand.NewPCG(seed, i+1))}   // câu thứ i chỉ phụ thuộc (seed, i)
src, _ := g.allQuery()
want, wantErr := query.Run(ctx, reference, plan, …)      // chuẩn: kho trong bộ nhớ, Go tính hết
got, gotErr   := query.Run(ctx, store, plan, …)          // ClickHouse gom
diff := gocmp.Diff(want, got, gocmp.Comparer(sameValue))
```

TypeScript gần nhất là thư viện `fast-check`. Ở đây không cần thư viện, vì không cần thu nhỏ ca hỏng: câu sinh ra đã ngắn.

**Hạt giống.** `rand.NewPCG(seed, i)` cho cùng dãy số mỗi lần. Seed mặc định ngẫu nhiên, nên mỗi lượt CI thử câu khác; ca đỏ in seed để chạy lại đúng câu đó. Ví dụ thật, khi cố tình bỏ `event_id` khỏi `first`:

```text
câu 54 (SIEM_TWOPATHS_SEED=42): "* | timechart span=7d first(type_uid) as a1 by dst_endpoint.port"
khoảng 2026-12-28T02:00:00Z .. 2026-12-28T03:00:00Z, ListRows 7, Groups 100000, múi America/Havana
```

Mỗi câu lấy seed riêng từ số thứ tự, nên tám goroutine chia việc thế nào cũng ra đúng câu đó. Một `rand` dùng chung thì câu phụ thuộc goroutine nào chạy trước, và còn là data race.

**`sameValue`.** `gocmp.Comparer` thay cách so hai `string`. Hai số thực cộng theo thứ tự khác nhau lệch ở chữ số cuối (`0.1+0.2 != 0.3`, giống JS), nên cho lệch tương đối 1e-9. Số nguyên phải bằng từng chữ.

**Bài test tự kiểm mình.** Bộ sinh hỏng (một lệnh không còn biên dịch được) thì 10.000 câu vẫn xanh mà không kiểm gì. Cuối bài đếm: mỗi lệnh, mỗi hàm, mỗi phép đẩy xuống kho phải xuất hiện ít nhất 5 lần trong câu chạy được.

**`init()`** chạy một lần trước mọi test của gói. `functionCalls` phải gán ở đó vì các hàm trong bảng gọi ngược lại `call`, mà `call` đọc chính bảng; gán ở khai báo thì compiler báo vòng khởi tạo.

## 4. Vì sao không làm cách khác

- **Viết tay từng ca:** 16 lệnh ghép nhau ra hàng nghìn tổ hợp. Lỗi ticket này tìm được (`sort x | sort y` cho kết quả khác khi kho xếp hộ) không ai nghĩ ra để viết.
- **Fuzz của Go (`testing.F`):** nó đột biến byte, hợp cho bộ đọc. Ở đây cần câu **đúng cú pháp**, sinh từ bảng lệnh.
- **So với đáp án ghi sẵn:** không viết nổi đáp án cho 10.000 câu. Đường Go đã có test riêng, nên nó làm chuẩn.
- **`group_by_overflow_mode = 'any'` để chặn bộ nhớ:** nhiều luồng cùng gom, nhóm được giữ lại có thể thiếu dòng. Thử thật: người dùng có 32 sự kiện hiện ra 2. Kho gom trọn rồi mới xếp và cắt.
- **`toStartOfDay(time, múi)`:** hai bản dữ liệu múi giờ. Havana tháng 11/2026 đã khác nhau lúc viết.
- **Đẩy luôn `eval`:** chữ của một số, giá trị thiếu, gập chữ hoa đều phải viết lại bằng SQL cho từng phép. Chưa làm, ghi TD-52.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Lấy bản cũ nhất thay vì mới nhất | `TestTwoPaths_AllCommands_INV08` |
| `count(f)` đếm cả sự kiện thiếu `f` | `TestTwoPaths_AllCommands_INV08` |
| Đường bằng điểm xếp ngược | `TestTwoPaths_AllCommands_INV08` |
| `first` không xếp theo `event_id` | `TestTwoPaths_AllCommands_INV08` |
| Giá trị thiếu của bin số là `0` | `TestTwoPaths_AllCommands_INV08` |
| Bỏ đường lui khi có byte hỏng | `TestTwoPaths_AllCommands_INV08` |
| Tổng của `top` không chia theo nhóm | `TestTwoPaths_AllCommands_INV08` |
| Vẫn đẩy `sort` thứ nhất khi còn `sort` thứ hai | `TestTwoPaths_AllCommands_INV08` |
| `group_by_overflow_mode = 'any'` | `TestAggregate_GroupCapKeepsWholeGroups_INV10` |
| Đầu ngày là `time.Date(…, 0, 0, …)` | `TestTwoPaths_TimeZone_INV08` (Havana, Santiago) |
| Mốc ngày tính theo UTC | `TestTwoPaths_TimeZone_INV08`, `TestTwoPaths_AllCommands_INV08` |

Một phép phá **không** đỏ: đánh dấu đầu ô bin là "không xếp được" chỉ làm câu `min`, `max` quay về Go, kết quả vẫn đúng.

## 6. Tự kiểm

1. Câu thứ 500 đỏ trên CI. Cần gì để chạy lại đúng nó trên máy mình?
2. Vì sao `stats sum(x)` phải đọc kèm `countIf`?
3. `top 3 user.name by device.hostname`: phần trăm cần tổng của cả nhóm, mà `LIMIT 3 BY` chỉ giữ 3 dòng. Lấy tổng ở đâu?
4. Vì sao `timechart span=1h` để ClickHouse tự cắt giờ được, còn `span=1d` thì không?
5. `* | eval u=lower(user.name) | stats count by u` trên 2 triệu sự kiện ra gì?

<details><summary>Đáp án</summary>

1. Seed in ở ca đỏ: `SIEM_TWOPATHS_SEED=… go test -run …`. Câu thứ `i` chỉ phụ thuộc `(seed, i)`.
2. `sumIf` không dòng nào thoả vẫn trả 0, còn Go để trống. Đếm bằng 0 thì ô bỏ trống.
3. `sum(count()) OVER (PARTITION BY k0)`: hàm cửa sổ chạy sau `GROUP BY` và **trước** `LIMIT`.
4. Ô dưới một ngày là phép chia lấy dư trên mili giây Unix, không cần múi giờ. Ô một ngày cần biết ngày bắt đầu lúc nào, và hai chương trình có thể không đồng ý.
5. Lỗi `limit-rows`, không phải số thiếu: `eval` chưa đẩy được nên Go gom.

</details>
