# Bài 20. `container/heap` giữ K dòng đầu, và chuỗi lệnh bằng `iter.Seq`

> **Đã đổi ở ticket 23:** `stats` thường cũng đọc theo thứ tự mới trước, vì nó lấy giá trị ở bản mới nhất của mỗi sự kiện ([bài 23](23-test-sinh-cau.md)).
>
> **Đã đổi ở ticket 22:** `sort` trên cột của kho nay được ClickHouse xếp hộ rồi heap ở đây đọc từng đợt; heap có thêm bảng `at` theo `event_id` để giữ mỗi sự kiện một dòng ([bài 22](22-dich-cay-sang-sql.md)).

## 1. Ticket này làm gì

Câu tìm có thêm tám lệnh trên từng dòng: `table`, `fields`, `rename`, `rex`, `sort`, `head`, `tail`, `dedup` ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.7). Mã mới: `internal/query/commands.go` (đọc câu) và `operators.go` (chạy).

Chạy thật ngày 28/12/2026, bốn dòng sshd vừa gửi vào:

```console
$ siemctl query -from -15m '* | rex field=raw_data "port (?P<cong>\d+)" | dedup cong | sort -time | head 5 | table time, cong'
time	cong
2026-12-28T00:25:31.387Z	22
2026-12-28T00:25:31.387Z	4022
2026-12-28T00:25:31.387Z	51122
đường tính: go

$ siemctl query -from -15m '* | table user.name | where src_endpoint.ip=9.9.9.9'
siemctl: at byte 28: src_endpoint.ip is not available after table (available: user.name)
  * | table user.name | where src_endpoint.ip=9.9.9.9
                              ^
```

Bốn sự kiện mà chỉ ba dòng, vì hai sự kiện cùng cổng 4022 và `dedup` giữ một.

## 2. Đi theo một đầu vào

```text
* | rex "port (?P<cong>\d+)" | sort 2 -cong | table user.name, cong
```

**Đọc câu.** Bộ phân tích giữ một bảng cột. Lúc đầu nó là bảy cột mặc định.

```go
// cols: time event_id source_id class_uid user.name src_endpoint.ip raw_data
p.rexCommand()    // thêm cột cong, ô Field 64; Plan.Extra = ["cong"]
p.sortCommand()   // tra "cong" trong cols → khoá {64, Desc}
p.tableCommand()  // cols còn [user.name, cong]; closedBy = "table": từ đây chỉ hai tên này dùng được
// Pre: [*Rex, *Sort{N:2}, *Project]
```

`table` và `rename` xong việc ngay ở đây. Lúc chạy chúng không làm gì, chỉ quyết định bảng in cột nào.

**Chạy.** `chain` bọc các bước thành một dãy lồng nhau:

```go
in := source.rows            // đọc kho, lọc, bỏ trùng event_id, đánh số seq
in = each(in, rex)           // ghi ô 64 của từng dòng
in = sorted(in, sort, held)  // giữ 2 dòng đầu bảng
for row := range in { … }    // in [user.name, cong]
```

Chưa có gì chạy cho tới `for`. Lúc đó `sorted` kéo từng dòng qua `rex` rồi cho vào heap. Heap có **gốc là dòng xếp cuối** trong số đang giữ:

```go
// r0 cong=4022: len 0 < 2 → Push.                          heap: [4022]
// r1 cong=22:   len 1 < 2 → Push; 22 xếp cuối nên lên gốc.  heap: [22, 4022]
// r2 cong=51122: đầy. Đứng trước gốc (22)? Có → thay gốc, Fix. heap: [4022, 51122]
// r3 cong=4022:  đứng trước gốc (4022 của r0)? Khoá bằng nhau, seq 3 > 0 → Không → bỏ.
// Hết dòng: xếp 2 dòng đang giữ → [51122, 4022]
```

Một triệu dòng đi qua thì heap vẫn chỉ giữ hai.

Dòng `r3` cho thấy vì sao mỗi dòng mang số `seq`: hai khoá bằng nhau thì dòng đến trước (mới hơn) thắng, nên chạy lại ra cùng bảng.

**Cờ "chưa đủ".** `sort` không nêu `N` giữ 10.000 dòng. Cờ `sort` chỉ bật **sau** vòng `yield`, tức là khi bước sau đã lấy hết mà vẫn còn dòng bị bỏ:

```go
for _, r := range h.rows {
    if !yield(r) { return }        // head đủ rồi: ra ngay, không cờ
}
b.sortCut = b.sortCut || !s.Explicit && seen > s.N
```

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Ghép `iter.Seq`.** Mỗi bước là một hàm nhận dãy và trả dãy:

```go
func head(in iter.Seq[*Row], n int) iter.Seq[*Row] {
    return func(yield func(*Row) bool) {
        left := n
        for r := range in {
            if !yield(r) { return }
            if left--; left == 0 { return }   // yield của bước trước sẽ nhận false
        }
    }
}
```

Trong TS bạn viết `async function*` và `for await`; `return` trong vòng lặp đóng generator phía trên. Go làm ngược chiều: dãy là hàm **đẩy**, `return` trong thân `range` khiến `yield` trả `false`, và nhà sản xuất phải tự dừng. Vì vậy `head 3` làm việc đọc kho dừng ngay sau dòng thứ ba.

**`container/heap`** không phải một kiểu dữ liệu mà là thuật toán trên slice của bạn. Bạn viết `Len`, `Less`, `Swap`, `Push`, `Pop`; bạn gọi `heap.Push`, `heap.Pop`, `heap.Fix`. Gọi thẳng `h.Push(x)` chỉ thêm vào cuối slice và làm hỏng heap. `heap` luôn đưa phần tử "nhỏ nhất" lên gốc, nên muốn gốc là dòng **xếp cuối** thì đảo `Less`. TS không có heap sẵn.

**Khoá tính một lần.** `keyOf` đổi mỗi giá trị thành `sortKey{class, num, a, b}` rồi mới so. `class` xếp số, chữ, thiếu; `Desc` không đảo `class`, nên thiếu luôn đứng cuối.

**Băm thay cho chuỗi.** `dedup` nhớ `[32]byte` của SHA-256 thay vì giá trị: `dedup raw_data` trên dòng dài 64 KiB cũng chỉ tốn 32 byte mỗi giá trị. Mảng so được bằng `==` nên làm khoá map được. Mỗi giá trị được ghi kèm độ dài, để `("a","bc")` khác `("ab","c")`.

**Đo trước khi tối ưu.** `BenchmarkPipeline_RexSortHead`: một triệu dòng qua `rex`, `sort`, `head` mất 1,8 giây và cấp phát khoảng 1 GB trên i7-12700H. Hạn một câu là 30 giây, nên để vậy.

## 4. Vì sao không làm cách khác

- **Gom hết rồi `slices.SortFunc` và cắt:** một triệu dòng là hàng trăm MB cho một câu chỉ cần mười dòng.
- **Gắn cờ hễ `sort` bỏ dòng:** `sort -x | head 3` sẽ hiện "chưa đủ" dù đúng tuyệt đối. Cờ kêu sai thì người trực học cách bỏ qua cờ.
- **`rename` chép giá trị lúc chạy:** thêm việc cho từng dòng, và nhắc tới tên cũ sẽ ra cột rỗng thay vì lỗi lúc biên dịch.
- **Cho `stats` đếm phần còn lại sau một `sort` đã bị cắt:** ra một con số trông bình thường mà sai. Ở đây là lỗi `limit-rows`.
- **Đẩy `sort` xuống ClickHouse ngay:** đúng, nhưng là ticket 22, kèm bài so hai đường. Bản Go viết trước để có cái mà so.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Heap giữ dòng xếp sau thay vì trước | `TestRun_Sort/sort_N`, `TestRun_SortCap_INV10`, `TestRun_BufferBytes_INV10` |
| Không đảo `Less` | như trên |
| Gắn cờ `sort` ngay khi có dòng bị bỏ | `TestRun_SortCap_INV10` |
| Chiều giảm đảo luôn chỗ của giá trị thiếu | `TestRun_Sort/số_giảm,_thiếu_cuối`, `TestRun_SortMixedValues/giảm` |
| `tail` trước `stats` không bỏ trùng | `TestRun_CommandsThenStats_INV08/tail_rồi_đếm` |
| Dùng lại ô dù cột đã đổi tên còn trong bảng | `TestRun_Columns/cột_đổi_tên_rồi_tạo_lại` |
| `rex` không khớp thì giữ giá trị cũ | `TestRun_Columns/rex_không_khớp_xoá_giá_trị_cũ_của_ô` |
| `fieldsOf` quên cột của `sort`, `dedup`, `rex` | `TestRun_FieldsOfCommands` |
| In lại không theo tên mới của `rename` | `FuzzRoundTrip` (hạt giống) |
| Kho bị cắt ở số dòng kết quả dù có `sort` | `TestRun_ScanMax_INV08` |
| `dedup` không ghi độ dài | `TestRun_DedupKeepsValueBoundaries` |

Hai dòng cuối lúc đầu **không** test nào đỏ: kho giả không nhìn `Max`, và chưa ca nào có hai bộ giá trị ghép ra cùng chuỗi. Hai test đó được thêm sau khi thử phá.

## 6. Tự kiểm

1. 20.000 dòng, `* | sort -src_endpoint.port | tail 2`: có cờ `sort` không?
2. Vì sao `head 10 | stats count()` phải đọc mới trước, còn `stats count()` thì không?
3. `* | eval a=1 | rename a as b | eval a=2 | table a, b` ra gì?
4. `sort` giữ dòng quá trần byte thì những dòng trả ra còn đúng không?
5. Vì sao `Less` của heap trả `compareRows(…) > 0`?

<details><summary>Đáp án</summary>

1. Có. `tail` lấy hết 10.000 dòng được giữ, mà hai dòng cuối thật nằm trong phần đã bỏ.
2. `head` chọn dòng theo thứ tự và theo **sự kiện**: phải đọc theo thứ tự mặc định và bỏ bản trùng trước. `stats` thường thì đếm `event_id` khác nhau theo nhóm, thứ tự không đổi kết quả.
3. `2|1`. Ô cũ đang mang tên `b`, nên `a` mới được cấp ô khác.
4. Còn. Heap bỏ dòng xếp cuối trước, nên phần còn lại vẫn là đầu bảng, chỉ ngắn hơn, kèm cờ `stored-bytes`.
5. Để gốc heap là dòng xếp cuối trong số đang giữ. Dòng mới chỉ phải so với một dòng đó để biết có đáng giữ không.

</details>
