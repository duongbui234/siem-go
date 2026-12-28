# Bài 22. Dịch cây cú pháp sang SQL

> **Đã đổi ở ticket 23:** kho chỉ xếp hộ khi phía sau không còn `sort` nào nữa; `ScanPlan.NewestFirst` bỏ đi vì kho luôn xếp mới trước; kho gom cả `stats`, `top`, `timechart` ([bài 23](23-test-sinh-cau.md)).
>
> **Đã đổi ở ticket 25:** câu danh sách xếp theo `toStartOfHour(time)` trước `time` và thêm ba cài đặt, vì câu ở bài này hết bộ nhớ trên 86 triệu sự kiện ([bài 25](25-do-va-bao-cao-p95.md)).

## 1. Ticket này làm gì

Trước đây kho chỉ lọc hộ vài phép so; câu `root`, `user.name=~"ad"` hay `sort -x | head 5` kéo cả khoảng về cho Go, chạm trần 1.000.000 dòng rất sớm. Nay gần hết phép so và phần lớn `sort` chạy trong ClickHouse ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.8). Mã mới: `internal/storage/filter.go` (dịch điều kiện), `events.go` (`scanSQL`, `orderBy`), `internal/query/run.go` (đọc từng đợt), `operators.go` (`sort` bỏ trùng).

Đo ở lab ngày 28/12/2026, 80.000 sự kiện (95.757 dòng kể cả bản trùng), lượt nhanh nhất trong ba:

| Câu | Dòng kho đưa lên Go, trước → sau | Thời gian |
|---|---|---|
| `* \| sort 5 -src_endpoint.port` | 95.757 → 105 | 87 → 9 ms |
| `* \| sort user.name \| head 10` | 95.757 → 111 | 135 → 19 ms |
| `class_uid>0 \| sort -src_endpoint.ip \| head 10` | 63.498 → 111 | 101 → 10 ms |

## 2. Đi theo một đầu vào

```text
status_id=2 user.name=~"^ad" | sort 5 -src_endpoint.port        (chỉ được đọc nguồn web-1)
```

`Compile` ra cây, không phải chuỗi SQL:

```text
Filter: And{ Compare{status_id, =, 2}, Regex{user.name, "^ad"} }
Pre:    [ Sort{N: 5, Keys: [src_endpoint.port giảm]} ]
```

`translator.condition` đi qua cây, mỗi nút trả **hai** thứ: mảnh SQL và mức đúng của nó.

```go
case *query.And:
    level := exact
    for _, a := range n.Args {
        s, x := t.condition(a)          // lượt 1: "status_id = {p0:Float64}", exact
        level = min(level, x)           // lượt 2: "(user_name != '' AND (match(…) OR NOT isValidUTF8(user_name)))", exactUTF8
        if s != "" {                    // nhánh không đẩy được trả "" và bị bỏ: AND rộng ra, không sai
            parts = append(parts, s)
        }
    }
    return "(" + strings.Join(parts, " AND ") + ")", level   // level = exactUTF8
```

Ba mức, xếp từ yếu tới mạnh: `wider` (kho trả thừa), `exactUTF8` (đúng, trừ dòng có byte hỏng thì kho giữ cả), `exact`. Câu ở trên ra SQL thật này:

```sql
SELECT time, lower(hex(event_id)), user_name, toUInt64(src_port) FROM events
WHERE time >= {from:DateTime64(3, 'UTC')} AND … AND source_id IN {p2:Array(String)}
  AND (status_id = {p0:Float64} AND (user_name != '' AND (match(lower(user_name), {p1:String}) OR NOT isValidUTF8(user_name))))
ORDER BY src_port = 0, src_port DESC, time DESC, event_id DESC
LIMIT {max:UInt64}
```

```text
params: p0 = 2, p1 = (?-s)(?:\Aad)|[^\x00-\x{10FFFF}], p2 = ['web-1'], max = 105
```

Không chữ nào người dùng gõ nằm trong chuỗi SQL. `^ad` đi trong `p1`; ClickHouse nhận câu và tham số riêng rẽ, nên `user.name="x' OR 1=1 --"` chỉ là một cái tên lạ. `src_port = 0` đứng đầu `ORDER BY` để sự kiện không có cổng nằm cuối ở cả hai chiều, đúng như Go xếp.

**Vì sao `max = 105`.** `planRead` thấy `sort 5` mà kho xếp được: cần 5 sự kiện, hỏi `5 + 5/10 + 100`. Go vẫn lọc lại và bỏ bản trùng, nên 105 dòng có thể còn ít hơn 5 sự kiện. Khi đó hỏi lại:

```go
short = source.drained && source.read == plan.Max     // kho đưa đủ 105 và Go đã lấy hết: có thể còn nữa
if short && how.order != nil && held.sort != nil {    // kho đã xếp:
    short = held.sort.held < how.need && !held.sort.shrunk   // heap đủ 5 sự kiện khác nhau thì dòng sau không chen được
}
// short = true → k = 1.050, rồi 10.500 … tới trần 1.000.001
```

**Vì sao `NOT` khó.** `NOT (status_id=2 user.name=7)`: `user.name=7` không đẩy được (với Go, "007" bằng "7"). Nếu dịch thành `NOT (status_id = 2)` thì sự kiện `status_id=2`, `user.name=root` bị kho vứt, trong khi nó **khớp** câu. Phủ định của "thừa" là "thiếu", nên `NOT` chỉ đẩy quanh một nhánh `exact`. Cùng lý do, `OR` phải đẩy được mọi nhánh.

**Đọc `EXPLAIN`.** `EXPLAIN indexes = 1` cho biết ClickHouse phải giải nén bao nhiêu **granule** (khối 8.192 dòng). Trên 100.000 dòng, có đúng một dòng chứa "root":

```text
root                        Filter column: … __text_index_idx_raw_hasToken_…
                            Skip
                              Name: idx_raw
                              Condition: (mode: All; tokens: ["root"])
                              Granules: 1/13

raw_data CONTAINS root      Filter column: … position(lower(raw_data), 'root') > 0
                            (không có mục Skip)     Granules: 13/13
```

Chỉ mục chữ chỉ được dùng khi câu viết đúng biểu thức của chỉ mục, `hasToken(lower(raw_data), …)`. `TestScan_TextUsesIndex` đọc `EXPLAIN` và đòi thấy `idx_raw`, vì đổi cách dịch mà mất chỉ mục thì kết quả vẫn đúng, chỉ chậm, và không test nào khác kêu.

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Interface tuỳ chọn.** Không phải kho nào cũng xếp được (kho trong bộ nhớ của test thì không). `query` không thêm `CanSort` vào `Scanner`, mà hỏi lúc chạy:

```go
type Sorter interface{ CanSort(keys []SortKey) bool }

sorter, ok := s.(Sorter)   // ok = true khi giá trị trong s có method CanSort
```

TS gần nhất là type guard `'canSort' in s`. Khác ở chỗ Go kiểm theo **chữ ký**, không theo tên khai báo. Dòng `var _ query.Sorter = (*Events)(nil)` bắt compiler kiểm `*Events` còn đúng chữ ký: đổi tham số của `CanSort` mà thiếu dòng này thì không lỗi nào, kho lặng lẽ thôi được xếp hộ.

**`switch n := e.(type)`** giống discriminated union, nhưng Go không kiểm "đủ ca" cho interface. Nên cuối hàm là `return "", wider`: thêm một loại nút mới mà quên dịch thì câu chậm, không sai.

**Mức đúng là số có thứ tự.** `precision` khai bằng `iota` theo thứ tự yếu dần lên, nên nối hai nhánh chỉ là `min(level, x)`. TS thường dùng union chuỗi `'wider' | 'exact'` rồi phải viết hàm so.

**`strings.NewReplacer`** thay mọi mẫu trong **một lượt**: `\` thành `\\` không bị thay tiếp bởi luật sau. Chuỗi `.replace().replace()` của JS thì thứ tự sai là thoát hai lần.

## 4. Vì sao không làm cách khác

- **Dịch cả câu sang SQL, bỏ bộ tính Go:** hai bên đọc khác nhau ở byte hỏng, `.` với xuống dòng, số quá 15 chữ số, chữ hoa ngoài ASCII. Giữ Go làm chuẩn thì SQL sai theo hướng "thừa" chỉ tốn thời gian.
- **`LIMIT 1 BY event_id` để kho bỏ trùng:** đo ở 86 triệu sự kiện thì hết bộ nhớ (3,73 GiB). Go bỏ trùng và hỏi thêm khi thiếu.
- **Lật trang bằng `OFFSET`:** sự kiện mới tới giữa hai lượt làm dòng trượt, sót hay lặp. Đọc lại từ đầu với `k × 10` đơn giản hơn, tốn thêm không quá một phần chín.
- **`ILIKE` hay `positionCaseInsensitiveUTF8`:** gập cả "Đ" với "đ", còn bộ tính Go chỉ gập A–Z.
- **Đẩy `tail` bằng `ORDER BY time ASC`:** đọc xuôi thì gặp bản **cũ** của một sự kiện trước, không biết còn bản mới hơn. Muốn sự kiện cũ nhất, dùng `sort time | head N`.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Regex hay `LIKE` không giữ dòng byte hỏng | `TestCondition_INV08`, `TestTwoPaths_Filter_INV08` (ca `LIKE`) |
| Đẩy cả mẫu có `\B` | `TestCondition_INV08` |
| Dải IPv6 không trừ vùng IPv4 bọc | `TestCondition_INV08`, `TestTwoPaths_Filter_INV08` |
| `LIKE` không thoát `_` | `TestLikeEscape_INV08` |
| Xếp chữ để chữ đứng trước số | `TestOrderBy_INV08`, `TestTwoPaths_Filter_INV08` |
| Thiếu không đứng cuối khi xếp số | `TestOrderBy_INV08`, `TestScanSQL_OrderAndLimit_INV08`, `TestTwoPaths_Filter_INV08` |
| `sort` không bỏ bản trùng | `TestRun_SortOneRowPerEvent_INV08` |
| Thiếu mà không hỏi lại | `TestRun_ListBatches_INV08`, `TestRun_SortPushdownBatches_INV08` |
| Heap chưa đủ cũng thôi hỏi | `TestRun_SortPushdownBatches_INV08` |
| Đẩy `sort` dù `dedup` đứng trước | `TestRun_SortPushdown_INV08` |

Hai phép phá lúc đầu **không** test nào đỏ. Bỏ thoát `_` chỉ làm SQL rộng ra, Go lọc lại nên bài so hai đường không thể thấy; phải đóng đinh bằng test riêng. Còn đổi `(?-s)` thành `(?s)` thì **không thể** đỏ: `Regexp.String()` của Go đã viết `.` thành `(?-s:.)`, cờ trong ngoặc thắng tiền tố. Đó là phép phá tương đương, không phải test thủng.

## 6. Tự kiểm

1. Vì sao `AND` bỏ được một nhánh không dịch nổi, còn `OR` thì không?
2. Vì sao `*`, `?` cần `OR NOT isValidUTF8`, còn `CONTAINS` không?
3. Kho trả đủ 105 dòng cho `sort 5`, nhưng đó chỉ là các bản gửi lại của 3 sự kiện. Chuyện gì xảy ra?
4. `| eval user.name=lower(user.name) | sort user.name`: vì sao không bị đẩy nhầm thành `ORDER BY user_name`?
5. Muốn 10 sự kiện cũ nhất trong 7 ngày, `tail 10` hay `sort time | head 10`?

<details><summary>Đáp án</summary>

1. Bỏ một nhánh của `AND` thì tập rộng ra, Go lọc lại được. Bỏ một nhánh của `OR` là mất những dòng chỉ khớp nhánh đó, Go không bao giờ thấy chúng.
2. `_` và `%` của `LIKE` khớp theo code point, byte hỏng không phải code point. `position`, `startsWith` so từng byte, giống Go.
3. `sort` giữ mỗi `event_id` một dòng nên heap có 3 < 5, `short = true`, đọc lại với `LIMIT 1050`.
4. Cột do `eval` đặt lại nằm ở một ô mới (`FieldExtra` trở lên), không phải cột của kho, nên `CanSort` trả `false` và Go xếp.
5. `sort time | head 10`: kho xếp hộ, đọc chừng 111 dòng. `tail 10` đọc cả bảy ngày và quá 1.000.000 dòng thì chỉ là đuôi của phần đã đọc (TD-51).

</details>
