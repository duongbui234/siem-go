# Bài 21. Gom cho đúng khi chạm trần

> **Đã đổi ở ticket 23:** mọi lệnh gom đọc giá trị ở **bản mới nhất** của mỗi sự kiện, nên bộ gom đếm một lần cho bản đến trước (mới nhất) và bản sau chỉ nới giờ đầu, giờ cuối; và phần lớn câu gom giờ chạy trong ClickHouse ([bài 23](23-test-sinh-cau.md)).

## 1. Ticket này làm gì

Câu tìm có đủ 16 lệnh: thêm `dc`, `sum`, `avg`, `p95`, `values`… cho `stats`, và `top`, `rare`, `bin`, `timechart`, `chart` ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.7). Mã mới: `internal/query/gather.go` (đọc câu), `aggregate.go` (chia nhóm, cộng trạng thái), `pivot.go` (đổi nhóm thành bảng).

Chạy thật ngày 28/12/2026 trên bản thử tay:

```console
$ siemctl query -from 2026-12-27T21:00:00Z -to 2026-12-28T00:00:00Z 'status_id=2 | timechart span=1h count by src_endpoint.ip'
time	(trống)	45.9.1.2	10.0.0.7	9.9.0.9	9.9.1.9	9.9.2.9	9.9.3.9	9.9.4.9	9.9.5.9	9.9.6.9	9.9.7.9	9.9.8.9	khác
2026-12-27T21:00:00.000Z	0	3	2	0	0	0	0	0	0	0	0	0	0
2026-12-27T22:00:00.000Z	40	6	2	0	0	0	0	0	0	0	0	0	0
2026-12-27T23:00:00.000Z	0	21	2	1	1	1	1	1	1	1	1	1	4
đường tính: go

$ siemctl query … 'status_id=2 | timechart span=1h count'
time	count
2026-12-27T21:00:00.000Z	5
2026-12-27T22:00:00.000Z	48
2026-12-27T23:00:00.000Z	36
đường tính: go
```

Cộng mọi cột của một dòng trên ra đúng số của dòng dưới: 3+2 = 5, 40+6+2 = 48, 21+2+9+4 = 36. Cột `(trống)` là 40 sự kiện không có `src_endpoint.ip`; `khác` là các địa chỉ ngoài 12 địa chỉ nhiều sự kiện nhất.

## 2. Đi theo một đầu vào

Năm sự kiện của `traffic()` trong test, sự kiện 1 bị gửi hai lần, và **trần chỉ 2 nhóm**:

```text
* | stats count by src_endpoint.ip        (Limits.Groups = 2)
```

`aggregate` kéo từng dòng qua `collector.add`. `put` tìm nhóm của khoá; chưa có thì xét trần. `heap` ở đây có gốc là nhóm có khoá **lớn nhất** đang giữ:

```go
g := c.index[c.key]
if g == nil {
    g = &group{ /* … */ }
    switch {
    case c.all:                                          // luật mới đi nhánh này; câu tìm thì không
    case c.heap.Len() < c.max:
        heap.Push(&c.heap, g)                            // #1 45.9.1.2, #3 10.0.0.7: còn chỗ
    case c.s.compareGroups(g, c.heap.groups[0]) < 0:     // #5 9.9.9.9 < gốc 45.9.1.2
        old := c.heap.groups[0]
        delete(c.index, c.keyOf(old))                    // bỏ 45.9.1.2, dù đã đếm được 2 sự kiện
        c.heap.groups[0] = g
        heap.Fix(&c.heap, 0)                             // gốc giờ là 10.0.0.7
        c.cut = true
    default:                                             // #1 gửi lại: 45.9.1.2 > gốc 10.0.0.7
        c.cut = true
        return                                           // không vào lại
    }
    c.index[c.key] = g
}
```

Kết quả: `10.0.0.7|2`, `9.9.9.9|1`, cờ `groups`.

Điểm cần thấy: khoá đã bị loại luôn lớn hơn mọi khoá đang giữ, và gốc chỉ có nhỏ dần. Nên nó **không bao giờ quay lại** để đếm từ số 0. Nhóm nào còn trong bảng thì đã ở đó từ sự kiện đầu tiên của nó, số của nó đúng.

Nếu giữ "nhóm lớn nhất tính tới giờ" thì hỏng: nhóm bị loại lúc nhỏ, sau đó có thêm sự kiện, được tạo lại với số đếm mất phần đầu. Bảng nhìn bình thường mà sai.

`45.9.1.2` là địa chỉ nhiều nhất (2 sự kiện) mà bị loại. Đó là **danh sách thiếu**: chấp nhận được, kèm cờ. Nhưng thêm `| head 1` thì câu trả lời sẽ là "địa chỉ đứng đầu là 10.0.0.7", sai hẳn. Nên `finish` chặn:

```go
// Xếp hạng và pivot trên tập nhóm bị cắt cho số sai, không chỉ thiếu.
if g.cut && (s.Cmd != GatherStats || ranking(p.Post)) {   // ranking: sort, head, tail
    return Table{}, &LimitError{Limit: LimitGroups}
}
```

```text
query exceeded the groups limit: a result cut at the group or value limit cannot be ranked or pivoted: add filters, group by fewer fields, or use top
```

**Phân vị** thì không có đường tắt. `* | stats count, p50(src_endpoint.port) by user.name` ra `root|3|30` và `admin|2|20`:

```go
// add: mỗi sự kiện có số thì nối vào nums. root: [10, 30] (sự kiện 3 không có cổng)
c.nums = append(c.nums, number(v))

// result: xếp rồi lấy phần tử floor(p×n)
slices.Sort(c.nums)                                            // [10, 30]
p := map[AggFn]float64{AggP50: 0.5, /* … */}[a.Fn]             // 0.5
c.nums[min(int(p*float64(len(c.nums))), len(c.nums)-1)]        // nums[int(1.0)] = 30
```

`sum` chỉ cần một số chạy (`c.sum += x`). Trung vị thì không: biết tổng, số đếm, nhỏ nhất, lớn nhất vẫn không suy ra được phần tử ở giữa. Phải giữ **mọi giá trị**, 8 byte mỗi số. `dc` cũng vậy, phải nhớ mọi giá trị đã thấy; nó giữ mã băm 32 byte thay cho chuỗi. Vì bộ nhớ giờ tăng theo dữ liệu chứ không chỉ theo số nhóm, `add` đếm byte đang giữ (`held`) và trả `limit-memory` khi quá 256 MiB.

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Struct làm khoá map.** Khoá nhóm là

```go
type groupKey struct {
    bucket int64
    by     [maxBy]string
    series string
}
```

Map của Go so khoá theo **giá trị** từng trường, mảng cũng vậy. `Map` của TS so object theo tham chiếu, nên bạn phải tự ghép chuỗi (`JSON.stringify`). Slice thì không làm khoá được (xem [bài 16 giai đoạn 0](../giai-doan-0/16-mang-va-slice.md)), vì thế `by` là mảng cỡ cố định, còn các phần tử của đường phải ghép thành một chuỗi, mỗi phần tử có độ dài đứng trước để `["ab","c"]` khác `["a","bc"]`.

**`switch` phải kê đủ.** `AggFn` là `uint8` với `iota`; Go không có union type, nên `switch a.Fn` thiếu một ca vẫn biên dịch được và lặng lẽ trả zero. TS bắt bằng cách gán vào `never`; ở đây linter `exhaustive` bắt, chạy trong `make check`. Thêm một phép gộp mới mà quên một chỗ thì CI đỏ.

```go
case AggCount, AggCountField, AggCountIf, AggFirst, AggLast: // không đi đường này
```

**Một struct chung cho mọi phép gộp.** `cell` có mọi trường mà một phép nào đó cần; phép khác để zero. Slice `nil` dùng `append` được ngay, còn map `nil` đọc được mà ghi thì panic, nên `set` được `make` ở lần ghi đầu. Trong TS bạn sẽ viết một interface `Accumulator` và 14 class; ở đây một struct và hai `switch` ngắn hơn, và `merge` (cộng hai trạng thái) nằm một chỗ.

**Cộng trạng thái chứ không cộng kết quả.** Cột `khác` gộp nhiều nhóm bằng `cell.merge`: nối `nums`, hợp `set`, cộng `sum` và `n`. Trung bình của hai trung vị không phải trung vị; hai số `dc` cộng lại đếm trùng giá trị chung. Gộp được vì các nhóm không chung sự kiện nào.

## 4. Vì sao không làm cách khác

- **Phân vị và `dc` ước lượng (t-digest, HyperLogLog):** bộ nhớ có trần cố định, nhưng con số sai vài phần trăm trông y như số đúng. Người trực dùng `dc` để đếm "bao nhiêu máy đã bị chạm"; ở đây họ cần số đúng, hoặc một lỗi nói rõ là không tính được.
- **Gom hết mọi nhóm rồi lấy 100.000 nhóm lớn nhất:** đúng hơn cho người đọc, nhưng bộ nhớ không có trần: `by raw_data` trên một triệu dòng là một triệu nhóm. Luật thì được làm vậy, vì một luật bị cắt mất nhóm lớn là **bỏ sót tấn công**, và cửa sổ của luật ngắn.
- **Cho `sort` chạy trên kết quả bị cắt, kèm cờ:** cờ nói "thiếu", còn bảng thì nói "đây là đứng đầu". Hai điều trái nhau, người đọc sẽ tin bảng.
- **`khác` bằng cách cộng các ô đã tính:** chỉ đúng với `count` và `sum`, sai với `dc`, `avg`, phân vị, và sai cả `count` khi một sự kiện có hai giá trị trong danh sách.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Quá trần thì giữ khoá lớn nhất | `TestRun_GroupCapKeepsSmallestKeys_INV10` |
| Bỏ điều kiện `ranking(p.Post)` trong `finish` | `TestRun_TruncatedThenRanked_INV10` |
| `sum`, `avg` dùng `distinct` thay `elements` | `TestRun_StatsByList` |
| Phân vị lấy `floor(p×(n-1))` | `TestRun_StatsPercentileIndex`, `TestRun_StatsAggregations` |
| Tổng của `top` tính cả sự kiện không có trường | `TestRun_TopRare` |
| Ô ngày cắt theo mốc Unix | `TestRun_TimechartDays_ADR0048` (ngày 23 giờ, 25 giờ, tuần bắt đầu thứ Hai) |
| Sự kiện hai giá trị cộng hai lần vào `khác` | `TestRun_TimechartOthers` |
| Không bỏ trùng `event_id` khi gom | `TestRun_Bin`, `TestRun_Chart`, `TestRun_CommandsAfterStats` |
| `values` giữ giá trị lớn thay vì nhỏ | `TestRun_ValuesCap_INV10` |

Hai dòng lúc đầu **không** test nào đỏ. `[5,5]` cộng ra 5 là lỗi thật trong mã, tìm thấy khi soát, rồi mới có test. Ca "cộng hai lần vào `khác`" thì mã đúng mà chưa test nào canh.

## 6. Tự kiểm

1. Vì sao một khoá đã bị loại không bao giờ quay lại bảng?
2. Kết quả `stats count by user.name` bị cắt ở 100.000 nhóm. `| where count>10` có lỗi không? `| sort -count` thì sao?
3. `timechart p95(original_size) by source_id`: cột `khác` tính thế nào?
4. Vì sao `dc` giữ `[32]byte` thay vì chuỗi?
5. `{"n":[5,5]}`: `stats sum(unmapped.n)` ra 10, còn `{"t":["a","a"]}` với `stats count by unmapped.t` ra 1. Sao khác nhau?

<details><summary>Đáp án</summary>

1. Nó lớn hơn gốc lúc bị loại, mà gốc (khoá lớn nhất đang giữ) chỉ nhỏ đi. Lần sau gặp lại, nó vẫn lớn hơn gốc nên vào nhánh `default`.
2. `where` không lỗi: số của mỗi nhóm đúng, `where` chỉ bớt dòng, kết quả mang cờ. `sort` lỗi `limit-groups`, vì "lớn nhất" trong tập thiếu không phải lớn nhất.
3. Nối mọi giá trị của các nguồn ngoài 12 nguồn đầu rồi mới lấy phần tử `floor(0.95×n)`. Không lấy trung bình các p95.
4. Bộ nhớ mỗi giá trị cố định, dù giá trị là log gốc 64 KiB. Trùng mã băm SHA-256 coi như không xảy ra.
5. `sum` cộng **giá trị**, mỗi phần tử là một số đo. `count by` đếm **sự kiện**: một sự kiện có "a" hai lần vẫn là một sự kiện trong nhóm "a".

</details>
