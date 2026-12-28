# Bài 35: Đơn điệu, và lúc nào được báo

## 1. Ticket này làm gì

"Máy `10.0.0.1` đăng nhập hỏng **dưới** 3 lần trong 5 phút." Ở giây đầu của cửa sổ, máy nào cũng "dưới 3". Vì vậy trước ticket này luật kiểu đó bị từ chối (TD-16).

Giờ viết được. `jobs` chỉ tính nó khi cửa sổ đã **đóng** và đã chờ thêm `wait` (mặc định 5 phút) cho log đến chậm. Người viết không phải khai loại luật: bộ biên dịch tự nhận ra.

```bash
go test -count=1 -run 'OnlyGrows|LessThan' -v ./internal/query/ ./internal/detect/
go test -count=1 -tags integration -run 'LessThan|Standing' -v ./internal/detect/   # cần lab
# --- PASS: TestRule_LessThan_ClosedOnly_TD16
```

## 2. Đi theo một đầu vào

Luật:

```yaml
window: 5m
step: 5m
wait: 1m
query: "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan < 3"
```

### Bước 1: nhận loại luật (`internal/query/monotone.go`)

Câu hỏi: **điều kiện đã đúng rồi, thêm sự kiện vào có làm nó sai được không?** Không làm sai được thì gọi là "chỉ lớn lên" (đơn điệu).

```go
// where lan < 3, với lan = count()
case *Compare:
	i := slices.IndexFunc(p.Stats.Aggs, ...)  // tìm cột "lan" → count()
	return i >= 0 && aggGrows(count(), OpLt)  // đếm chỉ tăng, "< 3" sẽ sai → false
// OnlyGrows() = false → Rule.WaitsForClose() = true
```

| Điều kiện | Chỉ lớn lên? | Vì sao |
|---|---|---|
| `count() >= 10` | có | đếm chỉ tăng |
| `min(x) < 5` | có | min chỉ giảm |
| `max(dst_endpoint.port) > 1000` | có | max chỉ tăng |
| `max(user.name) > 5` | **không** | chữ xếp sau mọi số: một tên tới sau thành max, phép so số thôi đúng |
| `sum(x) > 100` | **không** | `x` có thể âm |
| `count() != 5` | **không** | thêm một sự kiện là thành 5 được |
| `src_endpoint.ip != "10.0.0.9"` | có | chỉ đọc trường `by`, giá trị của nhóm không đổi |

### Bước 2: chọn cửa sổ (`internal/detect/evaluate.go`, `closedOnly`)

Lượt chạy lúc **09:58** (vừa có log của `10.0.0.1` lúc 09:52):

```go
age := r.Window + r.Wait                       // 6m: từ đầu cửa sổ tới lúc được tính
out := slices.DeleteFunc(touched, func(s time.Time) bool {
	return s.Add(age).After(clock)             // cửa sổ 09:50: 09:50+6m = 09:56 ≤ 09:58 → giữ
})                                             // cửa sổ 09:55: 10:01 > 09:58 → bỏ
```

Nhưng chờ "log mới chạm vào" là không đủ: máy gửi một lần rồi im thì không ai chạm lại cửa sổ đó. Nên mỗi lượt còn tính thêm mọi cửa sổ **tới lượt**:

```go
// khoảng đang xét: [mark − 2m, clock] = [09:58, 10:02]
from := rng.From.Add(-age)                     // 09:52
first := from.UnixMilli() / step * step        // 09:50, nhỏ hơn from → cộng step → 09:55
for ms := first; ms <= rng.To.Add(-age).UnixMilli(); ms += step {   // tới 09:56
	out = append(out, time.UnixMilli(ms))      // 09:55: tới lượt đúng ở lượt này
}
```

Các khoảng của những lượt liên tiếp nối nhau (và gối 2 phút), nên cửa sổ nào cũng tới lượt. Gối nhau thì có cửa sổ tính hai lần, ra cùng kết quả, không thêm cảnh báo (INV-05).

### Bước 3: log tới muộn hơn cả `wait`

Lúc 10:04 tới thêm 10 lần của `10.0.0.1` mang giờ 09:53. Cảnh báo "2 lần" đã gửi rồi.

```go
// cửa sổ 09:50 bị chạm, đã đóng → tính lại: count = 12, "12 < 3" sai → không còn lần khớp
// res.Closed = [09:50, ...]                   // cửa sổ đã tính đủ
gone, back, _ := store.Standing(ctx, r, res.Closed, res.Firings)
// gone = [cảnh báo của (10.0.0.1, 09:50)]     // có cảnh báo mà không còn lần khớp
counts, _ := evaluator.Recount(ctx, r, gone)   // cùng câu, bỏ where → 12
// UPDATE siem.alerts SET recount = 12
```

Câu của cảnh báo thêm: *"Log tới muộn: cửa sổ đầu tính lại ra 12 sự kiện, không còn khớp"*. Số lúc kêu (2) giữ nguyên, trạng thái giữ nguyên: người trực quyết, không phải máy.

## 3. Khái niệm Go mới

### `time.Truncate` không canh theo 1970

Kho sự kiện canh cửa sổ bằng phép chia trên mili giây Unix. Go có sẵn `t.Truncate(d)`, trông giống hệt, nhưng nó canh tính từ **năm 1**, không phải 1970:

```go
t := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
t.Truncate(5 * time.Minute)   // 10:00:00, giống epoch (nên bẫy này khó thấy)
t.Truncate(7 * time.Minute)   // 09:55:00
ms := (7 * time.Minute).Milliseconds()
time.UnixMilli(t.UnixMilli() / ms * ms)   // 09:56:00, đúng như ClickHouse
```

Hai nơi cùng tính "đầu cửa sổ" mà canh khác nhau thì một cửa sổ thành hai, mã cảnh báo khác nhau. `closedOnly` vì thế dùng số nguyên. TypeScript cũng làm đúng vậy: `Math.floor(t.getTime() / ms) * ms`.

### `default: return false` trong type switch

`grows` và `readsOnlyBy` rẽ theo kiểu của nút trong cây điều kiện (`switch n := e.(type)`). Loại nút không kể tên thì trả `false`, tức "coi là luật ít hơn N". Đoán sai về phía này chỉ làm cảnh báo **trễ** thêm vài phút; đoán sai về phía kia là cảnh báo **sai**. Go không bắt bạn kể đủ mọi kiểu (TypeScript làm được bằng `never`), nên nhánh `default` phải là nhánh an toàn.

## 4. Vì sao không làm cách khác

- **Cho người viết khai `type: less_than`.** Khai sai là báo sai trong im lặng. Máy đọc được điều kiện thì đừng hỏi người.
- **Tính cửa sổ đang mở rồi tự đóng cảnh báo khi hết đúng.** Người trực bị gọi dậy vì một thứ tự biến mất.
- **Hỏi kho bước nào có sự kiện để biết cửa sổ tới lượt.** Thêm một loại câu mới để tránh vài câu rỗng.
- **Xoá hay đóng cảnh báo khi log muộn tới.** `jobs` bị chiếm thì gửi vài log là tắt được cảnh báo. Ghi thêm một số thì không làm im được gì.

Cái mất, nói thẳng: máy **im hẳn** (0 sự kiện) không có dòng nào để `stats by` gom, nên luật không thấy. Lưu luật thì API trả lời nhắc đúng điều đó. Và đường ống nghẽn lâu hơn `wait` thì báo sai (TD-57).

## 5. Thử phá

Đã chạy cả chín, rồi trả mã về như cũ.

| Phá | Test đỏ |
|---|---|
| `closedOnly` không bỏ cửa sổ chưa đóng | `..._ClosedOnly`: báo cả cửa sổ đang mở |
| bỏ vòng "cửa sổ tới lượt" | `TestRule_Evaluate_LessThan_ClosedOnly` |
| `age` quên cộng `wait` | cùng test đó |
| canh bằng `Truncate` | `TestRule_Evaluate_LessThan_EpochAligned` |
| `count < N` coi là chỉ lớn lên | `TestPlan_OnlyGrows` |
| `max` trên chữ coi là chỉ lớn lên | `TestPlan_OnlyGrows` |
| vòng lập lịch không gọi `recheck` | `TestRule_LessThan_ClosedOnly_TD16` |
| `write` không ghi `recount` | cùng test đó |
| `Standing` không so câu truy vấn, hay đếm lại cả cái còn khớp | `TestStanding_GoneAndBack_TD16` |

## 6. Tự kiểm

1. `window: 1h`, `wait: 10m`. Cửa sổ 09:00 được tính sớm nhất lúc nào?
2. `stats count() as n, dc(user.name) as u by src_endpoint.ip | where n >= 5 u < 3` là loại nào?
3. Vì sao `Standing` chỉ xét cảnh báo có đúng câu truy vấn đang chạy?
4. Máy sao lưu ngừng gửi log hẳn. Luật "dưới 5 dòng một giờ" có kêu không?

<details>
<summary>Đáp án</summary>

1. 10:10.
2. "Ít hơn N": `u < 3` có thể thôi đúng. Chỉ cần một vế như vậy trong `AND`.
3. Cảnh báo sinh từ câu cũ kêu vì lý do khác; tính nó bằng câu mới ra một con số vô nghĩa.
4. Không. Không có dòng nào để gom. Cần danh sách máy phải gửi (3B.5), hoặc dùng phát hiện nguồn im đã có.

</details>
