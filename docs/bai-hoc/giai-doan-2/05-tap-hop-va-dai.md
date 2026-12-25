# Bài 05. Tập hợp và dải

## 1. Ticket này làm gì

Mỗi 5 phút `jobs` đếm lại mọi sự kiện mà `event-sink` nói đã ghi xong trong 6 ngày gần nhất, rồi so với kho. Thiếu thì nói thiếu bao nhiêu, ở dải nào. Bài này chỉ nói phần đếm; đọc bù ở [bài 06](06-iter-giu-tai-nguyen.md). Mã dưới đây đã gồm chỗ ticket 06 và 07 sửa.

```sh
eval "$(make -s lab-env)"
bin/siemctl reconcile status
```

Kết quả thật ngày 25/12/2026, sau khi tôi gửi 5.995 dòng rồi xoá tay một khối 66 dòng trong ClickHouse:

```text
… đang thiếu 66 …
partition 8 thiếu [862, 928), 66 sự kiện
```

Dữ liệu đi qua ba gói: `kafkax` nói phải có tới đâu, `storage` nói đang có gì, `reconcile` trừ hai bên. Phép trừ nằm riêng ở `platform/offsets`.

## 2. Đi theo một đầu vào

Đầu vào: partition 8 của lượt vừa kể, lúc nhóm đọc đã chốt tới 928 và 862 offset đầu còn đủ.

`scope` tính phải kiểm từ đâu tới đâu:

```go
m = mark{first: b.Start[id], verified: b.Start[id]} // chưa kiểm lần nào → 0
from: min(m.verified, max(b.Start[id], b.Since[id])) // Since: offset đầu tiên trong 6 ngày
to:   max(m.verified, done)                          // done = 928, số nhóm đọc đã chốt
```

`span` bỏ phần thiếu có lý do ra khỏi dải; ở đây chưa có lý do nào:

```go
s.r, s.want = covered, offsets.NewSet(covered).Minus(offsets.NewSet(counted...)) // {[0, 928)}: chưa phần nào được đếm ở chỗ khác
for _, why := range Reasons {
	s.excuse(excused[why], why) // want trừ {}, bốn lần; vẫn {[0, 928)}, Len() = 928
}
```

`compare` hỏi kho bao nhiêu, rồi `locate` hỏi thiếu ở đâu, chỉ khi câu trước không đủ:

```go
have, err := r.cfg.Replica.CountOffsets(ctx, topicID, sets) // have[8] = 862, đưa cho locate
s.missing = s.want.Len() - have                              // 928 − 862 = 66
// 66 < 0 ? không → số đếm hợp lý
// 66 == 0 ? không → đi tìm chỗ thiếu
s.gaps, err = r.cfg.Replica.MissingOffsets(ctx, topicID, id, s.want) // {[862, 928)}
// Len() = 66, không rỗng, không quá 66 → hai câu trả lời khớp nhau
```

Trong `MissingOffsets`, khúc 0 (offset 0 tới 65.535) có 862 trên 928 nên là khúc thiếu một phần. Nó được mở ra:

```go
present, err := e.present(…)         // đọc 862 số 0, 1, … 861, nối ngay thành {[0, 862)}
look.Minus(present)                  // {[0, 928)} − {[0, 862)} = {[862, 928)}
```

Cuối cùng `verified` tính mốc mới:

```go
if g.To > old { return max(old, g.From) } // 928 > 0 → mốc = 862, không phải 928
```

Mốc dừng ngay trước chỗ thiếu, nên các lượt sau còn thấy nó, và bản lưu (ticket 16) không xuất một ngày còn lỗ. Từ ticket 06, bước này chạy sau khi đã đọc bù và đếm lại.

## 3. Khái niệm Go mới

**Hợp các dải chồng nhau.** Xếp theo đầu dải thì mỗi dải chỉ cần so với dải cuối cùng đã hợp:

```go
slices.SortFunc(rs, func(a, b Range) int { return cmp.Compare(a.From, b.From) })
merged := rs[:0]
for _, r := range rs {
	if n := len(merged); n > 0 && r.From <= merged[n-1].To {
		merged[n-1].To = max(merged[n-1].To, r.To)
		continue
	}
	merged = append(merged, r)
}
```

Đi theo dữ liệu của `TestSet`, sau khi bỏ dải rỗng và xếp:

```text
[0, 10)   → chưa có gì        → merged = [0, 10)
[5, 12)   → 5 ≤ 10            → [0, 12)
[12, 14)  → 12 ≤ 12, kề nhau  → [0, 14)
[20, 30)  → 20 > 14           → [0, 14) [20, 30)      Len = 14 + 10 = 24
```

`cmp.Compare` trả −1, 0 hay 1, giống hàm so sánh của `Array.sort` trong TypeScript. Đừng viết `int(a.From - b.From)`: hiệu của hai `int64` có thể tràn.

`merged := rs[:0]` là slice rỗng dùng lại bộ nhớ của `rs`. An toàn vì `merged` không bao giờ dài hơn phần đã đọc. Nó ghi đè lên `rs`, nên dòng đầu của `NewSet` phải `slices.Clone`, không thì slice của người gọi bị sửa sau lưng.

**Trường riêng để giữ một bất biến.**

```go
type Set struct{ ranges []Range }
```

Gói khác không viết được `Set{ranges: …}`, nên mọi `Set` đều đã qua `NewSet` và đã hợp. `Len` cộng độ dài mà không phải lo đếm hai lần. TypeScript có `private constructor` cho việc này; ở Go, ranh giới là gói chứ không phải lớp.

**Interface khai ở phía người dùng.** `reconcile` cần đúng hai câu hỏi, nên nó tự khai `Replica` có hai hàm. `storage.Events` có hàng chục hàm và không biết `Replica` tồn tại; `app` đưa cái này vào chỗ của cái kia, trình biên dịch kiểm. Trong NestJS bạn khai `implements` và một token để tiêm. Ở Go chỉ cần đủ hàm. Bài thử nhờ vậy dựng một kho giả vài chục dòng, và kho giả đó nói dối được: `TestReconcile_BlindCounter`.

**Nhúng một struct có thẻ JSON.**

```go
type Gap struct {
	Partition int32 `json:"partition"`
	offsets.Range
}
```

Trường nhúng không có thẻ thì các trường con được đưa lên cùng cấp: `{"partition":8,"from":862,"to":928}`. `g.From` và `g.Len()` cũng gọi thẳng được.

## 4. Vì sao không làm cách khác

- **So số dòng với độ dài dải.** Gửi lại sau khi chết tạo dòng trùng. Thừa một dòng và thiếu một dòng thì tổng vẫn đúng. Phải đếm offset **khác nhau**.
- **Lấy độ dài trừ số dòng có lý do.** Nếu một dòng từng bị từ chối nay lại có trong kho, phép trừ số che đúng một dòng mất thật. Trừ tập hợp thì không.
- **Dựng tập bit trong ClickHouse.** Đó là bản đầu của LLD. Tập bit tốn bộ nhớ theo độ dài dải, danh sách dải thì theo số dải. Đo với 30 triệu dòng: 12 dải và 120.000 dải đều khoảng 0,35 giây.
- **Chỉ kiểm phần mới.** Rẻ hơn nhiều, nhưng một khối mất sau khi đã kiểm thì không gì báo ra nữa.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| `count()` thay cho `groupBitmap(offset)` | `TestCount_ManyPartitions`: đếm ra 70, muốn 50 |
| Bỏ `offset < wanted.past` | `TestCount_OverlapDoesNotHideLoss`: thiếu 0, muốn 1 |
| `from` không lấy `min` với mốc | `TestReconcile_WhatIsChecked`, ca "Kafka đã xoá phần chưa kiểm" |
| `verified` bỏ qua chỗ thiếu | `TestReconcile_FindsLoss`: mốc nhảy tới 2000, muốn 1500 |
| Bỏ kiểm `s.missing < 0` | `TestReconcile_BlindCounter`: mốc đi tới 200, muốn đứng ở 100 |

## 6. Tự kiểm

1. Hai dải `[5, 12)` và `[12, 14)` không chung offset nào. Vì sao vẫn hợp lại?
   <details><summary>Đáp</summary>Để mỗi tập chỉ có một cách viết. Không hợp thì câu gửi cho kho dài thêm vô ích, và so hai tập bằng nhau phải nghĩ thêm.</details>
2. Partition 8 đang thiếu 66 sự kiện ở `[862, 928)`. Lượt sau nhóm đọc đã chốt tới 1.500 và phần mới đủ. Mốc đi tới đâu?
   <details><summary>Đáp</summary>Vẫn 862. Mốc nghĩa là "mọi offset phía dưới đã đủ". Phần mới vẫn được đếm ở mỗi lượt, chỉ là mốc không nhảy qua chỗ thiếu.</details>
3. Một khối mất ở phần đã kiểm từ hôm qua, dưới mốc. Mốc có lùi không?
   <details><summary>Đáp</summary>Không. Chỗ thiếu vẫn vào báo cáo và thành sự cố gấp, nhưng mốc chỉ nói về lần kiểm đầu tiên. Cả câu SQL cũng giữ điều đó bằng <code>greatest</code>.</details>
4. `siem_reconcile_missing_offsets` là `NaN` chứ không phải 0 khi `jobs` vừa bật ở một bản cài mới. Vì sao?
   <details><summary>Đáp</summary>0 nghĩa là "đã kiểm và đủ". Lúc đó chưa ai kiểm gì. <code>NaN</code> làm mọi phép so sánh trong cảnh báo ra sai, nên không báo nhầm theo cả hai chiều.</details>
