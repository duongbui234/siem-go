# Bài 08. Giá trị đặc biệt trong một con số

## 1. Ticket này làm gì

Hai topic chính thôi xoá log theo giờ. Trước đây Kafka xoá mọi thứ quá 7 ngày mà không nhìn ai đã đọc chưa. ClickHouse hỏng lúc bạn đi vắng 9 ngày là mất log đã trả 200. Giờ `retention.ms` là `-1`: chỉ còn trần dung lượng.

Bản cài cũ phải chạy `siemctl migrate up`. Quên thì tiến trình từ chối làm việc:

```text
siem-go: topic guard: topic ingest.raw: retention.ms is 604800000, need -1 (no limit); siemctl migrate up fixes it
```

## 2. Đi theo một đầu vào

Đầu vào: topic `ingest.raw` của lab, đang giữ 7 ngày. Bản mới cần `-1`.

```go
spec := TopicSpec{…, Retention: Forever}                         // Forever = -time.Millisecond
want := strconv.FormatInt(spec.Retention.Milliseconds(), 10)     // "-1"
have := "604800000"                                              // Kafka trả về
```

`stronger` hỏi: giá trị đang có có mạnh hơn mức cần không? Có thì giữ nguyên, vì người vận hành được phép giữ lâu hơn.

```go
return h == -1 || h > w                 // mã cũ: 604800000 > -1 → true, "mạnh hơn, giữ nguyên"   SAI
return h == -1 || (w != -1 && h > w)    // mã mới: false || (false && …) → false
```

Với mã cũ, hai thứ cùng hỏng và cùng im lặng: `migrate up` in "unchanged; kept", còn Guard cho tiến trình chạy. Không ai biết log vẫn bị xoá theo giờ.

Với mã mới, `planTopic` đặt lại:

```text
kafka topic ingest.raw: set retention.ms=-1 (was 604800000)
```

## 3. Khái niệm Go mới

**Giá trị canh trong một kiểu số.** Kafka dùng `-1` để nói "không có hạn". Trên trục số, `-1` nhỏ hơn mọi hạn; về nghĩa, nó lớn hơn tất cả. Mọi phép `<`, `>`, `min`, `max` chạm vào nó đều sai, và trình biên dịch không giúp được gì.

Hai chỗ để giữ nó khỏi lan ra:

```go
// Forever là Retention của topic không xoá theo giờ: retention.ms = -1, …
const Forever = -time.Millisecond
```

Đặt tên cho nó, để chỗ khai topic đọc được: `spec(n.IngestRaw, …, Forever)`. Và chỉ một hàm được so hai giá trị giữ: `stronger`. `planTopic` và Guard cùng gọi nó, nên sửa một chỗ là cả hai đúng.

TypeScript hay dùng `null` hoặc `number | "forever"`, và trình biên dịch bắt bạn xét ca đó. Go không có kiểu hợp. Cách gần nhất là một kiểu riêng có hàm so:

```go
type retention struct {
	limit   time.Duration
	forever bool
}
```

Ở đây không làm vậy: giá trị đi thẳng từ và tới Kafka dưới dạng chuỗi số, và chỉ có một chỗ so.

**Hằng có kiểu suy ra.** `time.Millisecond` là hằng kiểu `time.Duration`, nên `-time.Millisecond` cũng là hằng kiểu đó. `Forever.Milliseconds()` ra đúng `-1`. Nếu viết `const Forever = -1` thì nó là một nano giây âm khi gán vào `Duration`, và `Milliseconds()` ra `0`: Kafka hiểu là xoá ngay.

**Bảng thử theo cặp.** Hàm nhận hai số thì bảng phải đi hết các quan hệ của hai số: nhỏ hơn, bằng, lớn hơn, và giá trị canh ở **từng phía**. Bản cũ có thử `-1` ở phía đang có, không thử ở phía cần, vì lúc đó chưa ai cần `-1`.

## 4. Vì sao không làm cách khác

- **Đặt một số thật lớn**, như 100 năm. Phép so chạy đúng không cần sửa, nhưng người đọc cấu hình Kafka phải đoán, và bản cài nào đặt tay `-1` vẫn gặp lỗi cũ ở chiều ngược lại.
- **Bỏ `retention.ms` khỏi spec.** Topic cũ sẽ giữ nguyên 7 ngày, và Guard không còn gì để so.
- **Để Guard tự sửa topic.** Tiến trình nhận log không nên có quyền đổi cấu hình Kafka. Nó chỉ từ chối và nói lệnh.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| So `-1` như một số (mã cũ) | `TestStronger` đỏ ba ca; `TestTopics_NoTimeRetention_INV01`: "Guard cho qua topic đang xoá log theo giờ" |
| Topic lỗi cũng `Forever` | `TestTopics_NoTimeRetention_INV01`: `events.norm.dlq giữ -1 ms, muốn 14 ngày` |

## 6. Tự kiểm

1. Người vận hành đã đặt tay `retention.ms=-1` cho `alert`, còn spec cần 7 ngày. `migrate up` làm gì?
   <details><summary>Đáp</summary>Giữ nguyên và in <code>kept retention.ms=-1, computed 604800000</code>. <code>h == -1</code> nên mạnh hơn mọi thứ.</details>
2. Nâng cấp nhiều máy: chạy `migrate up` khi bản cũ vẫn đang chạy có làm bản cũ hỏng không?
   <details><summary>Đáp</summary>Không. Bản cũ cần 7 ngày, thấy <code>-1</code>, coi là mạnh hơn. Vì vậy đổi topic trước, đổi tiến trình sau.</details>
3. Không xoá theo giờ thì khi nào Kafka xoá?
   <details><summary>Đáp</summary>Khi partition quá <code>retention.bytes</code>, tính cho 72 giờ ở tải khai lúc cài. Phần chưa đọc vẫn có thể bị xoá theo dung lượng; ngừng nhận trước lúc đó là việc của ticket 10.</details>
