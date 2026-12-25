# Bài 26. Đọc lại tệp của chính mình

## 1. Ticket này làm gì

siem-go ngừng nhận log khi phần chưa đọc trong Kafka gần chạm trần, vì quá trần thì Kafka xoá cả phần chưa đọc. Kafka chỉ cho biết tổng cỡ, nên `Fill` tự nhớ: cứ 10 giây một mẫu, "từ offset này tới offset kia nặng ngần này byte". Các mẫu đó nằm trong bộ nhớ, và mất khi tiến trình khởi động lại (TD-38).

Trên Kafka thật, với hàng vạn dòng ngắn đã đọc và 40 dòng rất dài chưa đọc:

```text
chưa đọc 50.0%; bật lại không trí nhớ nói 0.1%, có trí nhớ nói 54.5%
```

0,1% nghĩa là cửa nhận mở toang trong khi hàng đợi đã đầy một nửa.

## 2. Đi theo một đầu vào

Đầu vào: lần đo cuối trước khi tắt thấy cỡ 100 MB, offset cuối 1.000. Sau đó tiến trình ghi thêm 5 MB rồi tắt êm. Trong lúc nó tắt, Kafka xoá 13 MB cũ và một người khác ghi 20 MB.

Lúc tắt, `remembered` ghi ra tệp:

```go
Size: 100 MB, End: 1000
Own:  written - b.last.written // 5 MB: đã ghi từ lần đo cuối, Kafka chưa kịp cho thấy
```

Lúc bật lại, `backlog()` dựng lại mọi thứ, với một mẹo nhỏ:

```go
last: reading{size: 100 MB, end: 1000, written: -5 MB} // tiến trình mới đếm lại từ 0
```

Lần đo đầu tiên thấy cỡ 112 MB:

```go
grown := r.size - b.last.size  // 112 - 100 = 12 MB: thiếu, vì có 13 MB đã bị xoá
grown += b.below(r.start)      // cộng trả 13 MB → 25 MB = 5 + 20, đúng phần ghi thêm
max(grown, r.written-b.last.written) // max(25, 0-(-5) = 5) → 25 MB
```

`written` âm là để phép trừ có sẵn trong `observe` tự ra đúng 5 MB, không cần một nhánh riêng cho "vừa bật lại".

## 3. Khái niệm Go mới

**So sánh với NaN luôn là `false`.** Tệp có một danh sách `float64`, và phải từ chối số âm:

```go
r < 0      // NaN < 0  → false: NaN lọt qua
!(r >= 0)  // NaN >= 0 → false, phủ định → true: NaN bị chặn
```

JSON không viết được NaN, nhưng hàm kiểm không nên dựa vào nơi con số đi tới. `go vet` hay `staticcheck` có thể gợi ý đổi `!(r >= 0)` thành `r < 0`; với số thực thì hai câu đó khác nghĩa.

**`[][2]int64` trong JSON** thành `[[50,400],[100,600]]`. Dùng struct thì mỗi mẫu mang thêm hai cái tên, và tệp to gấp ba. Đổi lại, mảng cố định `[2]int64` nhận cả `[50]` lẫn `[50,400,7]` mà không báo lỗi: thiếu thì điền 0, thừa thì bỏ. Vì vậy phải có `check`.

**Con trỏ để nói "không có".** `Parts []*partMemory`: phần tử `nil` thành `null` trong JSON, nghĩa là "partition này chưa đo được lần nào". Dùng giá trị thường thì nó thành một partition cỡ 0, và lần đo kế tưởng mọi thứ trên đĩa vừa mới được ghi.

**Chép dưới khoá, ghi ngoài khoá.** `Open` được gọi ở mỗi yêu cầu và cần cùng cái khoá đó. `save` giữ khoá trong lúc chép số, nhả ra, rồi mới làm JSON và `fsync`.

## 4. Vì sao không làm cách khác

- **Hỏi Kafka phần chưa đọc nặng bao nhiêu.** Không có câu hỏi đó. Muốn biết thì phải đọc lại cả phần chưa đọc, đúng lúc hệ đang quá tải.
- **Luôn dừng ở mức thấp hơn sau khi bật lại.** Đã có, 70% thay vì 90%, và không đủ: con số thiếu tới hàng chục điểm.
- **Lưu vào PostgreSQL.** Phép đo này phải chạy được khi PostgreSQL chết (INV-15).
- **Bỏ tệp cũ quá 10 phút.** Bản đầu định vậy. Tắt máy qua đêm giữa lúc đang ứ là đúng ca cần trí nhớ nhất, và tệp khi đó cũ tám tiếng.
- **Ghi sau mỗi lần đo.** Lúc ứ lâu tệp có thể hơn 1 MB; mỗi 10 giây một lần là 10 GB mỗi ngày. Mỗi phút một lần thì khi chết đột ngột chỉ mất vài mẫu cuối, và chúng gộp thành một mẫu vẫn đúng tổng.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| `written: 0` thay vì `-m.Own` | `TestFill_RandomRestarts_INV01`: con số thiếu 0,6 điểm |
| Bỏ `b.below(r.start)` | Lần đầu **không bài nào đỏ**. Thêm ca "họ ghi nặng gấp mười, Kafka xoá một đoạn": Fill nói 77,1%, thật 88,0% |
| Không so mã topic | `TestFill_MemoryNotUsed`: dùng trí nhớ của topic đã bị xoá |
| Không lưu lúc tắt | `TestFill_LoopSavesOnShutdown` |
| Bỏ `check` | `TestFill_MemoryNotUsed`: nhận số âm |

## 6. Tự kiểm

1. Tệp bị xoá tay trong lúc siem-go tắt. Có mất log không?
   <details><summary>Đáp</summary>Chỉ khi đang ứ. Không có tệp thì phép đo chia đều như trước, và hết rủi ro khi nhóm đọc đi qua lần đo đầu tiên.</details>
2. Vì sao <code>save</code> không ghi gì khi chưa đo được lần nào?
   <details><summary>Đáp</summary>Kafka chết lúc khởi động thì trong bộ nhớ chưa có gì. Ghi ra là đè tệp tốt của lần trước bằng một tệp trống, đúng lúc cần nó.</details>
3. Kafka đã xoá quá cả offset cuối mà tệp nhớ. Điều gì xảy ra?
   <details><summary>Đáp</summary>Trí nhớ bị bỏ (<code>forgotten</code>): không byte nào trên đĩa còn thuộc phần đã nhớ.</details>
