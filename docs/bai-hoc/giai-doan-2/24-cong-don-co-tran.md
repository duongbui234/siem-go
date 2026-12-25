# Bài 24. Cộng dồn có trần, và `break` thoát khỏi cái gì

## 1. Ticket này làm gì

Bản lưu nằm ở nhà cho thuê, miễn phí tới 10 GB. Tệp đã gửi bị khoá 365 ngày, chính siem-go cũng không xoá được, nên không có chuyện "lỡ quá rồi dọn". Phải biết trước khi gửi.

```text
$ siemctl archive status
Dung lượng: đã dùng 8993.1 trên 9000 MB, tính mọi phiên bản trong bucket
  SỰ CỐ: bản lưu đã chạm trần: đã dùng 8993 trên 9000 MB (archive.max_bytes), nên ngừng gửi. …
```

## 2. Đi theo một đầu vào

Đầu vào: trần 100, bucket đang có ba phiên bản cỡ 10, 20 và 0 (một dấu xoá). `jobs` vừa khởi động, có hai tệp cần gửi, cỡ 60 và 30.

```go
b.refresh(ctx, false) // chưa tin được gì → liệt kê bucket: used = 10+20+0 = 30
b.take(60)            // 30+60 = 90 ≤ 100 → used = 90, trả nil → gửi
b.take(30)            // 90+30 = 120 > 100 → *fullError, used vẫn 90 → không gửi
```

Tệp thứ nhất gửi xong nhưng mạng đứt trước khi nhận được câu trả lời thì sao? `used` vẫn là 90: `take` trừ **trước** khi gửi và không trả lại. Kho có thể đã nhận rồi. Lượt đó lỗi, nên lượt sau gọi `refresh(ctx, false)` và đếm lại con số thật.

## 3. Khái niệm Go mới

**`break` chỉ thoát khỏi vòng trong cùng: `for`, `switch` hoặc `select`.** Vòng xuất từng partition có một `switch` bên trong:

```go
for _, p := range parts {
	held, err := a.partition(ctx, h, s, p, &rep)
	if full, ok := errors.AsType[*fullError](err); ok {
		rep.Full, rep.ExportedTo = true, last.ExportedTo
		break // đứng trong if, ngoài switch → thoát khỏi for, đúng ý
	}
	switch {
	case err != nil:
		return lease.Outcome{}, err
	// …
	}
}
```

Viết nó thành một `case` của `switch` thì `break` chỉ thoát khỏi `switch`, vòng `for` đi tiếp sang partition sau. Trình biên dịch không nói gì. JavaScript cũng vậy, nhưng ở đó `case` nào cũng phải có `break` nên mắt đã quen; Go tự dừng ở cuối `case`, nên thấy `break` trong `switch` là dễ tưởng nó dành cho `for`. Muốn thoát `for` từ trong `switch` thì đặt nhãn: `break partitions`.

**`error` có kiểu làm kết quả.** `export` có ba kiểu kết thúc không bình thường: thiếu sự kiện (`*shortError`), hết chỗ (`*fullError`), và hỏng thật. Hai kiểu đầu là kết luận, vẫn đi đường `error` để không phải thêm giá trị trả về ở mọi hàm giữa đường. Người quyết định dùng `errors.AsType` hỏi đúng kiểu, và lấy luôn được số byte để ghi log.

**Kiểu giả chỉ cài phần cần.** Trong test:

```go
type listed struct {
	Store          // interface nhúng, để nil
	sizes []int64
}
func (l *listed) Versions(…) … { … }
```

`listed` có đủ phương thức của `Store` nhờ nhúng, nên truyền vào được. Bài nào lỡ gọi `Put` thì gặp con trỏ nil và sập ngay, tức là lộ ra chứ không im lặng.

## 4. Vì sao không làm cách khác

- **Cộng cột `bytes` của `siem.archive_files`.** Rẻ, và sai đúng lúc cần đúng: lần gửi đứt giữa chừng để lại tệp mà PostgreSQL không biết. Mạng chập chờn cả ngày thì có hàng trăm tệp như vậy.
- **Liệt kê bucket ở mọi lượt.** Đúng nhất, nhưng một năm là 420.000 tên, 420 lần hỏi, nửa giờ một lượt.
- **Chỉ dựa vào trần đặt ở nhà cho thuê.** Chạm trần đó thì mọi lệnh gửi bị từ chối, kể cả WAL của PostgreSQL, và WAL dồn lại trên ổ đĩa. Vẫn nên đặt, làm lớp thứ hai.
- **Xoá tệp cũ nhất để lấy chỗ.** Phải cho `jobs` quyền xoá, tức là ai chiếm được `jobs` thì xoá được bản lưu (T-34).
- **Thử partition khác khi tệp này không vừa.** Tệp nhỏ hơn có thể lọt, và phần cuối bucket đầy tệp vụn.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ `b.used += n` | `TestArchive_StopsAtLimit`: bucket có 91.341 byte, trần 65.933 |
| Chỉ đếm phiên bản mới nhất | `TestArchive_LimitCountsLostUploads`: lượt 3 quá trần, vì mỗi lần gửi hỏng đè lên cùng một tên |
| Gửi xong mới gọi `take` | Cả hai bài trên đỏ |
| Danh sách đứt thì coi như trống | `TestArchive_LimitUnknownUsage`: đã gửi 2 thứ |
| Đang đầy mà vẫn tin số cũ | `TestArchive_StopsAtLimit`: báo 56.779 byte trong khi bucket có 54.795 |

## 6. Tự kiểm

1. Vì sao `take` chừa thêm 1.024 byte?
   <details><summary>Đáp</summary>Bản kê ghi mã phiên bản của tệp, mà lúc hỏi trần thì kho chưa cấp mã. S3 cho mã dài tối đa 1.024 byte. Chừa dư thì lần đếm sau sửa lại.</details>
2. `max` là 0. Có lần hỏi kho nào không?
   <details><summary>Đáp</summary>Không. <code>refresh</code> và <code>take</code> đều trả về ngay: bản cài không cần trần thì không phải trả giá cho nó.</details>
3. Bucket đầy từ tuần trước, hôm nay quy tắc của bucket xoá một loạt tệp hết hạn. Bao lâu thì gửi tiếp?
   <details><summary>Đáp</summary>Lượt kế, tối đa 30 phút. Lượt dừng vì đầy không ghi lại số thế hệ của nó, nên lượt sau không tin số cũ và đếm lại.</details>
