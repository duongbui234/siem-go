# Bài 31. Hộp thư chờ gửi

## 1. Ticket này làm gì

Từ ticket 27, siem-go biết mình đang hỏng gì, nhưng chỉ nói khi có người gõ `siemctl issues`. Ticket này cho nó gửi thư. Hai lời hứa: có sự cố thì có tin, và tin không bao giờ mất, dù tiến trình chết ở bất kỳ dòng nào. Đổi lại, thư có thể tới hai lần.

`siemctl notify add | update | test | list | retry | drop` để khai và xem các kênh.

## 2. Đi theo một đầu vào

Việc `archive` vừa thấy bản lưu chạm trần. Có một kênh tên `mail`.

```go
m.sync(ctx, h, "archive", problems)
// một câu SQL, một giao dịch:
//   raised: INSERT health_issues → (id 7f3a…, 'archive-full', change 'opened')
//   told:   INSERT outbox        → (mail, 'issue', '7f3a…:open', {"text": …})
```

Tối đa năm giây sau, `look` thấy kênh `mail` có tin tới hạn và bật một goroutine cho nó:

```go
claim          // attempts 0 → 1, next_attempt_at = bây giờ + 1 phút, COMMIT
deliver(…)     // mở bí mật, nối, STARTTLS, đăng nhập, DATA → máy chủ trả "250 queued"
markSent       // sent_at = bây giờ, COMMIT
```

Giết tiến trình ở ba chỗ:

| Chết lúc | Trong bảng còn | Chuyện gì xảy ra |
|---|---|---|
| Trước `claim` | Tin chưa ai đụng | Tiến trình kế gửi |
| Sau `claim`, trước khi máy chủ nhận | `sent_at` rỗng, tới hạn sau 1 phút | Gửi lại. Một thư |
| Sau "250 queued", trước `markSent` | Như trên | Gửi lại, **cùng mã**. Hai thư |

Không có chỗ thứ tư, nơi tin bị ghi là đã gửi mà chưa ai nhận.

## 3. Khái niệm mới

**Mẫu outbox.** PostgreSQL và máy chủ thư không có giao dịch chung. Gửi trước rồi ghi: chết ở giữa thì có thư mà không có sự cố. Ghi trước rồi gửi: chết ở giữa thì có sự cố mà không ai biết. Outbox tách làm hai: "phải gửi tin này" là một dòng, ghi trong cùng giao dịch với sự cố; việc gửi thật là một vòng riêng, làm lại được bao nhiêu lần cũng được.

**`FOR UPDATE SKIP LOCKED`.** Hai bản `jobs` cùng tìm tin. `FOR UPDATE` thường thì bản thứ hai đứng chờ bản thứ nhất. Thêm `SKIP LOCKED` thì nó bỏ qua dòng đang bị khoá và lấy dòng kế: một bảng thành một hàng đợi, không cần Redis hay BullMQ.

**Không giữ khoá trong lúc chờ mạng.** Khoá dòng chỉ sống trong câu `claim`. Nếu giữ nó suốt lúc gửi thì một máy chủ thư treo giữ một kết nối PostgreSQL và một giao dịch mở. Thay vào đó, `next_attempt_at` bị đẩy đi một phút: "đừng ai đụng vào tin này trong một phút". Nó phải dài hơn hạn gửi 20 giây.

**`net/smtp` không có hạn thời gian.** `smtp.SendMail` nhận năm tham số và không tham số nào là `ctx`. Máy chủ nhận kết nối rồi im thì goroutine kẹt mãi. Nên phải tự nối, rồi đặt hạn lên kết nối:

```go
conn.SetDeadline(deadline)                                  // hết giờ thì Read trả lỗi
stop := context.AfterFunc(ctx, func() { conn.Close() })     // bị huỷ thì cũng vậy
```

`SetDeadline` lo phần hết giờ, `AfterFunc` lo phần bị huỷ sớm. Một `ctx` không tự làm gì với một `net.Conn`.

## 4. Vì sao không làm cách khác

- **Gửi thẳng từ chỗ tạo sự cố.** Một máy chủ thư chậm thì cả việc canh sự cố đứng lại.
- **Mỗi tin tự lùi dần.** Hai mươi tin đang chờ và mật khẩu sai là hai mươi lần gõ sai mỗi lượt, và nhà cung cấp khoá hộp thư. Ở đây cả kênh cùng lùi: `retry_at` nằm ở kênh.
- **Tự bỏ sau N lần.** Internet mất cả ngày thì mọi tin của ngày đó biến mất. Chỉ người vận hành bỏ được, bằng `notify drop`.
- **`siemctl notify test` gửi thẳng.** Nó sẽ thử mạng và khoá của `siemctl`, không phải của `jobs`. Tin thử đi qua đúng con đường của tin thật.
- **Coi `QUIT` hỏng là gửi hỏng.** Máy chủ đã nói "250 queued". Báo hỏng lúc này là tự tạo ra một thư trùng.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Ghi `sent_at` ngay lúc nhận tin | `TestOutbox_KillBeforeSend`: chết trước khi gửi, và tin mất hẳn |
| Lùi theo từng tin | `TestChannel_BacksOffAsAWhole`: tin thứ hai lại gõ sai mật khẩu |
| Bí mật không buộc vào đích | `TestChannel_NewTargetNeedsSecret_Nano18`: sửa một ô trong bảng, và mật khẩu đi tới máy chủ của kẻ khác |
| Không có TLS vẫn gửi | `TestEmail_Failures`: mật khẩu đi trần |
| Tiêu đề không lọc xuống dòng | `TestNotify_EvilStrings_T04` |
| Một goroutine cho mọi kênh | `TestChannel_HangingOneDoesNotBlockTheOther`. Lần đầu bài không bắt được, vì kênh tốt đứng trước theo tên; phải đặt tên kênh treo là `a-treo` |

## 6. Tự kiểm

1. Vì sao `Message-ID` lấy từ mã của dòng trong outbox thay vì sinh lúc gửi?
   <details><summary>Đáp</summary>Gửi lại là cùng một dòng, nên cùng mã. Hộp thư và người đọc nhận ra bản trùng. Sinh lúc gửi thì hai thư trông như hai chuyện.</details>
2. Mười phút sau khi sự cố mở, PostgreSQL chết. Tin có gửi được không?
   <details><summary>Đáp</summary>Không, và đó là chủ ý: outbox nằm trong PostgreSQL. Chuông canh ở ngoài (ticket 37) lo đúng trường hợp này.</details>
3. Đang tắt máy, thư vừa được máy chủ nhận. Vì sao câu ghi dùng `context.WithoutCancel`?
   <details><summary>Đáp</summary><code>ctx</code> đã bị huỷ, nên ghi bằng nó là hỏng ngay, và lần bật sau gửi lại thư đó. Bỏ phần huỷ, giữ một hạn riêng năm giây.</details>
