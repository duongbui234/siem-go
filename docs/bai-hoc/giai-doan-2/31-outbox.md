# Bài 31. Hộp thư chờ gửi

## 1. Ticket này làm gì

Từ ticket 27, siem-go biết mình đang hỏng gì, nhưng chỉ nói khi có người gõ `siemctl issues`. Ticket này cho nó gửi thư. Hai lời hứa: có sự cố thì có tin, và tin không bao giờ mất, dù tiến trình chết ở bất kỳ dòng nào. Đổi lại, thư có thể tới hai lần.

`siemctl notify add | update | test | list | retry | drop` để khai và xem các kênh.

## 2. Đi theo một đầu vào

Việc `archive` vừa thấy bản lưu chạm trần. Có một kênh tên `mail`.

```go
m.sync(ctx, h, "archive", problems)
// một giao dịch, ba câu:
//   syncIssues: INSERT health_issues → (id 7f3a…, 'archive-full', gấp)
//   untold:     SELECT sự cố đang mở của archive, cùng lý do gần nhất → (7f3a…, 'open')
//   m.cfg.Tell → app.TellIssues → notify.tellAll:
//               INSERT outbox → (mail, 'issue', '7f3a…:open', {"text": …})
```

30 giây sau, lượt kế thấy đúng sự cố đó còn mở và gọi `Tell` y hệt. Khoá `(mail, 'issue', '7f3a…:open')` đã có, nên `ON CONFLICT DO NOTHING` bỏ qua: vẫn một tin.

Tối đa năm giây sau, `look` thấy kênh `mail` có tin tới hạn và bật một goroutine cho nó:

```go
claim          // attempts 0 → 1, next_attempt_at = bây giờ + 1 phút, COMMIT
deliver(…)     // mở bí mật, nối, STARTTLS, đăng nhập, DATA → máy chủ trả "250 queued"
delivered      // một giao dịch: markOK (kênh tốt), rồi markSent (sent_at = bây giờ), COMMIT
```

Giết tiến trình ở ba chỗ:

| Chết lúc | Trong bảng còn | Chuyện gì xảy ra |
|---|---|---|
| Trước `claim` | Tin chưa ai đụng | Tiến trình kế gửi |
| Sau `claim`, trước khi máy chủ nhận | `sent_at` rỗng, tới hạn sau 1 phút | Gửi lại. Một thư |
| Sau "250 queued", trước `delivered` | Như trên | Gửi lại, **cùng mã**. Hai thư |

Không có chỗ thứ tư, nơi tin bị ghi là đã gửi mà chưa ai nhận.

Giờ cho máy chủ thư hỏng, và cho bạn gõ `siemctl notify retry mail` đúng lúc tin đang bay. Kênh đã hỏng 5 lần liền:

```go
claim            // 10:00:00  next_attempt_at = 10:01:00; Go nhớ heldTo = 10:01:00
deliver(…)       // 10:00:00  đang chờ máy chủ…
Retry            // 10:00:08  retry_at = NULL, next_attempt_at = 10:00:08
                 // 10:00:20  deliver trả lỗi hết giờ → failed:
lockChannel      //           khoá dòng của kênh
putBack          //           … AND next_attempt_at = 10:01:00 → tin đang là 10:00:08 → sửa 0 dòng
RowsAffected() < 1  // đúng → return nil: markBad và handOver không chạy
```

Nhịp kế thấy tin tới hạn và gửi lại ngay. Trước đây `putBack` không so mốc: nó ghi 10:05:40 (lần hỏng thứ sáu, lùi 320 giây) đè lên, và lệnh bạn vừa gõ coi như chưa gõ.

## 3. Khái niệm mới

**Mẫu outbox.** PostgreSQL và máy chủ thư không có giao dịch chung. Gửi trước rồi ghi: chết ở giữa thì có thư mà không có sự cố. Ghi trước rồi gửi: chết ở giữa thì có sự cố mà không ai biết. Outbox tách làm hai: "phải gửi tin này" là một dòng, ghi trong cùng giao dịch với sự cố; việc gửi thật là một vòng riêng, làm lại được bao nhiêu lần cũng được.

**Theo trạng thái, không theo thay đổi.** Bản đầu của mã này ghi tin khi sự cố *vừa* mở. Lỡ lượt đó thì không bao giờ còn "vừa" nữa, và một tin cố ý hoãn lại cũng không có lúc nào để nói. Bản này hỏi ở mỗi lượt "sự cố nào đang mở mà đáng nói", rồi để khoá duy nhất bỏ phần đã nói. Kubernetes làm việc theo cùng kiểu: so trạng thái đang có với trạng thái muốn có, thay vì tin rằng mình thấy đủ mọi sự kiện.

Nhờ vậy có chỗ cho luật "một nguyên nhân, một tin": ClickHouse chết thì luật nào cũng trễ, việc nào cũng trễ. `untold` không trả các sự cố đó khi `store-late` đang mở; kho sống lại mà mười phút sau chúng vẫn hỏng thì lượt kế nói ra.

**`FOR UPDATE SKIP LOCKED`.** Hai bản `jobs` cùng tìm tin. `FOR UPDATE` thường thì bản thứ hai đứng chờ bản thứ nhất. Thêm `SKIP LOCKED` thì nó bỏ qua dòng đang bị khoá và lấy dòng kế: một bảng thành một hàng đợi, không cần Redis hay BullMQ.

**Không giữ khoá trong lúc chờ mạng.** Khoá dòng chỉ sống trong câu `claim`. Nếu giữ nó suốt lúc gửi thì một máy chủ thư treo giữ một kết nối PostgreSQL và một giao dịch mở. Thay vào đó, `next_attempt_at` bị đẩy đi một phút: "đừng ai đụng vào tin này trong một phút". Nó phải dài hơn hạn gửi 20 giây.

**So với giá trị mình đã ghi, thay vì giữ khoá.** Khoá đã nhả từ lúc `claim` xong, nên trong 20 giây sau đó ai cũng sửa được tin. Lúc quay lại, `WHERE next_attempt_at = $3` hỏi "tin còn đúng như tôi để lại không", và số dòng sửa được là câu trả lời. Giống `UPDATE … WHERE version = 7` ở TypeORM, chỉ là không cần thêm cột `version`: mốc giữ đã là một dấu riêng của lượt gửi này.

**Mọi giao dịch khoá theo cùng một thứ tự.** `Update` khoá kênh rồi tới tin. Câu ghi kết quả trước đây khoá tin rồi tới kênh. Hai bên gặp nhau ở giữa: mỗi bên giữ thứ bên kia cần, và sau một giây PostgreSQL giết một bên (`40P01`). Bên bị giết là câu ghi "đã gửi" thì một phút sau người nhận có thư thứ hai. Không cần thử lại hay khoá to hơn, chỉ cần ai cũng khoá kênh trước. `FOR NO KEY UPDATE` ở `lockChannel` là khoá vừa đủ: nó chặn người sửa kênh, không chặn người chèn tin mới trỏ tới kênh.

**`net/smtp` không có hạn thời gian.** `smtp.SendMail` nhận năm tham số và không tham số nào là `ctx`. Máy chủ nhận kết nối rồi im thì goroutine kẹt mãi. Nên phải tự nối, rồi đặt hạn lên kết nối:

```go
conn.SetDeadline(deadline)                                  // hết giờ thì Read trả lỗi
stop := context.AfterFunc(ctx, func() { conn.Close() })     // bị huỷ thì cũng vậy
```

`SetDeadline` lo phần hết giờ, `AfterFunc` lo phần bị huỷ sớm. Một `ctx` không tự làm gì với một `net.Conn`.

## 4. Vì sao không làm cách khác

- **Gửi thẳng từ chỗ tạo sự cố.** Một máy chủ thư chậm thì cả việc canh sự cố đứng lại.
- **Mỗi tin tự lùi dần.** Hai mươi tin đang chờ và mật khẩu sai là hai mươi lần gõ sai mỗi lượt, và nhà cung cấp khoá hộp thư. Ở đây cả kênh cùng lùi: `retry_at` nằm ở kênh. Tin vẫn có thêm một quãng của riêng nó, cho đúng một ca: bên nhận từ chối mãi một tin mà nhận các tin khác. Không lùi riêng thì tin đó đứng đầu hàng và cứ 10 giây lại làm kênh hỏng một lần.
- **Tự bỏ sau N lần.** Internet mất cả ngày thì mọi tin của ngày đó biến mất. Chỉ người vận hành bỏ được, bằng `notify drop`.
- **`siemctl notify test` gửi thẳng.** Nó sẽ thử mạng và khoá của `siemctl`, không phải của `jobs`. Tin thử đi qua đúng con đường của tin thật.
- **Coi `QUIT` hỏng là gửi hỏng.** Máy chủ đã nói "250 queued". Báo hỏng lúc này là tự tạo ra một thư trùng.

## 5. Thử phá

Đã tự thử ngày 26 và 27/12/2026.

| Đổi | Thấy gì |
|---|---|
| Ghi `sent_at` ngay lúc nhận tin | `TestOutbox_KillBeforeSend`: chết trước khi gửi, và tin mất hẳn |
| Lùi theo từng tin | `TestChannel_BacksOffAsAWhole`: tin thứ hai lại gõ sai mật khẩu |
| Bí mật không buộc vào đích | `TestChannel_NewTargetNeedsSecret_Nano18`: sửa một ô trong bảng, và mật khẩu đi tới máy chủ của kẻ khác |
| Không có TLS vẫn gửi | `TestEmail_Failures`: mật khẩu đi trần |
| Tiêu đề không lọc xuống dòng | `TestNotify_EvilStrings_T04` |
| Hệ quả chỉ đợi 3 phút | `TestIssues_SearchLateOutlivesItsCause`. Bài này viết sau một lần đo thật: cắt ClickHouse trên lab thì hai thư tới, cách nhau một phút, trong khi mọi bài gieo sẵn sự cố đều xanh |
| Tin về hệ quả được xét trước khi nguyên nhân được ghi | Cùng bài. Đây là lỗi thật: các việc được đồng bộ theo thứ tự khai, nên phải xếp việc nào thấy nguyên nhân lên trước |
| `putBack` không so mốc giữ | `TestChannel_WokenWhileSending`: gõ `notify retry` xong mà nhịp kế không gửi gì |
| `markBad` không nhìn tin thử đang chờ | Cùng bài, ca `notify test` |
| Bỏ `lockChannel`, hay đổi thứ tự hai câu trong `delivered` hoặc `Retry` | `TestChannel_OneLockOrder`: `deadlock detected`. Lỗi thật, lộ ra lúc sửa TD-45 ngày 27/12/2026 |
| Một goroutine cho mọi kênh | `TestChannel_HangingOneDoesNotBlockTheOther`. Lần đầu bài không bắt được, vì kênh tốt đứng trước theo tên; phải đặt tên kênh treo là `a-treo` |

## 6. Tự kiểm

1. Vì sao `Message-ID` lấy từ mã của dòng trong outbox thay vì sinh lúc gửi?
   <details><summary>Đáp</summary>Gửi lại là cùng một dòng, nên cùng mã. Hộp thư và người đọc nhận ra bản trùng. Sinh lúc gửi thì hai thư trông như hai chuyện.</details>
2. Mười phút sau khi sự cố mở, PostgreSQL chết. Tin có gửi được không?
   <details><summary>Đáp</summary>Không, và đó là chủ ý: outbox nằm trong PostgreSQL. Chuông canh ở ngoài (ticket 37) lo đúng trường hợp này.</details>
3. Đang tắt máy, thư vừa được máy chủ nhận. Vì sao câu ghi dùng `context.WithoutCancel`?
   <details><summary>Đáp</summary><code>ctx</code> đã bị huỷ, nên ghi bằng nó là hỏng ngay, và lần bật sau gửi lại thư đó. Bỏ phần huỷ, giữ một hạn riêng năm giây.</details>
