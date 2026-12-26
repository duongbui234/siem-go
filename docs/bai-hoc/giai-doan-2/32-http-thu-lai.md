# Bài 32. Bên kia nói "chờ đã"

## 1. Ticket này làm gì

Ba kênh mới, đều qua HTTP: Telegram, Slack, và webhook chung. Và ba luật cho lúc hỏng:

- **Kênh đỏ:** hỏng ba lần liền, hay bị từ chối thẳng một lần, thì các kênh khác nhận thay mọi tin của nó, kể cả những tin nó còn nợ. Việc kênh hỏng cũng là một sự cố.
- **Gom tin:** quá 20 tin chờ thì gửi một tin kể 20 cái đầu, tin gấp đứng trước.
- **Chờ đúng số giây được bảo** khi bên nhận trả 429.

## 2. Đi theo một đầu vào

Bot Telegram đang gửi quá nhanh. Telegram trả:

```text
HTTP/1.1 429 Too Many Requests
{"ok":false,"error_code":429,"parameters":{"retry_after":37}}
```

```go
reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
resp.StatusCode/100 != 2                  // 429/100 = 4 → true
askedToWait(kinds[Telegram], resp, reply) // waitIn đọc JSON → 37s
return &statusError{code: 429, wait: 37 * time.Second}

channel, message := waits(err, 1, 5)      // tin này đã thử năm lần: backoff(5) = 160s,
                                          // nhưng web.wait = 37s → cả hai là 37s
final(err)                                // 429 không phải "không" hẳn → false
lockChannel                               // khoá kênh trước, rồi mới tới tin (bài 31)
putBack                                   // tin: next_attempt_at = bây giờ + 37 giây; sửa đủ 1 dòng nên đi tiếp
markBad                                   // kênh: failures 0 → 1, retry_at = bây giờ + 37 giây
handOver                                  // failures 1 < 3: không chép gì
```

Cùng chỗ đó mà Telegram trả 403 "bot was blocked by the user": `final` là `true`, `failures` nhảy thẳng lên 3, và `handOver` chép mọi tin đang chờ sang `mail`. Thử thêm hai lần nữa không cho biết gì hơn, chỉ làm người ta biết muộn hơn.

## 3. Khái niệm mới

**Đọc hết rồi mới đóng.** `http.Client` chỉ dùng lại một kết nối khi thân câu trả lời đã được đọc tới cuối. Đóng khi còn dở thì kết nối bị bỏ, và lần sau phải bắt tay TLS lại. `axios` làm việc này hộ; ở Go thì phải tự làm, và tự đặt trần cho số byte chịu đọc.

**Kiểu lỗi mang dữ liệu.** `statusError` có mã và quãng chờ. Tầng gửi không biết "lùi dần" là gì, tầng lùi dần không biết HTTP là gì; chúng gặp nhau ở `errors.AsType[*statusError](err)`.

**Bảng thay cho `switch`.** Mỗi loại kênh khác nhau ở năm chỗ: kiểm đích, kiểm bí mật, dựng yêu cầu, tiêu đề, đọc quãng chờ. Viết bằng `switch c.Kind` thì năm chỗ là năm câu `switch` ở năm hàm, và loại thứ năm bị quên ở một trong số đó sẽ lặng lẽ rơi vào nhánh `default`. Ở đây mỗi loại là một dòng của `kinds`, giá trị là các hàm:

```go
Webhook: {checkTarget: checkOrigin, checkSecret: checkWebhookSecret, request: webhookRequest, headers: webhookHeaders},
```

Trường hàm bỏ trống là `nil`, và `k.waitIn != nil` là câu hỏi "loại này có cách riêng không". Trong TypeScript đó là một `Record<Kind, Spec>`.

**Lùi dần, và khi nào thì không.** 10 giây, 20, 40, tới 15 phút. Hai ngoại lệ: bên nhận nói một con số thì nghe nó, và bên nhận nói "không" thì báo người ngay. Mã 4xx nghĩa là yêu cầu của mình sai, gửi lại y hệt vẫn sai; trừ 429 và 408, vốn chỉ nói "chưa phải lúc".

**Bí mật nằm trong URL.** `net/http` chép cả URL vào lỗi:

```text
Post "https://api.telegram.org/bot123:AA…/sendMessage": dial tcp: connection refused
```

Dòng đó vào log là lộ token. `egress.Client` bóc nó ra. Nhưng còn một chỗ nữa: `http.NewRequest` với một URL hỏng cũng trả lỗi chép lại URL, trước khi `egress` kịp thấy gì.

Webhook chung cũng vậy: phần lớn dịch vụ để token ngay trong đường dẫn. Nên cả địa chỉ được khoá cùng khoá ký, và bảng chỉ giữ `https://máy`. Đích chỉ là tên máy thì kẻ sửa được bảng vẫn không lái tin đi đâu được: `checkWebhookSecret` so địa chỉ mở ra với đích.

**Ký một thân tin bằng HMAC.** Bên nhận webhook có cùng khoá, tính lại chữ ký và so. Giờ gửi nằm trong phần được ký, nên bắt được một tin rồi phát lại hôm sau thì bên nhận từ chối được.

## 4. Vì sao không làm cách khác

- **Dùng Markdown cho đẹp.** Tên máy do người khác đặt. Một dấu `_` lẻ làm Telegram trả 400 và tin không bao giờ tới; `<!channel>` trong Slack gọi cả phòng dậy. Chữ thuần thì không gì điều khiển được gì.
- **Khi kênh đỏ chỉ chuyển tin mới.** Tin làm kênh đỏ, thường là tin quan trọng nhất, vẫn kẹt lại.
- **Mọi kênh luôn nhận mọi tin.** Đơn giản hơn, và điện thoại kêu cả đêm vì chuyện nhẹ. Vài hôm sau người ta tắt chuông.
- **Thư viện có sẵn cho Telegram.** Một lời gọi `POST` với ba trường.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Kênh đỏ không chép tin | `TestChannel_RedHandsOverBacklog`: điện thoại im |
| Không nghe `retry_after` | `TestWeb_Refusals`: gõ cửa lại sau 10 giây thay vì 37 |
| Tin chờ theo số lần của nó dù bên nhận đã nói 37 giây | Cùng bài: tin tới muộn hai phút vô ích |
| Không so địa chỉ webhook với đích | `TestNotify_ErrorsHideURL_T11`: tin đi tới máy khác |
| Không thoát chữ cho Slack | `TestWeb_Bodies`: `<!channel>` còn nguyên |
| Gom cả tin thử | `TestOutbox_Digest`: người gõ `notify test` không thấy mã của mình |
| Bỏ phép kiểm token lúc gửi | `TestNotify_ErrorsHideURL_T11`: cả token nằm trong câu lỗi |
| 4xx không đỏ ngay | `TestWeb_Refusals` |

## 6. Tự kiểm

1. Mọi kênh cùng đỏ. Tin đi đâu?
   <details><summary>Đáp</summary>Không đi đâu, và nằm nguyên trong hộp thư chờ. Kênh nào khỏi trước thì gửi, gom lại nếu đã quá 20. Chuông canh ở ngoài (ticket 37) lo phần báo cho người.</details>
2. Kênh `mail` khỏi sau hai giờ đỏ. Những tin `phone` đã nhận thay có tới `mail` nữa không?
   <details><summary>Đáp</summary>Có. Mỗi kênh có dòng riêng trong outbox. Nhận hai lần hơn là phải đoán kênh kia đã thật sự tới tay ai chưa.</details>
3. Vì sao mã của một tin gom là mã của tin cũ nhất trong đó?
   <details><summary>Đáp</summary>Gửi hỏng rồi gom lại, danh sách có thể dài thêm, nhưng tin cũ nhất vẫn là nó. Cùng mã thì bên nhận biết đây là lần gửi lại.</details>
