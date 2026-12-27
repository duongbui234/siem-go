# Bài 33. Hai việc, một giao dịch

## 1. Ticket này làm gì

Luật "dò mật khẩu SSH" kêu lúc hai giờ sáng. Cảnh báo nằm trong PostgreSQL, và chỉ ai mở API mới thấy. Từ ticket này, mỗi cảnh báo mới để lại một tin trong hộp thư chờ: luật nào, mức nào, ai, bao nhiêu lần, từ nguồn nào. Mỗi kênh chọn mức thấp nhất mà nó nhận (`-min-severity`).

## 2. Đi theo một đầu vào

Một địa chỉ thử sai mật khẩu 12 lần. Có hai kênh: `mail` nhận từ mức 1, `phone` nhận từ mức 5. Luật mức 4.

```go
commitMark                       // dời mốc của luật; WHERE có thế hệ của quyền
alerts.Record(ctx, install, f)   // → outcome = Created
created = append(created, id)    // ["9f2c…"]
fresh := alerts.ByID(ctx, contract.AllSources(), created)   // đọc lại từ bảng: giá trị đã làm sạch
s.tell(ctx, tx, fresh)               // app nối vào notify.TellAlerts
//   tin (9f2c…, mức 4) × channels (mail 1, phone 5)
//   4 >= 1 → một dòng cho mail
//   4 >= 5 → không có dòng nào cho phone
tx.Commit(ctx)                   // bốn thứ trên cùng hiện ra, hoặc không thứ nào
```

Một phút sau, luật tính lại cùng cửa sổ và thấy 15 lần. `Record` trả `Updated`, `created` rỗng, không câu nào chạy: số đếm trong bảng tăng, và không có tin thứ hai.

## 3. Khái niệm mới

**Truyền `tx`, không truyền `db`.** Trong pgx, `pgx.Tx` và `*pgxpool.Pool` có cùng ba phương thức `Exec`, `Query`, `QueryRow`. Câu lệnh nào chạy trên `tx` thì thuộc giao dịch, chạy trên `s.db` thì là một kết nối khác và một giao dịch khác. Trình biên dịch không phân biệt được hai chuyện đó:

```go
tx.Exec(ctx, tellAll, …)    // đúng
s.db.Exec(ctx, tellAll, …)  // cũng biên dịch, và sai
```

Dòng dưới ghi tin ở một giao dịch khác: giao dịch của cảnh báo hỏng thì tin vẫn đi, và có thư về một cảnh báo không tồn tại. TypeORM có đúng cái bẫy này, khi quên dùng `manager` của giao dịch. Cách giữ mình: hàm chạy trong giao dịch nhận `tx` làm tham số và không có đường nào tới `db`. `alert.NewStore(tx)` làm vậy.

**`INSERT … SELECT … CROSS JOIN`.** Tin cho mỗi cặp (cảnh báo mới, kênh nhận mức đó) là một câu lệnh, không phải hai vòng `for` lồng nhau. Danh sách kênh được đọc trong chính câu ghi, nên kênh vừa tắt thì không nhận gì.

**Kiểu hàm làm mối nối.** `detect` không được import `notify` (luật `depguard`), mà vẫn phải báo tin trong giao dịch của mình. Nó khai đúng thứ nó cần:

```go
type Tell func(ctx context.Context, tx pgx.Tx, created []alert.Alert) error
```

và `app`, nơi duy nhất biết cả hai, đưa `app.TellAlerts` vào. Một phương thức thì một kiểu hàm gọn hơn một interface; NestJS làm việc này bằng một token và một provider.

Bản đầu của mã để `detect` tự viết `INSERT INTO siem.outbox` và tự dựng JSON, còn `notify` đọc JSON đó. Mọi thứ biên dịch, kể cả khi hai bên lệch tên trường, và luật "kênh nào nhận tin nào" nằm ở ba gói. Giờ câu SQL và hai kiểu `Issue`, `Alert` chỉ còn ở `notify`.

**Đổi kiểu giữa hai struct giống nhau.** `notify.Issue(n)`, với `n` là `monitor.Notice`, biên dịch được khi hai struct có cùng các trường, cùng thứ tự; thẻ `json` thì không tính. Thêm một trường ở một bên là chỗ đó thôi biên dịch.

## 4. Vì sao không làm cách khác

- **Gửi thẳng khi luật kêu.** Máy chủ thư chậm 20 giây thì luật chậm 20 giây. Và nếu giao dịch hỏng sau khi thư đã đi, có thư về một cảnh báo không tồn tại.
- **Một vòng quét bảng cảnh báo tìm cái chưa báo.** Cần thêm một cột "đã báo chưa" cho từng kênh. Outbox chính là cột đó, tách ra một bảng.
- **Báo mỗi lần số đếm tăng.** Một đợt dò mật khẩu kéo dài cả đêm thành một tin mỗi phút.
- **Kèm dòng log trong thư.** Thư đi qua máy chủ của người khác và nằm lại ở đó. Mã cảnh báo là đủ để tìm.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Tin ghi trên `s.db` | `TestOutbox_SameTxAsAlert_INV05`: hộp thư chờ từ chối mà cảnh báo vẫn được ghi |
| Báo cả khi số đếm tăng | Cùng bài: tin thứ hai về cùng một cảnh báo |
| Bỏ điều kiện mức | `TestTell_WhoGetsWhat`: điện thoại kêu vì một cảnh báo thấp |
| Dựng tin từ `Firing` thay vì từ bảng | `TestLetters_FromRealWriters`: một byte NUL trong tên đăng nhập, `jsonb` từ chối, và chính cảnh báo về kẻ đó không ghi được |

## 6. Tự kiểm

1. Hộp thư chờ từ chối ghi (thiếu quyền, đĩa đầy). Cảnh báo có được lưu không?
   <details><summary>Đáp</summary>Không, và mốc của luật cũng đứng yên. Lần sau luật tính lại đúng cửa sổ đó. Lưu mà không báo thì không gì báo nó nữa, vì lần sau nó không còn mới.</details>
2. Khai một kênh mới. Nó có nhận tin về các cảnh báo cũ không?
   <details><summary>Đáp</summary>Không. Tin được sinh lúc cảnh báo được tạo, cho những kênh có mặt lúc đó.</details>
3. Vì sao điều kiện mức nằm ở câu ghi, không phải lúc gửi?
   <details><summary>Đáp</summary>Để outbox chỉ có những tin thật sự phải gửi. Lọc lúc gửi thì tin bị bỏ qua vẫn nằm đó, và "còn nợ bao nhiêu" không còn nghĩa gì.</details>
