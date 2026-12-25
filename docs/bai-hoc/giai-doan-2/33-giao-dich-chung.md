# Bài 33. Hai việc, một giao dịch

## 1. Ticket này làm gì

Luật "dò mật khẩu SSH" kêu lúc hai giờ sáng. Cảnh báo nằm trong PostgreSQL, và chỉ ai mở API mới thấy. Từ ticket này, mỗi cảnh báo mới để lại một tin trong hộp thư chờ: luật nào, mức nào, ai, bao nhiêu lần, từ nguồn nào. Mỗi kênh chọn mức thấp nhất mà nó nhận (`-min-severity`).

## 2. Đi theo một đầu vào

Một địa chỉ thử sai mật khẩu 12 lần. Có hai kênh: `mail` nhận từ mức 1, `phone` nhận từ mức 5. Luật mức 4.

```go
commitMark                       // dời mốc của luật; WHERE có thế hệ của quyền
alerts.Record(ctx, install, f)   // → outcome = Created
created = append(created, id)    // ["9f2c…"]
tx.Exec(ctx, tellAlerts, created)
//   alerts (9f2c…, mức 4) × channels (mail 1, phone 5)
//   4 >= 1 → một dòng cho mail
//   4 >= 5 → không có dòng nào cho phone
tx.Commit(ctx)                   // bốn thứ trên cùng hiện ra, hoặc không thứ nào
```

Một phút sau, luật tính lại cùng cửa sổ và thấy 15 lần. `Record` trả `Updated`, `created` rỗng, không câu nào chạy: số đếm trong bảng tăng, và không có tin thứ hai.

## 3. Khái niệm mới

**Truyền `tx`, không truyền `db`.** Trong pgx, `pgx.Tx` và `*pgxpool.Pool` có cùng ba phương thức `Exec`, `Query`, `QueryRow`. Câu lệnh nào chạy trên `tx` thì thuộc giao dịch, chạy trên `s.db` thì là một kết nối khác và một giao dịch khác. Trình biên dịch không phân biệt được hai chuyện đó:

```go
tx.Exec(ctx, tellAlerts, created)    // đúng
s.db.Exec(ctx, tellAlerts, created)  // cũng biên dịch, và sai
```

Dòng dưới còn sai theo cách khó thấy: kết nối kia chưa nhìn thấy cảnh báo, vì giao dịch chưa COMMIT, nên `INSERT … SELECT` chọn được 0 dòng và không báo lỗi nào. TypeORM có đúng cái bẫy này, khi quên dùng `manager` của giao dịch. Cách giữ mình: hàm chạy trong giao dịch nhận `tx` làm tham số và không có đường nào tới `db`. `alert.NewStore(tx)` làm vậy.

**`INSERT … SELECT … CROSS JOIN`.** Tin cho mỗi cặp (cảnh báo mới, kênh nhận mức đó) là một câu lệnh, không phải hai vòng `for` lồng nhau. Danh sách kênh được đọc trong chính câu ghi, nên kênh vừa tắt thì không nhận gì.

**Hai gói thoả thuận qua JSON.** `detect` ghi `{"events": 12}`, `notify` đọc vào `Alert.Events`. Hai gói không import nhau, nên đổi tên trường ở một bên thì mọi thứ vẫn biên dịch, và thư ghi "Số sự kiện: 0". Thứ giữ chúng khớp là một bài test để bên ghi thật ghi, rồi đọc lá thư tới nơi (`TestLetters_FromRealWriters`).

## 4. Vì sao không làm cách khác

- **Gửi thẳng khi luật kêu.** Máy chủ thư chậm 20 giây thì luật chậm 20 giây. Và nếu giao dịch hỏng sau khi thư đã đi, có thư về một cảnh báo không tồn tại.
- **Một vòng quét bảng cảnh báo tìm cái chưa báo.** Cần thêm một cột "đã báo chưa" cho từng kênh. Outbox chính là cột đó, tách ra một bảng.
- **Báo mỗi lần số đếm tăng.** Một đợt dò mật khẩu kéo dài cả đêm thành một tin mỗi phút.
- **Kèm dòng log trong thư.** Thư đi qua máy chủ của người khác và nằm lại ở đó. Mã cảnh báo là đủ để tìm.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| `tellAlerts` chạy trên `s.db` | `TestOutbox_SameTxAsAlert_INV05`: có cảnh báo, không có tin, không có lỗi |
| Báo cả khi số đếm tăng | Cùng bài: tin thứ hai về cùng một cảnh báo |
| Bỏ điều kiện mức | Cùng bài: điện thoại kêu vì một cảnh báo mức 4 |
| Bên ghi đổi `events` thành `count` | `TestLetters_FromRealWriters`: thư ghi "Số sự kiện: 0" |

## 6. Tự kiểm

1. Hộp thư chờ từ chối ghi (thiếu quyền, đĩa đầy). Cảnh báo có được lưu không?
   <details><summary>Đáp</summary>Không, và mốc của luật cũng đứng yên. Lần sau luật tính lại đúng cửa sổ đó. Lưu mà không báo thì không gì báo nó nữa, vì lần sau nó không còn mới.</details>
2. Khai một kênh mới. Nó có nhận tin về các cảnh báo cũ không?
   <details><summary>Đáp</summary>Không. Tin được sinh lúc cảnh báo được tạo, cho những kênh có mặt lúc đó.</details>
3. Vì sao điều kiện mức nằm ở câu ghi, không phải lúc gửi?
   <details><summary>Đáp</summary>Để outbox chỉ có những tin thật sự phải gửi. Lọc lúc gửi thì tin bị bỏ qua vẫn nằm đó, và "còn nợ bao nhiêu" không còn nghĩa gì.</details>
