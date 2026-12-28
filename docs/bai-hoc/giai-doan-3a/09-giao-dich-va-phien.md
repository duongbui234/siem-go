# Bài 3A-09. Đổi mật khẩu và đóng phiên trong một giao dịch

## 1. Ticket này làm gì

Trang `/me` liệt kê các phiên đang mở của bạn (từ đâu, trình duyệt gì, lần cuối), cho đổi mật khẩu và đóng các phiên khác. Đổi mật khẩu thì **mọi** phiên chết, kể cả phiên đang dùng, và trình duyệt đang đổi nhận một phiên mới. Ai đã lấy trộm một phiên trước đó mất nó ngay lúc này.

Kiểm nhanh: mở hai trình duyệt, đổi mật khẩu ở một bên, bên kia tải lại thì về trang đăng nhập.

## 2. Đi theo một đầu vào

`truc-1` có hai phiên: A (đang bấm) và B. Ở A, gõ mật khẩu cũ và hai lần mật khẩu mới rồi bấm "Đổi mật khẩu". `Site.changePassword` (`internal/web/account.go`):

```go
next := r.PostForm.Get("password")          // "con meo nho ngu tren mai nha"
if next != r.PostForm.Get("again") {        // giống nhau: không vào
	s.mePage(w, r, who, 422, "…không giống nhau.")
	return
}
session, err := s.auth.ChangePassword(ctx, who, current, next, origin(w, r))
// who lấy từ cookie của A, không phải từ ô nào trong form
```

`Authenticator.ChangePassword` (`internal/auth/account.go`):

```go
if err := CheckPassword(by.Actor, next); err != nil { // 28 ký tự, đạt: không vào
	return Session{}, err                             // không đạt thì dừng ở đây, chưa tính lần thử nào
}
var fresh Session
err := a.withPassword(ctx, "user.password", by.Actor, current, from, func(account reserved) error {
	// hàm này CHỈ chạy khi mật khẩu cũ đúng; lúc đó account.hash là băm cũ
	hash, err := HashPassword(by.Actor, next)         // băm mới, vẫn trong chỗ băm của lần kiểm
	return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		tx.Exec(ctx, `UPDATE siem.users SET password_hash = $3, failed_logins = 0, retry_at = NULL
		              WHERE user_id = $1 AND password_hash = $2 AND disabled_at IS NULL`, id, oldHash, hash)
		// 1 dòng: đi tiếp. 0 dòng (vừa bị khoá hay siemctl đặt lại mật khẩu): ErrDenied, ROLLBACK
		var batch pgx.Batch
		batch.Queue("DELETE FROM siem.sessions WHERE user_id = $1", id) // xoá cả A lẫn B
		fresh, err = addSession(ctx, tx, &batch, id, from, factor{…})   // phiên C, token mới; giữ lớp hai của phiên cũ (bài 3A-47)
		return audit.Entry{Actor: "truc-1", Action: "user.password", Result: audit.OK}, nil
	})                                                // COMMIT: băm mới, hai phiên mất, phiên C, dòng kiểm toán
})
return fresh, nil
```

Web nhận `fresh`, ghi cookie mới rồi trả `303 /me?changed=1`. Trang đó chỉ còn một phiên. Trình duyệt B gửi cookie cũ, không còn dòng nào khớp, nên về `/login`.

Gõ **sai** mật khẩu cũ thì `withPassword` trả `ErrDenied`, hàm bên trong không chạy, và lần sai được tính đúng như đăng nhập sai: cho tài khoản, cho địa chỉ, và một dòng `user.password` `denied`. Sau 5 lần thì cả mật khẩu đúng cũng phải chờ.

## 3. Khái niệm Go mới

**Truyền "phần còn lại của việc" vào dưới dạng hàm.** Đăng nhập và đổi mật khẩu giống nhau ở đoạn đầu (xin chỗ, đếm, so) và khác ở đoạn sau (tạo phiên, hay đặt mật khẩu). `withPassword` giữ đoạn đầu và nhận đoạn sau làm tham số `then func(reserved) error`. Giống `dataSource.transaction(async (manager) => { … })` trong TypeORM: người gọi đưa việc, hàm bọc lo phần trước và sau.

Vì sao không tách thành `checkPassword(...) (account, error)` rồi gọi việc sau? Vì chỗ băm và `defer` ghi lần bị từ chối phải còn hiệu lực **trong lúc** việc sau chạy. `defer` chạy khi hàm chứa nó thoát; hàm kiểm mà thoát trước thì chỗ băm đã trả rồi, và `ErrDenied` từ câu `UPDATE` bên trong không còn ai ghi.

**Hàm con gán ra ngoài.** `Login` khai `var in SignIn` rồi trong hàm con viết `in.Session, err = a.create(…)`. Hàm con thấy và gán được biến của hàm bao ngoài (closure), như trong TypeScript. Khác một chỗ: `:=` trong hàm con sẽ tạo biến **mới** che biến ngoài, và biến ngoài giữ giá trị rỗng. Vì vậy ở đây là `=`.

**`pgx.Batch`.** Gom nhiều câu gửi một lượt: xoá phiên cũ và chèn phiên mới chỉ tốn một vòng mạng. `addSession` nhận batch đang dở, thêm câu chèn vào cuối rồi gửi, nên mọi việc cấp phiên (đăng nhập, đổi mật khẩu, mã hai lớp) dùng chung một chỗ sinh token.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao bỏ |
|---|---|
| Đổi mật khẩu, xong rồi mới đóng phiên bằng giao dịch thứ hai | Chết giữa hai giao dịch thì mật khẩu đã đổi mà phiên bị lấy trộm vẫn sống, đúng cái người ta đổi mật khẩu để chặn |
| Giữ token của phiên đang dùng | Nếu chính token đó đã lộ thì đổi mật khẩu không đuổi được kẻ cầm nó. `siem_api` cũng không có quyền sửa cột token: chỉ xoá và chèn |
| Không hỏi mật khẩu cũ vì đã đăng nhập | Ai ngồi vào máy bỏ quên, hay cầm cookie, đổi được mật khẩu và giữ luôn tài khoản |
| Đếm riêng số lần sai cho đổi mật khẩu | Thành lối đoán thứ hai, được thêm 5 lần mỗi phút |
| Kiểm luật mật khẩu mới sau khi kiểm mật khẩu cũ | Gõ mật khẩu mới quá ngắn tốn một lần thử của chính mình |
| Cho đóng từng phiên một, form mang mã phiên | Form phải chở định danh phiên, và phải kiểm nó thuộc về người gọi. Một nút "đóng hết phiên khác" đủ cho lúc nghi ngờ |

## 5. Thử phá

Đã thử:

- Bỏ câu xoá phiên trong `ChangePassword`: `TestAccount_ChangePassword` đỏ vì cả phiên đang dùng lẫn phiên khác còn sống.
- Sửa câu đóng phiên để xoá luôn phiên đang dùng: `TestAccount_Sessions` đỏ.
- Dời `CheckPassword` vào sau lần kiểm mật khẩu cũ: `TestAccount_ChangePasswordRefused` đỏ vì `failed_logins` thành 1.
- Hai cửa sổ trình duyệt thật: đổi ở một bên, bên kia tải lại thì về `/login?next=%2Fme`; sổ kiểm toán có `user.password` `denied` rồi `ok`, và `auth.close_sessions` mang `{"closed":1}`.

## 6. Tự kiểm

1. Đúng lúc bạn đổi mật khẩu thì quản trị chạy `siemctl user disable truc-1`. Mật khẩu mới có được ghi không?

<details><summary>Đáp án</summary>

Câu `UPDATE` đầu giao dịch đòi `disabled_at IS NULL` và khoá dòng người đó. `disable` commit trước thì `UPDATE` trúng 0 dòng: không đổi gì, không phiên mới. Giao dịch đổi mật khẩu chạy trước thì `disable` phải chờ nó commit, rồi xoá cả phiên mới. Đằng nào người bị khoá cũng không còn phiên.
</details>

2. Đóng phiên khác khi chỉ có một phiên: sổ kiểm toán có thêm dòng không?

<details><summary>Đáp án</summary>

Không. `DELETE` trúng 0 dòng, hàm trả `audit.ErrNoChange`, `audit.Do` huỷ giao dịch và trả `nil`.
</details>
