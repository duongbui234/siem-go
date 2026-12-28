# Bài 52: Nhận ra người cũ, và tin `amr` tới đâu

## 1. Ticket này làm gì

Người đang đăng nhập bằng mật khẩu chuyển sang tài khoản công ty mà giữ tên, vai trò và lịch sử. Quản trị nối bằng tay:

```bash
bin/siemctl user link truc-1 -subject <mã từ kiểm toán> -config <tệp cấu hình của api>
```

Bật OIDC rồi thì chỉ tài khoản khẩn cấp còn dùng mật khẩu. Người đã đăng ký mã hai lớp chỉ được bỏ qua bước gõ mã khi nhà cung cấp nói đã hỏi hai lớp.

```bash
go test -count=1 -run TestMFATrusted ./internal/auth/
go test -count=1 -tags integration -run 'TestOIDC_(SameLoginNotLinked|SecondFactor|PasswordOff|ProviderDown)' ./internal/auth/
```

## 2. Đi theo một đầu vào

`truc-1` là người cũ: vai `analyst`, có mật khẩu. Ở nhà cung cấp cũng có một `truc-1`, `sub = "sub-truc"`.

### Lần bấm đầu: bị từ chối

```go
// internal/auth/oidc.go, enter
person, found, err := findLinked(ctx, tx, c.Issuer, c.Subject) // chưa ai mang (issuer, "sub-truc") → found = false
role, mapped := roleFor(a.sso.rules, c.Groups)                 // ["soc"] → "analyst", true
…
case !found:
	person, err = createLinked(ctx, tx, c, role)
	// INSERT … ON CONFLICT DO NOTHING: tên "truc-1" đã có người → không chèn được
	// → refusal{"name_taken"}; cả giao dịch lùi
```

Trang chỉ nói "Bạn không có quyền vào". Kiểm toán ghi:

```text
unknown auth.oidc unknown denied {"reason":"name_taken","subject":"sub-truc","username":"truc-1"}
```

### Quản trị nối

```go
// internal/auth/link.go, LinkOIDC("truc-1", "https://id.lab.example", "sub-truc")
id, emergency, was, err := lockLink(ctx, tx, login) // SELECT … FOR UPDATE: khoá dòng tới COMMIT
switch {
case err != nil:                                    // có người đó → không
case emergency:                                     // không phải tài khoản khẩn cấp → không
case was.subject == subject && was.issuer == issuer: // chưa nối → không
case was.subject != "":                             // → không
}
changed = true
tx.Exec(ctx, "UPDATE siem.users SET oidc_issuer = $2, oidc_subject = $3 WHERE user_id = $1", …)
dropFirstPassword(ctx, tx, id)  // truc-1 đã tự đặt mật khẩu → câu này không đụng dòng nào
return endSessions(ctx, tx, login) // phiên mật khẩu đang mở của truc-1 chết cùng giao dịch
```

`siemctl` bọc lời gọi này trong `audited`, nên dòng `user.link` và thay đổi cùng được ghi hoặc cùng không.

### Lần bấm sau: vào đúng người cũ

```go
person, found, err := findLinked(ctx, tx, c.Issuer, c.Subject) // found = true, person.login = "truc-1", cùng user_id cũ
…
case len(a.sso.rules) > 0 && role != person.role: // "analyst" == "analyst" → không
…
trusted := mfaTrusted(c.AMR)    // Dex không gửi amr → false
if person.totp && !trusted {    // truc-1 chưa đăng ký mã → không vào nhánh này
	…
} else {                        // last_login_at, rồi phiên mới
```

Vì sao không tự nối ngay ở lần bấm đầu, khi tên và email đều khớp? Vì "khớp tên" chỉ chứng minh rằng **có ai đó ở nhà cung cấp đặt được tên đó**. Ở nhiều hệ, người dùng tự sửa `preferred_username` được; email thì được cấp lại cho người mới. Tự nối theo tên là trao tài khoản `sep` cho người đầu tiên đổi tên mình thành `sep`. Đường nối tay đặt một con người vào giữa, người biết `sub-truc` ứng với ai.

### Một quản trị đã đăng ký mã: `amr` quyết định

`amr` (authentication methods references) là một mảng trong ID token nói người đó **vừa chứng minh bằng cách nào**: `pwd` mật khẩu, `otp` mã, `hwk` khoá cứng, `mfa` "đã nhiều hơn một lớp".

```go
// internal/auth/oidc.go
func mfaTrusted(amr []string) bool {
	if slices.Contains(amr, "mfa") { // ["mfa"] → true
		return true
	}
	// ["pwd","otp"] → true; ["otp"] → false; ["otp","sms"] → false; nil → false
	return slices.Contains(amr, "pwd") && slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(secondKinds, m) })
}
```

`["hwk"]` một mình bị coi là chưa đủ, dù khoá cứng mạnh: nó nói "đã cầm khoá", không nói còn hỏi gì nữa. Sai về phía này chỉ tốn một lần gõ mã; sai về phía kia là mở quyền quản trị bằng một lớp.

`sep` có `amr = ["pwd"]` và đã đăng ký mã:

```go
if person.totp && !trusted {                              // true && !false → vào
	in.Pending = queueStep(&batch, person.id.String(), next, true, refresh) // bước chờ: oidc = true, kèm refresh token (bài 53)
	entry.Detail = map[string]string{"second_factor": "code_needed"}
	// không có phiên, không ghi last_login_at: chưa vào
}
```

Trang hỏi mã, `CompleteLogin` kiểm, rồi mới tạo phiên và ghi `{"second_factor":"totp","via":"oidc"}`.

`CompleteLogin` còn hỏi bước chờ từ đâu ra:

```go
if pending.oidc && a.sso == nil || !pending.oidc && a.sso != nil && !pending.emergency {
	return CodeLogin{}, ErrNoStep
}
```

Không có dòng này thì người gõ mật khẩu ngay trước lúc bật OIDC vẫn đi hết được đường vừa bị đóng.

## 3. Khái niệm Go mới

**Closure để hai đường dùng chung phần khó.** `Enrol` (`internal/auth/twofactor.go`) có hai đường: người có mật khẩu phải gõ lại nó, người không có thì không. Phần ghi giống nhau nên nằm trong một biến kiểu hàm, bắt sẵn `ctx`, `by`, `secret`, `codes`:

```go
bind := func(id string, hash *string, totp bool, until lifetime) error { … fresh, err = addSession(…) … }

if by.NoPassword {
	err = bind(by.UserID.String(), nil, false, lifetime{notAfter: by.expires})
} else {
	err = a.withPassword(ctx, …, func(account reserved) error {
		hash := string(account.hash)
		return bind(account.id, &hash, account.totp, lifetime{})
	})
}
```

Giống arrow function trong TypeScript. Khác một chỗ đáng nhớ: `bind` **gán** vào biến `fresh` của hàm ngoài; Go bắt biến theo tham chiếu, và trình biên dịch không cản nếu bạn lỡ viết `fresh :=` làm ra một biến mới bên trong.

**`*string` để nói "không có".** `hash == nil` đi xuống SQL thành `NULL`, và câu `UPDATE` phân nhánh theo đó: `$2::text IS NULL AND NOT emergency OR password_hash = $2`. TypeScript có `string | null`; Go dùng con trỏ, vì zero value của `string` là `""` chứ không phải "không có".

**Zero value có nghĩa.** `lifetime{}` là "sống đủ 12 giờ, không trần nào":

```go
type lifetime struct {
	life     time.Duration // zero là SessionLife
	notAfter time.Time     // phiên không sống quá mốc này; zero là không chặn
}
```

Người gọi không quan tâm thì viết `lifetime{}`, giống `{}` cho một object toàn trường tuỳ chọn. Chỗ dùng phải dịch zero ra đúng nghĩa: `addSession` lấy `cmp.Or(until.life, SessionLife)` (giá trị khác zero đầu tiên, gần với `??` của TypeScript), và đổi `notAfter` zero thành `NULL` trước khi gửi, vì `least()` của PostgreSQL bỏ qua `NULL`. Gửi thẳng zero của `time.Time` là gửi năm 0001, và phiên chết ngay lúc sinh.

## 4. Vì sao không làm cách khác

**Tự nối theo email đã xác minh (`email_verified`).** Nhiều sản phẩm làm vậy. Nó đúng khi chỉ có một nhà cung cấp do chính bạn quản và email không bao giờ cấp lại. siem-go không kiểm được hai điều đó, và cái giá khi sai là tài khoản quản trị. Nối tay mất một lệnh cho mỗi người, làm một lần.

**Tắt đăng nhập mật khẩu bằng cách xoá mọi băm khi bật OIDC.** Đổi ý thì ai cũng phải đặt lại mật khẩu, và một lỗi cấu hình thành mất dữ liệu. Ở đây bật hay tắt chỉ đổi một điều kiện trong câu giữ chỗ lần thử:

```sql
AND (NOT $2::boolean OR emergency)   -- $2 = OIDC đang bật
```

Người thường không qua được điều kiện, nên được so với băm giả, tốn đúng một phép băm, và nhận đúng câu "sai tên hoặc mật khẩu". Kẻ dò tên không biết được bản cài đang bật gì.

**Trả lỗi "hãy dùng tài khoản công ty".** Dễ cho người dùng hơn, nhưng nói cho kẻ dò biết tên nào có thật. Trang `/login` đã có sẵn liên kết OIDC.

**Cho đăng ký mã không mật khẩu ở bất kỳ phiên nào.** Gõ lại mật khẩu vốn để phiên bị lấy cắp không gắn được điện thoại của kẻ cắp. Người không có mật khẩu thì thay bằng "phiên mới tạo trong 10 phút". Yếu hơn gõ mật khẩu: kẻ lấy được cookie trong 10 phút đầu vẫn gắn được.

## 5. Thử phá

Cả ba đã thử; sửa xong nhớ trả lại.

1. Trong `mfaTrusted`, bỏ `slices.Contains(amr, "pwd") &&`. `TestMFATrusted` đỏ ở "chỉ mã", "chỉ khoá cứng" và "hai thứ không có mật khẩu".
2. Trong `reserveAttempt`, đổi `AND (NOT $2::boolean OR emergency)` thành `AND ($2::boolean IS NOT NULL)`. `TestOIDC_PasswordOffWhenOn` đỏ: mật khẩu đúng của `truc-1` lại vào được dù OIDC bật.
3. Trong `LinkOIDC`, thay `return endSessions(ctx, tx, login)` bằng `return nil`. `TestOIDC_SameLoginNotLinked_T53` đỏ: nối xong mà phiên mật khẩu cũ còn sống, tức là ai đang giữ phiên đó vẫn làm việc dưới tên người vừa được nối.

## 6. Tự kiểm

1. Ở nhà cung cấp có người đổi `preferred_username` thành `sep`, trùng quản trị của siem-go. Họ bấm đăng nhập. Chuyện gì xảy ra?
2. Token có `amr = ["otp", "sms"]`. Người này đã đăng ký mã. Họ thấy gì?
3. Vì sao tài khoản khẩn cấp không nối được?
4. Phiên mật khẩu mở trước lúc bật OIDC thì sao?

<details>
<summary>Đáp án</summary>

1. Từ chối `name_taken`, có dòng kiểm toán. Tài khoản `sep` không đổi. Chỉ khi quản trị gõ `user link sep -subject <của họ>` thì mới nối, nên phải kiểm đúng người trước.
2. Trang hỏi mã của siem-go. Hai thứ đó không kèm mật khẩu và không có `mfa`.
3. Nó là đường vào khi nhà cung cấp chết. Nối nó vào nhà cung cấp là làm nó chết cùng lúc; ràng buộc `users_emergency_no_oidc` giữ điều đó ở database.
4. Sống tới hết hạn, tối đa 12 giờ, nhưng không đổi được mật khẩu nữa. Nối người đó thì phiên đóng ngay.

</details>
