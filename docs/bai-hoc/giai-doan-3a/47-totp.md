# Bài 47: Mã hai lớp, viết trên `crypto/hmac`

## 1. Ticket này làm gì

Trước ticket này, ai biết mật khẩu của quản trị là vào được. Giờ người dùng đăng ký một ứng dụng sinh mã trên điện thoại ở `/me`, và từ đó phải gõ thêm sáu số. Quản trị (vai trò có `users.write`) **bắt buộc** đăng ký: chưa đăng ký thì không có quyền nào, khoá API của họ cũng không chạy. Mất điện thoại thì có mười mã khôi phục, hoặc `siemctl user mfa-remove <tên>`.

Ba việc đáng học:

- Mã sáu số sinh ra thế nào: cả máy chủ lẫn điện thoại tự tính, không gửi gì cho nhau.
- Một mã chỉ dùng được một lần, kể cả khi hai yêu cầu cùng mã tới cùng một lúc.
- Một bí mật phải **đọc lại được** thì cất thế nào (mật khẩu thì chỉ băm).

```bash
go test -count=1 -run 'TOTP|TestWeb_PasswordThenCode|TestWeb_CodeStep|TestWeb_Enrol|TestWeb_MustEnroll|TestRoutes_Setup' \
  ./internal/auth/ ./internal/api/ ./internal/web/
# Trên PostgreSQL thật (cần make lab-up):
go test -count=1 -tags integration -run 'TOTP|TestWeb_TwoFactor|TestUserCommands_MFARemove|TestLogin_HashChanged' \
  ./internal/auth/ ./internal/web/ ./internal/siemctl/
```

Điều mã hai lớp **không** làm: một trang đăng nhập giả nhận mật khẩu và mã của bạn rồi dùng ngay trong 30 giây vẫn vào được (TD-61). Chống hẳn cần khoá bảo mật (WebAuthn).

## 2. Đi theo một đầu vào

### Sinh một mã (TOTP, RFC 6238)

Điện thoại và máy chủ cùng giữ một khoá 20 byte và cùng nhìn đồng hồ. Lấy khoá mẫu của RFC, lúc 59 giây sau mốc 1970:

```go
// internal/auth/totp.go
secret := []byte("12345678901234567890")     // base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
step := totpStep(time.Unix(59, 0))           // 59 / 30 = 1       ← "bước": đổi mỗi 30 giây

mac := hmac.New(sha1.New, secret)
binary.BigEndian.PutUint64(message[:], step) // 00 00 00 00 00 00 00 01
mac.Write(message[:])
sum := mac.Sum(nil)                          // 75a48a19 d4cbe100 644e8ac1 397eea74 7a2d33ab  (20 byte)

offset := sum[len(sum)-1] & 0x0f             // byte cuối 0xab → 0x0b = 11: kết quả tự chọn chỗ cắt
value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
                                             // c1397eea → bỏ bit dấu → 41397eea = 1094287082
code := value % 1_000_000                    // 287082            ← sáu số trên màn hình điện thoại
```

Không có gì đi qua mạng ngoài sáu số đó. Ai nghe được một mã cũng không suy ngược ra khoá được.

### Đăng ký

`truc-1` mở `GET /me/totp`:

```go
secret := newTOTPSecret()                                  // 20 byte ngẫu nhiên; CHƯA ghi vào bảng nào
plain := append(8 byte hạn (10 phút nữa), secret...)
sealed := a.key.Seal(plain, "totp-enrol", by.UserID)       // khoá bản cài; gắn đúng người này
// trang hiện: mã QR của otpauth://totp/siem-go:truc-1?secret=…, khoá để gõ tay, và ô ẩn sealed
```

Khoá chưa được cất nên mở trang rồi bỏ đi không để lại gì. Người dùng quét mã, gõ **mật khẩu** và **mã ứng dụng đang hiện**:

```go
// Authenticator.Enrol
secret, _ := a.openEnrolment(by.UserID, sealed)     // ô của người khác, quá hạn hay bị sửa → ErrEnrolExpired
a.withPassword(ctx, "user.mfa_enrol", "truc-1", password, from, func(account reserved) error {
    step, err := matchTOTP(secret, "287082", a.now(), -1)   // điện thoại đúng khoá, đúng giờ
    stored := a.key.Seal(secret, "totp", by.UserID)          // ngữ cảnh khác ô ở trang
    return audit.Do(…, func(tx) {
        UPDATE users SET totp_secret = stored, totp_last_step = step … WHERE totp_secret IS NULL
        INSERT recovery_codes (mười băm SHA-256)
        DELETE sessions; addSession(…, passedNow)    // phiên mới, cột mfa_at = now()
    })
})
```

Hỏi lại mật khẩu vì một phiên bị lấy cắp mà cài được mã thì kẻ cắp khoá luôn chủ ra ngoài.

### Đăng nhập: hai yêu cầu

```go
in, _ := s.auth.Login(ctx, "truc-1", password, "/alerts", from)
// in.Session = zero, in.Pending = "kQ3…"      ← mật khẩu đúng KHÔNG cho phiên
// login_steps: (sha256("kQ3…"), truc-1, hết hạn sau 5 phút, "/alerts")
// cookie siem_step_…=kQ3…  → 303 /login/code
```

`pend` cố ý **không** đặt `failed_logins` về 0. Đây là chỗ dễ sai nhất (T-61). Giả sử có đặt, kẻ đã biết mật khẩu làm:

```text
mật khẩu (đếm → 0) → đoán mã → mật khẩu (đếm → 0) → đoán mã → …     không bao giờ bị chậm lại
```

Không đặt thì đếm cứ lên:

```text
mật khẩu 1 → mã sai 2 → mật khẩu 3 → mã sai 4 → mật khẩu 5 → từ đây phải chờ 1, 2, 4 … 60 giây
```

Rồi `POST /login/code`, `CompleteLogin`:

```go
giveBack, wait := a.addresses.Take(from.ClientIP)      // đếm theo địa chỉ, như đăng nhập
pending, found, _ := a.readStep(ctx, sha256(step))     // ai đang chờ; không còn bước → ErrNoStep, không tính cho ai
account, _ := a.reserve(ctx, pending.login)            // đếm theo tài khoản TRƯỚC khi kiểm
second, err := a.checkCode(…, code, pending.lastStep)  // "081804" → bước 60000000; "ABCDE-FGHIJ" → mã khôi phục
audit.Do(…, func(tx) {
    spend(tx, …, second)          // đánh dấu đã dùng; xoá số đếm
    DELETE FROM login_steps …     // bước chờ dùng một lần
    addSession(…, passedNow)      // phiên có mfa_at
    UPDATE users SET last_login_at = now() … RETURNING emergency   // thêm ở ticket 48 (bài 3A-48)
})
```

### Một mã, hai yêu cầu cùng lúc

Kẻ đứng giữa gửi lại mã của bạn đúng lúc bạn gửi. Cả hai đọc `totp_last_step = 59999999` và cả hai thấy mã hợp lệ. Câu ghi quyết ai thắng:

```sql
UPDATE siem.users SET totp_last_step = 60000000, …
WHERE user_id = $1 AND (totp_last_step IS NULL OR totp_last_step < 60000000)
```

PostgreSQL khoá dòng cho yêu cầu tới trước. Yêu cầu tới sau chờ, rồi xét lại điều kiện trên giá trị **mới**: `60000000 < 60000000` là sai, 0 dòng, `ErrDenied`. Không cần mutex trong Go, và vẫn đúng khi có hai tiến trình `api`.

### Lệch giờ

`matchTOTP` nhận bước hiện tại và một bước mỗi phía. Mã khớp một bước **đã qua** xa hơn (tới 5 phút) thì trang nói "giờ lệch nhau". Mã khớp một bước **tương lai** thì chỉ nói "sai": trả lời "lệch giờ" ở đó là bảo người đoán rằng mã này sẽ dùng được sau vài phút.

### Quản trị chưa đăng ký

```go
// internal/auth/principal.go
p := Principal{…, MustEnroll: u.NoSecondFactor && requiresSecondFactor(r)}   // sep: true && true
if !p.MustChangePassword && !p.MustEnroll {
    p.perms = r.Permissions()                                                // bỏ qua → không quyền nào
}
```

Cùng cách với mật khẩu đầu tiên ([bài 3A-43](43-chong-tu-nang-quyen.md)): không quyền nào, và bảng đường chỉ cho mở đường khai `Setup`. Trang khác chuyển về `/me/totp`, REST trả 403. Cờ `Setup` là `FirstPassword` cũ, đổi tên vì giờ nó phục vụ hai việc.

## 3. Khái niệm Go mới

**`crypto/hmac` và `encoding/binary`.** `hmac.New(sha1.New, key)` nhận **hàm tạo** băm, không phải một đối tượng băm: gói `hmac` cần tạo hai cái. Kết quả là `hash.Hash`, tức một `io.Writer`. `binary.BigEndian.PutUint64` là `buf.writeBigUInt64BE` của Node.

SHA-1 đã vỡ về chống đụng độ, nhưng HMAC không dựa vào tính chất đó, và mọi ứng dụng điện thoại mặc định SHA-1. `//nolint:gosec` kèm lý do là để người đọc sau không "sửa" thành SHA-256 rồi mọi người không vào được.

**Kết quả có tên, đọc trong `defer`.**

```go
func (a *Authenticator) CompleteLogin(…) (out CodeLogin, err error) {
    defer func() {
        if errors.Is(err, ErrDenied) { a.denied(…); return }  // ghi kiểm toán, giữ số đếm địa chỉ
        giveBack()                                            // đúng, hay không kiểm được: trả lượt
    }()
```

`err` khai ngay ở chữ ký, nên `defer` đọc được giá trị **cuối cùng** hàm trả về, dù nó `return` ở dòng nào. TypeScript gần nhất là `try … finally`, nhưng `finally` không thấy được lỗi đang bay ra.

**`for range digits`** (Go 1.22): lặp `digits` lần, không cần biến đếm.

**`sync.WaitGroup.Go`** (Go 1.25), trong bài chạy đua:

```go
for _, step := range []logging.Secret{a, b} {
    wg.Go(func() { results <- completeLogin(step) })   // mỗi cái một goroutine
}
wg.Wait()                                              // như await Promise.all
```

Khác `Promise.all`: hai goroutine chạy **thật sự** song song trên hai nhân, nên đua là đua thật, và `-race` soi được.

**Đưa đồng hồ vào qua một trường.** `Authenticator.now` là `time.Now`, bài thử thay bằng đồng hồ đứng yên. Không cần thư viện giả thời gian, và không có `sleep(30s)` trong test.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| Phiên có cờ "đang chờ mã" | Một câu tra phiên quên xét cờ là vào được bằng mật khẩu không. Phiên chờ còn đẩy phiên thật ra khỏi trần 20 |
| Cất bảng "mã đã dùng" | Một cột số bước là đủ: bước chỉ tăng, so một phép, không phải dọn |
| Băm khoá TOTP như mật khẩu | Máy chủ phải tính mã **từ** khoá, nên phải đọc lại được. Vì vậy niêm bằng khoá bản cài (AES-GCM, ngữ cảnh gắn mã người): đọc trộm database không sinh được mã, chép ô của người này sang người khác không mở được |
| Cất khoá ngay khi mở trang đăng ký | Người bỏ dở để lại khoá chưa ai xác nhận, và ai có phiên cũng ghi đè được |
| Ảnh QR PNG ở một đường riêng | Đường đó phải mang khoá trong địa chỉ hay một trạng thái ở máy chủ. SVG nằm trong trang, CSP không phải nới |
| Tự viết bộ mã QR | Nhiều mã (Reed-Solomon, mặt nạ) mà không dạy gì của dự án. Dùng `rsc.io/qr` |
| Cho `keepNext` nhận mọi chuỗi | Đường này tới từ một link người khác gửi. Byte NUL làm câu `INSERT` hỏng, tức một link đủ để nạn nhân không đăng nhập được |

**Cái yếu hơn, nói thẳng:** người đã sai từ năm lần thì giữa mật khẩu và mã phải chờ thêm (mật khẩu đúng cũng là một lần giữ chỗ). Đó là giá của việc không cho đặt lại bộ đếm bằng mật khẩu.

## 5. Thử phá

Mỗi dòng là một chỗ sửa sai đã chạy thật; test đứng tên đỏ.

| Sửa sai | Test đỏ |
|---|---|
| Mật khẩu đúng đặt lại số lần sai của người có mã | `TestTOTP_PasswordDoesNotResetCount_T61` |
| `matchTOTP` bỏ `s > last` | `TestTOTP_Window` |
| Báo lệch giờ cả cho bước tương lai | `TestTOTP_FutureCodeNotRevealed` |
| Nhận lệch ±3 bước thay vì ±1 | `TestTOTP_Window`, `TestTOTP_FutureCodeNotRevealed` |
| Câu ghi không xét `totp_last_step` | `TestTOTP_ReplayRejected` (chỉ phần hai yêu cầu cùng lúc bắt được) |
| Mã khôi phục dùng lại được | `TestTOTP_RecoveryCodesOnce` |
| Câu tra phiên quên xét `mfa_at` | `TestTOTP_SessionWithoutFactorIsDead` |
| Khoá API của quản trị chưa đăng ký vẫn chạy | `TestTOTP_AdminMustEnrol` |
| Quản trị chưa đăng ký vẫn mang quyền | `TestTOTP_AdminMustEnrol`, `TestTOTP_Remove` |
| Bảng đường không chặn `MustEnroll` | `TestRoutes_Setup` |
| Không giới hạn số bước chờ | `TestTOTP_PendingSteps` |
| Đặt lại mật khẩu không xoá bước chờ | `TestTOTP_PendingSteps` |
| Đổi mật khẩu cấp phiên thiếu `mfa_at` | `TestTOTP_ChangePasswordKeepsFactor` |
| Ô niêm của trang đăng ký không gắn người | `TestTOTP_EnrolRefused` |
| Khoá đã cất không gắn người | `TestTOTP_SecretStaysWithItsUser` |
| `keepNext` giữ mọi chuỗi | `TestTOTP_HostileNext` |
| Tạo phiên không xét người vừa bật mã | `TestLogin_HashChangedDuringLogin` |
| Trang mã bỏ `safeNext` | `TestWeb_CodeStep` |
| Trang xét `ErrDenied` trước `ErrClockSkew` | `TestWeb_CodeStep` |
| Vào xong không bỏ cookie bước chờ | `TestWeb_CodeStep` |

Lần đầu, phép "tạo phiên không xét người vừa bật mã" **không** làm test nào đỏ: khe giữa lúc kiểm mật khẩu và lúc tạo phiên rất hẹp. Móc `afterVerify` có sẵn mở khe đó ra cho bài thử, và thêm một dòng vào bảng của `TestLogin_HashChangedDuringLogin` là bắt được.

## 6. Tự kiểm

1. Điện thoại không có mạng. Vì sao mã của nó vẫn đúng?
2. Vì sao mật khẩu đúng không được đặt lại `failed_logins`, còn mã đúng thì được?
3. Hai yêu cầu cùng một mã đều qua `checkCode`. Cái gì chặn cái thứ hai?
4. Vì sao mã của hai phút **trước** được báo "lệch giờ" mà mã của hai phút **sau** thì không?
5. Kẻ sửa được database chép `totp_secret` của mình sang dòng của quản trị. Chuyện gì xảy ra?

<details><summary>Đáp án</summary>

1. Nó chỉ cần khoá (đã quét một lần) và đồng hồ. Mã là hàm của hai thứ đó.
2. Người biết mật khẩu chưa chứng minh được gì thêm khi gõ lại nó. Cho đặt lại thì họ đoán mã không giới hạn. Qua được cả mã mới là chính chủ.
3. Câu `UPDATE … WHERE totp_last_step < $3`: khoá dòng của PostgreSQL xếp hai câu thành trước sau, câu sau thấy giá trị mới và sửa 0 dòng.
4. Mã cũ đã hết giá trị, nói ra không cho ai thêm gì. Mã tương lai sẽ dùng được; xác nhận nó là đưa cho người đoán một chìa.
5. `secretbox.Open` kiểm ngữ cảnh gắn mã người nên không mở được: lỗi máy chủ (503), không phải "sai mã". Nhưng họ vẫn xoá được cột để quản trị phải đăng ký lại: quyền sửa database vốn đã lớn hơn mọi thứ trang web bảo vệ.

</details>
