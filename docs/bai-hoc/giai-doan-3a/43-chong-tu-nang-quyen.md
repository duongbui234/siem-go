# Bài 43: Không cấp được thứ mình không có

## 1. Ticket này làm gì

Đến trước ticket này, thêm người và đổi vai trò chỉ làm được bằng `siemctl` trên máy chủ. Giờ có ba trang: `/admin` (người, vai trò, khoá API), `/me` (khoá API của chính mình) và `/audit` (xem kiểm toán).

Đưa việc quản trị lên web là mở một đường nâng quyền mới. `siemctl` không phải lo chuyện đó: ai chạy được nó thì đã cầm database. Trang web thì phải trả lời ba câu:

- Người này có được đưa cho người khác **đúng những quyền đó** không?
- Người mới nhận mật khẩu do người khác đặt: bao giờ thì chỉ còn họ biết nó?
- Vai trò `siem_api` giờ ghi được bảng `users`: database còn chặn được gì nếu mã sai?

```bash
go test -count=1 -run 'CanGrant|FirstPassword|TestRoutes_Setup|TestWeb_Admin|TestWeb_Audit' ./internal/auth/ ./internal/api/ ./internal/web/
# Trên PostgreSQL thật (cần make lab-up):
go test -count=1 -tags integration -run 'TestDirectory|TestUsers_LastAdmin' ./internal/auth/ ./internal/web/
```

## 2. Đi theo một đầu vào

### Một người cấp quá tay

Vai trò `helpdesk` có `{users.write, alerts.read}`, chỉ xem nguồn `web`. Người `giup-1` mang vai trò đó tạo một người vai trò `analyst`. (Hôm nay chỉ `admin` có `users.write` và không lệnh nào tạo ra `helpdesk`; test viết thẳng vai trò vào bảng. Luật này dành cho vai trò mới sau này.)

```go
// internal/web/web.go: đường POST /admin/users đòi users.write → giup-1 có, cho qua
password, err := s.people.CreateUser(ctx, who, origin, "moi-1", "analyst")
```

Trong `Directory.CreateUser` (`internal/auth/directory.go`):

```go
password := firstPassword("moi-1")             // "K7QJ2M…", 20 ký tự
hash, err := HashPassword(login, password)     // băm TRƯỚC giao dịch: chậm, không giữ khoá dòng
err = d.change(ctx, by, …, func(tx pgx.Tx, s *Store) (any, error) {
    s.CreateUser(ctx, "moi-1", "analyst", hash)         // đã INSERT, chưa commit
    tx.Exec(… must_change_password = true …)
    return …, grantable(ctx, s, by, "analyst")          // đọc vai trò analyst trong chính giao dịch này
})
```

`grantable` gọi `Principal.CanGrant` (`internal/auth/principal.go`):

```go
if r.ID == RoleAdmin && p.Role != RoleAdmin { … }   // analyst không phải admin: đi tiếp
for _, perm := range r.perms {
    if !p.Allows(perm) {                            // "alerts.triage": giup-1 không có
        return false                                // → ErrCannotGrant
    }
}
```

Lỗi đi ra khỏi hàm trong giao dịch, nên **cả `INSERT` cũng bị lùi**. Sau đó, ngoài giao dịch:

```go
if errors.Is(err, ErrCannotGrant) || errors.Is(err, ErrNotGranted) {
    d.denials.Denied(ctx, by.Actor, entry)          // dòng kiểm toán "giup-1 user.create moi-1 denied"
}
```

Trang trả 403. Bảng `users` không có `moi-1`.

Đường đòi `users.write`, nhưng `users.write` chỉ nói "được vào trang quản người", không nói "cho được gì". Câu thứ hai phải hỏi trên **thứ sắp cho đi**.

### Người đích được nâng ngay giữa chừng

`giup-1` khoá `truc-web`, một người trong tầm. Cùng lúc một quản trị nâng `truc-web` lên `admin`.

```go
touchable(ctx, s, by, "truc-web")        // đọc: xem-web → được. Đọc thường, không khoá dòng
s.SetDisabled(ctx, "truc-web", true)     // SELECT … FOR UPDATE: ĐỨNG CHỜ giao dịch của quản trị
                                         // quản trị commit → chạy tiếp trên dòng mới
return nil, touchable(ctx, s, by, login) // đọc lại: admin → ErrCannotGrant → lùi cả việc khoá
```

Kiểm lần đầu để trả đúng câu từ chối. Không có nó thì khoá quản trị cuối sẽ ra "không khoá được quản trị cuối" trước khi ai hỏi người làm có quyền không. Kiểm lần hai, khi dòng đã khoá, mới là thứ chặn thật. `TestDirectory_TargetRaisedMidway_T51` dựng đúng thứ tự này.

### Người mới đăng nhập lần đầu

Quản trị tạo `truc-3`. Trang trả **200** kèm mật khẩu, một lần, không chuyển hướng (bài 41). `truc-3` đăng nhập bằng nó:

```go
// internal/auth/principal.go
p := Principal{…, MustChangePassword: u.MustChangePassword}   // true
if !u.MustChangePassword {
    p.perms = r.Permissions()                                 // bỏ qua → không quyền nào
}
```

`truc-3` mở `/`:

```go
// internal/api/route.go, chỗ kiểm quyền duy nhất
unfinished := err == nil && perm != auth.Public && (who.MustChangePassword || who.MustEnroll) && !route.Setup
//            true          SignedIn               true                                               true → unfinished
if err != nil || unfinished || !who.Allows(perm) {
    gate.Refuse(w, r, who, err)          // trang: 303 về /me ; REST: 403
```

Đường khai `Setup` (lúc ticket này viết tên là `FirstPassword`): xem `/me`, đổi mật khẩu, đăng xuất; [bài 3A-47](47-totp.md) thêm trang đăng ký mã hai lớp. Họ đổi mật khẩu, cờ tắt, yêu cầu kế tiếp đã đủ quyền. Từ đó quản trị không còn biết mật khẩu.

Hai lớp vì hai kiểu quên khác nhau. Quên chặn một đường mới: đường đó vẫn từ chối, vì người này không có quyền nào. Đường chỉ đòi "đã đăng nhập" thì quyền không chặn được, nên cần cờ ở bảng đường.

Quá 72 giờ chưa đổi: câu đăng nhập và câu tra phiên đều thêm `password_expires_at > now()`, nên mật khẩu đó thành mật khẩu sai.

## 3. Khái niệm Go mới

**Channel làm cờ đếm (semaphore).** Băm argon2id tốn 19 MiB RAM một lần. Mười yêu cầu "Thêm" cùng lúc là mười lần chừng đó.

```go
hashing: make(chan struct{}, 1)      // ống chứa được đúng một phần tử

select {
case d.hashing <- struct{}{}:        // gửi được → tới lượt mình
case <-ctx.Done():                   // trình duyệt bỏ đi trong lúc chờ → thôi
    return "", ctx.Err()
}
hash, err := HashPassword(login, password)
<-d.hashing                          // nhả chỗ
```

TypeScript chạy một luồng nên thường không nghĩ tới; gần nhất là `p-limit(1)`. Điểm khác: `select` chờ **hai** việc một lúc, cái nào tới trước thì làm, nên người chờ huỷ được.

**Trường không xuất như một cái khoá.** `Principal.perms` viết thường: chỉ gói `auth` điền được. Gói `web` cầm `Principal`, đọc `Allows`, nhưng không thể tự nhét thêm quyền; trình biên dịch chặn. `private readonly` của TypeScript chỉ chặn lúc kiểm kiểu, `as any` là qua.

**Lỗi bọc lỗi.**

```go
var ErrSamePassword = fmt.Errorf("%w: it is the current one", ErrBadPassword)

errors.Is(err, ErrSamePassword)   // true: trang nói "trùng mật khẩu đang dùng"
errors.Is(err, ErrBadPassword)    // cũng true: chỗ cũ chỉ biết "mật khẩu không đạt" vẫn đúng
```

Giống `class SamePassword extends BadPassword` rồi `instanceof`, nhưng không cần lớp.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| Chỉ kiểm `users.write` ở đường | Ai có nó tự tạo được một `admin` rồi đăng nhập bằng tài khoản đó. |
| Kiểm trước, mở giao dịch ghi sau | Vai trò đổi được giữa hai bước. |
| Quản trị tự gõ mật khẩu đầu | Ra mật khẩu yếu hoặc dùng lại cho mọi người. |
| Gửi link mời qua email | Đòi máy chủ thư và thêm một loại token phải canh hạn. Đưa tay mật khẩu đầu là đủ cho một tổ chức. |
| REST để quản người | Khoá API lộ sẽ tạo được người. Chỉ phiên trình duyệt làm được. |
| Chỉ chặn người chưa đổi mật khẩu ở bảng đường | Quên một lớp là lọt. |
| Việc nền kiểm chuỗi kiểm toán, trang đọc kết quả | Đo 62 ms cho 50.000 dòng: kiểm khi mở trang, nhớ 1 phút, là đủ. Bảng lớn hẳn thì làm lại (TD-59). |

Database vẫn giữ phần của nó dù mã sai: `siem_api` được sửa đúng những cột cần sửa; `siem_app` (đọc log lạ) không thấy bảng người nào (T-05); trigger chặn khôi phục khoá đã thu hồi.

Còn một lỗ biết trước: người tạo tài khoản đăng nhập được bằng mật khẩu đầu **trước** người nhận rồi tự đổi. Họ không được thêm quyền nào, vì chỉ cho được thứ mình có, nhưng việc họ làm sẽ mang tên người mới. Người nhận thấy mật khẩu đầu không vào được; dòng `user.create` và `auth.login` trong kiểm toán cho thấy ai làm.

## 5. Thử phá

Mỗi phép sửa đúng một chỗ, chạy lại test, rồi trả tệp về như cũ. Đã chạy thật.

Lượt đầu có **năm phép không làm test nào đỏ**. Đó là phần đáng đọc nhất:

| Sống sót | Hoá ra là | Sửa |
|---|---|---|
| Bỏ luật "chỉ `admin` giao `admin`" | Test dùng người thiếu vài quyền, nên vòng kiểm quyền đã chặn hộ | Thêm người có **đủ** mọi quyền mà không phải `admin` |
| Đổi vai trò không kiểm vai trò cũ | `touchable` ở đầu hàm chặn hộ; lớp sau chỉ có tác dụng khi chạy đua | Test giữ khoá dòng để dựng đúng cuộc đua |
| Khoá người không kiểm lại sau khi ghi | Như trên | Như trên |
| Khoá API tạo được khoá | Khoá trong test thiếu `apikeys.own`, nên điều kiện kia chặn hộ. `siemctl` cấp được khoá **có** quyền đó | Test bằng khoá như vậy |
| `Directory` không kiểm quyền của khoá mới | Mã thừa: `Store.CreateKey` đã kiểm, bằng bản quyền mới hơn | Xoá mã |

Sau khi sửa:

| Sửa | Test đỏ |
|---|---|
| Bỏ luật chỉ admin giao admin | `TestPrincipal_CanGrant_T51` |
| Bỏ kiểm từng quyền | `TestPrincipal_CanGrant_T51` |
| Bỏ kiểm phạm vi nguồn | `TestPrincipal_CanGrant_T51`, `TestDirectory_CannotGrant_T51` |
| Người chưa đổi mật khẩu vẫn mang quyền | `TestPrincipal_CanGrant_T51`, `TestDirectory_FirstPassword` |
| Tạo người không kiểm cấp quyền | `TestDirectory_CannotGrant_T51` |
| Khoá người không kiểm trước | `TestDirectory_CannotGrant_T51` |
| Sửa vai trò không kiểm bản cũ | `TestDirectory_CannotGrant_T51` |
| Đổi vai trò không kiểm vai trò cũ | `TestDirectory_TargetRaisedMidway_T51` |
| Khoá người không kiểm lại | `TestDirectory_TargetRaisedMidway_T51` |
| Khoá API tạo được khoá | `TestDirectory_Keys` |
| Thu hồi khoá người khác không cần quyền | `TestDirectory_Keys` |
| Đăng nhập không xét hạn mật khẩu đầu | `TestDirectory_FirstPasswordExpires` |
| Phiên không xét hạn | `TestDirectory_FirstPasswordExpires` |
| Khoá của người chưa đổi mật khẩu vẫn chạy | `TestDirectory_FirstPasswordExpires` |
| Cho đổi sang chính mật khẩu đang dùng | `TestDirectory_FirstPassword` |
| Bảng đường không chặn người chưa đổi | `TestRoutes_Setup`, `TestWeb_FirstPassword_OnlyChangeAndLogout` |
| Database cho khôi phục khoá đã thu hồi | `TestRoles_UnrevokeRefused_T54` |
| Kiểm chuỗi mỗi lần mở trang | `TestAudit_SearchAndCheck` |
| Vai trò mới không chọn phạm vi thành mọi nguồn | `TestWeb_Admin_Forms` |
| Chuỗi gãy không hiện dải đỏ | `TestWeb_Audit_Page` |

## 6. Tự kiểm

1. `giup-1` có `users.write`. Vì sao từng đó chưa đủ để tạo một `analyst`?
2. Vì sao `SetDisabled` hỏi `touchable` hai lần? Bỏ lần nào thì mất gì?
3. Người còn mật khẩu đầu đã không có quyền nào. Sao bảng đường vẫn cần cờ `Setup`?
4. Trang `/audit` báo "chuỗi liền". Điều gì nó **không** chứng minh?

<details>
<summary>Đáp án</summary>

1. `users.write` mở được trang, không nói cho được gì. `analyst` có `alerts.triage`, `giup-1` không có, nên cho đi là tạo ra quyền mình không có.
2. Lần đầu chạy trước mọi luật khác, để người thiếu quyền nhận đúng lời từ chối. Lần hai chạy khi dòng người đích đã khoá, bắt được việc họ vừa được nâng. Bỏ lần đầu: câu trả lời sai. Bỏ lần hai: hổng khi chạy đua.
3. Có đường chỉ đòi "đã đăng nhập" (`SignedIn`); không quyền nào vẫn qua được. Cờ chặn cả các đường đó.
4. Dòng bị xoá ở **cuối** và chuỗi bị viết lại toàn bộ. Phần còn lại vẫn khớp nhau. Muốn phát hiện phải giữ mã băm cuối ở một chỗ ngoài database.

</details>
