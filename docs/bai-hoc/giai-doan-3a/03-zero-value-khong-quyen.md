# Bài 3A-03. Giá trị zero không có quyền gì

## 1. Ticket này làm gì

`siemctl` tạo được vai trò và người, đặt mật khẩu, khoá, mở khoá. Chưa đăng nhập được ở đâu. Mật khẩu chỉ lưu dạng băm Argon2id. Thử trên bản đã `migrate up` và có nguồn `thu`:

```text
$ siemctl role create truc-may -like analyst -source thu
created role truc-may
$ printf 'mot cau khac cung dai\n' | siemctl user create truc-1 -role truc-may -password-stdin
created truc-1
$ siemctl role list
ROLE      BUILT-IN  PERMISSIONS                SOURCES
admin     yes       alerts.read,alerts.triage  all
analyst   yes       alerts.read,alerts.triage  all
truc-may  no        alerts.read,alerts.triage  thu
viewer    yes       alerts.read                all
$ siemctl user disable admin-1
siemctl: user "admin-1": this is the last active admin; make someone else an admin first
```

Gõ tay thì bỏ `-password-stdin`: lệnh hỏi hai lần và không hiện chữ.

## 2. Đi theo một đầu vào

Đầu vào: `printf 'mot cau khac cung dai\n' | siemctl user create " Truc-1" -role truc-may -password-stdin`.

`parseUser` (`internal/siemctl/user.go`) đọc dòng lệnh, chưa nối đi đâu:

```go
cmd.login = auth.NormaliseLogin(args[1]) // " Truc-1" → "truc-1"
// …
if err := auth.CheckLogin(cmd.login); err != nil { // khớp mẫu và khác "unknown" → không vào
```

`runUser` nối PostgreSQL, rồi kiểm những gì đọc được **trước khi** hỏi mật khẩu:

```go
case "create":
	if _, err := store.Role(ctx, cmd.role); err != nil { // truc-may có → không vào
	// …
	if _, err := store.User(ctx, cmd.login); err == nil { // chưa có: err bọc ErrNotFound → đi tiếp
```

`newPassword` đọc một dòng từ ống. `readLine` chỉ cắt `\n`, **không** cắt khoảng trắng:

```go
text, err := in.readLine(ctx, maxPasswordInput) // "mot cau khac cung dai"
// …
return logging.Secret(text), auth.CheckPassword(login, logging.Secret(text))
// 21 ký tự (15..128), không chứa "truc-1", nhiều hơn 4 ký tự khác nhau → nil
```

`HashPassword` (`internal/auth/password.go`) băm với muối mới:

```go
salt := make([]byte, saltBytes) // 16 byte
_, _ = rand.Read(salt)
key := argon2.IDKey(canonical(password), salt, argonTime, argonMemory, argonThreads, keyBytes) // ~20 ms, 19 MiB
// → "$argon2id$v=19$m=19456,t=2,p=1$<muối base64>$<32 byte base64>"
```

Bây giờ mới mở giao dịch, qua `audited` (bài 3A-02):

```go
case "create":
	e.Detail = map[string]string{"role": cmd.role}              // {"role":"truc-may"}: không có mật khẩu
	_, err = store.CreateUser(ctx, cmd.login, cmd.role, hash)  // store := auth.NewStore(tx) → savepoint
```

Sau này ai đó hỏi "truc-1 được gì", `Store.Role` đọc dòng `truc-may` và `newRole` (`internal/auth/permission.go`) dựng câu trả lời:

```go
// stored = ["alerts.read","alerts.triage"], sources = ["thu"], builtin = false
r := Role{ID: id, Builtin: builtin, Scope: contract.OnlySources(sources)} // chỉ thấy "thu"
if sources == nil { /* không vào: cột không NULL */ }
if builtin { /* không vào */ }
for _, p := range permissions { // duyệt quyền MÀ BẢN NÀY BIẾT, không duyệt chuỗi trong bảng
	if slices.Contains(stored, string(p)) {
		r.perms = append(r.perms, p) // alerts.read, rồi alerts.triage
	}
}
```

`r.Scope.Covers([]string{"thu"})` ra `true`; `Covers([]string{"thu", "web"})` ra `false`: phải được xem **tất cả** nguồn góp vào.

## 3. Khái niệm Go mới

**Thiết kế cho giá trị zero.** Go luôn cho phép viết `var r auth.Role` hay `contract.Scope{}` mà không gọi hàm nào: mọi trường bằng zero. TypeScript cũng có `{} as Role`, nhưng đó là ép kiểu cố ý; ở Go nó xảy ra mỗi khi quên gán. Nên phải tự hỏi: **giá trị quên gán nghĩa là gì?** Ở đây là "không được gì":

```go
type Scope struct {
	all     bool     // false
	sources []string // nil → không nguồn nào
}
```

Nếu viết ngược, `sources == nil` nghĩa là "mọi nguồn", thì mỗi chỗ quên là một lỗ rò. Bảng `siem.roles` lại dùng `NULL` cho "mọi nguồn", nên `newRole` là chỗ duy nhất dịch nghĩa đó.

**Trường riêng (chữ thường).** `Scope.all` và `Role.perms` không được xuất. Gói khác không viết được `contract.Scope{all: true}` hay gán `role.perms`. Khác `private` của TypeScript ở hai điểm: ranh giới là **gói** chứ không phải lớp, và trình biên dịch chặn thật, không có `as any` để lách.

**`append([]string{}, s...)` để không bao giờ ra `nil`.** Slice `nil` và slice rỗng in giống nhau, `len` đều bằng 0, nhưng pgx gửi `nil` thành `NULL` còn rỗng thành `'{}'`. Trong SQL, `x <@ NULL` không ra "sai" mà ra `NULL`. `Scope.Sources` luôn trả slice khác `nil`.

**Argon2id và chuỗi PHC.** `argon2.IDKey(mật khẩu, muối, vòng, KiB, luồng, độ dài)` cố ý tốn RAM, để kẻ lấy được bảng không thử hàng tỉ mật khẩu bằng GPU. Tham số nằm ngay trong chuỗi lưu, nên bản sau tăng chúng thì mật khẩu cũ vẫn kiểm được. NestJS thường dùng gói `argon2`, giấu phần này; ở Go ta tự ghép và tự tách chuỗi, nên `parseHash` phải chặn trần: `IDKey` xin đúng số RAM được bảo, và **hoảng** khi số vòng bằng 0.

**`subtle.ConstantTimeCompare`.** `bytes.Equal` dừng ở byte lệch đầu tiên, nên giờ chạy lộ ra khớp được bao nhiêu. Hàm này luôn so hết. Giống `crypto.timingSafeEqual` của Node.

**Unicode NFC.** Chữ "ậ" có thể là một mã (`U+1EAD`) hoặc ba mã ghép (`a` + dấu nặng + dấu mũ). Nhìn như nhau, khác byte, nên băm khác. `norm.NFC.Bytes` (gói `golang.org/x/text/unicode/norm`) đưa về dạng ghép sẵn trước khi băm, cả lúc đặt lẫn lúc kiểm. Giống `s.normalize('NFC')` của JavaScript.

**`errors.AsType[T]`.** Bản generic của `errors.As` (Go 1.26): `pgErr, ok := errors.AsType[*pgconn.PgError](err)`, không phải khai biến trước.

## 4. Vì sao không làm cách khác

- **Ghi quyền của `admin` vào bảng.** Bản sau thêm quyền mới thì phải viết migration, quên là quản trị thiếu quyền. Quyền dựng sẵn nằm trong mã (`builtinPermissions`) thì có ngay. Vai trò tự tạo thì ngược lại, ghi từng quyền: quyền mới **không** tự đến với nó.
- **Đếm quản trị rồi mới sửa, không khoá.** Hai quản trị khoá nhau cùng lúc đều đếm thấy "còn người kia" và cùng làm. `keepAnAdmin` (`internal/auth/store.go`) khoá mọi dòng quản trị bằng `FOR UPDATE` trước; người sau đứng chờ, rồi đếm lại ra 0.
- **Cờ `-password`.** Tiện cho script, nhưng mọi người dùng trên máy đọc được tham số bằng `ps`, và nó nằm lại trong lịch sử shell.

## 5. Thử phá

1. Trong `Scope.Covers`, đổi `if len(ids) == 0` thành `if len(ids) < 0`. `TestScope_ZeroSeesNothing` đỏ ở hai ca "không nguồn nào": vòng `for` trên danh sách rỗng ra `true`.
2. Trong `canonical`, trả `[]byte(password)` thay vì chuẩn hoá. `TestPassword_Normalised` đỏ: dạng ghép và dạng tách không khớp nhau.
3. Trong `keepAnAdmin`, bỏ chữ `FOR UPDATE`. `TestUsers_LastAdmin_Nano17` đỏ cả ba ca: `0 lệnh bị từ chối, còn 0 quản trị`.

## 6. Tự kiểm

1. Vì sao `Scope` không cho `nil` nghĩa là "mọi nguồn"?
2. Đổi `argonMemory` thành 64 MiB ở bản sau. Người đặt mật khẩu từ trước có đăng nhập được không?
3. Vì sao hỏi vai trò và tên trước, rồi mới hỏi mật khẩu, rồi mới mở giao dịch?
4. Vì sao `user password` không cắt khoảng trắng, còn `notify add` thì cắt khoảng trắng của khoá dán vào?

<details>
<summary>Đáp án</summary>

1. Vì `nil` là giá trị của mọi trường quên gán. Quên mà ra "thấy hết" là lộ dữ liệu không ai biết; quên mà ra "không thấy gì" thì người dùng kêu ngay.
2. Được. `VerifyPassword` đọc `m`, `t`, `p` từ chuỗi đã lưu, không dùng hằng số của bản đang chạy.
3. Hỏi trước để không bắt người ta gõ mật khẩu hai lần cho một lệnh chắc chắn hỏng. Mở giao dịch sau cùng để không giữ khoá trong lúc chờ người gõ.
4. Khoảng trắng là một phần của mật khẩu, và trang đăng nhập không cắt; cắt một bên là không vào được. Khoá API không bao giờ có khoảng trắng ở đầu cuối, còn chép dán thì hay dính.

</details>
