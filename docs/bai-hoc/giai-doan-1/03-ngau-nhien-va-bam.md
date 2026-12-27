# Bài 03. Số ngẫu nhiên, mã băm, mảng và slice, stdout và stderr

## 1. Ticket này làm gì

Nguồn giờ có danh tính: token cho cửa HTTP (chưa có) và chứng chỉ client cho cửa syslog. `siemctl` tạo, liệt kê và thu hồi chúng. Kho chỉ giữ SHA-256, nên lộ database không lộ token. Chưa tiến trình nào đọc bảng này.

Chạy thử trên lab đã `make migrate` và đã có nguồn `bastion`:

```console
$ eval "$(make -s lab-env)"
$ bin/siemctl token create bastion > /tmp/bastion.token
token e2150cf0f017 of source bastion created; usable within 10 seconds
$ bin/siemctl token list
TOKEN         SOURCE   CREATED               REVOKED
e2150cf0f017  bastion  2026-12-24T12:24:00Z  -
$ bin/siemctl token revoke e2150cf0f017
token e2150cf0f017 of source bastion revoked at 2026-12-24T12:24:01Z; takes effect within 10 seconds
```

Tệp `/tmp/bastion.token` chỉ có đúng một token (`sgo_` và 43 ký tự). Lời báo đi ra stderr nên không lẫn vào tệp.

## 2. Đi theo một đầu vào

Đầu vào: `siemctl token create bastion`. Sau phần đọc dòng lệnh (giống [bài 02](02-loi-sentinel-va-giao-dich.md)), `createToken` trong [internal/siemctl/identity.go](../../../internal/siemctl/identity.go) chạy:

```go
token := source.NewToken()                  // "sgo_jpgL…" (47 ký tự)
sum := source.Sum([]byte(token))            // [32]byte{0xe2, 0x15, 0x0c, 0xf0, 0xf0, 0x17, …}
err := audited(ctx, db, env, "token.create", source.ShortID(sum), func(tx pgx.Tx, e *audit.Entry) error {
	e.Detail = map[string]string{"source": sourceID}
	return sourceStore(tx).AddIdentity(ctx, source.KindToken, sum, sourceID)
})
// một giao dịch: version 1 → 2; đếm danh tính (0 < 50000); INSERT; dòng kiểm toán "token.create" (từ ticket 3A-02); COMMIT → err = nil
if err != nil && !errors.Is(err, source.ErrCommitUnknown) { // err nil → không vào
	return err
}
if _, werr := fmt.Fprintln(out, token); werr != nil {      // stdout: token và "\n"
	// …
}
if err != nil {                                            // nil → không vào
	// …
}
_, _ = fmt.Fprintf(errOut, "token %s of source %s created; usable within 10 seconds\n", source.ShortID(sum), sourceID)
// stderr: token e2150cf0f017 of source bastion created; …
```

`NewToken` (tệp [internal/source/identity.go](../../../internal/source/identity.go)):

```go
var b [32]byte                                              // 32 byte 0
_, _ = rand.Read(b[:])                                      // điền 32 byte ngẫu nhiên
return tokenPrefix + base64.RawURLEncoding.EncodeToString(b[:]) // "sgo_" + 43 ký tự
```

Bảng sau lệnh đó (chỉ có mã băm, không có token):

```text
                               sha256                               | kind  | source_id | revoked_at
--------------------------------------------------------------------+-------+-----------+------------
 \xe2150cf0f0171d3c131ed7bf5211c4c6b70dce32e0e58a789bf38ac38fb30c1a | token | bastion   |
```

`e2150cf0f017` là 6 byte đầu viết hex: đó là mã bạn gõ để thu hồi.

## 3. Khái niệm Go mới

### `crypto/rand`

`crypto/rand.Read` lấy số ngẫu nhiên của hệ điều hành, loại dùng được cho khoá. `math/rand` thì đoán được nếu biết trạng thái, nên linter của dự án (`depguard`) cấm nó ngoài test và `loggen`. Từ Go 1.24, `rand.Read` không trả lỗi: hỏng thì chương trình dừng, không cấp token yếu.

Trong Node là `crypto.randomBytes(32)` so với `Math.random()`.

### `crypto/sha256` và vì sao không cần bcrypt

```go
func Sum(b []byte) [32]byte { return sha256.Sum256(b) }
```

Mật khẩu người đặt ngắn và đoán được, nên phải băm chậm (bcrypt). Token là 256 bit ngẫu nhiên: không ai đoán được dù băm nhanh, và cửa nhận phải tra mã này ở mỗi yêu cầu.

### `[32]byte` không phải `[]byte`

`[32]byte` là **mảng**: cỡ nằm trong kiểu, gán hay truyền đi là chép cả 32 byte, so được bằng `==`, làm khoá `map` được. `[]byte` là **slice**: cái nhìn vào một mảng ở đâu đó, không so được bằng `==` và không làm khoá map được.

```go
var sum [32]byte      // giá trị, 32 byte
s := sum[:]           // slice nhìn vào sum, không chép
s[0] = 9              // sum[0] cũng thành 9
copy2 := sum          // bản chép riêng
```

pgx cần slice để ghi cột `bytea`, nên mã viết `sum[:]`. Chiều ngược lại, `[32]byte(sum)` đổi slice thành mảng và **panic** nếu slice ngắn hơn 32; bảng có `CHECK (octet_length(sha256) = 32)` nên không xảy ra. TypeScript không có cặp này: `Uint8Array` là tham chiếu như slice. Xem thêm [bài 16](../giai-doan-0/16-mang-va-slice.md).

### stdout và stderr

Chương trình có hai đường ra. `>` của shell chỉ hứng stdout. `siemctl` để **dữ liệu người dùng hỏi** ra stdout và mọi lời báo ra stderr, nên `token create bastion > tệp` cho ra đúng một token. `Run` nhận hai `io.Writer`, và test đưa vào hai `bytes.Buffer` để kiểm từng đường:

```go
err = siemctl.Run(t.Context(), args, env, in, &out, &errOut) // in: đường vào, thêm ở bài 03 của giai đoạn 2
```

Trong Node là `console.log` và `console.error`.

## 4. Vì sao không làm cách khác

**In token trước rồi mới ghi.** Ghi hỏng thì người vận hành cầm một token không dùng được mà không biết vì sao. Ghi trước in sau, trừ đúng một ca: PostgreSQL đứt **lúc `COMMIT`**. Khi đó không ai biết đã ghi hay chưa, nên `write` bọc lỗi thành `ErrCommitUnknown` và `siemctl` in token kèm cảnh báo.

**Cho `token revoke` tự chọn một trong hai mã trùng 12 ký tự đầu.** Thu hồi nhầm token đang chạy là mất log. Lệnh lỗi, in cả hai mã đầy đủ, và nhận mã dài hơn.

## 5. Thử phá

Đã chạy thử trên bản sao của mã (`go test -overlay`). Chạy `go test -race -tags integration ./internal/source/ ./internal/siemctl/`.

1. Trong `createToken`, thay `source.Sum([]byte(token))` bằng chép 32 ký tự của token vào `sum`. `TestTokenCreate_OnlyHashStored_T05` đỏ.
2. Trong `pgdb.Transact` (`internal/platform/pgdb/tx.go`), coi mọi lỗi của `COMMIT` là "chưa ghi" (`|| rolledBack(err) || true`). `TestTokenCreate_PostgresDies` đỏ ở cả hai ca `COMMIT`.
3. Trong `Revoke`, đổi `coalesce(revoked_at, now())` thành `now()`. `TestToken_ListAndRevoke` đỏ: thu hồi lần hai đổi thời điểm.

## 6. Tự kiểm

1. Database bị sao chép ra ngoài. Kẻ lấy được có gửi log giả được không?

<details><summary>Đáp án</summary>Không. Cửa nhận cần token, database chỉ có SHA-256 của một số ngẫu nhiên 256 bit, không đảo ngược hay đoán được.</details>

2. `a := sum[:]` rồi `a[0]++`. `sum` có đổi không? Còn `b := sum; b[0]++`?

<details><summary>Đáp án</summary><code>a</code> là slice nhìn vào <code>sum</code> nên đổi. <code>b</code> là bản chép của cả mảng nên không.</details>

3. Vì sao `createToken` kiểm lỗi của `fmt.Fprintln(out, token)` mà chỗ khác bỏ qua bằng `_, _ =`?

<details><summary>Đáp án</summary>Token chỉ hiện một lần. Ghi ra stdout hỏng (đĩa đầy khi đã <code>&gt;</code> vào tệp) mà im lặng thì người vận hành tưởng đã có token. Lời báo ở stderr hỏng thì không mất gì.</details>

4. Đứt kết nối lúc đang `INSERT`: token có được in không?

<details><summary>Đáp án</summary>Không. Giao dịch chưa <code>COMMIT</code> thì PostgreSQL huỷ nó, chắc chắn chưa ghi, nên in ra một token chỉ gây nhầm.</details>
