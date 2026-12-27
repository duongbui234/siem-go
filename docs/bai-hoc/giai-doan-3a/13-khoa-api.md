# Bài 3A-13. Khoá API: quyền là phần giao, khoá con dẫn xuất bằng `hkdf`

## 1. Ticket này làm gì

Script gọi REST bằng khoá riêng của nó, `sgk_…`, mang tên chủ, có hạn, thu hồi được ([ADR-0046](../../adr/0046-tai-khoan-rieng-cho-api.md), [LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.1). Token tĩnh `api.token` không còn tác dụng, nên TD-04 trả xong. Mã mới: `internal/auth/apikey.go`, `internal/siemctl/apikey.go`, `secretbox.Derive`, migration `00021`.

Chạy thử trên lab:

```sh
eval "$(make -s lab-env)"
make migrate
printf 'mot mat khau du dai\n' | bin/siemctl user create truc-1 -role analyst -password-stdin
KEY=$(bin/siemctl apikey create script-1 -user truc-1 -perm alerts.read -expires-in 30d)
# created key truc-1/script-1; it expires 2027-01-27T… and is shown only now   (dòng này ra stderr)
curl -s -H "Authorization: Bearer $KEY" http://127.0.0.1:8086/v1/alerts   # 200
bin/siemctl user disable truc-1
curl -s -H "Authorization: Bearer $KEY" http://127.0.0.1:8086/v1/alerts   # 401
```

## 2. Đi theo một đầu vào

`truc-1` có vai trò `analyst` (quyền `alerts.read`, `alerts.triage`). Khoá `script-1` ghi quyền `{alerts.read, alerts.triage}`.

**Lúc tạo** (`CreateKey`):

```go
token := newKeyToken()                        // "sgk_" + base64url(32 byte ngẫu nhiên): 47 ký tự
sum := sha256.Sum256([]byte(token.Reveal()))  // [32]byte; kho chỉ giữ cái này
for _, p := range perms {                     // alerts.read, alerts.triage
	if !role.Allows(p) { … }                  // cả hai đều có → không vào
}
INSERT … VALUES (…, now() + make_interval(secs => $6))   // $6 = 2592000 giây (30 ngày)
```

Hỏng ở đâu thì không ai thấy khoá: `token` chỉ được trả khi giao dịch đã xong, và `siemctl` chỉ in nó sau khi cả dòng khoá lẫn dòng kiểm toán đã commit.

Quản trị hạ `truc-1` xuống `viewer`. Script gọi tiếp:

```go
// internal/api/api.go, identify
if strings.HasPrefix(r.URL.Path, "/v1/") && len(r.Header.Values("Authorization")) > 0 {   // vào nhánh này
	token, ok := bearer(r)        // "sgk_…", true
	// … không ok → Principal{} → 401, KHÔNG rơi xuống cookie
	return h.key(ctx, token)      // auth.Authenticator.Key
}
```

```go
// internal/auth/apikey.go, Key
if len(s) != keyLen || !strings.HasPrefix(s, keyPrefix) { … }   // đúng dạng → đi tiếp
sum := sha256.Sum256([]byte(s))
p, stale, err := a.lookupKey(ctx, sum[:])   // một câu JOIN khoá, người, vai trò
```

Câu đó chỉ trả dòng khi khoá chưa thu hồi, chưa hết hạn và chủ chưa bị khoá. Vai trò lấy **lúc này**, nên:

```go
// KeyPrincipal
p := Principal{Actor: "key:truc-1/script-1", …, Scope: role.Scope}
for _, perm := range role.Permissions() {          // viewer: chỉ alerts.read
	if slices.Contains(granted, string(perm)) {    // khoá có alerts.read → giữ
		p.perms = append(p.perms, perm)
	}
}
// p.perms = [alerts.read]. alerts.triage trên khoá còn đó, nhưng chủ không còn nên khoá cũng không có.
```

`GET /v1/alerts` được 200. `POST /v1/alerts/{id}/close` được 403, và có một dòng kiểm toán "bị từ chối" mang `key:truc-1/script-1`.

`stale` là `true` khi `last_used_at` đã cũ quá một phút: chỉ lúc đó mới ghi. Script gọi mười lần một giây thì vẫn một lần ghi mỗi phút.

## 3. Khái niệm Go mới

**`crypto/hkdf`: một khoá, nhiều khoá con.** Con trỏ phân trang phải được ký bằng khoá mà mọi bản `api` đều biết, nếu không bộ cân bằng tải chuyển trang hai sang máy khác là gãy. Bản cài đã có một khoá chung: `SIEM_INSTALL_KEY`. Nhưng dùng thẳng nó để ký là dùng một khoá cho hai việc (nó đang khoá mật khẩu kênh gửi). HKDF sinh khoá con theo **mục đích**:

```go
return hkdf.Key(sha256.New, raw, nil, purpose, keySize)   // purpose = "siem-go cursor v1"
```

Cùng khoá gốc và cùng mục đích thì mọi tiến trình ra cùng 32 byte; khác mục đích thì ra khoá không liên quan; lộ khoá con không lần ngược ra khoá gốc. Từ Go 1.24 nó nằm trong thư viện chuẩn (trước đó là `golang.org/x/crypto/hkdf`). Ở Node là `crypto.hkdfSync('sha256', key, salt, info, 32)`.

`sha256.New` truyền vào như một **giá trị hàm**, không gọi: HKDF tự tạo bao nhiêu bộ băm nó cần. Tham số là generic: `func() H` với `H hash.Hash`, nên `sha256.New` (trả `hash.Hash`) khớp ngay.

**Vì sao khoá API băm bằng SHA-256 còn mật khẩu dùng Argon2id.** Argon2id chậm có chủ ý để chống đoán: mật khẩu do người đặt, đoán được. Khoá là 256 bit ngẫu nhiên, không có gì để đoán, nên băm nhanh là đủ, và tra được bằng chỉ mục: `WHERE token_sha256 = $1`. Argon2id có muối riêng từng dòng thì không tra được, phải biết dòng nào trước.

**Tiền tố `sgk_`.** Công cụ quét bí mật (GitHub secret scanning, gitleaks) nhận ra theo tiền tố. Nó cũng cho `Key` bỏ ngay chuỗi không thể là khoá mà không hỏi PostgreSQL.

**Quyền theo cột cộng `CHECK` để chặn một chuyển trạng thái.** Migration `00021` thu quyền ghi `verdict`, `note`, `closed_at` của `siem_app`, nhưng để lại `status` vì `jobs` cần đưa cảnh báo về "mới". Vậy có đóng được bằng `UPDATE … SET status = 'closed'` không? Không: bảng có sẵn

```sql
CHECK ((status = 'closed') = (verdict IS NOT NULL)),
CHECK ((status = 'closed') = (closed_at IS NOT NULL))
```

Đóng đòi ghi cả `verdict` và `closed_at`, mở lại đòi xoá cả hai, mà hai cột đó không ghi được. `TestRoles_AppCannotCloseAlert_T05` thử từng câu và đòi đúng mã lỗi: `42501` (không có quyền) hay `23514` (vi phạm `CHECK`).

## 4. Vì sao không làm cách khác

- **Token tự ký (JWT).** Không tra database thì thu hồi và khoá người không có hiệu lực tới khi token hết hạn. INV-09 đòi hiệu lực ở yêu cầu kế.
- **Khoá có quyền riêng, độc lập với chủ.** Hạ quyền một người mà script của họ vẫn làm được như cũ. Phần giao thì không bao giờ rộng hơn chủ.
- **Khoá ký con trỏ ngẫu nhiên theo tiến trình** (như trước). Hai máy `api` không đọc được con trỏ của nhau.
- **Một biến cấu hình mới cho khoá ký.** Thêm một bí mật phải sinh, chép sang ba máy và ghi vào phiếu khôi phục; khoá bản cài đã ở đó.

## 5. Thử phá

Cả năm dòng đã chạy thử; sửa một chỗ, chạy bài, rồi trả lại như cũ.

| Đổi | Thấy gì |
|---|---|
| Trong `KeyPrincipal`, lấy `granted` thay cho phần giao | `TestAPIKey_FollowsOwner_INV09` đỏ: viewer còn `alerts.triage` |
| Bỏ `u.disabled_at IS NULL` trong `selectKey` | cùng bài đỏ: người bị khoá mà khoá vẫn chạy |
| Trong `identify`, khoá sai thì rơi xuống `h.session` | `TestAPI_KeyHeaderNeverFallsBack` đỏ: 200 thay vì 401 |
| Trong `api.New`, truyền `CursorKey` rỗng | `TestCursor_AcrossInstances` đỏ: trang hai ở tiến trình kia là 400 |
| Trong `00021`, bỏ dòng `REVOKE UPDATE ON siem.alerts` | `TestRoles_AppCannotCloseAlert_T05` đỏ |

## 6. Tự kiểm

1. Khoá của một người quản trị ghi đúng `{alerts.read}`. Nó đóng được cảnh báo không?
2. PostgreSQL chết, script gửi khoá đúng. Nó nhận 401 hay 503, và vì sao khác nhau lại quan trọng?
3. Vì sao đổi chuỗi `"siem-go cursor v1"` không làm mất dữ liệu gì?
4. Ai đọc được bảng `siem.api_keys` có gọi được API bằng khoá trong đó không?

<details>
<summary>Đáp án</summary>

1. Không. Phần giao của `{alerts.read}` và quyền quản trị là `{alerts.read}`.
2. 503. Với 401, script (hay người viết nó) kết luận khoá hỏng rồi đi tạo khoá mới, trong khi khoá vẫn đúng.
3. Con trỏ chỉ sống một giờ và chỉ để lật trang; đổi khoá ký thì người đang lật trang phải đọc lại từ trang đầu.
4. Không. Bảng chỉ giữ SHA-256; từ băm không suy ra được 32 byte ngẫu nhiên.

</details>
