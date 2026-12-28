# Bài 53: Refresh token xoay vòng, và hai tab cùng làm mới

## 1. Ticket này làm gì

Người vào bằng tài khoản công ty có phiên 12 giờ. Trong 12 giờ đó họ có thể bị khoá hay đổi nhóm ở nhà cung cấp. Từ ticket này, `api` hỏi lại nhà cung cấp 15 phút một lần bằng refresh token. Khoá API của người đã nối ngừng khi 30 ngày không thấy họ.

```bash
go test -count=1 -run TestOIDC_Refresh ./internal/auth/oidcclient/          # không cần gì
go test -count=1 -tags integration -run 'TestOIDC_(Refresh|Concurrent|SignInDuring|ProviderDown)' ./internal/auth/
go test -count=1 -tags integration -run TestE2E_LoginThroughLabProvider ./internal/e2e/   # Dex thật
```

**Refresh token** là phiếu nhà cung cấp đưa cho ứng dụng lúc đăng nhập, để về sau xin ID token mới mà không cần người dùng. Nhiều nhà cung cấp **xoay vòng** nó: mỗi lần dùng, token cũ chết và một token mới ra đời. Dùng lại token cũ bị coi là token đã bị lấy cắp. Dex của lab làm đúng vậy: đem lại token đã dùng thì nó trả `400 invalid_request`.

## 2. Đi theo một đầu vào

`lan` đăng nhập lúc 9:00. Nhà cung cấp trả refresh token `rt-1`. `enter` niêm nó rồi cất vào dòng của **người**, không phải của phiên:

```go
// internal/auth/oidc.go, enter
refresh = a.sealRefresh(person.id, c.RefreshToken)       // AES-GCM bằng khoá bản cài, gắn với mã của lan
queueRefresh(&batch, person.id.String(), refresh)
// UPDATE siem.users SET oidc_refresh_token = <rt-1 đã niêm>, oidc_refresh_at = now() + 15 phút   → 9:15
```

9:20, `lan` mở `/rules` ở hai tab. Cả hai yêu cầu vào `Session`, rồi `current`:

```go
// internal/auth/session.go, current
p, stale, due, err := a.lookup(ctx, sum) // câu tra phiên trả thêm cột cuối: token có và 9:15 <= 9:20 → due = true
if err != nil || !due || a.sso == nil {  // due, có OIDC → không vào nhánh này
	return p, stale, err
}
a.recheck(ctx, p.UserID)                 // cả hai tab cùng tới đây
```

### Giành lượt: một câu UPDATE

```go
// internal/auth/refresh.go, claimRefresh
UPDATE siem.users SET oidc_refresh_at = now() + interval '15 minutes'
WHERE user_id = $1 AND oidc_refresh_at <= now() AND oidc_refresh_token IS NOT NULL AND disabled_at IS NULL
RETURNING login, oidc_issuer, oidc_subject, oidc_refresh_token
// tab A: sửa được dòng → won = true, nhận ô niêm của rt-1; oidc_refresh_at = 9:35
// tab B: 0 dòng        → won = false, recheck trả ngay; B đi tiếp bằng quyền đang có
```

Tab B chạy cùng lúc thì sao? PostgreSQL khoá dòng mà A đang sửa; câu của B **đợi**, rồi đọc lại điều kiện `WHERE` trên bản dòng **mới** (mức cô lập mặc định `READ COMMITTED`). Lúc đó `oidc_refresh_at` là 9:35, điều kiện sai, B không sửa gì. Không cần khoá nào trong Go, và đúng cả khi A và B nằm ở hai bản `api`.

### Hỏi nhà cung cấp

```go
// internal/auth/refresh.go, recheck (tab A)
ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshBudget) // 10 giây, không chết theo yêu cầu
token, err := a.key.Open(t.sealed, bindRefresh, userID.String())              // "rt-1"
call, done := context.WithTimeout(ctx, refreshTimeout)                        // 5 giây cho riêng lần gọi
claims, err := a.sso.provider.Refresh(call, logging.Secret(token))            // → sub-lan, groups ["soc"], rt-2
switch {
case errors.Is(err, ErrRefreshRejected):  // không
case err != nil:                          // không
case claims.Subject != "" && (claims.Issuer != t.issuer || claims.Subject != t.subject): // vẫn là lan → không
}
return a.renew(ctx, t, claims)
```

### Ghi kết quả: chỉ khi token trong bảng vẫn là cái đã dùng

```go
// internal/auth/refresh.go, renew
row := tx.QueryRow(ctx, "SELECT role_id … WHERE user_id = $1 AND oidc_refresh_token = $2 FOR UPDATE", t.userID, t.sealed)
// lan không đăng nhập lại trong lúc hỏi → tìm thấy, role = "analyst"
next, mapped := roleFor(a.sso.rules, claims.Groups) // ["soc"] → "analyst", true
if next != role {                                   // không đổi → không vào nhánh này
	…
}
UPDATE siem.users SET oidc_refresh_token = <rt-2 đã niêm>, last_login_at = now() …
```

Rồi `current` đọc lại phiên (`lookup` lần hai) và trả người.

### Ba nhánh còn lại

| Nhà cung cấp làm gì | Hàm | Kết quả với `lan` |
|---|---|---|
| `400 invalid_grant` (bị khoá) | `endAccess` | token bị xoá, **mọi** phiên đóng, kiểm toán `{"reason":"refresh_rejected"}` |
| không trả lời | `postpone` | phiên giữ nguyên, `oidc_refresh_at = 9:21` |
| đổi nhóm sang `siem-admins` | `renew` | vai `admin` ngay ở yêu cầu này, kiểm toán `user.role` `{"from":"analyst","to":"admin"}` |

## 3. Khái niệm Go mới

**So rồi mới đổi (compare-and-swap) trên database.** `AND oidc_refresh_token = $đã_dùng` là khoá lạc quan: không giữ khoá trong lúc gọi mạng 5 giây, chỉ kiểm lúc ghi xem thế giới có còn như lúc mình đọc. TypeORM làm việc này bằng `@VersionColumn`; ở đây chính ô niêm làm "phiên bản", vì mỗi lần niêm ra byte khác nhau.

**`context.WithoutCancel`** ([bài 2-21](../giai-doan-2/21-context-withoutcancel.md)). `ctx` của yêu cầu bị huỷ khi người dùng đóng tab. Nếu lần gọi dùng nó, có thể nhà cung cấp đã xoay token mà `api` bỏ ngang không cất: lần sau đem `rt-1` đi, bị từ chối, `lan` bị đá ra dù không làm gì sai. Sau lần gọi, `current` cũng **không** dùng lại `ctx` cũ:

```go
again, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterRefresh)
p, stale, _, err = a.lookup(again, sum)
```

Nhà cung cấp chậm tới 5 giây thì hạn 5 giây của yêu cầu đã hết, và câu đọc bằng `ctx` cũ sẽ lỗi.

**Kiểu hàm làm cái móc.** `auth` không ghi log, không biết Prometheus. Nó chỉ nhận một hàm:

```go
type RefreshReport func(ctx context.Context, result RefreshResult, login string, err error)

func OnRefresh(f RefreshReport) Option { return func(a *Authenticator) { a.report = f } }
```

`app` đưa vào một hàm đếm và ghi log (`refreshReport` trong `internal/app/signin.go`). Ở NestJS bạn sẽ tiêm một `Logger` và một `MetricsService`; ở Go, khi chỉ cần một việc thì một hàm là đủ, không cần interface.

**Đợt goroutine xuất phát cùng lúc** (`TestOIDC_ConcurrentRefreshKeepsSession`):

```go
start := make(chan struct{})
for range 8 {
	wg.Go(func() { <-start; s.authn.Recheck(t.Context(), id) })
}
close(start) // cả tám được thả cùng một lúc
```

## 4. Vì sao không làm cách khác

**Một việc nền làm mới token của mọi người.** Đều đặn hơn, và người không mở trang cũng bị hỏi. Nhưng `jobs` lại phải giữ client secret và gọi ra ngoài, và phiên của người không dùng thì không ai cần thu. Ở đây việc hỏi đi theo yêu cầu. Cái giá: một yêu cầu trong 15 phút của mỗi người chậm thêm một vòng mạng.

**Mỗi phiên giữ một refresh token.** Dex huỷ token cũ khi người đó đăng nhập lần nữa. `lan` mở web bằng điện thoại thì 15 phút sau laptop bị đá ra. Token của người, lần đăng nhập mới nhất ghi đè, thì không.

**Một `Map<userId, Promise>` trong bộ nhớ để hai tab dùng chung một lượt** (cách quen ở Node). Đúng với một tiến trình. Có hai bản `api` sau bộ cân bằng tải thì hai tab rơi vào hai bản là lại gọi hai lần. Database là chỗ duy nhất cả hai cùng thấy.

**Đóng phiên khi không hỏi được.** Thu quyền chắc hơn. Nhưng nhà cung cấp chết năm phút, hay một `client_secret` sai, sẽ đá toàn bộ người dùng ra đúng lúc có thể đang có sự cố cần họ. Phiên vẫn hết hạn sau 12 giờ, và quản trị khoá người trong siem-go thì đóng ngay.

## 5. Thử phá

Cả bốn đã thử; sửa xong nhớ trả lại.

1. Trong `claimRefresh`, bỏ `AND oidc_refresh_at <= now()`. `TestOIDC_ConcurrentRefreshKeepsSession` đỏ: `hỏi 8 lần, muốn 1`.
2. Trong `endAccess`, đổi `AND oidc_refresh_token = $2` thành `AND $2::bytea IS NOT NULL`. `TestOIDC_SignInDuringRefreshWins` đỏ: lời "từ chối" cho token cũ đóng luôn phiên vừa đăng nhập.
3. Trong `postpone`, đổi `coalesce($4, oidc_refresh_token)` thành `coalesce(oidc_refresh_token, $4)`, tức là vứt token đã xoay. `TestOIDC_ProviderDownKeepsSessions` đỏ: nhà cung cấp sống lại thì `báo = [unavailable rejected]`, người đó bị đá ra oan.
4. Trong `current`, đọc lại phiên bằng `ctx` thay vì `again`. `TestOIDC_SlowProviderDoesNotFailRequest` đỏ: `read the session: context deadline exceeded`.

## 6. Tự kiểm

1. Nhà cung cấp trả `500`. `lan` thấy gì, và bao lâu sau `api` hỏi lại?
2. `lan` bị khoá ở nhà cung cấp lúc 9:05 nhưng không mở trang nào tới 11:00. Phiên của họ bị đóng lúc nào?
3. Trong lúc `api` đang hỏi bằng `rt-1`, `lan` đăng nhập lại và nhận `rt-9`. Câu trả lời cho `rt-1` là "từ chối". Phiên nào bị đóng?
4. Vì sao khoá API cần quy tắc riêng 30 ngày?

<details>
<summary>Đáp án</summary>

1. Không thấy gì; phiên chạy tiếp. Yêu cầu đầu tiên sau một phút hỏi lại.
2. Lúc 11:00, ở chính yêu cầu đầu tiên đó: câu tra phiên thấy đã tới giờ, hỏi, bị từ chối, và yêu cầu nhận "chưa đăng nhập". Giữa 9:05 và 11:00 không ai dùng phiên đó.
3. Không phiên nào. `endAccess` chỉ làm khi token trong bảng vẫn là ô niêm của `rt-1`; giờ nó là của `rt-9`.
4. Khoá không đăng nhập và không có refresh token, nên không có gì để hỏi. Thứ duy nhất nói chủ khoá còn đó là lần cuối thấy họ (`last_login_at`).

</details>
