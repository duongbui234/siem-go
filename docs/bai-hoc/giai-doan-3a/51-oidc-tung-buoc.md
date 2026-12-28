# Bài 51: OIDC từng bước, và vì sao định danh là (`iss`, `sub`)

## 1. Ticket này làm gì

Bấm "Đăng nhập bằng tài khoản công ty" ở `/login`, gõ mật khẩu ở **nhà cung cấp danh tính**, quay về là đã vào với vai trò theo nhóm. siem-go không thấy mật khẩu đó. Nhà cung cấp ở lab là Dex.

```bash
make lab-up
# Thêm mục oidc vào một tệp cấu hình (xem docs/van-hanh/oidc.md) rồi chạy api với -config=…
go test -count=1 ./internal/auth/oidcclient/          # nhà cung cấp giả, không cần gì
go test -count=1 -tags integration -run TestOIDC_ ./internal/auth/                 # PostgreSQL thật
go test -count=1 -tags integration -run TestE2E_LoginThroughLabProvider ./internal/e2e/   # Dex thật
```

Chưa làm ở ticket này: nối người cũ, lớp hai theo `amr`, đóng đăng nhập mật khẩu (ticket 52), và hỏi lại nhà cung cấp (ticket 53). Cho tới lúc đó phiên OIDC sống tới 12 giờ dù người đó đã bị khoá ở nhà cung cấp.

## 2. Đi theo một đầu vào

`lan@lab.example` bấm nút trên `/login?next=/rules`. Trình duyệt gọi `GET /login/oidc?next=/rules`.

### Lượt đi: `StartOIDC`

```go
// internal/auth/oidc.go
a.sso.starts.Take(from.ClientIP)                       // lượt thứ 1/20 của địa chỉ này; thứ 21 thì dừng ở đây
state, nonce, verifier, browser := newSecret(), newSecret(), newSecret(), newSecret() // bốn chuỗi 256 bit khác nhau
url, err := a.sso.provider.AuthURL(ctx, state.Reveal(), nonce.Reveal(), verifier.Reveal())
// url = https://127.0.0.1:5558/dex/auth?client_id=siem-go&…&state=…&nonce=…
//       &code_challenge=SHA256(verifier)&code_challenge_method=S256
// verifier KHÔNG nằm trong url: chỉ băm của nó đi ra ngoài
// rồi mới ghi một dòng vào siem.oidc_flows:
//   state_sha256 = SHA256(state), browser_sha256 = SHA256(browser), nonce, verifier, next_path = "/rules", hạn 10 phút
return OIDCStart{URL: url, Browser: browser}, nil      // web đặt cookie siem_oidc_… = browser, rồi 303 sang url
```

Nhà cung cấp chết thì `AuthURL` lỗi và hàm dừng **trước** câu ghi: bảng không đầy vì một máy đang chết.

### Ở Dex

Lan gõ email, mật khẩu. Dex đưa trình duyệt về `…/login/oidc/callback?code=…&state=…`. `code` chỉ là phiếu đổi, chưa nói Lan là ai.

### Lượt về: `FinishOIDC`

```go
f, found, err := a.takeFlow(ctx, back.State)   // DELETE … WHERE state_sha256 = SHA256(state) RETURNING …
//                                                found = true, dòng đã biến mất: link này không dùng được lần hai
sum := sha256.Sum256([]byte(back.Browser.Reveal())) // cookie của trình duyệt đang gọi
if !found || subtle.ConstantTimeCompare(sum[:], f.browser) != 1 { // đúng trình duyệt đã bắt đầu → không vào nhánh này
	…
	return OIDCLogin{}, ErrNoFlow
}
claims, err := a.sso.provider.Exchange(ctx, back.Code, f.nonce, f.verifier)
```

`Exchange` (`internal/auth/oidcclient/client.go`) gửi `code` kèm **verifier** và client secret thẳng tới Dex, không qua trình duyệt. Dex băm verifier và so với `code_challenge` lúc đi. Trả về một ID token; `verify` kiểm rồi đọc ra:

```json
{"iss": "https://127.0.0.1:5558/dex",
 "sub": "CiQwYTBhMGEwYS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDISBWxvY2Fs",
 "aud": "siem-go", "exp": 1798579266, "iat": 1798492866, "nonce": "…",
 "preferred_username": "lan", "email": "lan@lab.example", "groups": ["soc"]}
```

Thứ tự kiểm: chữ ký theo bộ khoá của Dex → `iss`, `aud` (go-oidc làm) → `sub` có, `nonce` đúng của lượt này, `azp`, `exp`, `iat` (siem-go làm, cho lệch 30 giây).

### Ai là Lan: `enter`

Tất cả dưới đây là **một** giao dịch:

```go
person, found, err := findLinked(ctx, tx, c.Issuer, c.Subject) // lần đầu: found = false
role, mapped := roleFor(a.sso.rules, c.Groups)  // rules = [siem-admins→admin, soc→analyst], groups = ["soc"]
//                                                 → "analyst", true
switch {
case len(a.sso.rules) == 0 && !found:  …        // có role_map → không
case len(a.sso.rules) > 0 && !c.HasGroups: …    // token có claim nhóm → không
case len(a.sso.rules) > 0 && !mapped: …         // khớp soc → không
}
// found = false → createLinked: tên "lan", vai analyst, không mật khẩu, oidc_issuer, oidc_subject
// rồi: last_login_at, phiên mới (như đăng nhập mật khẩu), dòng kiểm toán user.create (người làm "oidc")
return audit.Entry{Actor: "lan", Action: ActionOIDC, …}, nil
```

Web đặt cookie phiên và 303 tới `safeNext("/rules")`.

**`khach@lab.example`** đi y hệt, chỉ khác `groups: ["ke-toan"]`: `mapped = false`, giao dịch lùi (không có người, không có phiên), trang chỉ nói "Bạn không có quyền vào", còn dòng `auth.oidc` bị từ chối ghi `reason: no_role_for_groups` cùng `subject`.

### Vì sao là (`iss`, `sub`)

`sub` là mã nhà cung cấp cấp cho một người và không cấp lại; `iss` nói mã đó của ai. Tên và email thì đổi được và **dùng lại được**: người tên `lan` nghỉ, năm sau người khác nhận đúng địa chỉ đó. Nhận theo email là trao tài khoản cũ, vai trò cũ cho người mới. Vì thế `createLinked` chèn bằng `ON CONFLICT DO NOTHING` và coi "không chèn được" là `name_taken`: trùng tên không chứng minh gì cả.

## 3. Khái niệm Go mới

**Thư viện giữ lại cái gì từ `context`.** go-oidc nhận `http.Client` qua context:

```go
provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c.http), c.cfg.Issuer)
```

`context.WithValue` ở đây chỉ để chuyển client. Đọc mã thư viện mới biết: nó giữ client, **không** giữ `ctx`, nên lần tải bộ khoá sau này không chết theo yêu cầu đầu tiên. Ở TypeScript bạn truyền `httpAgent` vào constructor; ở Go nhiều thư viện dùng context, và bạn phải biết nó sống bao lâu.

**`http.RoundTripper`: bọc một lớp quanh mọi câu trả lời.** Interface chỉ có một phương thức, nên bọc nó rất rẻ, giống interceptor của axios:

```go
type capped struct{ next http.RoundTripper }

func (c capped) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(req)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, maxBody) // đọc quá 1 MiB là lỗi
	}
	return resp, err
}
```

Phải bọc ở đây vì go-oidc đọc bộ khoá bằng `io.ReadAll`, không có trần.

**`httptest.NewTLSServer` làm nhà cung cấp giả** (`client_test.go`). Nó là một server HTTPS thật trên loopback, chứng chỉ của nó lấy bằng `srv.Certificate()` và đưa vào `Config.CA`. Khác `nock` ở TypeScript: không có gì bị vá lại, gói đang thử đi qua TLS, HTTP và phép kiểm chữ ký thật. Nhờ vậy bài thử được cả những thứ Dex không chịu làm: token ký sai khoá, `alg: none`, endpoint trả 500, token hết hạn.

Bài trên Dex thật (`internal/e2e/oidc_test.go`) vẫn cần: chỉ nó chứng minh được hình dạng thật của claim. Ví dụ nó cho biết Dex **chỉ gửi `groups` khi được xin scope `groups`**.

**`errors.AsType[T]`** là `errors.As` không cần khai biến trước:

```go
if why, ok := errors.AsType[refusal](err); ok { … why.reason … }
```

`refusal` có thêm `Unwrap() error { return ErrNoAccess }`, nên người gọi ở `web` chỉ hỏi `errors.Is(err, auth.ErrNoAccess)` và không bao giờ thấy lý do.

## 4. Vì sao không làm cách khác

**Cất `state`, `nonce`, `verifier` trong một cookie ký, khỏi cần bảng.** Cookie thì không xoá được từ phía máy chủ, nên một link quay về bị lộ dùng lại được tới khi cookie hết hạn. Dòng trong bảng bị `DELETE … RETURNING` lấy đi trong một câu: hai yêu cầu cùng `state` thì đúng một cái thắng, kể cả ở hai bản `api`.

**Tự kiểm JWT bằng `crypto/*`.** Đây là chỗ các lỗi nổi tiếng nằm: tin trường `alg` trong token, nhận `none`, lấy khoá công khai làm bí mật HMAC. go-oidc chỉ nhận thuật toán bất đối xứng. Phần siem-go tự làm là phần thư viện **không** làm (`nonce`, `azp`, dung sai giờ), và mỗi phần có một bài thử.

**Đi qua `platform/egress` như webhook.** `egress` chặn địa chỉ nội bộ, mà Keycloak hay Dex của bạn thường nằm đúng ở đó. Đích này do người sửa được tệp cấu hình khai, không phải người dùng web, nên không có SSRF để chặn.

## 5. Thử phá

Cả ba đã thử; sửa xong nhớ trả lại.

1. Trong `verify`, đổi `case nonce != "" && token.Nonce != nonce:` thành `case false:`. `TestOIDC_RejectsBadToken` đỏ ở hai dòng "không có nonce" và "nonce của lượt khác".
2. Trong `FinishOIDC`, bỏ phép so cookie (chỉ giữ `!found`). `TestOIDC_FlowSingleUseAndBrowserBound` đỏ: không có cookie mà vẫn đổi mã. Đó là CSRF đăng nhập: kẻ xấu gửi cho bạn link quay về **của họ**, bạn bấm, và bạn đang làm việc trong tài khoản của họ.
3. Bỏ nhánh `case len(a.sso.rules) > 0 && !c.HasGroups`. Người đó vẫn bị từ chối (không nhóm nào khớp), nhưng `TestOIDC_MissingGroupsRefused` đỏ vì kiểm toán không còn ghi `groups_claim_missing`. Lúc gỡ lỗi, "nhà cung cấp không gửi nhóm" và "người này không thuộc nhóm nào" là hai việc phải sửa ở hai nơi.

## 6. Tự kiểm

1. `state`, `nonce` và PKCE verifier, mỗi thứ chặn gì?
2. Vì sao `StartOIDC` hỏi `AuthURL` trước khi ghi bảng?
3. Hai người ở nhà cung cấp cùng `preferred_username = lan`. Chuyện gì xảy ra với người thứ hai?
4. Vì sao `New` của `oidcclient` không gọi mạng?

<details>
<summary>Đáp án</summary>

1. `state` (cùng cookie) buộc lượt quay về phải thuộc lượt đi của đúng trình duyệt này. `nonce` buộc **ID token** thuộc lượt này, nên token cũ không dùng lại được. Verifier buộc **mã** chỉ đổi được bởi người đã bắt đầu: ai nhặt được mã trên đường về không có verifier.
2. Để nhà cung cấp chết thì không ghi dòng nào; nếu không, mỗi cú bấm để lại một dòng vô dụng và bảng có trần 10.000.
3. Bị từ chối với `name_taken`, có dòng kiểm toán mang `subject` của họ. Không nối vào `lan` sẵn có.
4. Để `api` khởi động được khi nhà cung cấp đang chết, lúc đó vẫn cần tài khoản khẩn cấp vào được.

</details>
