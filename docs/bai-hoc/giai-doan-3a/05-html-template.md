# Bài 3A-05. `html/template` biết chuỗi đang nằm ở đâu

## 1. Ticket này làm gì

Mở `http://localhost:8086`, đăng nhập bằng người đã tạo ở ticket 03, thấy trang "Của tôi" (vai trò, được làm gì, xem được nguồn nào), rồi đăng xuất. Từ ticket 07, trang đầu sau đăng nhập là danh sách cảnh báo; trang "Của tôi" mở bằng cách bấm tên mình trên thanh đầu. Phiên nằm trong PostgreSQL, nên khoá người là trang đang mở hết dùng được. Mã mới: `internal/web` (trang) và `internal/auth/session.go` (đăng nhập, phiên).

Kiểm nhanh, với `siem-go` đang chạy:

```sh
xdg-open http://localhost:8086        # đăng nhập truc-1
bin/siemctl user disable truc-1       # bấm gì cũng về trang đăng nhập
bin/siemctl audit list -last 2        # truc-1  auth.login   truc-1  ok
                                      # cli:…   user.disable truc-1  ok
```

## 2. Đi theo một đầu vào

Trình duyệt gửi form đăng nhập:

```text
POST /login   Host: localhost:8086   Origin: http://localhost:8086
login=truc-1&password=…&next=/me
```

`ServeHTTP` (`internal/api/api.go`) xét trước khi tới bảng đường:

```go
switch {
case !h.ownHost(r.Host):           // "localhost:8086" là loopback → không vào
	// … 421
case h.origins.Check(r) != nil:    // Origin khớp Host → nil → không vào
	// … 403
default:
	h.mux.ServeHTTP(res, r)        // → đường "POST /login"
}
```

Đường này là `auth.Public`, nên `guard` không tra phiên nào. `Site.login` (`internal/web/pages.go`):

```go
if !s.readForm(w, r, maxForm, "Không đăng nhập được") { return }   // đọc tối đa 8 KiB (dài hơn → 413); ở đây đọc được: không vào
name, next := r.PostForm.Get("login"), safeNext(r.PostForm.Get("next")) // "truc-1", "/me"
ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)           // tối đa 10 giây cho cả lần đăng nhập
defer cancel()
in, err := s.auth.Login(ctx, name, logging.Secret(r.PostForm.Get("password")), next, origin(w, r))
```

`Authenticator.Login` giao phần kiểm mật khẩu cho `withPassword`, dùng chung với việc đổi mật khẩu ([bài 3A-09](09-giao-dich-va-phien.md)). Trong `withPassword` (`internal/auth/session.go`; phần đếm theo địa chỉ ở đầu hàm là của [bài 3A-06](06-dem-truoc-khi-bam.md)):

```go
select {
case a.slots <- struct{}{}:          // còn một trong 2 chỗ băm → đi tiếp
	defer func() { <-a.slots }()     // trả chỗ khi hàm thoát
case <-timer.C:                      // chờ quá 2 giây → ErrBusy → 503 (lần này không vào)
	return ErrBusy
case <-ctx.Done():                   // người dùng bỏ đi → thôi
	return ctx.Err()
}
account, err = a.reserve(ctx, login)            // failed_logins: 0 → 1, TRƯỚC khi băm
// …
ok, err := VerifyPassword(stored, password)     // ~20 ms; đúng → ok = true
if account.hash == "" || !ok { return ErrDenied } // không vào
return then(account)                            // việc Login đưa vào; truc-1 không có mã hai lớp: a.create(ctx, login, account.id, account.hash, from)
```

`create` mở **một** giao dịch: đếm về 0 (chỉ khi băm vẫn y nguyên, người chưa bị khoá và chưa bật mã hai lớp; người đã bật mã đi đường khác, [bài 3A-47](47-totp.md)), xoá phiên hết hạn, giữ tối đa 20, chèn phiên mới, thêm dòng kiểm toán `truc-1 auth.login`, rồi `COMMIT`. Token là 32 byte ngẫu nhiên; bảng chỉ giữ SHA-256 của nó.

Về lại `Site.login`, `err == nil`:

```go
s.setCookie(w, in.Session.Token.Reveal(), int(auth.SessionLife.Seconds()))
// Set-Cookie: siem_session_7a1e4c52=…; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax
http.Redirect(w, r, next, http.StatusSeeOther)   // 303 → GET /me
```

`GET /me` cần phiên. `guard` gọi `Identify`, tức `Site.Session` đọc cookie rồi `Authenticator.Session` tra một câu SQL ra `truc-1`, vai trò `truc-may`. `Site.me` điền `meData`, rồi `render`, tức `execute` (`internal/web/render.go`):

```go
var buf bytes.Buffer
out := &visibleWriter{w: &buf}                 // bộ lọc ký tự giấu mặt, thêm ở ticket 07 (bài 3A-07)
err := t.ExecuteTemplate(out, name, data)      // name = "layout"; dựng vào bộ nhớ trước
// … đóng out; lỗi → 500, chưa byte nào của trang được gửi
w.Header().Set("Content-Type", "text/html; charset=utf-8")
w.WriteHeader(status)                                        // giờ mới chốt mã 200
_, _ = w.Write(buf.Bytes())
```

Nếu `truc-1` vừa bị khoá: câu SQL của phiên không ra dòng nào (và `disable` đã xoá phiên), `Identify` trả `Principal` zero, `Refuse` gọi `toLogin` → 303 `/login?next=%2Fme`.

**Sai mật khẩu với một cái tên độc.** Gõ vào ô tên `"><script>alert(1)</script>`. Trang 401 hiện lại tên đó, và `html/template` viết ra (chép từ lần chạy thật):

```html
<input id="login" name="login" value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;" …>
```

Dấu `"` không đóng được thuộc tính `value`, `<script>` chỉ là chữ.

## 3. Khái niệm Go mới

**`html/template` thoát ký tự theo ngữ cảnh.** Nó phân tích cả mẫu như HTML, biết mỗi `{{…}}` nằm giữa hai thẻ, trong thuộc tính, trong địa chỉ, hay trong script, và thoát theo đúng chỗ đó. Cùng một giá trị, ba chỗ, kết quả thật:

```go
`<p>{{.}}</p>|<a href="{{.}}">a</a>|<a href="/s?q={{.}}">b</a>`
// . = "javascript:alert(1)"
<p>javascript:alert(1)</p>                      // chữ thường, vô hại
<a href="#ZgotmplZ">a</a>                       // cả địa chỉ: lược đồ lạ bị thay
<a href="/s?q=javascript%3aalert%281%29">b</a>  // một mảnh của địa chỉ: mã hoá phần trăm
```

Handlebars hay Pug của NestJS chỉ thoát kiểu HTML: `{{url}}` trong `href` để `javascript:alert(1)` đi qua nguyên vẹn. `{{{x}}}` của Handlebars tương đương ép sang `template.HTML` trong Go. siem-go cấm kiểu ép đó bằng `forbidigo` (`.golangci.yml`), và `scripts/lint-proof.sh` chứng minh luật cấm đang chạy.

Bẫy: gói `text/template` có cú pháp y hệt nhưng **không** thoát gì. Sai một dòng `import` là hở cả trang.

**`embed`.** Mẫu và CSS nằm luôn trong binary:

```go
//go:embed templates static
var files embed.FS
```

Dòng `//go:embed` là chỉ thị cho trình biên dịch, phải đứng ngay trên biến. `files` đọc như một hệ tệp (`files.ReadFile("static/app.css")`). Khác `readFileSync(join(__dirname, …))` của Node ở chỗ không có tệp nào để quên chép khi đóng gói. `parsePages` và `loadAssets` chạy lúc khởi động, nên mẫu viết sai làm tiến trình không lên, không đợi tới yêu cầu đầu tiên.

**Dựng vào bộ đệm trước.** `http.ResponseWriter` gửi mã 200 ở lần `Write` đầu tiên, và `ExecuteTemplate` viết từng đoạn một. Viết thẳng vào `w` mà lỗi ở giữa mẫu thì trình duyệt nhận nửa trang với mã 200. `bytes.Buffer` cũng là `io.Writer`, nên đổi đích là xong.

**`http.CrossOriginProtection`** (thư viện chuẩn). Trình duyệt tự gắn `Sec-Fetch-Site` hoặc `Origin` vào yêu cầu; `Check` từ chối yêu cầu đổi dữ liệu đến từ trang khác. Không cần mã CSRF trong từng form như `csurf` của Express. Nó tin vào `Host`, nên mới có thêm phép kiểm `ownHost` đứng trước (LLD 07 mục 3.1): chỉ nhận loopback, và khi cổng chạy TLS thì thêm tên có trong chứng chỉ ([bài 3A-49](49-x509-gioi-han-ten.md)).

**Cookie.** `http.Cookie` là một struct, `http.SetCookie` ghi nó thành header. `HttpOnly`: JavaScript không đọc được. `SameSite=Lax`: form của trang khác không mang cookie theo. `MaxAge: -1` là bảo trình duyệt bỏ. Tên có tám ký tự đầu của mã bản cài, vì trình duyệt không tách cookie theo cổng: lab ở 8086 và bản cài hằng ngày ở 8087 chung một tên thì đăng nhập bên này là văng bên kia. Khi cổng chạy TLS thì tên có thêm tiền tố `__Host-` và cookie mang `Secure` ([bài 3A-49](49-x509-gioi-han-ten.md)).

Chỗ băm mật khẩu dùng kênh có đệm làm semaphore, đã gặp ở [bài 1-30](../giai-doan-1/30-tran-ket-noi.md). Ở đây thêm `time.NewTimer` trong cùng `select` để chờ có hạn.

## 4. Vì sao không làm cách khác

- **JWT thay cho bảng phiên.** Server khỏi tra gì, nhưng khoá một người thì token của họ còn sống tới lúc hết hạn. Muốn thu ngay phải có bảng thu hồi và tra nó ở mỗi yêu cầu, tức lại là bảng phiên, nhưng thêm một khoá ký phải giữ.
- **Băm xong mới đếm lần sai.** 100 yêu cầu tới cùng lúc đều đọc "chưa sai lần nào" và đều được thử. Đếm trước bằng một câu `UPDATE` thì PostgreSQL khoá dòng, xếp chúng thành hàng.
- **Đọc `r.Form` thay cho `r.PostForm`.** `r.Form` gộp cả tham số trên địa chỉ. Một công cụ gọi `POST /login?password=…` sẽ chạy được, và mật khẩu nằm lại trong lịch sử trình duyệt và log của máy đứng giữa.
- **Trả 401 khi PostgreSQL chết.** Trình duyệt và người dùng hiểu là phải đăng nhập lại. `Session` phân biệt "không có phiên" (`Principal` zero, lỗi `nil`) với "không hỏi được" (lỗi khác `nil`), và cái sau thành 503, cookie còn nguyên.

## 5. Thử phá

Đã tự thử ngày 28/12/2026.

| Đổi | Thấy gì |
|---|---|
| Trong `safeNext`, bỏ điều kiện cấm `\` trước dấu `?` | `TestLogin_NextStaysInside_T49` đỏ: `/\evil.example` được nhận, và cả `/./\evil.example`, thứ `http.Redirect` rút thành `/\evil.example` sau lúc kiểm (`//evil.example` vẫn bị chặn) |
| Trong `ServeHTTP`, cho nhánh `h.origins.Check(r)` không bao giờ đúng | `TestWeb_CrossSitePost_T49` đỏ: trang khác nhận 303 thay vì 403, đăng nhập bị chạm |
| Trong `ServeHTTP`, cho nhánh `!h.ownHost(r.Host)` không bao giờ đúng | `TestWeb_ForeignHost_T49` đỏ: `Host: evil.example` đăng nhập được |
| Trong `reserveAttempt`, bỏ điều kiện `retry_at` | `TestLogin_ParallelGuesses_T50` đỏ: cả 100 lần được thử (cần lab) |
| Trong `withPassword`, bỏ việc xin chỗ băm | `TestLogin_HashFlood_T50` đỏ: đỉnh heap tăng khoảng 1,4 GiB thay vì dưới 200 MiB (cần lab) |

## 6. Tự kiểm

1. Mẫu viết `<a href="/alerts/{{.ID}}">`, `ID` do kẻ tấn công đặt là `x" onclick="alert(1)`. Trang ra gì?
2. Vì sao `GET /login` mở được khi PostgreSQL đang chết?
3. Người dùng đổi mật khẩu đúng lúc một lần đăng nhập bằng mật khẩu cũ đang băm. Lần đó có vào được không?
4. Vì sao tên lạ vẫn phải băm một lần?

<details>
<summary>Đáp án</summary>

1. Chuỗi bị mã hoá thành một mảnh đường dẫn (`x%22%20onclick=…`), dấu `"` không đóng được `href`. Không cần làm gì thêm trong mã Go.
2. Đường `GET /login` là `auth.Public` nên `guard` không tra phiên, và `loginForm` chỉ dựng mẫu.
3. Không. Câu đầu trong giao dịch của `create` đòi `password_hash = $2` là băm vừa so; băm đã đổi thì không dòng nào đổi, trả `ErrDenied`, không có phiên (`TestLogin_HashChangedDuringLogin`).
4. Không băm thì tên lạ trả lời nhanh hơn tên thật khoảng 20 ms, và đo thời gian là biết tên nào có thật. `a.dummy` là băm của một chuỗi ngẫu nhiên không ai biết.

</details>
