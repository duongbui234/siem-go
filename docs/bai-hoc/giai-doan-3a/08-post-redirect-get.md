# Bài 3A-08. POST rồi chuyển hướng, một hàm nghiệp vụ cho hai cửa

## 1. Ticket này làm gì

`/alerts/{id}` nói vì sao cảnh báo kêu, có nút "Nhận cảnh báo" và form đóng với ba kết luận cùng ghi chú. Đóng trên web và đóng qua REST đi qua cùng một hàm, nên cùng một dòng kiểm toán. Người khác đóng trước thì bạn được biết ai đóng, kết luận gì, và ghi chú bạn vừa gõ không mất. Mã mới: `internal/web/alert.go`, mẫu `alert.html`, `audit.Reader` (`internal/audit/read.go`), `api.CheckClose` (`internal/api/triage.go`).

Kiểm nhanh: đóng một cảnh báo trên web, rồi

```sh
bin/siemctl audit list -last 1
# SEQ  AT                    ACTOR   ACTION       OBJECT     RESULT  FROM       DETAIL
# 15   2026-12-27T19:03:36Z  truc-1  alert.close  eeee…eeee  ok      127.0.0.1  {"verdict":"false_positive"}
```

## 2. Đi theo một đầu vào

`truc-1` chọn "Báo nhầm", gõ hai dòng ghi chú rồi bấm "Đóng cảnh báo". Trình duyệt gửi:

```text
POST /alerts/<mã>/close
Content-Type: application/x-www-form-urlencoded

note=m%C3%A1y+qu%C3%A9t+n%E1%BB%99i+b%E1%BB%99%0D%0A%C4%91%C3%A3+h%E1%BB%8Fi+…&verdict=false_positive
```

Để ý `%0D%0A`: trình duyệt gửi chỗ xuống dòng thành CR LF, và mỗi byte ngoài ASCII thành ba ký tự `%XX`.

Bảng đường (`Site.Routes`) khai đường này cần `alerts.triage`, nên người chỉ được xem nhận 403 và không tới handler. `Site.alertClose` (`internal/web/alert.go`):

```go
id := r.PathValue("id")                       // "<mã>", 64 ký tự hex → đi tiếp
if !s.readForm(w, r, maxCloseForm, triageFailed) {   // trần 13 KiB; thân 140 byte → đi tiếp
    return
}
verdict := alert.Verdict(r.PostForm.Get("verdict"))          // "false_positive"
note := strings.ToValidUTF8(strings.ReplaceAll(r.PostForm.Get("note"), "\r\n", "\n"), "\uFFFD")
                                              // "máy quét nội bộ\nđã hỏi đội hạ tầng"
if err := api.CheckClose(verdict, note); err != nil {        // err = nil → không vào
    …400, dựng lại trang, giữ chữ đã gõ
}
_, err := s.triage.CloseAlert(ctx, actor(w, r, who), id, verdict, note)
                                              // một giao dịch: đổi cảnh báo + dòng "alert.close" của truc-1
s.afterTriage(w, r, who, id, note, err)       // err = nil → 303 Location: /alerts/<mã>
```

Trình duyệt tự gửi `GET /alerts/<mã>`. `showAlert`:

```go
a, err := s.alerts.Get(ctx, who.Scope, id)    // trong phạm vi nguồn của truc-1 → a.Status = "closed"
if a.Status == alert.StatusClosed {           // đúng → vào
    closedBy, err = s.history.ActorOf(ctx, api.ActionAlertClose, a.ID)   // "truc-1", đọc từ kiểm toán
}
s.render(w, r, status, s.pages.alert, …)      // 200, không còn form nào
```

Bấm tải lại ở đây là gửi lại cái `GET`, không phải cái `POST`.

**Người thứ hai.** `truc-2` mở trang trước khi `truc-1` đóng, nên còn thấy form, và chọn "Việc thật nhưng vô hại". Mọi thứ như trên tới `CloseAlert`: câu `UPDATE … WHERE status <> 'closed'` không chạm dòng nào, kết luận khác nên trả `alert.ErrClosed`, giao dịch bị huỷ. `afterTriage`:

```go
case errors.Is(err, alert.ErrClosed):         // vào nhánh này
    s.showAlert(w, r, who, http.StatusConflict, attempt{conflict: true, lostNote: note})
```

Không chuyển hướng: trang 409 được dựng ngay trong phản hồi của `POST`, vì ghi chú của `truc-2` chỉ còn trong yêu cầu này. Đầu trang ghi:

> Không ghi được thao tác của bạn: truc-1 đã đóng cảnh báo này lúc 27/12 19:03 +00:00, kết luận “Báo nhầm”.

kèm khung chứa đúng chữ `truc-2` vừa gõ để chép lại.

## 3. Khái niệm Go mới

**POST rồi chuyển hướng.** `http.Redirect` với 303 đã gặp ở đăng nhập ([bài 3A-05](05-html-template.md)). Quy tắc chung: thao tác **được ghi** thì trả 303, để trang người dùng đang đứng là kết quả của một `GET`; thao tác **bị từ chối** (400, 409) thì dựng trang ngay, vì chữ đã gõ chỉ còn trong yêu cầu này. Ở NestJS là `res.redirect(303, …)`. Bẫy: `http.Redirect` chỉ viết phản hồi, không dừng hàm; viết tiếp sau nó là viết vào thân của phản hồi 303.

**Một hàm nghiệp vụ, hai cửa.** REST nói JSON tiếng Anh, web nói HTML tiếng Việt. Phần chung trả **lỗi canh gác**, mỗi cửa tự dịch:

```go
// internal/api/triage.go
var ErrNoteTooLong = errors.New("note is at most 4096 bytes")

// REST: parseCloseBody (internal/api/api.go)
return out, badParameter(err.Error())          // chữ của lỗi là chi tiết trong problem+json

// web: internal/web/alert.go
var closeProblems = map[error]string{api.ErrNoteTooLong: "Ghi chú dài quá: tối đa 4096 byte.", …}
```

Lỗi là một giá trị so sánh được, nên làm khoá map được. NestJS thường để `class-validator` kiểm ở DTO, mỗi cửa một DTO; ở đây là một hàm thường. **Bẫy:** tra map so **đúng giá trị**. `CheckClose` mà một ngày bọc lỗi bằng `%w` thì map trả chuỗi rỗng; lúc đó phải đổi sang `errors.Is`.

**`ServeMux` không xếp được mọi cặp mẫu.** Thêm `GET /alerts/{id}` cạnh mẫu 405 `/alerts/rows` là tiến trình dừng ngay lúc khởi động:

```text
pattern "/alerts/rows" … conflicts with pattern "GET /alerts/{id}" …:
/alerts/rows matches more methods than GET /alerts/{id}, but has a more specific path pattern
```

`ServeMux` chọn mẫu cụ thể hơn, tức mẫu khớp một **tập con** yêu cầu của mẫu kia. Mẫu đầu hẹp hơn về đường mà rộng hơn về phương thức, không bên nào là tập con, nên nó `panic`. NestJS không có chuyện này vì Express thử các đường theo thứ tự khai. `Mount` (`internal/api/route.go`) tách hai mux:

```go
mux, fallback := http.NewServeMux(), http.NewServeMux()
mux.Handle("GET /alerts/{id}", …)   // mẫu có phương thức
fallback.Handle("/alerts/rows", …)  // trả 405
mux.Handle("/", fallback)           // chỉ tới đây khi không mẫu nào ở trên khớp
```

**`http.Client` có `cookiejar`.** `TestWeb_WorksWithoutScript` (`web_integration_test.go`) đi hết luồng như trình duyệt không chạy JavaScript:

```go
server := httptest.NewServer(s.handler)       // cổng thật trên 127.0.0.1
jar, err := cookiejar.New(nil)
client := server.Client()
client.Jar = jar                              // giữ cookie phiên như trình duyệt
```

`client.Do` tự đi theo 303 và đổi `POST` thành `GET`. Mỗi bước, test lấy địa chỉ kế từ chính trang vừa nhận (`href`, `action`), nên đường trong mẫu viết sai là đỏ. `supertest` của NestJS với `request.agent(app)` làm cùng việc.

## 4. Vì sao không làm cách khác

- **Trả trang 200 ngay sau `POST` thành công.** Bấm tải lại, trình duyệt hỏi "gửi lại form?"; gửi lại thì người dùng thấy lỗi "đã đóng" cho chính việc mình vừa làm, hay làm một việc hai lần ở form nào không tự chống được.
- **Thêm cột `closed_by` vào `siem.alerts`.** Đọc nhanh hơn, nhưng là một migration và một bản thứ hai của điều kiểm toán đã ghi, hai bản có thể lệch. Cái giá hiện tại: mở một cảnh báo đã đóng đọc cả bảng kiểm toán, đo 93 ms trên 500.000 dòng ([TD-47](../../no-ky-thuat.md)).
- **In sẵn lệnh `siemctl search '…'` để dán vào shell.** Câu truy vấn chứa chữ của người gửi log. Một dấu nháy trong tên đăng nhập là đủ để lệnh dán vào chạy thêm thứ khác. Trang chỉ đưa câu truy vấn và hai mốc giờ dạng chữ.

## 5. Thử phá

Đã tự thử ngày 28/12/2026.

| Đổi | Thấy gì |
|---|---|
| Đặt `maxCloseForm = maxForm` (8 KiB) | `TestWeb_AlertActions` đỏ: ghi chú tiếng Việt đúng 4096 byte bị 413 |
| Trong `alertClose`, bỏ `strings.ReplaceAll` của CR LF | `TestWeb_AlertActions` và `TestWeb_WorksWithoutScript` đỏ: kho giữ `\r\n` |
| Trong `afterTriage`, nhánh `ErrClosed` chuyển hướng 303 như khi được | `TestWeb_AlreadyClosed` và `TestWeb_CloseConcurrently` đỏ: người thua không được nói gì |
| Trong `detail`, bỏ `who.Allows(auth.AlertsTriage) &&` | `TestWeb_ViewerCannotTriage` đỏ: người xem thấy nút |
| Trong `actor`, đặt `who.Scope = contract.AllSources()` | `TestAlerts_AllSourcesRequired_Nano16` đỏ: nhận được cảnh báo ngoài phạm vi (cần lab) |
| Trong `showAlert`, hỏi `ActorOf` cả khi chưa đóng | `TestWeb_AlertPage` đỏ: hỏi kiểm toán khi không cần |

## 6. Tự kiểm

1. Vì sao đóng được thì 303, còn đóng thua thì không?
2. Ghi chú 4096 byte tiếng Việt là bao nhiêu byte trên đường truyền, và cái gì sẽ hỏng nếu trần tính theo 4096?
3. Người chỉ xem được `bastion` gửi `POST …/close` cho một cảnh báo góp từ `bastion` và `web`. Họ nhận mã gì, và vì sao không phải 403?
4. Vì sao `mux.Handle("/", fallback)` không làm `fallback` che `GET /alerts/{id}`?

<details>
<summary>Đáp án</summary>

1. Được thì không còn gì trong yêu cầu phải giữ, và trang sau 303 tải lại được. Thua thì ghi chú đã gõ chỉ còn trong yêu cầu này; chuyển hướng là mất.
2. Khoảng 12 KiB: mỗi byte ngoài ASCII thành `%XX`. Trần tính theo cỡ ghi chú thì từ chối những ghi chú hợp lệ.
3. 404. 403 nói cho họ biết mã đó là một cảnh báo có thật ([bài 3A-04](04-tham-so-bat-buoc.md)).
4. `/` là mẫu rộng nhất: mọi mẫu khác trong `mux` đều cụ thể hơn và thắng nó. `fallback` chỉ nhận cái không mẫu nào khớp.

</details>
