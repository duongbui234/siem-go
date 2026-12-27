# Bài 3A-07. Mẫu lồng nhau, bộ lọc ở đầu ra và một ít JavaScript

## 1. Ticket này làm gì

`/alerts` là trang đầu sau khi đăng nhập: ba thẻ Mới, Đã nhận, Đã đóng kèm số đếm (dừng ở "999+"), mỗi trang 50 cảnh báo, chỉ những cảnh báo mà bạn được xem mọi nguồn. Trang đang mở tự hỏi lại mỗi 15 giây; tắt JavaScript thì vẫn xem và lật trang được. Mã mới: `internal/web/alerts.go`, `visible.go`, mẫu `alerts.html`, `static/app.js`.

Kiểm nhanh, với `siem-go` đang chạy và trang `/alerts` đang mở:

```sh
bin/loggen -scenario-once ssh-bruteforce -url https://localhost:8444/ingest \
  -token-file <tệp token của nguồn> -ca-file deploy/lab/certs/ca.crt
# luật chạy mỗi phút; cảnh báo mới hiện ở đầu bảng trong 15 giây sau đó, không phải tải lại
```

## 2. Đi theo một đầu vào

`truc-1` (vai trò `analyst`) mở trang:

```text
GET /alerts   Host: localhost:8086   Cookie: siem_session_7a1e4c52=…
```

Bảng đường (`Site.Routes` trong `internal/web/web.go`) khai hai đường: `GET /alerts` và `GET /alerts/rows`, cùng quyền `alerts.read`, đường sau thêm `Passive: true`. `guard` hỏi `Site.Session`, được `truc-1`, rồi vì đây là trang đọc dữ liệu nên qua `dataPage` (`internal/api/api.go`): kho đã được kiểm lúc khởi động thì đi tiếp, chưa thì 503.

`alertList` gọi `listPage(…, paged=true, "layout", …)`. Bên trong:

```go
q, ok := parseListQuery(r.URL.RawQuery, paged)   // "" → {status: "new", after: zero}, ok
data, err := s.readList(r.Context(), who, q)     // hai câu SQL, ở dưới
s.execute(w, r, http.StatusOK, s.pages.alerts, name, wrap(data)) // name = "layout"
```

`readList`:

```go
counts, err := s.alerts.Counts(ctx, who.Scope, countCap)                  // {New: 3, Acknowledged: 1, Closed: 1000}
alerts, err := s.alerts.List(ctx, who.Scope, q.status, q.after, pageSize+1) // xin 51, có 3
// … mỗi thẻ: n >= 1000 thì viết "999+"  → "Mới 3", "Đã nhận 1", "Đã đóng 999+"
if q.after == (alert.Position{}) {                                        // trang đầu → vào
	data.Refresh = "/alerts/rows?status=" + string(q.status)          // bảng này tự cập nhật
} else {
	data.Newest = path                                                // (trang sau: không vào)
}
if len(alerts) > pageSize {                                               // 3 > 50? không vào
	// … cắt còn 50, đường "Cũ hơn" mang vị trí của dòng cuối
}
for _, a := range alerts {
	data.Rows = append(data.Rows, toRow(a, zone)) // "4 cao", "src_endpoint.ip = 118.69.153.157", "40", "bastion"; giờ theo múi của bản cài (bài 3A-10)
}
```

`execute` dựng mẫu `layout`. `layout` gọi `content` của `alerts.html`, `content` gọi `rows`:

```text
{{define "content"}} … <div id="rows" data-refresh="{{.}}">{{template "rows" .}}</div> …
                       <script src="/static/app.js" defer></script>
{{define "rows"}}    … thẻ, "Tính đến …", bảng, đường lật trang
```

Mọi byte mẫu viết ra đi qua `visibleWriter`. Một luật tên `nvmd\u202Etxt.exe` (U+202E viết ngược phần đứng sau nó) ra trang thành `nvmd⟨U+202E⟩txt.exe`.

15 giây sau, `static/app.js` hỏi:

```text
GET /alerts/rows?status=new
```

Đường này `Passive`, nên `guard` hỏi `Site.PassiveSession`, tức `Authenticator.Peek`: đúng người, nhưng **không** ghi giờ dùng gần nhất. `alertRows` gọi cùng `listPage` với `name = "rows"`, nên ra đúng mảnh bảng, không có khung trang. JavaScript thay ruột `div#rows` bằng mảnh đó. Sau 60 phút không ai bấm gì, lần hỏi kế bị chuyển về `/login`, và trang tải lại để tới đó.

## 3. Khái niệm Go mới

**Mẫu lồng nhau.** Một `*template.Template` là một **tập** mẫu có tên. `ParseFS` đọc `layout.html` và `alerts.html` vào cùng một tập; `{{define "rows"}}` thêm một tên, `{{template "rows" .}}` gọi nó với dữ liệu `.`. `ExecuteTemplate(w, "rows", data)` chạy đúng một tên, nên một mảnh và cả trang dùng chung một chỗ viết:

```go
s.listPage(w, r, who, true, "layout", …)  // cả trang
s.listPage(w, r, who, false, "rows", …)   // chỉ mảnh
```

Giống partial `{{> rows}}` của Handlebars, khác ở chỗ không tìm tệp theo tên: chỉ có những mẫu đã đọc vào tập. Bẫy: hai tệp cùng `define` một tên trong một tập thì tệp đọc sau thắng, không báo lỗi. Vì vậy mỗi trang là một tập riêng (`parsePages`), trang nào cũng định nghĩa `content` của nó.

**Bộ lọc là một `io.Writer`.** `html/template` chỉ cần một thứ có `Write`, nên chèn bộ lọc ở giữa không phải sửa mẫu nào:

```go
out := &visibleWriter{w: &buf}            // visibleWriter → bytes.Buffer
err := t.ExecuteTemplate(out, name, data)
```

Ở Node đó là một `Transform` stream; ở Go chỉ là một struct có một phương thức, không khai `implements`. Hai điều hợp đồng `io.Writer` bắt phải đúng:

- Trả `n == len(p)` khi không lỗi, dù đã ghi ra nhiều byte hơn. Trả số byte đã ghi thì bên gọi tưởng ghi thiếu.
- Một ký tự nhiều byte có thể bị cắt giữa hai lần `Write`. `utf8.FullRune` cho biết đã đủ byte chưa; phần thiếu nằm lại trong `tail` tới lần sau, và `Close` viết `U+FFFD` nếu nó không bao giờ đủ.

**Giá trị phương thức.** `identify` nhận cách tra phiên làm tham số:

```go
return s.identify(r, s.auth.Session)   // Session
return s.identify(r, s.auth.Peek)      // PassiveSession
```

`s.auth.Session` là một giá trị hàm đã **gắn sẵn** `s.auth`. Ở TypeScript, truyền `this.auth.session` như vậy là mất `this`, phải `.bind` hoặc bọc arrow function.

**JavaScript dưới CSP.** `script-src 'self'` chặn mọi script viết trong trang, nên mã nằm ở `/static/app.js` và đọc thứ nó cần từ thuộc tính `data-refresh`. `fetch` với `redirect: "manual"` không đi theo chuyển hướng mà trả `type === "opaqueredirect"`: đó là dấu hiệu phiên đã hết.

## 4. Vì sao không làm cách khác

- **Lọc ký tự giấu mặt ở từng giá trị trong `toRow`.** Thêm một cột hay một trang mà quên gọi là hở, và không trình biên dịch nào thấy. Lọc ở đầu ra thì trang của ticket 08 được lọc mà không phải làm gì.
- **API trả JSON, JavaScript tự dựng bảng.** Có hai nơi dựng bảng, JavaScript phải tự thoát chữ (một chỗ dùng `innerHTML` với giá trị thô là XSS), và tắt JavaScript thì trang trắng.
- **Đếm bằng `GROUP BY status`.** Phải đọc hết bảng mới dừng được. Ba câu con có `LIMIT 1000` thì dừng ở dòng khớp thứ 1.000 (`countByStatus` trong `internal/alert/alert.go`). Đo trên 200.000 cảnh báo: người xem mọi nguồn 3–24 ms; người không xem được gì thì không câu nào chạm trần, mất 59–212 ms ([TD-46](../../no-ky-thuat.md)).
- **Ký tham số `after`.** Nó chỉ nói đọc từ đâu; câu đọc nào cũng lọc theo phạm vi của người xem, nên sửa tay không thấy thêm được gì.

## 5. Thử phá

Đã tự thử ngày 28/12/2026.

| Đổi | Thấy gì |
|---|---|
| Trong `execute`, cho mẫu viết thẳng vào `&buf` thay vì `out` | `TestWeb_EvilStrings_T04` đỏ |
| Trong `alertRows`, dựng `"layout"` thay cho `"rows"` | `TestWeb_AlertsRows` đỏ: mảnh mang cả khung trang |
| Trong `Routes`, bỏ `Passive: true` | `TestWeb_AlertsRows` và `TestSession_PassiveDoesNotExtend` đỏ (cần lab) |
| Trong `table` (`api.go`), không gọi `dataPage` | `TestWeb_AlertsStoreDown` đỏ: kho chưa kiểm mà trang vẫn đọc |
| Trong `readList`, đổi `n >= countCap` thành `n > countCap` | `TestWeb_AlertsPage` đỏ: hiện "1000" thay cho "999+" |
| Trong `Counts`, truyền `true` thay cho `scope.All()` | `TestAlerts_AllSourcesRequired_Nano16` đỏ: số đếm lộ cảnh báo mà danh sách giấu (cần lab) |

## 6. Tự kiểm

1. Vì sao `/alerts/rows` không đi bằng cùng cách tra phiên như `/alerts`?
2. `visibleWriter.Write` nhận 10 byte và ghi ra 30 byte. Nó trả gì, vì sao?
3. Người chỉ xem được `bastion` sửa tay `after=` trên địa chỉ. Họ có thấy được cảnh báo của `web-01` không?
4. Ở trang thứ hai, `app.js` làm gì?

<details>
<summary>Đáp án</summary>

1. Nó do máy hỏi, không phải người. Tính là "đang dùng" thì một màn hình bỏ quên sống tới hết 12 giờ.
2. `10, nil`. Hợp đồng `io.Writer`: trả số byte của `p` đã nhận; `n < len(p)` kèm lỗi `nil` là vi phạm.
3. Không. `after` chỉ thêm điều kiện `(created_at, alert_id) < (…)`; điều kiện phạm vi nguồn vẫn đi cùng câu đọc.
4. Không gì cả: trang sau không có `data-refresh` (và mẫu không nạp `app.js`), để bảng không trượt đi khi đang đọc.

</details>
