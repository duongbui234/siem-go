# Bài 3A-16. Trang tìm kiếm: chạy được khi tắt JavaScript rồi mới thêm `EventSource`, và bảng có cột không biết trước

## 1. Ticket này làm gì

Trang `/search` trên web: gõ câu, chọn khoảng giờ, xem tiến độ, huỷ, đọc bảng, lật trang, lưu câu ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.4). Trang không tự tìm: nó gọi đúng gói `search` mà REST gọi. Mã mới: `internal/web/search.go`, ba mẫu `search.html`, `result.html`, `searchform.html`, và `static/search.js`.

Kết quả của một lần mở bằng trình duyệt thật trên database thử của lab (hơn 900.000 sự kiện, người dùng chỉ xem nguồn `db-01`):

```text
user.name==root …                                → 400  "Câu sai ở ký tự thứ 11: unexpected = (use = to compare)"
source_id=db-01 | stats count() by user.name     → "Đường tính: ClickHouse · 11 dòng ở trang này"
source_id=db-01                                  → "Đường tính: Go · 500 dòng ở trang này"
                                                   "Chưa đủ: stored-rows: …"; ?cursor=1 là trang hai
bấm Huỷ khi câu đang chạy (ClickHouse tạm dừng)  → "đang huỷ" rồi "đã huỷ"
tắt JavaScript                                   → trang tự tải lại 2 lần trong 5,5 giây
```

## 2. Đi theo một đầu vào

`truc-1`, máy chủ ở múi giờ Việt Nam, điền form: câu `user.name=root`, khoảng "Tự chọn", từ `2026-12-28T08:00`, tới `2026-12-28T09:30:15`, bấm **Tìm**.

**Đọc form** (`search.go`, `readSearchInput` và `request`):

```go
query: strings.ReplaceAll(form.Get("q"), "\r\n", "\n"), // ô chữ gửi xuống dòng thành CRLF → đổi về LF
span:  cmp.Or(form.Get("range"), "24h"),                // "custom"; rỗng thì "24h"
from:  form.Get("from"), to: form.Get("to"),            // "2026-12-28T08:00": không có múi giờ

// request: span == "custom" nên đọc hai ô giờ
from, okFrom := parseLocal(in.from, zone) // đọc theo múi giờ bản cài → 08:00:00 +07:00
to, okTo := parseLocal(in.to, zone)       // → 09:30:15 +07:00
return search.Request{Query: in.query, Earliest: "2026-12-28T08:00:00+07:00", Latest: "2026-12-28T09:30:15+07:00"}, ""
```

**Đặt câu rồi chuyển đi** (`searchCreate`; form có trường `alert` thì rẽ sang `searchAlert` trước đó, xem bài 17):

```go
job, err := s.searches.Create(ctx, who, req, searchOrigin(w, r)) // cùng hàm với POST /v1/searches
switch {
case err == nil:
	http.Redirect(w, r, "/search/"+job.ID.String(), http.StatusSeeOther) // 303: tải lại trang không đặt thêm câu
case errors.As(err, &syntax):
	e := markError(in.query, syntax)          // cắt câu thành trước / chỗ sai / sau
	s.refusedSearch(w, r, who, in, 400, …)    // ba ô giữ nguyên chữ vừa gõ
```

**Trang của câu** (`showResult`), lúc câu còn đang chạy:

```go
job, err := s.searches.Get(ctx, who, id)      // chỉ chủ thấy câu của mình
switch job.State {
case search.Queued, search.Running:           // ← nhánh này
	data.Pending, data.Read, data.Total = true, job.RowsRead, job.RowsTotal
	data.Events = "/v1/searches/" + data.ID + "/events" // luồng SSE của ticket 15
case search.Done:                             // không chạy lúc này
```

Mẫu `result.html` dựng ra:

```html
<head> …
<noscript><meta http-equiv="refresh" content="2"></noscript>  <!-- tắt JavaScript: tự tải lại mỗi 2 giây -->
<script src="/static/search.js" defer></script>               <!-- bật JavaScript: nghe tiến độ -->
</head>
…
<div id="progress" data-events="/v1/searches/01a2…/events">   <!-- địa chỉ nằm ở data-, vì CSP cấm script trong trang -->
<progress></progress>
</div>
<form method="post" action="/search/01a2…/cancel"> …          <!-- huỷ bằng form thường, không cần script -->
```

**Script chỉ thêm, không thay** (`search.js`):

```js
const source = new EventSource(box.dataset.events);     // cookie phiên đi theo như mọi yêu cầu cùng nguồn
source.addEventListener("progress", (event) => { … });  // cập nhật thanh và số dòng
source.addEventListener("done", () => {
  source.close();
  location.reload();                                    // bảng do máy chủ dựng, script không dựng HTML
});
```

**Khi đã xong**, `fill` đưa trang kết quả vào dữ liệu:

```go
// p.Columns = ["time", "event_id", "source_id", …]; p.Rows[0][0] = "2026-12-28T01:02:03.456Z"
d.Rows = resultRows(p.Columns, p.Rows, zone)   // ô "time" → "28/12/2026 08:02:03.456 +07:00", kèm liên kết (ticket 17)
if p.Next > 0 {                                // còn trang: liên kết thường
	d.Next = "/search/" + d.ID + "?cursor=" + strconv.Itoa(p.Next)
}
```

Nếu tắt JavaScript, mọi bước trên vẫn chạy. Thứ duy nhất mất là thanh tiến độ tự nhích.

## 3. Khái niệm Go mới

**Cột không biết trước trong `html/template`.** Người viết câu quyết định bảng có cột nào, nên mẫu không thể viết tên cột:

```html
<thead><tr>{{range .Columns}}<th>{{.}}</th>{{end}}</tr></thead>
<tbody>{{range .Rows}}<tr>{{range .}}<td>{{if .Href}}<a href="{{.Href}}">{{.Text}}</a>{{else}}{{.Text}}{{end}}</td>{{end}}</tr>{{end}}</tbody>
```

Trong `range`, dấu `.` là phần tử đang xét; `range` lồng `range` thì `.` đổi nghĩa ở mỗi tầng. Giống `columns.map(c => <th>{c}</th>)` trong JSX. Khác một điểm đáng kể: `html/template` biết mỗi `{{.}}` đang ở đâu (chữ, thuộc tính, `href`, `<textarea>`) và thoát theo chỗ đó; `href="javascript:…"` từ dữ liệu bị thay bằng `#ZgotmplZ`. JSX thoát chữ nhưng không chặn địa chỉ `javascript:`.

**`{{block}}` và `{{define}}`.** Chỉ trang kết quả cần thêm thẻ vào `<head>`. Khung chung khai một chỗ trống `{{block "head" .Data}}{{end}}`; `result.html` viết `{{define "head"}}…{{end}}` để thế vào; trang khác không viết gì thì chỗ đó rỗng. Giống `extends` và `block` của Nunjucks.

**Phương thức trên dữ liệu của mẫu.** `view` mang người đang xem, và mẫu gọi `.User`, `$.CanSearch` như gọi thuộc tính:

```go
func (v view) CanSearch() bool { return v.Who.Allows(auth.EventsSearch) } // như getter trong TS
```

**Nhúng interface.** Trang cần đúng các việc của REST, thêm một việc:

```go
type Searches interface {
	api.Searches                 // như `interface Searches extends ApiSearches`
	Recent(ctx context.Context, by auth.Principal, n int) ([]search.Search, error)
}
```

`*search.Service` không khai nó cài interface nào; trình biên dịch tự kiểm ở dòng `_ Searches = (*search.Service)(nil)`.

**Dựng slice mới thay vì sửa slice của người gọi.** Slice trỏ vào mảng chung, nên đổi `rows[i][j]` là đổi cả dữ liệu của người gọi. `resultRows` tạo ô mới (`out[i] = make([]resultCell, len(row))`) rồi ghi chữ vào đó, như `row.map(...)` trong TS. Cần chép nguyên mà chỉ đổi một ô thì `slices.Clone(row)`, như `[...row]`.

**Giờ không múi giờ.** `datetime-local` gửi `2026-12-28T08:00`, không nói múi giờ nào. `time.ParseInLocation(layout, s, zone)` gắn múi giờ cho nó; `t.In(zone)` thì đổi cách hiển thị của một thời điểm đã rõ. JavaScript `Date` không có múi giờ tuỳ chọn như vậy.

## 4. Vì sao không làm cách khác

- **Không React hay SPA.** Trang dựng ở máy chủ (ADR-0019). Chuỗi do người gửi log đặt chỉ đi qua một chỗ thoát và một bộ lọc ký tự giấu mặt, không qua mã JavaScript nào.
- **SSE chứ không `fetch` mỗi giây.** Luồng tiến độ đã có từ ticket 15 và trình duyệt tự nối lại. Trang cảnh báo thì dùng `fetch` (`app.js`) vì nó cần thay cả mảnh bảng.
- **Form lưu gửi mã câu, không gửi lại chữ của câu.** Nếu để câu trong ô ẩn, bộ lọc sẽ đổi `⚠️` thành `⚠⟨U+FE0F⟩` và câu được lưu khác câu đã chạy. Đọc lại từ kho theo mã thì không phải mở lỗ qua bộ lọc.
- **Chữ đọc từ kho vẫn qua bộ lọc, kể cả trong ô câu.** Chỉ chữ vừa gõ trong chính yêu cầu (form bị từ chối) được trả nguyên văn (kiểu `typed`, bài 3A-08). Cái mất: chạy lại từ ô điền sẵn một câu có emoji kiểu đó sẽ tìm chuỗi `⟨U+FE0F⟩`.
- **`?cursor=` không ký** như con trỏ của REST: gói `search` kiểm quyền ở mọi lần đọc, sửa tay chỉ đổi được trang của câu mình vốn được xem.
- **Không có token CSRF.** Cả cổng đã chặn yêu cầu đổi từ trang khác bằng `http.CrossOriginProtection`.
- **Tô chỗ sai bằng `<mark>` ngay trong câu,** không vẽ `^` ở dòng dưới: câu dài bị ngắt dòng thì `^` trỏ nhầm.
- **Sau khi bấm Huỷ, trang ghi "đang huỷ".** `Cancel` trả về khi lời huỷ đã bền, chưa phải khi kho đã dừng. Trang tải lại ngay sau đó vẫn thấy `running`; không có chữ riêng thì người bấm tưởng nút hỏng. Lỗi này chỉ lộ khi bấm thử trong trình duyệt.

Một lỗi có từ ticket 14 lộ ra khi viết trang này: câu mang byte NUL đi tới tận PostgreSQL, và người gọi nhận 500 thay vì "câu sai". `checkQuery` trong `search.go` giờ từ chối nó trước, cho cả REST lẫn web.

## 5. Thử phá

Mỗi dòng đã được sửa thử trong mã thật, chạy bài tương ứng thấy đỏ, rồi trả lại.

| Phá gì | Bài đỏ |
|---|---|
| Bỏ thẻ `<noscript><meta refresh>` | `TestWeb_SearchPending` |
| `resultRows` không đổi giờ theo múi của bản cài | `TestWeb_SearchDone` |
| Không đổi CRLF của ô câu về LF | `TestWeb_SearchSubmit` |
| Mở `/search?q=…` thì tự đặt câu | `TestWeb_SearchForm` |
| Đường `GET /search` chỉ đòi đăng nhập | `TestWeb_SearchNeedsPermission` |
| Vẫn hiện nút Huỷ khi đang huỷ | `TestWeb_SearchCanceling` |
| Điền câu đọc từ kho vào ô câu mà không qua bộ lọc | `TestWeb_EvilStrings_T04_Search` |
| `Recent` không lọc câu đã mất quyền xem | `TestSearch_Recent` |

## 6. Tự kiểm

1. Vì sao `POST /search` trả 303 chứ không dựng luôn trang kết quả?

<details><summary>Trả lời</summary>

Dựng thẳng thì tải lại trang là gửi lại form, tức đặt thêm một câu. Sau 303, tải lại chỉ là `GET /search/{id}`.
</details>

2. Tắt JavaScript, trang đang chờ tải lại mỗi 2 giây. Vì sao điều đó không giữ phiên sống mãi?

<details><summary>Trả lời</summary>

Thẻ `refresh` chỉ có khi câu còn chờ hay đang chạy. Câu nào cũng kết thúc: chạy tối đa 30 giây, mất quyền chạy thì được trả lại hàng chờ tối đa một lần. Trang kết quả đã xong không còn thẻ đó.
</details>

3. `parseLocal` nhận cả `2026-12-28T01:00:00Z`. Ai gửi dạng đó khi ô `datetime-local` không tạo ra được nó?

<details><summary>Trả lời</summary>

Liên kết và form do chính siem-go viết sẵn, ví dụ `/search?from=…&to=…`, hay nút "Xem sự kiện" của ticket 17. Chúng cần chỉ đúng một thời điểm, không phụ thuộc múi giờ của ai.
</details>

4. `view.CanSearch` ẩn mục "Tìm kiếm". Nếu bỏ nó đi, người không có quyền làm được gì thêm?

<details><summary>Trả lời</summary>

Không gì cả. Đường `/search` tự kiểm `events.search` và trả 403. Ẩn mục chỉ để thanh đầu đỡ rối.
</details>
