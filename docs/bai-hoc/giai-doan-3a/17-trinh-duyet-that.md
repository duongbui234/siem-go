# Bài 17. Trình duyệt thật trong test Go, và một liên kết mang đủ ngữ cảnh

## 1. Ticket này làm gì

Trên cảnh báo có nút **Xem sự kiện**: bấm thì ra đúng những log đã làm luật kêu. Bấm giờ của một dòng thì mở trang sự kiện, gồm log gốc cạnh các trường đã chuẩn hoá, và bấm một giá trị để lọc tiếp ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.10). Bài `TestE2E_BrowserPath` cho Chrome thật đi hết đường đó.

Mã mới: `internal/query/{drill,record}.go`, `internal/storage/event.go`, `internal/search/event.go`, `internal/web/{event.go,templates/event.html}`, `internal/e2e/{chrome,browser}_test.go`.

Chạy thật ngày 28/12/2026 trên một database thử tay: gửi 12 dòng đăng nhập SSH hỏng và 1 dòng thành công, chờ luật `do-mat-khau` kêu, bấm **Xem sự kiện**. Trang `/search` ghi câu máy vừa đặt:

```text
earliest=2026-12-27T23:30:00Z latest=2026-12-27T23:35:00Z class_uid=3002 status_id=2 src_endpoint.ip=45.9.1.2
```

Bảng ra 12 dòng, đúng con số trên cảnh báo; dòng đăng nhập thành công không có (nó `status_id=1`). Trang của một sự kiện (bỏ thẻ HTML, bớt dòng):

```text
Sự kiện    27/12/2026 23:30:46.000 +00:00
Log gốc    <86>1 2026-12-27T23:30:46.000Z web01 sshd 2211 - - Failed password for root from 45.9.1.2 port 40000 ssh2
           Tìm đúng dòng này
Trường đã chuẩn hoá    class_uid 3002 · status_id 2 · src_endpoint.ip 45.9.1.2 · user.name root · source_id web-01 …
unmapped   ssh_version ssh2
Khác       received_at … · ingest_time … · source_auth token · parser_version 1.1.0
```

Và những địa chỉ sai:

```console
400 /events/58e1…1583                                  # thiếu giờ
404 /events/58e1…1583?time=2026-12-27T22%3A30%3A46.000Z    # đúng mã, sai giờ
404 /events/00000000000000000000000000000000?time=…     # mã không có
404 /events/xyz?time=…                                  # mã sai dạng
```

## 2. Đi theo một đầu vào

Người trực bấm nút trên cảnh báo. Trình duyệt chỉ gửi `alert=ad381b42…`:

```go
// web/search.go: POST /search có trường "alert" thì rẽ sang đây, không đọc ô câu
s.searchAlert(w, r, who, r.PostForm.Get("alert"))

// web/event.go
a, err := s.alerts.Get(ctx, who.Scope, id)   // theo phạm vi của người bấm; ngoài phạm vi là 404
// a.RuleQuery  = "class_uid=3002 status_id=2\n| stats count() as lan by src_endpoint.ip\n| where lan >= 10\n"
// a.Entity     = [{src_endpoint.ip 45.9.1.2}]
// a.Window…    = 23:30:00 → 23:35:00

q, _, err := eventsQuery(a, zone)
//   conds  = [{Field: "src_endpoint.ip", Value: "45.9.1.2", Prefix: false}]
//   folded = false     (KindIP không gập hoa thường, nên không có câu nhắc)
```

`query.Narrow` dựng câu bằng **cây**, không ghép chuỗi:

```go
plan, err := Compile(rule)             // cây của cả luật
filter := plan.Filter                  // And{class_uid=3002, status_id=2}; phần stats/where không nằm ở đây
filter = and(filter, &Compare{…})      // And{…, src_endpoint.ip=45.9.1.2}
out := Plan{Filter: filter, Earliest: &Bound{Text: "2026-12-27T23:30:00Z"}, Latest: …}
s := out.String()                      // writeExpr in cây: "earliest=… latest=… class_uid=3002 status_id=2 src_endpoint.ip=45.9.1.2"
if _, err := Compile(s); err != nil {  // đọc lại đúng chuỗi sắp gửi đi: được, nên đi tiếp
```

Sau đó là một câu tìm thường, cùng hàm với câu gõ tay (ticket 14): cùng quyền, cùng hàng chờ, cùng dòng kiểm toán.

```go
job, err := s.searches.Create(ctx, who, search.Request{Query: q}, …)
http.Redirect(w, r, "/search/"+job.ID.String(), http.StatusSeeOther)  // 303
```

Trong bảng kết quả, ô giờ thành liên kết vì bảng có cả `time` và `event_id`:

```text
/events/58e1e3d3…1583?time=2026-12-27T23%3A30%3A46.000Z
```

**Bấm vào đó.** `eventPage` kiểm dạng mã và giờ, rồi:

```go
rec, err := s.searches.Event(ctx, who, at, id)
//   search.Service.Event: sources := scopeOf(by)        ← đúng hàm câu tìm dùng
//                         s.cfg.Lookup.Event(…)         ← storage, hỏi ClickHouse
//                         sources.Allows(rec nguồn)     ← kiểm lại; sai thì ErrNoEvent
data := eventDetail(rec, zone)                           // mỗi trường một chữ, thêm liên kết lọc khi viết được
```

Câu gửi ClickHouse, và lý do trong liên kết phải có giờ:

```sql
SELECT … FROM events
WHERE toStartOfHour(time) = toStartOfHour({at})   -- bảng sắp theo toStartOfHour(time) trước tiên
  AND time = {at} AND event_id = unhex({id})       -- rồi mới lọc đúng dòng
  AND source_id IN …                               -- phạm vi của người hỏi
ORDER BY ingest_time DESC LIMIT 1                  -- hai bản cùng mã thì hiện một (INV-11)
```

Dòng đầu trông thừa (`time = at` đã suy ra nó), nhưng không thừa. Đo trên 200.000 dòng trải 100 giờ: thiếu nó ClickHouse đọc **56.192** dòng, có nó thì không quá **16.384** (hai khối 8.192 dòng). Bài `TestEvent_ReadsOnlyItsHour` giữ con số này.

Còn `event_id` một mình thì không có cách nào nhanh: nó là 16 byte băm, không nằm trong khoá sắp xếp, nên kho phải đọc mọi ngày. Vì vậy mọi chỗ dẫn tới trang sự kiện đều mang giờ theo.

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Nói chuyện với Chrome qua ống.** Chrome có giao thức điều khiển (CDP) và nhận nó qua hai mô tả tệp 3 và 4 khi chạy với `--remote-debugging-pipe`. Go tạo hai ống bằng `os.Pipe()` rồi trao một đầu cho tiến trình con:

```go
cmd.ExtraFiles = []*os.File{toChromeR, fromChromeW} // phần tử 0 thành fd 3, phần tử 1 thành fd 4
```

Trong Node tương đương `spawn(path, args, { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] })`. Ngay sau `Start`, phía Go **đóng** hai đầu đã trao. Không đóng thì ống không bao giờ báo EOF khi Chrome chết, vì vẫn còn một người giữ đầu ghi (chính ta), và bài treo tới hết giờ.

**Đóng khung bằng byte 0.** Mỗi thông điệp là JSON rồi một byte `\0`. `bufio.Reader.ReadBytes(0)` đọc tới hết byte đó. Không cần thư viện WebSocket.

**Ghép câu trả lời với người hỏi: map của channel.** Lệnh gửi đi mang `id`; Chrome trả lời kèm `id` đó, không theo thứ tự.

```go
ch := make(chan reply, 1)   // đệm 1: goroutine đọc đưa câu trả lời mà không bao giờ bị chặn
b.waiting[id] = ch          // giữ mu vì goroutine đọc cũng chạm map này
…
select {
case got, ok := <-ch:       // ok = false khi ống đóng: read() close() mọi channel đang chờ
case <-time.After(30 * time.Second):
}
```

Trong TS bạn viết `pending.set(id, resolve)` và không cần khoá, vì chỉ có một luồng. Go có hai goroutine thật nên cần `sync.Mutex`. `close(ch)` cho mọi người đang chờ là cách báo "không còn câu trả lời nào nữa".

**`t.Cleanup` với đường lùi.** Lúc bài xong: bảo Chrome tự đóng, chờ `exited` tối đa 10 giây, quá thì `Kill`. Một bài hỏng không được để lại tiến trình Chrome.

**Bỏ qua hay hỏng.** Máy người làm không có Chrome thì `t.Skip`. Ở CI (biến `CI` có giá trị) thì `t.Fatalf`: một lượt CI xanh mà không thử gì tệ hơn một lượt đỏ.

**Hỏi lại thay vì nghe sự kiện.** `waitFor` chạy một biểu thức JavaScript mỗi 50 ms tới khi nó `true`. Trang đang chuyển thì `eval` lỗi, hỏi tiếp. Không phải đoán sự kiện nào tới trước sự kiện nào.

## 4. Vì sao không làm cách khác

- **Playwright hay `chromedp`:** thêm một phụ thuộc lớn cho sáu thao tác. Ống CDP bằng thư viện chuẩn khoảng 300 dòng, và mở ra xem được trình duyệt nói gì.
- **Chỉ `httptest` rồi đọc HTML:** không chạy CSP, cookie, `search.js` tự tải lại trang. Đúng những chỗ người dùng gặp lỗi.
- **Nút là liên kết `GET /search?q=…`:** GET không được đặt câu dưới tên người bấm (T-49), và giá trị trong log đi một vòng qua trình duyệt, nơi bộ lọc ký tự giấu mặt đổi nó thành chữ khác.
- **Ghép chuỗi `"src_endpoint.ip=" + v`:** `v = x OR user.name=*` đổi nghĩa câu. Dựng cây rồi in thì giá trị luôn là một giá trị, có ngoặc kép khi cần.
- **Liên kết chỉ mang `event_id`, thêm chỉ mục cho nó:** đổi lược đồ, tốn đĩa và công ghi, trong khi giờ đã có sẵn ở mọi nơi dẫn tới trang.
- **Đọc một sự kiện bằng câu tìm chạy nền:** thêm một vòng chờ, chiếm một chỗ hàng chờ, lưu kết quả cho đúng một dòng.

**Cái mất:** câu từ cảnh báo có thể ra **nhiều** hơn số trên cảnh báo ở ba chỗ (thực thể bị cắt, byte hỏng, chỉ khác hoa thường), và trang cảnh báo nói rõ từng chỗ. Chỗ hoa thường ghi ở TD-50.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Bỏ dòng thêm điều kiện thực thể vào câu | `TestWeb_AlertEvents` |
| Giá trị thực thể thành từ tìm (`&Text`) thay vì phép bằng | `TestNarrow` |
| `showValue` không chặn ký tự giấu mặt | `TestWeb_EvilStrings_T04_Event` |
| `printable` trả nguyên chuỗi | `TestWeb_EvilStrings_T04_Event` (NUL, byte hỏng) |
| Bỏ điều kiện `toStartOfHour(time) = …` | `TestEvent_ReadsOnlyItsHour` |
| Bỏ điều kiện nguồn trong câu của `storage` | `TestEvent_ReadOne_INV11` |
| `search.Event` đọc mọi nguồn, không theo người hỏi | `TestSearch_Event` |

## 6. Tự kiểm

1. Vì sao nút trên cảnh báo chỉ gửi mã cảnh báo, không gửi câu?
2. `time = at` đã kéo theo `toStartOfHour(time) = toStartOfHour(at)`. Sao vẫn phải viết?
3. Đóng hai đầu ống đã trao cho Chrome để làm gì?
4. Người chỉ xem được `db-01` mở liên kết tới một sự kiện của `web-01`. Họ thấy gì, và vì sao không phải 403?
5. Luật `raw_data CONTAINS "x" | stats count() by user.name` kêu cho `Admin`. Câu từ cảnh báo có ra sự kiện của `admin` không?

<details><summary>Đáp án</summary>

1. Để chữ do kẻ tấn công đặt không đi qua form (bộ lọc ký tự giấu mặt đổi được nó), để người bấm không sửa được câu trước khi nó mang tên "từ cảnh báo", và vì GET/POST chỉ cần một mã ngắn.
2. ClickHouse 26.8 không tự suy điều kiện trên cột của khoá sắp xếp từ một điều kiện trên `time`; thiếu dòng đó nó đọc nhiều khối hơn hẳn. Đã đo, không đoán.
3. Để khi Chrome chết thì không còn ai giữ đầu ghi, ống đọc trả EOF, mọi lệnh đang chờ nhận lỗi ngay thay vì treo.
4. Trang "Không có sự kiện này." (404). 403 sẽ cho họ biết mã đó có thật.
5. Có: `=` gập A–Z. Trang cảnh báo nhắc "Câu tìm không phân biệt hoa thường" (TD-50).

</details>
