# Bài 23: Nội dung đi kèm cũng phải có bài thử

## 1. Ticket này làm gì

Bốn trang có sẵn trong `content/dashboards/`: **Tổng quan**, **Đăng nhập**, **Máy chủ web**, **Nguồn log**. Mỗi trang là một tệp YAML, mỗi ô là một câu truy vấn.

Tệp YAML không có trình biên dịch nào kiểm. Một câu đúng cú pháp mà không khớp gì sẽ hiện số 0 mãi, và người trực tin là "không có chuyện gì". Vì vậy ticket này kèm một bài thử chạy mọi ô trên dữ liệu thật:

```bash
go test -tags integration -run '^TestBuiltinDashboards$' ./internal/dashboard/
# ok  github.com/duongbui234/siem-go/internal/dashboard
```

Trang web cũng đổi: ô không có gì để vẽ giờ nói vì sao, thay vì để trống.

## 2. Đi theo một đầu vào

Ô "Tỉ lệ máy chủ trả lỗi (5xx)" của trang Máy chủ web:

```yaml
- title: Tỉ lệ máy chủ trả lỗi (5xx)
  viz: number
  query: 'class_uid=4002 device.hostname=$may | stats count(eval(http_response.code>=500)) as loi, count() as tong'
  of: tong
```

Trong bài thử (`internal/dashboard/builtin_integration_test.go`), một dòng đi như sau:

```go
r := loggen.Nginx{}.Next(at, rng)                 // … "GET /api/cart HTTP/1.1" 500 0 …
line := encoder.Encode(nil, r)                    // thành một dòng syslog RFC 5424
tried := normalize.TrialShipped(…, "nginx", …)    // class_uid=4002, http_response.code=500
ev.EventId = id                                   // mỗi dòng một mã, không thì kho bỏ trùng còn đúng một dòng
row.Decode(value, …)                              // đúng phép kiểm của event-sink
ins.Insert(ctx, row.Table, "loggen", …)           // vào ClickHouse thật
```

Rồi `dashboard.Service` mở trang như `api` mở:

```text
class_uid=4002                                  // chỉ giữ yêu cầu web
device.hostname=$may                            // biến trống → điều kiện này bỏ hẳn
| stats count(eval(http_response.code>=500)) as loi,   // ví dụ loi = 31
        count() as tong                                // ví dụ tong = 1500
of: tong                                        // trang vẽ "2,1%" và "31 / 1500"
```

Cuối cùng bài hỏi `hasNumbers(panel)`:

```go
case dashboard.VizNumber:
	return len(p.Rows) == 1 && !zero(p.Rows[0][0])   // "31" không phải "0" → có số
```

Vì sao không chỉ đếm dòng: ô số trên kho rỗng vẫn trả **một dòng** là `0`, và `timechart` không khớp gì vẫn trả đủ 24 ô giờ toàn `0`.

Có ba ô được phép trống, và phải nói vì sao:

```go
var mayBeEmpty = map[string]string{
	"tong-quan/Theo quốc gia của địa chỉ nguồn": "bài không nạp tệp GeoIP, nên không sự kiện nào có nước",
	…
}
```

Bài còn kiểm chiều ngược: tên nào trong danh sách mà không ô nào mang (đổi tiêu đề ô chẳng hạn) thì đỏ, để danh sách không thành chỗ chứa rác.

## 3. Khái niệm Go mới

**So hai struct bằng `==`.**

```go
got := drawPanel(c.panel, time.UTC)
if got != (chart{Empty: c.want}) {
```

`chart` gồm hai chuỗi và năm con trỏ, nên so được: `==` so **từng trường**, chuỗi theo chữ, con trỏ theo địa chỉ. Một phép so này nói "chỉ có `Empty`, không có hình nào, không có `Problem`". Ngoặc tròn quanh `chart{…}` là bắt buộc trong điều kiện `if`, không thì `{` bị đọc là mở khối. TypeScript so đối tượng bằng `===` là so địa chỉ, nên phải dùng `toEqual` của Jest.

Struct có trường slice hay map thì **không** so được bằng `==`: trình biên dịch báo lỗi.

**Danh sách ngoại lệ tự kiểm.**

```go
unused := map[string]bool{}
for name := range mayBeEmpty { unused[name] = true }   // chép khoá
// … mỗi ô đã mở: delete(unused, name)
for name := range unused { t.Errorf("mayBeEmpty nêu ô không có: %s", name) }
```

`delete` khoá không có trong map không lỗi, nên gọi cho mọi ô mà không cần hỏi trước.

## 4. Vì sao không làm cách khác

- **Kho giả trong RAM.** Nhanh hơn, nhưng không chạy câu SQL mà ClickHouse nhận. Một câu hợp lệ vẫn có thể hỏng ở đó.
- **Chỉ đòi ô không lỗi.** Parser đổi tên một trường thì mọi ô vẫn "xong", với số 0.
- **Ghi cứng con số mong đợi.** Đổi `loggen` một chút là bài đỏ dù trang đúng. "Có số" là đủ để bắt câu không khớp gì.
- **Bỏ `head`, để trang tự cắt.** Trang giữ 1.000 dòng rồi gắn cờ "chưa đủ"; ô đó sẽ mang cảnh báo mãi trên dữ liệu thật.

## 5. Thử làm hỏng

Đã chạy thật, rồi trả tệp về:

| Làm hỏng | Bài báo |
|---|---|
| Bỏ `head 20` ở ô "Địa chỉ gọi nhiều nhất" (lần chạy đầu) | `done  , cờ [stored-rows]` |
| Đổi `http_response.code=404` thành `http_response.status=404` | Đỏ ngay khi nạp trang: `unknown field "http_response.status" (did you mean http_response.code?)` |
| Cho nguồn web dùng parser `syslog5424` thay `nginx` | Đỏ 7 ô của trang web: `Yêu cầu: không có số ([[0]])`, … |

Ở phép phá thứ ba, bản đầu của bài chỉ đếm dòng nên ô đường "Yêu cầu theo giờ" **lọt**: nó có 24 dòng giờ, không có đường nào. Vì vậy `hasNumbers` xét từng điểm.

Tự thử: xoá `src_endpoint.ip=*` ở ô "Địa chỉ gọi nhiều nhất". Bài có đỏ không? Trang đổi thế nào trên log có dòng thiếu địa chỉ?

## 6. Tự kiểm

<details><summary>Vì sao mỗi dòng trong bài phải có <code>EventId</code> riêng?</summary>

`TrialShipped` là lượt thử, mọi dòng mang cùng một mã toàn số 0. Kho và câu gom bỏ trùng theo mã, nên vài nghìn dòng thành một.
</details>

<details><summary>Vì sao ô bản đồ trống không phải là lỗi?</summary>

Nước đến từ tệp GeoIP lúc nhận log. Bài không nạp tệp đó, và trên bản cài thật địa chỉ nội bộ cũng không có nước. Trang nói đúng câu đó.
</details>

<details><summary>Trong bài tự thử ở mục 5, điều gì xảy ra?</summary>

Bài vẫn xanh, vì dữ liệu `loggen` dòng web nào cũng có địa chỉ. Trên log thiếu địa chỉ, một nhóm "(trống)" sẽ có thể đứng đầu biểu đồ.
</details>
