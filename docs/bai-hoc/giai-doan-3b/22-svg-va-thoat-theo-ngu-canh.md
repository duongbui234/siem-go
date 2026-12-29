# Bài 22: `html/template` thoát theo ngữ cảnh, cả trong SVG

## Ticket này làm gì

Trang `/dashboards/{id}` vẽ năm kiểu hình (số, đường, cột, bảng, bản đồ) bằng SVG do Go tính, không cần JavaScript; bấm vào một cột mở ô tìm kiếm với đúng câu đã lọc. Phần đáng học là chữ do người gửi log đặt (tên máy, tên người dùng) đi vào hình vẽ mà không thành mã. Mã ở `internal/web/chart.go` và `internal/web/templates/chart.html`.

```bash
go test -v -run 'TestSVG_Escape_T04|TestDashboard_FiveViz|TestPanel_SampleSize' ./internal/web/
# --- PASS: TestPanel_SampleSize
# --- PASS: TestDashboard_FiveViz
# --- PASS: TestSVG_Escape_T04
```

## Đi theo một đầu vào

Một ô `bar` rộng 6 cột, câu `* | stats count() by device.hostname`, trả hai dòng. Máy thứ hai có tên là một thẻ script:

```text
device.hostname     count
web1                12
<script>x</script>  3
```

`drawBars` chỉ tính số và chữ, **không** tạo một thẻ nào:

```go
width := unit * p.Spec.Width                  // 85 * 6 = 510 đơn vị viewBox
labelW := min(240, width*2/5)                 // 204: chỗ cho nhãn
// … peak = 12
w = int(math.Round(values[i] / peak * float64(width-labelW-valueRoom)))
                                              // web1: 12/12 * 226 = 226; dòng hai: 3/12 * 226 → 57
b.Bars = append(b.Bars, bar{
	TextY: i*barRow + 13,                     // 13, rồi 35
	Width: w, ValueX: labelW + w + 6,         // 436, rồi 267
	Path:  barPath(labelW, i*barRow, w),      // "M204 22h53a4 4 0 0 1 4 4v8…": vuông ở gốc, bo ở đầu
	Label: clip(label, …), Full: label,       // vẫn là "<script>x</script>", chưa thoát gì
	Value: value,                             // "3"
	Href:  drill(p, row[0], true, zone),      // "/search?q=…device.hostname%3D%22%3Cscript%3E…%22"
})
```

`drill` không tự ghép câu: nó đưa giá trị cho `query.Drill`, hàm này dựng cây, in ra (`device.hostname="<script>x</script>"`, có nháy) rồi `url.QueryEscape` mã hoá cho địa chỉ. Giá trị `true` nghĩa là "chỉ cho liên kết khi số này là phép đếm thường": câu là `count()` nên nhánh đó có liên kết.

Rồi mẫu `chart.html` viết thẻ, và **đây** là chỗ thoát. Đầu ra thật của dòng thứ hai:

```html
<a href="/search?q=earliest%3D2026-01-02T00%3A00%3A00Z&#43;latest%3D…&#43;device.hostname%3D%22%3Cscript%3Ex%3C%2Fscript%3E%22">
<g>
<title>&lt;script&gt;x&lt;/script&gt;: 3</title>        <!-- chữ trong <title> -->
<text x="0" y="35">&lt;script&gt;x&lt;/script&gt;</text> <!-- chữ trong <text> -->
<path class="bar" d="M204 22h53a4 4 0 0 1 4 4v8a4 4 0 0 1 -4 4h-53z"></path>
<text x="267" y="35">3</text>
</g>
</a>
```

Trình duyệt thấy `&lt;` là một chữ `<`, không phải mở thẻ. Trong `href`, `&#43;` là dấu `+` sau khi trình duyệt đọc thuộc tính, còn các `%3D`, `%3C` đã mã hoá thì giữ nguyên, không mã hoá lần hai.

## Khái niệm Go mới

### Một giá trị, bốn cách thoát

[Bài 05 của 3A](../giai-doan-3a/05-html-template.md) đã nói `html/template` đọc cấu trúc HTML quanh mỗi `{{ }}` rồi chọn cách thoát. SVG viết thẳng trong trang cũng là HTML với nó, nên luật đó áp cho cả hình. Cùng một chuỗi `S` = `<script>alert(1)</script>"><svg/onload=x>`, chạy thật:

```text
mẫu                              ra
<text>{{.S}}</text>              &lt;script&gt;alert(1)&lt;/script&gt;&#34;&gt;&lt;svg/onload=x&gt;
<title>{{.S}}</title>            như trên
<rect class="{{.S}}">            như trên, nên dấu " không đóng được thuộc tính
<a href="{{.Bad}}">              Bad = "javascript:alert(1)"  →  href="#ZgotmplZ"
```

Dòng cuối là khác biệt lớn nhất so với quen tay bên TypeScript. Handlebars hay EJS thoát HTML một kiểu ở mọi chỗ, nên `href="{{url}}"` với `javascript:…` vẫn chạy: trong chuỗi đó không có ký tự HTML nào để thoát. Go biết đang ở `href`, chỉ cho `http`, `https`, `mailto` và đường tương đối, còn lại thay bằng `#ZgotmplZ`. Thấy chữ lạ đó trong trang nghĩa là một địa chỉ đã bị chặn.

Lối thoát ra khỏi việc này là các kiểu `template.HTML`, `template.URL`: giá trị mang kiểu đó được tin và chép nguyên, giống `dangerouslySetInnerHTML` của React. Cả dự án cấm chúng bằng lint (`forbidigo`), nên SVG không được dựng thành chuỗi ở Go rồi ép kiểu: Go chỉ tính toạ độ, mẫu viết thẻ.

Một hệ quả khác: trang có CSP `style-src 'self'`, nên `style="width:…"` bị trình duyệt bỏ. Kích thước đi bằng thuộc tính của SVG (`width`, `d`, `viewBox`), còn màu đi bằng `class` và `app.css`, nhờ vậy chế độ tối chỉ là một khối `@media`.

### Chương trình sinh mã: `//go:build ignore`

`genworld.go` nằm trong gói `web` nhưng có dòng `//go:build ignore`, nên `go build` và `go test` bỏ qua nó. Chỉ chạy khi gọi đích danh:

```bash
go run internal/web/genworld.go ne_110m_admin_0_countries.geojson > internal/web/world110.txt
```

Nó giống một tệp trong `scripts/` chạy bằng `ts-node`: công cụ của người viết, không phải một phần sản phẩm. Kết quả `world110.txt` được commit và nhúng bằng `//go:embed`, nên lúc build không cần mạng và không cần tệp GeoJSON gốc. Bẫy: đổi `genworld.go` mà quên chạy lại thì tệp sinh ra vẫn cũ, không gì báo.

## Vì sao không làm cách khác

**Thư viện vẽ bằng JavaScript.** Giá trị từ log sẽ đi vào DOM qua mã của thư viện, ngoài tầm của `html/template`; một chỗ thư viện dùng `innerHTML` cho chú thích là thành XSS. Trang cũng trắng khi tắt JavaScript.

**Để `dashboard` trả chuỗi SVG.** Muốn `web` chèn chuỗi đó mà không bị thoát thì phải ép sang `template.HTML`, và từ lúc đó mọi chỗ ghép tên máy vào chuỗi phải tự nhớ thoát. Quên một chỗ là đủ.

## Thử phá

Ba thay đổi này đã thử; làm xong nhớ trả mã về.

1. Trong `chart.go`, đổi trường `Label` của `bar` sang `template.HTML` và ép `template.HTML(clip(…))`. `TestSVG_Escape_T04` đỏ: `trang chứa "<script>alert" chưa thoát`. `make check` cũng đỏ trước đó vì `forbidigo` cấm kiểu này.
2. Trong `drawLine`, bỏ lời gọi `flush()` khi giá trị là NaN. `TestDrawPanel_Geometry` đỏ: `đường: 1 đoạn, 3 chấm`, tức đường nối thẳng qua chỗ không đo được, như thể ở đó có số.
3. Trong `drill`, thêm `false &&` trước `counted`. `TestDrawPanel_DrillOnlyCounts` đỏ ở ba trường hợp, ví dụ `đếm_khác_nhau`: cột ghi 3 (người dùng khác nhau) mà bấm vào ra hàng nghìn sự kiện.

## Tự kiểm

1. Vì sao `drawBars` không gọi hàm thoát nào cho tên máy?
2. `href="{{.Href}}"` với `Href = "javascript:alert(1)"` cho ra gì?
3. Vì sao ô trống trong bảng `timechart` làm đứt đường thay vì vẽ xuống 0?
4. Vì sao màu của đường gán theo tên đã xếp chứ không theo thứ tự cột của câu trả lời?

<details>
<summary>Đáp án</summary>

1. Vì thoát là việc của chỗ viết ra, không phải của chỗ tính: cùng một tên được thoát kiểu chữ ở `<text>` và kiểu địa chỉ ở `href`. Thoát sớm ở Go thì ra thoát hai lần (`&amp;lt;`).
2. `href="#ZgotmplZ"`: `html/template` chặn lược đồ lạ trong ngữ cảnh URL.
3. "Không đo được" khác "bằng 0". Vẽ xuống 0 là nói một điều chưa ai đo.
4. `timechart` xếp cột theo số sự kiện, nên hai đường đổi hạng là đổi chỗ. Gán theo thứ tự cột thì sau một lượt làm mới, màu xanh đang là `web1` thành `db1`, và người nhìn từ xa đọc nhầm.

</details>
