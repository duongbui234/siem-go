# Bài 47: Một giá trị, một trang

## 1. Ticket này làm gì

Người trực thấy một địa chỉ lạ trong cảnh báo, bấm vào nó và ra **hồ sơ**: nó gửi gì theo giờ, đi cùng ai, máy nào, 50 sự kiện gần nhất, và những cảnh báo từng nêu nó. Có ba loại: `/profiles/may`, `/profiles/nguoi`, `/profiles/ip`. Trang không có đường đọc riêng: nó là một [trang bảng số](21-gop-yeu-cau-trung.md) mà biến bắt buộc phải có.

```bash
go test ./internal/web/ -run 'TestProfile_' -v
# TestProfile_Page, TestProfile_BothEnds, TestProfile_VarIsLiteral, TestProfile_ViewerScope, TestProfile_BadAddress đạt
```

## 2. Đi theo một đầu vào

`GET /profiles/ip?v=45.9.1.2`. `viewProfile` trong [`profile.go`](../../../internal/web/profile.go):

```go
name := r.PathValue("kind")                     // "ip"
kind, known := profileKinds[name]               // có: label "địa chỉ", fields src_endpoint.ip, dst_endpoint.ip
values, err := url.ParseQuery(r.URL.RawQuery)   // {"v": ["45.9.1.2"]}
params := url.Values{}
for key, v := range values {
	switch {
	case key == "v" && len(v) == 1:             // nhánh này chạy
		value = v[0]                            // "45.9.1.2"
		params.Set("var.v", v[0])               // tên biến của trang bảng số
	case (key == "earliest" || key == "latest") && len(v) == 1:
		params.Set(key, v[0])                   // không có trong địa chỉ này
	default:                                    // ?v=a&v=b hay ?x=1 dừng ở đây: 400
		bad("Chỉ nhận v, earliest và latest, mỗi thứ một lần.")
		return res, kind, "", false
	}
}
if _, err := netip.ParseAddr(value); name == "ip" && err != nil { // đọc được → không vào nhánh
	bad("Hồ sơ địa chỉ cần đúng một địa chỉ IP.")                 // ("10.0.0.0/8" thì vào đây)
	return res, kind, "", false
}
req, err := api.ParseDashboardQuery(name, params) // Page "ip", Vars {"v": "45.9.1.2"}
req.Profile, req.Auto = true, auto                // tìm trang trong profiles/, không phải dashboards/
```

`Service.View` ([`service.go`](../../../internal/dashboard/service.go)) làm như mọi trang: xét `events.search`, `checkVars` (thiếu `v` thì `InputError`, không câu nào chạy), rồi biên dịch từng ô. Ô đầu của [`ip.yaml`](../../../content/profiles/ip.yaml):

```go
plan, err := query.CompileWith(spec.Query, vars, page.RequiredVars()...)
// spec.Query  = "src_endpoint.ip=$v OR dst_endpoint.ip=$v | timechart count() by parser limit=7"
// vars        = {"v": "45.9.1.2"};  RequiredVars() = ["v"]
// bộ lọc      = src_endpoint.ip=45.9.1.2 OR dst_endpoint.ip=45.9.1.2
```

Bỏ đối số thứ ba thì cũng câu đó bị từ chối:

```text
at byte 16: a variable must be its own condition, joined by AND before the first |
```

Luật cũ có lý do: biến trống thì **điều kiện của nó bị bỏ**, mà bỏ một nhánh của `OR` là đổi nghĩa câu. Biến bắt buộc không bao giờ trống lúc chạy, nên lý do đó không còn, và chỉ nó được nới. Giá trị thì vẫn như cũ, là một hằng trong cây: với `user.name=$v` và `v` là `a OR 1=1`, câu ra là `user.name="a OR 1=1"`, một người có cái tên lạ, không phải ba điều kiện.

Cảnh báo đi đường khác, không qua kho sự kiện: `profileAlerts` gọi `alert.Store.ByEntityValue`, câu SQL có `inScope` (phạm vi nguồn của người xem) và so `lower(e.value COLLATE "C")` để gập hoa thường đúng như phép `=` của ô tìm.

### Chiều ngược lại: một giá trị thành liên kết

```go
profileLink("src_endpoint.ip", "45.9.1.2")        // "/profiles/ip?v=45.9.1.2"
profileLink("user.name", `CONG-TY\an`)            // "/profiles/nguoi?v=CONG-TY%5Can"
profileLink("device.hostname", "web 1")           // "/profiles/may?v=web+1"
profileLink("src_endpoint.ip", "khong-phai-ip")   // "" : bấm vào sẽ ra 400
profileLink("user.name", "a\u202eb")              // "" : có ký tự đảo chiều chữ
profileLink("process.name", "cmd.exe")            // "" : trường này không có hồ sơ
```

Kết quả rỗng thì template in chữ trần. Vì mọi nơi (tìm kiếm, cảnh báo, sự kiện, dashboard) gọi cùng một hàm, chỉ có một chỗ quyết định giá trị nào được thành liên kết.

## 3. Khái niệm Go

### `range` đưa ra một bản chép

`shippedPages` ([`format.go`](../../../internal/app/format.go)) gộp dashboard và trang hồ sơ cho câu báo "parser đổi định dạng, trang nào sẽ trống":

```go
for _, p := range profiles { // p là BẢN CHÉP của profiles[i]
	p.ID = "profiles/" + p.ID // đổi bản chép; profiles[0].ID vẫn là "ip"
	pages = append(pages, p)  // thứ được nối vào là bản chép đã đổi
}
```

Trong TypeScript, `for (const p of profiles) p.id = ...` sửa đúng đối tượng trong mảng. Ở Go, slice của struct chứa thẳng giá trị, và `range` chép từng cái ra. Muốn sửa tại chỗ thì viết `profiles[i].ID = ...`. Ở đây bản chép là thứ ta cần.

Bẫy đi kèm: bản chép là **nông**. `p.Vars` và `p.Panels` là slice, hai bản trỏ vào cùng mảng nền. Sửa `p.Panels[0].Title` thì bản gốc cũng đổi.

### `url.ParseQuery` thay cho `r.URL.Query()`

`r.URL.Query()` bỏ qua trong im lặng những cặp không đọc được: `?v=a%zz` cho ra map rỗng, không lỗi. `url.ParseQuery` trả lỗi. Ở đây im lặng nghĩa là mở một trang khác trang người gõ tưởng, nên dùng bản có lỗi.

`url.Values` là `map[string][]string`, không phải `map[string]string`: `?v=a&v=b` là hợp lệ với HTTP. `values.Get("v")` chỉ trả cái đầu; muốn từ chối việc lặp thì phải xem `len`.

### Duyệt map không có thứ tự

`profileLink` tìm loại hồ sơ bằng `for name, kind := range profileKinds`. Go cố ý xáo thứ tự duyệt map mỗi lần chạy (khác `Map` của JavaScript, vốn giữ thứ tự thêm). Viết vậy được vì không trường nào thuộc hai loại, nên thứ tự nào cũng ra cùng kết quả. Thêm một loại dùng lại `user.name` thì liên kết sẽ lúc thế này lúc thế khác.

## 4. Vì sao không làm cách khác

- **Ghép chuỗi câu trong handler (`"user.name=\"" + v + "\""`):** đúng tới khi một tên người có dấu nháy hay dấu `\`. Đường biến đã giải quyết chuyện này một lần ở tầng cây cú pháp, kèm fuzz (`FuzzCompileWith_T70`); hàm thoát ngoặc viết tay là thêm một chỗ phải đúng.
- **Handler riêng đọc thẳng kho:** phải viết lại phạm vi nguồn, làn chạy câu, bộ đệm theo dấu quyền và dòng kiểm toán. Quên một thứ là lộ dữ liệu hay làm cạn `api`.
- **Hai câu cho IP (một theo nguồn, một theo đích) rồi cộng:** số sự kiện theo giờ đếm đôi khi hai đầu trùng nhau, và "50 sự kiện gần nhất" phải trộn hai danh sách.

## 5. Thử phá

Đã chạy cả ba, rồi trả mã về như cũ.

1. Trong `variable` ([`template.go`](../../../internal/query/template.go)), đổi `drop: !anywhere` ở nhánh giá trị rỗng thành `drop: true`: `TestCompileWith_Required/rỗng_vẫn_giữ_điều_kiện` đỏ.
2. Trong `pageReads` ([`format.go`](../../../internal/app/format.go)), bỏ `required...`: `TestPageReads_Profiles` đỏ. Không test nào khác thấy, vì ô không biên dịch được bị bỏ qua trong im lặng.
3. Trong `checkVars`, thêm `&& false` vào điều kiện `v.Required`: `TestDashboard_Profile` và `TestProfile_BadAddress` đỏ.

## 6. Tự kiểm

1. Vì sao `src_endpoint.ip=$v OR user.name=$may` vẫn bị từ chối trên một trang chỉ có `v` là bắt buộc?
2. Kế hoạch biên dịch với `v` rỗng (lúc nạp tệp) mà đem chạy thì ra gì?
3. Người chỉ được xem nguồn `bastion` mở hồ sơ một địa chỉ có cảnh báo góp từ `bastion` và `web`. Họ thấy gì?

<details>
<summary>Đáp án</summary>

1. `may` là biến thường: nó trống được, và khi trống thì điều kiện bị bỏ, làm nhánh `OR` biến mất. Danh sách nới chỉ nêu `v`.
2. Những sự kiện **thiếu** trường đó (`=` với rỗng nghĩa là "không có"), không phải "không sự kiện nào". Vì vậy `checkVars` phải chặn trước; comment của `CompileWith` nói ra điều này.
3. Số của các ô chỉ đếm sự kiện của `bastion`, và cảnh báo đó không hiện: phải được xem **mọi** nguồn góp vào một cảnh báo (`TestStore_ByEntityValue`).

</details>
