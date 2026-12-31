# Bài 58: Form lặp nhiều ô mà không cần JavaScript

## 1. Ticket này làm gì

Người trực tự dựng trang bảng số trên web: thêm ô, xếp lại, khai biến, lưu; hay mở một trang đi kèm rồi bấm "Chép thành trang của tôi". Trang lưu là **đúng tệp YAML** mà trang đi kèm dùng, nằm ở bảng `siem.dashboards`, và chạy bằng quyền của người đang xem. Chỉ chủ sửa được, mỗi lần ghi để lại một dòng kiểm toán mang câu của các ô.

```bash
go test ./internal/web/ -run 'TestDashboard_Form|TestDashboard_Revision409|TestDashboard_CSRF' -v
# cả ba đạt
```

## 2. Đi theo một đầu vào

Người dùng điền một trang hai ô, rồi bấm nút **Xuống** ở ô đầu. Trình duyệt gửi `POST /dashboards/new` với các trường:

```text
action=down.0  vars_count=1  panels_count=2
var.0.name=may  var.0.field=device.hostname  …
panel.0.title=Tổng  panel.0.query=device.hostname=$may | stats count()  …
panel.1.title=Theo người  panel.1.query=device.hostname=$may\r\n| top 5 user.name  …
```

`dashboardCreate` trong [`dashboardedit.go`](../../../internal/web/dashboardedit.go):

```go
if !s.readForm(w, r, maxPageForm, pageSaveFailed) { // thân ≤ 256 KiB → không vào nhánh này
	return
}
d := readDraft(r.PostForm)                        // Draft{Vars: 1 mục, Panels: 2 mục}, mọi thứ còn là chữ
if !applyAction(&d, r.PostForm.Get("action")) {   // "down.0" → đổi chỗ ô 0 và 1, trả false → VÀO nhánh này
	form, echoes := echoForm("/dashboards/new", 0, d) // mỗi chữ thành một "slot" ngẫu nhiên
	s.renderPageForm(w, r, who, http.StatusOK, "Tạo trang", form, echoes)
	return                                        // không ghi gì, không hỏi PostgreSQL
}
```

`applyAction` là toàn bộ "JavaScript" của trang:

```go
name, arg, _ := strings.Cut(action, ".")          // "down", "0"
i, err := strconv.Atoi(arg)                       // 0, nil
onPanel := err == nil && i >= 0 && i < len(d.Panels) // true
switch name {
case "save":
	return true                                   // không phải
// …
case "down":
	if onPanel && i < len(d.Panels)-1 {           // 0 < 1
		d.Panels[i], d.Panels[i+1] = d.Panels[i+1], d.Panels[i] // ô "Theo người" lên trước
	}
}
return false
```

Trình duyệt nhận lại cả form với hai ô đã đổi chỗ, chữ còn nguyên. Máy chủ không giữ trạng thái nào: **trạng thái của form nằm trong chính form**.

Bấm **Lưu** thì `applyAction` trả `true`, và `Service.Create` ([`manage.go`](../../../internal/dashboard/manage.go)) chạy:

```go
key := NewKey()                        // "u-8c0e38b6af46fcbd": máy chủ đặt mã, không lấy từ người dùng
file, err := d.file(key, "", "")       // cắt khoảng trắng, "\r\n" → "\n", "6" → 6
source, err := checkFile(file)         // yaml.Marshal rồi ParseUser CHÍNH tệp vừa viết
err = s.cfg.Users.Add(ctx, Stored{Key: key, OwnerID: by.UserID, Source: source}, note(by, ActionCreate, from, nil))
```

Tệp được cất, chạy ra đúng như sau:

```yaml
id: u-8c0e38b6af46fcbd
name: Đăng nhập
refresh: 1m
vars:
  - name: may
    label: máy
    field: device.hostname
panels:
  - title: Tổng
    viz: number
    query: device.hostname=$may | stats count()
    size:
      w: 3
      h: 2
  - title: Theo người
    viz: table
    query: |-
      device.hostname=$may
      | top 5 user.name
    size:
      w: 6
      h: 3
```

Nếu ô thứ hai gõ dở `device.hostname=$may | stats count(`, `checkFile` trả `*InvalidError` bọc `*PanelError{Index: 1, Field: "query"}`, câu `panel 2: query: at byte 35: expected a field (count(field))`, và web đặt nó trong khung của ô 2 với mã 422.

`Users.Add` là `dashboardPages` ở [`app`](../../../internal/app/dashboardpages.go): `audit.Do` mở một giao dịch, `content.DashboardStore.Add` khoá advisory, đếm, chèn, rồi dòng kiểm toán đi **cùng giao dịch đó**. Ghi kiểm toán hỏng thì trang cũng không được lưu.

## 3. Khái niệm Go

### Interface nằm ở phía người dùng nó, và chia theo việc

[`dashboards.go`](../../../internal/api/dashboards.go) của `api` khai hai interface trên cùng một `*dashboard.Service`:

```go
type Dashboards interface {       // REST nhận cái này: không có đường ghi
	List(…)
	View(…)
}
type DashboardEditor interface {  // chỉ web
	Editing(…); Create(…); Update(…); Copy(…); Delete(…)
}
type WebDashboards interface {    // nhúng cả hai
	Dashboards
	DashboardEditor
}
var _ WebDashboards = (*dashboard.Service)(nil) // thiếu một phương thức thì không biên dịch được
```

So với NestJS: bạn thường inject cả class `DashboardService` vào controller rồi tin rằng controller REST không gọi `delete`. Ở đây trình biên dịch không cho: handler REST giữ một giá trị kiểu `Dashboards`, và kiểu đó không có `Delete`. Không cần khai `implements`: Go khớp interface theo hình dạng.

### Lỗi bọc nhau nhiều lớp, mỗi nơi hỏi đúng lớp mình cần

```go
var invalid *api.DashboardInvalidError   // "trang bị từ chối vì nội dung"
var panel *api.DashboardPanelError       // "… và chỗ sai là ô thứ mấy, khoá nào"
switch {
case errors.As(err, &invalid):
	switch {
	case errors.As(err, &panel) && panel.Index < len(form.Panels):
		form.Panels[panel.Index].Error = …
```

`errors.As` đi theo chuỗi `Unwrap()` tới khi gặp đúng kiểu. TypeScript gần nhất là `err instanceof PanelError || err.cause instanceof PanelError || …` viết tay cho từng tầng.

### Danh sách cho phép, và `exhaustive`

`userViz` liệt kê năm cách vẽ được dùng rồi **mới** trả false cho phần còn lại. Linter `exhaustive` còn bắt `switch` trên `Viz` nêu đủ mọi hằng, nên ticket sau thêm một cách vẽ mới sẽ phải trả lời ngay "trang người dùng có được dùng không".

### `yaml.Marshal` nhận chuỗi hỏng mà không kêu

Chuỗi Go là byte, không bắt buộc là UTF-8. `yaml.Marshal(map[string]string{"a": "x\xffy"})` cho ra `a: !!binary eP95`, không lỗi. Vì vậy `Draft.file` kiểm `utf8.ValidString` trước: không thì một form gửi byte lạ sẽ lưu thành trang mang chữ base64 mà người dùng không đọc được. `JSON.stringify` của JavaScript không có bẫy này vì chuỗi của nó không phải byte.

## 4. Vì sao không làm cách khác

**Một form JavaScript gửi JSON.** Phải viết và thử thêm một tầng ở trình duyệt, thêm một đường ghi JSON (mà ADR-0063 nói REST không ghi), và trang hiện nay chạy được khi JavaScript tắt. Cái mất của cách đã chọn: mỗi lần thêm hay xếp ô là một lượt tải lại trang.

**Lưu trang thành bảng ô, bảng biến trong PostgreSQL.** Khi đó trang đi kèm (YAML) và trang tự tạo (dòng) là hai thứ, phải có hai bộ kiểm, và xuất ra tệp là dựng lại. Một cột chữ YAML thì `Parse` là bộ đọc duy nhất, và xuất là chép chữ.

**Liệt kê trang bằng cách đọc mọi tệp.** Bản đầu làm vậy. Đo với 1.000 trang 62 KiB: 1,6 s và 673 MB cấp phát **mỗi lần** ai đó mở `/dashboards`, tức một người chia sẻ vài trang to là cả đội chịu. Nên kho ghi thêm cột `summary` (số ô, biến) lúc lưu; danh sách đọc cột đó: 0,5 ms và 0,6 MB.

## 5. Thử phá

1. Trong `echoForm`, đổi thân closure thành `return s` (bỏ slot). `TestDashboard_Form` đỏ: `form sau thêm ô thiếu "value=\"Đăng nhập ⚠️\""`. Chữ vừa gõ đã qua bộ lọc ký tự giấu mặt thành `⚠⟨U+FE0F⟩`, và bấm Lưu sẽ lưu đúng chuỗi đó.
2. Trong `Service.Update`, đổi `Revision: revision` thành `Revision: st.Revision` (dùng số bản đang lưu thay vì số bản người dùng đã mở). Hai bài đỏ: `TestDashboard_Revision409` (303 thay vì 409) và `TestDashboard_Audited`: người lưu sau đè người lưu trước mà không ai biết.
3. Trong `storedPage`, đổi `build(file, true)` thành `build(file, false)`. `TestDashboard_BrokenPanelStaysAlone` đỏ: một ô mà bản này không hiểu làm hỏng cả trang, thay vì chỉ ô đó.

## 6. Tự kiểm

1. Vì sao nút "Lưu" phải đứng trước nút "Lên" trong HTML?

<details><summary>Đáp án</summary>

Bấm Enter trong một ô nhập là trình duyệt "bấm" nút submit **đầu tiên** của form. Nếu đó là "Bỏ ô" thì gõ Enter sẽ xoá một ô.

</details>

2. Người khác gõ địa chỉ `/dashboards/u-…` của một trang riêng thì thấy gì, và vì sao không phải 403?

<details><summary>Đáp án</summary>

404. 403 nói "trang có thật nhưng bạn không được xem", tức lộ việc nó tồn tại (T-90).

</details>

3. Vì sao trang 409 giữ **số bản cũ** trong ô ẩn?

<details><summary>Đáp án</summary>

Nếu đưa số bản mới, lần bấm Lưu kế sẽ đè luôn bản của người kia mà người dùng chưa hề đọc nó. Giữ số cũ thì muốn ghi phải mở bản mới, tức đã thấy nó.

</details>

4. Hai yêu cầu "thêm trang" tới cùng lúc khi một người có 99 trang. Cái gì giữ để chỉ một cái được?

<details><summary>Đáp án</summary>

`pg_advisory_xact_lock` trong `room`: giao dịch thứ hai chờ khoá tới khi giao dịch đầu commit, rồi mới đếm và thấy 100. Đếm mà không khoá thì cả hai cùng thấy 99.

</details>
