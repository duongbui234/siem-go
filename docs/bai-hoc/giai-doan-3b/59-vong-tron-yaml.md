# Bài 59: Xuất rồi nhập lại phải ra đúng trang cũ

## 1. Ticket này làm gì

Chủ một trang tự tạo bấm **Chia sẻ** để mọi người đăng nhập mở được; số trên đó vẫn tính theo quyền của **người xem**, không phải của người viết. Trang nào xem được thì tải về thành tệp YAML, và nhập lại tệp đó ra đúng trang cũ. `siemctl content import` nhận thêm `dashboards/*.yaml`, thành trang chia sẻ không chủ. Không có liên kết công khai.

```bash
go test ./internal/dashboard/ -run 'ExportImportRoundTrip|ViewerRights|PrivatePageHidden' -v
# cả ba đạt
```

## 2. Đi theo một đầu vào

Một người tải trang của mình về, được tệp 166 byte, xoá trang, rồi chọn đúng tệp đó ở "Nhập tệp":

```yaml
id: u-6f178d16f466d078
name: Theo nguồn
panels:
  - title: Theo nguồn
    viz: table
    query: '* | stats count() by source_id'
    size:
      w: 12
      h: 3
```

Trình duyệt gửi `POST /dashboards/import` kiểu `multipart/form-data`. `readImportedPage` trong [`dashboardshare.go`](../../../internal/web/dashboardshare.go):

```go
r.Body = http.MaxBytesReader(w, r.Body, maxImportForm) // đọc quá 68 KiB là lỗi
parts, err := r.MultipartReader()                      // đọc theo luồng, chưa đọc byte nào của tệp
for {
	part, err := parts.NextPart()                      // phần đầu, FormName() = "file"
	if errors.Is(err, io.EOF) {                        // không phải
		return nil, http.StatusBadRequest, "Chưa chọn tệp."
	}
	if err == nil && part.FormName() != "file" {       // tên đúng → không nhảy qua
		continue
	}
	if err == nil {
		data, err = io.ReadAll(io.LimitReader(part, maxImportPage+1)) // 166 byte; trần đọc là 65.537
	}
	if _, large := errors.AsType[*http.MaxBytesError](err); large || len(data) > maxImportPage {
		return nil, http.StatusRequestEntityTooLarge, tooLarge // 166 ≤ 65.536 → không vào
	}
	// …
	return data, http.StatusOK, ""
}
```

Đọc dư **một** byte (`+1`) để phân biệt "vừa đúng trần" với "quá trần": đọc đúng trần thì tệp dài hơn bị cắt thành một tệp khác mà không ai biết.

`Service.Import` trong [`manage.go`](../../../internal/dashboard/manage.go):

```go
if err := s.writable(by); err != nil { … }  // người thật, có events.search → đi tiếp
page, err := ParseUser(data)                // nil; page.FileID = "u-6f178d16f466d078"
key := NewKey()                             // "u-31b5818915d16ac9": mã MỚI, không lấy từ tệp
err = s.cfg.Users.Add(ctx, Stored{Key: key, OwnerID: by.UserID, Source: string(data)}, …)
//                                            Shared không đặt → false      ↑ đúng 166 byte đã nhận
```

Hai dòng cuối là cả lời giải của "vòng tròn". Tệp **không** được giải mã rồi viết lại: thứ được cất là đúng byte người dùng gửi, nên chú thích, cách xuống dòng, cách trích dẫn đều còn. Mã trang thì máy chủ đặt, nên tệp người khác gửi không đè được trang nào dù `id` trùng.

Tải về lại:

```go
page, _, err := s.open(ctx, by, id)         // trang u-31b5…, là chủ → mở được
name := page.FileID                         // "u-6f178d16f466d078": "id" trong tệp, không phải mã trang
if !pageID.MatchString(name) { … }          // đúng dạng → không vào
return File{ID: name, Data: []byte(page.Source)}, nil
```

Web trả `Content-Disposition: attachment; filename="u-6f178d16f466d078.yaml"` và đúng 166 byte đó.

Cũng tệp ấy trong thư mục của `siemctl content import` thì đi đường khác: [`DashboardStore.Import`](../../../internal/content/dashboards.go) tìm trang **không chủ** có `file_id = 'u-6f178d16f466d078'`:

```go
err := tx.QueryRow(ctx, "SELECT page_key, source FROM siem.dashboards WHERE owner_id IS NULL AND file_id = $1 FOR UPDATE",
	meta.ID).Scan(&key, &source)
switch {
case errors.Is(err, pgx.ErrNoRows): // lần đầu → thêm trang chia sẻ, in "dashboard u-6f17… added as u-2cb9661db4479ba1"
case err != nil:                    // không
case source == d.Source:            // lần hai, tệp y hệt → ErrDashboardUnchanged: không ghi, không dòng kiểm toán
}                                   // tệp đã sửa → UPDATE cùng mã trang, revision + 1
```

## 3. Khái niệm Go

### `r.MultipartReader`: đọc tệp tải lên như một luồng

`multipart/form-data` là thân gồm nhiều phần. Go cho hai cách: `ParseMultipartForm` đọc hết, giữ trong RAM tới một ngưỡng rồi **đổ ra tệp tạm trên đĩa**; `MultipartReader` đưa từng phần một (`NextPart`), mỗi phần là một `io.Reader`. Ở đây chỉ cần một tệp nhỏ, nên cách sau: không có tệp tạm để quên xoá, và không đọc quá thứ mình cần.

So với NestJS: `@UseInterceptors(FileInterceptor('file', { limits: { fileSize } }))` của multer làm cả việc đọc, giới hạn và đặt `req.file`. Go không có lớp đó; bạn thấy từng bước và tự chọn chỗ đặt trần. Có **hai** trần: cả thân (`MaxBytesReader`, chặn cả phần đầu multipart phình to) và một tệp (`LimitReader`).

### Giá trị trả về có tên

```go
func (s *DashboardStore) Import(ctx context.Context, d Dashboard) (out Dashboard, created bool, err error) {
```

Ba kết quả, mỗi cái có tên, khai sẵn với giá trị zero. Closure chạy trong giao dịch gán thẳng `created = true` và `out.Key = key`. TypeScript sẽ trả `{ page, created }` và ném lỗi; Go trả ba giá trị và người gọi phải nhận đủ (hay viết `_`). Tên còn là tài liệu: `(Dashboard, bool, error)` không nói `bool` là gì.

Bẫy: đừng `return` trống trong hàm dài dùng tên kết quả; người đọc không biết nó trả gì. Ở đây mọi `return` đều ghi đủ.

## 4. Vì sao không làm cách khác

**Giải mã tệp rồi viết lại khi nhập.** Đó là cách form sửa làm, vì form chỉ có các ô. Nhưng với tệp người ta gửi nhau thì mất chú thích ("ô này để làm gì", "đừng đổi ngưỡng"), và "xuất rồi nhập ra cùng tệp" không còn đúng. Cái mất còn lại của cả hai: **sửa** trang đã nhập trên web thì chú thích mất, vì lúc đó tệp được viết lại từ form (ADR-0063 đã nói).

**`content import` dùng `id` trong tệp làm mã trang.** Mã trang phải dạng `u-` và 16 chữ hex, còn `id` người viết tay đặt là `truc-ca`. Nên bảng có thêm cột `file_id`, duy nhất giữa các trang không chủ: nhận ra tệp cũ mà không đổi mã trang, liên kết đã gửi đi vẫn mở được.

**Liên kết công khai có mã bí mật.** Liên kết lọt vào một kênh chat là số của cả hệ thống lọt theo, và không có người xem thì không có quyền để tính số. Kế hoạch 3B.8 đã loại.

## 5. Thử phá

1. Trong `Service.Import`, giải mã `data` rồi cất `encodePage(file)` thay vì `string(data)`. `TestDashboard_ExportImportRoundTrip` đỏ ở "xuất tệp viết tay": dòng chú thích đầu biến mất và câu đổi kiểu trích dẫn.
2. Trong `Service.SetShared`, đổi `case !admin || shared:` thành `case !admin:`. `TestDashboard_PrivatePageHidden_T90` đỏ: `qt đặt shared=true: (true, <nil>)`, tức người quản người dùng tự chia sẻ được trang riêng của người khác rồi đọc nội dung.
3. Trong `DashboardStore.Import`, bỏ `owner_id IS NULL AND`. Trên lab, `TestDashboardStore_ShareAndImport` đỏ: tệp nhập từ dòng lệnh **đè trang riêng** của An chỉ vì trùng `id`.

## 6. Tự kiểm

1. Trang chia sẻ đếm sự kiện. Người viết xem mọi nguồn, người xem chỉ được nguồn `web-02`. Người xem thấy số nào, và cái gì bảo đảm họ không nhận kết quả đã cất của người viết?

<details><summary>Đáp án</summary>

Số của riêng `web-02`. Ô là câu tìm thường đi qua `search.Reader` với quyền của người xem, và khoá của kết quả dùng chung có dấu quyền, nên hai phạm vi nguồn khác nhau không dùng chung một ô nhớ (bài 21 của giai đoạn 3B). `TestDashboard_ViewerRights` khoá điều này. Lần thử trên bản chạy thật: người viết đếm 4 sự kiện, người bị giới hạn đếm 1.

</details>

2. Vì sao bật chia sẻ không tăng `revision`?

<details><summary>Đáp án</summary>

`revision` để hai người sửa **nội dung** không đè nhau. Nếu chia sẻ cũng tăng, người quản bấm "Bỏ chia sẻ" trong lúc chủ đang mở form sửa thì chủ bấm Lưu nhận 409, dù không ai đụng vào chữ nào.

</details>

3. Trang không chủ có tắt chia sẻ được không?

<details><summary>Đáp án</summary>

Không: không chủ mà riêng thì không ai mở được nó nữa. Dịch vụ trả `ErrOwnerless` (web: 409), và `CHECK (owner_id IS NOT NULL OR shared)` của bảng chặn lần nữa. Muốn bỏ thì xoá.

</details>

4. Vì sao tên tệp tải về đi qua regex trước khi vào header?

<details><summary>Đáp án</summary>

`id` là chữ trong tệp của người dùng. Một dấu `"` hay xuống dòng trong đó chen được vào `Content-Disposition`. `ParseUser` đã đòi đúng dạng lúc lưu; kiểm lại ở đường ra để một đường ghi sau này (hay một dòng sửa tay trong bảng) không biến thành lỗ hổng.

</details>
