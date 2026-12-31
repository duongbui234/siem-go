# Bài 50: Hai bản cài trên một máy, và danh sách việc còn lại

## 1. Ticket này làm gì

`siemctl install -demo` dựng một bản thử đứng cạnh bản thật, có `loggen` gửi log giả vào. Trang `/todo` (và `GET /v1/todo`) kể những gì một bản cài còn thiếu. Trang sức khoẻ nhắc nơi chép sao lưu ra ngoài máy cho tới khi khai đủ.

```sh
make image image-loggen IMAGE=siem-go:<phiên bản> LOGGEN_IMAGE=siem-go-loggen:<phiên bản>
siemctl install -demo          # /etc/siem-go-demo, dự án siem-go-demo, web ở cổng 8186
go test -race -run 'Demo|Todo' ./internal/installer/ ./internal/api/ ./internal/web/
```

Đã cài thật một bản thử (thư mục tạm, dự án riêng) rồi gọi `/v1/todo` trên nó. Máy lúc đó còn dưới 20 GiB trống nên bước kiểm máy từ chối; lần chạy thật dùng một chương trình tạm gọi cùng bộ cài với phép đo đĩa giả. Câu trả lời (cắt phần `detail`):

```json
{"items":[
 {"key":"offsite-backup","title":"Khai nơi chép sao lưu ra ngoài máy","warning":true},
 {"key":"first-source","title":"Nối nguồn log đầu tiên","page":"/sources"},
 {"key":"blocklist","title":"Bật danh sách IP xấu","page":"/feeds"},
 {"key":"idle-rules","title":"Xem lại luật chưa sinh cảnh báo","page":"/rules"}
]}
```

`first-source` vẫn còn dù `loggen` đang gửi: log giả không tính là nguồn.

Lần chạy đó diễn ra trước khi có điều kiện của kho luật. Nay bản chưa thêm luật nào từ kho thấy dòng cuối là `{"key":"idle-rules","title":"Thêm luật từ kho","page":"/library"}` (`TestTodo_IdleRules`).

## 2. Đi theo một đầu vào

Đầu vào: `siemctl install -demo`, thư mục còn trống.

```go
// internal/siemctl/installer.go, parseInstaller
flags.StringVar(&o.Dir, "dir", defaultInstallDir, "…")   // o.Dir = "/etc/siem-go" (mặc định)
// …
flags.Visit(func(f *flag.Flag) {                          // chỉ đi qua cờ người chạy đã gõ: ở đây là -demo
	switch f.Name {
	case "dir":
		typedDir = true                                    // không chạy
	}
})
if o.Demo && !typedDir {
	o.Dir = defaultDemoDir                                // o.Dir = "/etc/siem-go-demo"
}
```

```go
// internal/installer/settings.go, resolve (rec = nil vì chưa có compose.env)
if o.Demo && rec == nil {
	s.project = cmp.Or(o.Project, demoProject)            // "siem-go-demo"
	s.subnet = cmp.Or(o.Subnet, demoSubnet)               // "10.91.85"
	s.offset = demoPortOffset                             // 100 → web 8086 thành 8186
	s.extra = []pair{{keyProfiles, profileDemo}, {keyLoggenImage, "siem-go-loggen:" + o.Version}}
}
```

`s.extra` được ghi vào `compose.env`: `COMPOSE_PROFILES=demo`. Lần chạy sau đọc lại từ tệp, nên không nhánh nào phải nhớ "đây là demo" ở chỗ khác.

Cài xong, sự kiện thử đạt, rồi:

```go
// internal/installer/finish.go, startDemo
case errors.Is(err, fs.ErrNotExist):                       // secrets/SINGLE_LOGGEN_TOKEN chưa có → vào đây
	token, err := in.newDemoToken(ctx)                     // tạo nguồn gia-lap (parser sshd), cấp token
	// …
	in.write(rel, []byte(token), 0o600)
// …
args = append(args, "--force-recreate")                    // lần cài đầu: in.completed = false
in.compose(ctx, in.out, append(args, serviceLoggen)...)    // up -d --no-deps --force-recreate loggen
```

Chạy thật thì lô đầu của `loggen` nhận 401 (cửa nhận chưa đọc token mới), `loggen` thoát, Compose dựng lại một lần, rồi log vào đều.

### Đường chặn (T-88)

Gõ lại mà quên `-demo`:

```go
// internal/installer/installer.go, checkDemoRequest (chạy trước mọi việc ghi)
recorded := slices.Contains(splitList(rec[keyProfiles]), profileDemo) // true: compose.env có demo
switch {
case demo && !recorded:                                               // không: demo = false
case !demo && recorded:                                               // vào đây
	return fmt.Errorf("%s holds a demo installation; run: siemctl install -demo -dir %s; nothing was changed", dir, dir)
}
```

Còn hai lớp nữa, cho trường hợp ai đó sửa tệp bằng tay. `checkDemoMark` dừng nếu `compose.env` và tệp `installed` nói khác nhau. Và với bản thật, Compose nhận token rỗng dù `secrets/` còn giữ token cũ:

```go
// internal/installer/compose.go, composeEnvironment
if !s.demo() {
	optional["SINGLE_LOGGEN_TOKEN"] = ""                  // bật profile demo bằng tay cũng không gửi được gì
}
```

### `/todo` tính thế nào

Với bản thử vừa cài, `healthReader.Todo` đọc được: chưa chỗ nào ngoài máy, nguồn `gia-lap` và `smoke`, 0 danh sách bật, 28 luật chưa cảnh báo.

```go
// internal/api/todo.go, todoItems
if warning := f.Backup.Warning(); warning != "" {          // "chưa khai nơi chép ra ngoài máy: …" → thêm offsite-backup
	// …
}
if !slices.ContainsFunc(f.Sources, realSource) {           // smoke: không tính; gia-lap: không tính → thêm first-source
	// …
}
if f.Lists == 0 {                                          // thêm blocklist
	// …
}
if item, ok := idleRules(f); ok {                         // FromLibrary = 0 → "Thêm luật từ kho", trang /library;
	items = append(items, item)                           // câu kể thêm "Ngoài ra 28 luật …"
}
```

`idleRules` xét kho trước. Nếu xét `IdleRules > 0` trước thì bản vừa cài, vốn có 28 luật đi kèm chỉ ghi nhận, không bao giờ được chỉ tới `/library`. Đã thêm luật từ kho (`FromLibrary > 0`) thì nhánh đó bỏ qua và câu là "Xem lại luật chưa sinh cảnh báo".

Không có bảng `todo` và không có nút bỏ qua. Khai xong nơi sao lưu thì `Warning()` trả rỗng và dòng đó tự biến mất, cả ở `/health`.

## 3. Khái niệm Go mới

### Thêm một phương thức vào interface

`api.HealthStore` trước có một phương thức, giờ có hai:

```go
type HealthStore interface {
	Health(ctx context.Context) (HealthSnapshot, error)
	Todo(ctx context.Context) (TodoFacts, error)   // mới
}
```

Ngay sau khi thêm dòng này, mọi kiểu đang được dùng làm `HealthStore` mà chưa có `Todo` là lỗi biên dịch: `healthReader` ở `app`, `fakeHealth` ở bài của `web`. Đó là danh sách việc phải làm, do trình biên dịch kê ra. TypeScript cũng báo với `implements`, nhưng ở đó một mock ép kiểu `as HealthStore` lọt qua được. Go không có đường tắt đó.

Bẫy: dòng `var _ api.HealthStore = healthReader{}` làm lỗi hiện ngay ở gói cài interface, thay vì ở chỗ dùng cách đó ba gói.

### `{{range}} … {{else}}` của `html/template`

```html
{{- range .Items}}
<section>…</section>
{{- else}}
<p>Không còn việc nào.</p>
{{- end}}
```

Nhánh `else` chạy khi slice rỗng hay nil. Trong React bạn sẽ viết `items.length ? items.map(…) : <p>…</p>`.

## 4. Vì sao không làm cách khác

- **Một bản cài có nút "bật dữ liệu mẫu".** Log giả vào cùng bảng với log thật: cảnh báo giả, số trên bảng số sai, và không xoá riêng ra được. Hai thư mục, hai dự án Compose thì gỡ bản thử là `compose down --volumes`.
- **Bảng `todo` có cột `dismissed`.** Người bấm bỏ qua rồi quên, và máy hỏng thì mất hết. Tính từ trạng thái thì không có gì để quên, và không có DDL.
- **Cài unit systemd cho bản thử.** Tên unit (`siem-go-backup.timer`…) trùng với bản thật; cài vào là đè lịch sao lưu của bản thật.

## 5. Thử phá

Đã chạy cả bốn:

1. Trong `checkDemoRequest`, bỏ nhánh `case !demo && recorded`. `TestInstall_DemoNeverOnReal_T88/cài_thường_trên_bản_thử` đỏ.
2. Trong `composeEnvironment`, bỏ dòng `optional["SINGLE_LOGGEN_TOKEN"] = ""`. `TestInstall_DemoNeverOnReal_T88/bản_thật_không_cấp_token_loggen` đỏ.
3. Trong `realSource`, bỏ `&& s.ID != install.DemoSource`. `TestTodo_Items/chỉ_có_nguồn_thử,_log_giả_và_nguồn_chưa_gửi` đỏ.
4. Trong `writeHostFiles`, bỏ `if in.set.demo() { return nil }`. `TestInstall_Demo` đỏ.

## 6. Tự kiểm

1. Vì sao `install` đòi gõ `-demo` cả khi chạy lại trên thư mục đã là bản thử?
2. `flags.Visit` khác gì việc so `o.Dir == defaultInstallDir`?
3. Một bản cài có đúng một nguồn thật đã tạo token nhưng máy chưa gửi gì. `/todo` có `first-source` không?
4. PostgreSQL chết thì `/todo` hiện gì?

<details>
<summary>Đáp án</summary>

1. Để một lệnh cài thường gõ nhầm thư mục không lặng lẽ tiếp tục dựng bản thử: người chạy tưởng đó là bản thật rồi cho log thật gửi vào.
2. Người gõ `-dir /etc/siem-go -demo` cho ra cùng giá trị với không gõ `-dir`. So giá trị thì lặng lẽ đổi thư mục của họ; `Visit` chỉ đổi khi họ không gõ, còn gõ đúng thư mục bản thật thì bị từ chối.
3. Có. `realSource` đòi `LastSeen != nil`: nguồn đã khai mà chưa gửi thì chưa phải đã nối.
4. Trang 503 như mọi trang khác. Không bao giờ hiện "Không còn việc nào": không đọc được thì không biết.

</details>
