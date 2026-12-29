# Bài 04: Đọc lại cái đang chạy, thay vì tin lệnh vừa chạy

## 1. Ticket này làm gì

`siemctl install` giờ đi hết đường: tạo người quản trị đầu tiên, bật siem-go, đọc lại phiên bản đang chạy, gửi một sự kiện thử, rồi mới ghi tệp `installed` và nói "đã cài xong".

```bash
go test -race ./internal/installer/
# thử thật, cạnh bản đang dùng: thư mục, dự án, dải mạng và cổng riêng
siemctl install -dir /tmp/thu/siem-go -project thu -subnet 10.91.97 -port-offset 20000
siemctl compose -dir /tmp/thu/siem-go down --volumes
```

Đã chạy đúng như vậy trên Docker thật: 53 giây từ thư mục trống tới lúc sự kiện thử làm luật kêu. Đăng nhập bằng mật khẩu in ra thì bị ép đổi ngay. Chạy lại lần hai không đổi tệp nào và không tạo lại container. `SIGKILL` giữa chừng rồi chạy lại thì đi tiếp được.

## 2. Đi theo một đầu vào

Máy có một container siem-go cũ mà `up` không thay được. Lệnh `docker compose up -d` vẫn thoát 0.

```go
// internal/installer/finish.go, startSIEM
if err := in.compose(ctx, in.out, append(args, serviceSIEM)...); err != nil {
	return fmt.Errorf("start siem-go: %w", err)        // không vào đây: up thoát 0
}
if err := in.waitReady(ctx); err != nil {
	return err                                          // không vào đây: container CŨ trả /readyz 200
}
return in.verifyRunning(ctx)                            // tới đây mới lộ
```

```go
// internal/installer/finish.go, verifyRunning
want, err := in.docker.ImageID(ctx, in.set.image)       // sha256:siem-go:v1.2.3
// …
got, err := in.docker.RunningImage(ctx, in.set.project, serviceSIEM) // sha256:ban-cu
// …
switch {
case got == "":                                         // không: có container đang chạy
	// …
case got != want:                                       // ĐÚNG → trả lỗi "an old container is still up"
	return fmt.Errorf("the running siem-go container uses image %s, not %s of %s: an old container is still up", got, want, in.set.image)
}
```

So image là câu hỏi cho Docker. Sau nó còn một câu hỏi cho chính tiến trình: `/metrics` ở cổng quản trị phải có đúng dòng `siem_build_info{target="all",version="v1.2.3"} 1`. Hai câu vì chúng bắt hai lỗi khác nhau: container cũ, và một siem-go khác (bật tay, hay của bản cài khác) đang giữ cổng.

Lỗi trả lên tới `Run`, và đây là chỗ mật khẩu không bị mất:

```go
// internal/installer/installer.go, Run
password, err := in.firstAdmin(ctx)       // "MATKHAU…", nil
if password != "" {
	defer in.printPassword(password)      // hẹn: chạy khi Run trả về, bằng đường nào cũng vậy
}
// …
if err := in.startSIEM(ctx); err != nil {
	return err                             // return ở đây → printPassword chạy → rồi main mới in lỗi
}
```

`installed` không được ghi, nên lần chạy sau biết bản cài chưa xong: nó xin cấp lại mật khẩu (`user first-admin admin -reissue`) và ép tạo lại container (`--force-recreate`).

## 3. Khái niệm Go mới

### `defer` cùng kết quả có tên

```go
func (in *Installer) Run(ctx context.Context) (err error) {
	defer func() {
		if err != nil && ctx.Err() != nil { // err đã là giá trị sắp trả về
			err = fmt.Errorf("interrupted (%w), run siemctl install again to finish: %w", ctx.Err(), err)
		}
	}()
```

`(err error)` đặt tên cho kết quả, nên hàm trong `defer` đọc và **sửa** được nó sau câu `return`. Gần giống `catch` rồi `throw` lại ở TypeScript, nhưng một chỗ cho mọi `return`. Hai `%w` trong một `Errorf` cho `errors.Is` tìm được cả `context.Canceled` lẫn lỗi gốc.

Các `defer` chạy ngược thứ tự đăng ký: `printPassword` (đăng ký sau) chạy trước, rồi mới tới hàm bọc lỗi.

### Hỏi lại tới khi được, có hạn

```go
// internal/installer/finish.go, waitReady
wait, cancel := context.WithTimeout(ctx, readyTimeout) // con của ctx: cha huỷ thì nó huỷ theo
defer cancel()
for {
	status, body, err := in.machine.HTTPGet(wait, in.adminURL("/readyz"))
	// … status == 200 thì return nil; không thì nhớ câu trả lời vào last
	select {
	case <-wait.Done():
		if ctx.Err() != nil {
			return ctx.Err()              // người ta bấm Ctrl-C
		}
		return fmt.Errorf("siem-go is not ready after %s (%s); …", readyTimeout, last, in.dir) // hết hạn
	case <-time.After(readyEvery):        // chờ 1 giây rồi hỏi tiếp
	}
}
```

`wait.Done()` đóng vì hai lý do khác nhau; hỏi `ctx.Err()` của cha để biết là lý do nào.

### `testing/synctest`: 120 giây trong vài mili giây

`TestInstall_NotReady` chờ hết hạn thật, nhưng trong `synctest.Test` đồng hồ là giả: khi mọi goroutine đều đang đợi thì thời gian nhảy thẳng tới hẹn kế tiếp. Vì vậy test đếm được "đã hỏi khoảng 120 lần" mà không ngủ. Xem [bài 24 giai đoạn 0](../giai-doan-0/24-synctest.md).

### Một `http.Client` không đi theo ai

```go
// internal/installer/httpget.go
client := &http.Client{
	Timeout:       httpTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}
```

`fetch` mặc định đi theo chuyển hướng, `http.Client` cũng vậy. Ở đây câu trả lời phải đến từ đúng cổng đã hỏi, nên 302 được trả nguyên. `io.LimitReader` chặn một câu trả lời dài vô hạn.

## 4. Vì sao không làm cách khác

- **Tin mã thoát của `compose up`.** Nó chỉ nói Compose đã làm xong việc của Compose. Đây đúng là ca số 20 rút từ nano: nâng cấp báo xong mà bản cũ vẫn chạy.
- **Ghi mật khẩu ra tệp để in ở cuối.** Thêm một bí mật trên đĩa phải nhớ xoá. `defer` và `-reissue` đủ: chết tới mức `defer` không chạy thì lần sau cấp cái mới.
- **Báo xong khi `/readyz` trả 200.** `/readyz` nói các kho nối được, không nói log đi được từ cửa nhận tới cảnh báo. Sự kiện thử mới nói điều đó.
- **Gọi `pgx` từ bộ cài để tạo quản trị.** Bộ cài sẽ phải cùng bản với lược đồ. Chạy `siemctl` trong image thì luôn đúng bản, và kiểm toán đi đường cũ.

## 5. Thử phá

Đã tự thử cả bốn:

1. Trong `verifyRunning` ([finish.go](../../../internal/installer/finish.go)) bỏ nhánh `got != want`. `TestInstall_VerifyRunningVersion/container_cũ_còn_chạy` đỏ.
2. Trong `Run` ([installer.go](../../../internal/installer/installer.go)) chỉ in mật khẩu khi `err == nil`. `TestInstall_SmokeFail` đỏ.
3. Trong `firstAdmin` thôi thêm `-reissue`. `TestInstall_SmokeFail` đỏ: chạy lại không còn mật khẩu nào để đăng nhập.
4. Trong `Run` bỏ đoạn bọc lỗi bị ngắt. `TestInstall_Interrupted` đỏ: người bấm Ctrl-C được bảo là sự kiện thử hỏng.

## 6. Tự kiểm

1. Vì sao `firstAdmin` có thể trả mật khẩu **cùng** một lỗi?

<details><summary>Đáp án</summary>Lệnh trong container đã đặt và in mật khẩu rồi mới hỏng (hay bị ngắt). Bỏ mật khẩu đó thì tài khoản tồn tại mà không ai vào được, nên <code>Run</code> hẹn in trước khi xét lỗi.</details>

2. Vì sao bản đã cài xong thì không `--force-recreate` nữa?

<details><summary>Đáp án</summary>Chạy lại <code>install</code> để kiểm tra không được làm gián đoạn việc nhận log. Trước khi xong thì ép, vì Compose không nhìn ra việc một bí mật đổi giá trị.</details>
