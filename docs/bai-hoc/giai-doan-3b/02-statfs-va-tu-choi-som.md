# Bài 02: Hỏi máy trước khi đụng vào nó

> Ticket 03 đổi mã của bài này ở hai chỗ: thư mục của bản cài bằng script nay bị từ chối ngay đầu (`prepare`), trước cả kiểm máy, và lựa chọn đã gộp nằm ở `in.set` thay cho `in.opts`. Đoạn mã dưới là mã sau ticket 03.

## 1. Ticket này làm gì

`siemctl install` bắt đầu bằng hai việc chỉ đọc: máy có đủ điều kiện không, và có dữ liệu cũ nào sắp bị đè không. Một trong hai sai thì dừng, chưa ghi một tệp nào. Ở ticket này lệnh dừng ngay sau hai bước đó; các bước dựng đến ở ticket 03 và 04.

```bash
go run ./cmd/siemctl install -dir /tmp/thu -project thu -port-offset 20000
go test -race ./internal/installer/
```

Giữ cổng 28086 bằng một chương trình khác rồi chạy, đầu ra thật:

```text
  đạt    đồng hồ: đã đồng bộ, sai số tới 319ms
  THIẾU  cổng 28086 (web) không mở được ở 127.0.0.1:28086: listen tcp 127.0.0.1:28086: bind: address already in use; …
siemctl: the machine fails 1 of the install requirements, nothing was changed
```

Cùng ticket: `api` và `jobs` từ chối chạy trên kho ClickHouse không mang mã của bản cài này.

## 2. Đi theo một đầu vào

Người vận hành xoá `/etc/siem-go` rồi chạy lại `siemctl install`, volume của Docker vẫn còn.

```go
// internal/installer/installer.go, Run
if err := in.prepare(); err != nil {            // thư mục đã xoá: không phải bản cài bằng script → nil
	return err
}
if err := in.preflight(ctx); err != nil {       // máy đủ → nil, không vào nhánh này
	return err
}
if err := in.checkExisting(ctx); err != nil {   // tới đây là câu chuyện của ví dụ
	return err
}
```

```go
// internal/installer/existing.go, checkExisting
all, err := in.docker.Volumes(ctx)              // [siem-go_clickhouse siem-go_kafka siem-go_postgres]
// …
var volumes []string
for _, service := range []string{serviceKafka, serviceClickHouse, servicePostgres} {
	if name := in.set.project + "_" + service; slices.Contains(all, name) {
		volumes = append(volumes, name)         // cả ba
	}
}
if len(volumes) == 0 {                          // len = 3 → không vào nhánh này
	return nil
}
missing, err := missingFiles(in.dir, keptFiles())
// missing: siem.yaml, certs/public/ca.crt, secrets/SIEM_CLICKHOUSE_ADMIN_PASSWORD, … (10 tệp)
if err != nil {
	return err
}
if len(missing) == 0 {                          // thiếu 10 tệp → không vào nhánh này
	// …
	return nil
}
```

Phần còn lại in tên từng tệp và hai đường đi: chép lại từ bản sao, hay tự xoá volume. Lệnh trả lỗi `data volumes exist but … lacks 10 of their files, nothing was changed`.

Vì sao dừng ở đây thay vì sinh mật khẩu mới: PostgreSQL chỉ đặt mật khẩu quản trị **lúc tạo ổ**. Mật khẩu mới trên ổ cũ là tự khoá mình ở ngoài, và `SIEM_INSTALL_KEY` mới thì mọi bí mật đã niêm trong PostgreSQL thành rác.

## 3. Khái niệm Go mới

### `syscall.Statfs` và `syscall.Adjtimex`: hỏi thẳng nhân

Gói `syscall` gọi hàm của nhân Linux. Kết quả đổ vào một struct mình đưa con trỏ tới, giống C hơn là giống Node.

```go
var st syscall.Statfs_t
err := syscall.Statfs(dir, &st)                 // dir = /var/lib/docker
return st.Bavail * uint64(st.Bsize), nil        // số khối người thường còn dùng được × cỡ khối
```

`Bfree` là số khối trống kể cả phần giữ riêng cho root; `Bavail` mới là chỗ dùng được. Lấy nhầm thì ổ "còn 20 GB" mà ghi đã hỏng.

`Adjtimex` đọc đồng hồ của nhân. `Modes = 0` (zero value của struct) nghĩa là chỉ đọc, nên không cần quyền root:

```go
var tx syscall.Timex
state, err := syscall.Adjtimex(&tx)             // state 0 = đã đồng bộ, 5 = chưa
return time.Duration(tx.Maxerror) * time.Microsecond, state != timeError, nil
```

Trong TypeScript muốn hai số này phải gọi lệnh ngoài (`df`, `timedatectl`) rồi đọc chữ. Bẫy của `syscall`: chỉ chạy trên hệ điều hành có lời gọi đó, và kiểu của trường đổi theo kiến trúc máy.

### `error` bọc và `errors.Is` cho quyết định, không chỉ để in

```go
case errors.Is(err, fs.ErrPermission) && filepath.Dir(dir) != dir:
	dir = filepath.Dir(dir)                     // không được vào thì hỏi thư mục cha, cùng ổ đĩa
```

`errno` của nhân (`EACCES`) tự trả lời `errors.Is(err, fs.ErrPermission)`. `filepath.Dir("/") == "/"` là điểm dừng của vòng lặp.

### Interface để thay máy và Docker trong test

`Machine` và `Docker` khai ngay trong gói dùng chúng (bài 05 giai đoạn 1). Bản thật là `Host{}` và `CLI{}`; test đưa vào một máy 2 nhân hay một ổ còn 5 GiB mà không cần máy như vậy. Khác NestJS: không container DI, không decorator, `New(opts, machine, docker, out)` là toàn bộ việc nối.

### Gom lỗi: chạy hết phép kiểm rồi mới trả

`preflight` không trả ở chỗ hỏng đầu tiên. Mỗi phép kiểm gọi `c.fail(...)`, chỉ tăng bộ đếm; cuối cùng mới trả một lỗi. Người cài sửa một lượt, không phải năm lượt.

### `<-ctx.Done()` để "làm xong rồi thì đứng yên"

`checkStoreInstall` ([internal/app/storecheck.go](../../../internal/app/storecheck.go)) chạy cạnh target. Vòng đời tiến trình coi một vòng canh **trả về** là tín hiệu tắt, nên khi kho đúng, hàm không được `return` ngay:

```go
<-ctx.Done()                                    // đứng tới lúc tiến trình tắt
return nil
```

Còn kho không trả lời (chết, sai mật khẩu) thì không kết luận gì, hỏi lại giãn dần 1 s, 2 s, 4 s … tới 30 s: `api` và `jobs` phải sống khi ClickHouse chết.

## 4. Vì sao không làm cách khác

- **Kiểm tới đâu dựng tới đó.** Máy thiếu RAM sẽ được phát hiện sau khi đã sinh mật khẩu và tạo volume; lần chạy sau lại gặp "có dữ liệu mà thiếu khoá". Kiểm hết trước khi ghi thì lần hỏng không để lại gì.
- **Kiểm kho của `api`, `jobs` trước khi khởi động và chờ tới khi ClickHouse trả lời.** ClickHouse chết thì `jobs` không lên, và không gì gửi được cảnh báo đúng lúc cần nhất.
- **Tự xoá volume khi thấy lệch.** Một lần đoán sai là mất toàn bộ log.

## 5. Thử phá

Đã tự thử cả bốn:

1. Trong `checkPorts` ([internal/installer/preflight.go](../../../internal/installer/preflight.go)) bỏ nhánh bỏ qua cổng của service đang chạy (`if false && slices.Contains(...)`). `TestPreflight_Passes` đỏ: chạy lại lệnh trên bản cài dở sẽ tự từ chối vì chính cổng của nó.
2. Trong `missingFiles` đổi `info.Size() == 0` thành `== -1`. `TestInstall_RefuseLostKey` đỏ ở ca "tệp mật khẩu rỗng".
3. Trong `checkDocker` đổi `"unix://"` thành `""`. `TestPreflight_DockerElsewhere_T69` đỏ.
4. Trong `New` của [internal/app/app.go](../../../internal/app/app.go) bỏ dòng `watchers = append(watchers, storeChecks(selected, deps)...)`. `TestStart_WrongDataVolume` đỏ sau hai phút: `jobs` và `api` cứ chạy trên kho sai. Bài này cần `make lab-up`.

## 6. Tự kiểm

1. Vì sao `preflight` không trả lỗi ngay ở phép kiểm đầu tiên hỏng?

<details><summary>Đáp án</summary>Để người cài thấy mọi chỗ thiếu trong một lượt. Vì chưa bước nào ghi gì, chạy tiếp các phép kiểm không có hại.</details>

2. Cổng 8086 đang bận. Khi nào lệnh cài vẫn đi tiếp?

<details><summary>Đáp án</summary>Khi service <code>siem-go</code> của chính dự án Compose này đang chạy và giữ nó: đó là chạy lại lệnh trên bản đã cài dở.</details>

3. Vì sao ổ ClickHouse trống thật không làm `api` thoát?

<details><summary>Đáp án</summary>Tài khoản <code>siem_search</code> cũng nằm trong ổ đó, nên câu trả lời là "sai mật khẩu" chứ không phải "bảng trống". Kho không trả lời thì không kết luận gì (TD-74).</details>

4. `checkStoreInstall` thấy kho đúng rồi, sao không `return nil` ngay?

<details><summary>Đáp án</summary>Vòng đời tiến trình coi một vòng canh trả về là tín hiệu tắt cả tiến trình.</details>
