# Bài 48: Nâng cấp mà vẫn có đường về

## 1. Ticket này làm gì

`siemctl upgrade` đưa bản cài lên bản mới và tự trả bản cũ về nếu bản mới hỏng. `siemctl install -adopt` chuyển bản cài dựng bằng script sang cho `siemctl` quản mà giữ nguyên dữ liệu. Cả hai là một máy trạng thái ghi ra tệp.

```sh
go test -race -run 'TestUpgrade_|TestInstall_Adopt' ./internal/installer/
siemctl upgrade -dir /etc/siem-go -image siem-go:v0.9.1
```

Đã chạy trên bản cài vứt đi với một image cố ý hỏng:

```text
Đổi sang t48-b: gián đoạn vài giây. Log syslog UDP gửi trong lúc đó sẽ MẤT; bộ thu HTTP gửi lại.
Bản mới hỏng: siem-go is not ready after 3m0s (…); look at: siemctl compose -dir … logs siem-go
Quay lui về t48-b …
…
Bản t48-b đã chạy lại và qua sự kiện thử. Bảng mới thêm vẫn còn: bản cũ không đọc chúng.
```

(Ở lần thử đó bản cũ cũng mang tên `t48-b`, chỉ khác image.)

## 2. Đi theo một đầu vào

`siemctl upgrade -dir /etc/siem-go -image siem-go:hong`, bản mới bật lên là chết.

```go
// internal/installer/upgrade.go, Upgrade
release, err := lockDir(dir)                   // không ai khác đang đổi thư mục này → có khoá
// …
p, err := readProgress(dir)                    // không có upgrade.json → p rỗng
if err := in.resume(ctx, p); err != nil {      // p.Step == "" → pending() false → không làm gì
	return err
}
// …
plan, err := in.checkUpgrade(ctx, current, from) // bản cũ /readyz 200, image đúng bản, đĩa đủ → qua
// …
if err := in.prepareUpgrade(ctx, current, plan.next, p); err != nil {
	// …                                        // không vào: dump, stack.new, migrate đều đạt
}
p.Step = stepSwap
if err := in.saveProgress(p); err != nil {     // ghi "swap" TRƯỚC khi đụng container
	return err
}
err = in.swap(ctx, plan.next)                  // `up --force-recreate siem-go` hỏng → err != nil
if err == nil {
	// …                                        // không vào: không thử một bản không bật được
}
if err != nil {
	why := in.sayWhy(ctx, "Bản mới hỏng", err)   // ctx chưa bị huỷ → why = "the new version failed"
	if rerr := in.rollback(ctx, p); rerr != nil {
		// …                                     // không vào: bản cũ chạy lại được
	}
	return fmt.Errorf("%s, %w: %w", why, ErrRolledBack, err) // mã thoát 1
}
```

Trong `rollback`:

```go
ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout) // Ctrl-C không cắt được đoạn này
defer cancel()
if err := in.restore(ctx, p); err != nil {  // compose.env và stack/ cũ từ upgrades/<giờ>/, up, rồi verify
	p.Step = stepRollbackFailed             // không vào
	// …
}
p.Step = stepRolledBack                     // "rolled-back": lần sau không còn gì dở
```

Còn nếu máy mất điện ngay sau dòng `saveProgress` ở trên? Lần chạy sau đọc được `"step": "swap"`:

```go
// internal/installer/upgrade.go, resume
switch {
case p.Step.changed():                      // swap → true: quay lui TRƯỚC, rồi mới nâng cấp lại
	return in.rollback(ctx, p)
case p.Step == stepFinish:                  // không vào
	return in.finishUpgrade(p)
}
return nil                                  // backup, prepare, migrate rơi xuống đây: chưa đổi gì, làm lại
```

Cách ghi tệp trạng thái bằng tệp tạm, `fsync`, đổi tên đã có ở [bài 03](03-exec-va-may-trang-thai-tren-tep.md). Cái mới là **ghi trước việc**: trạng thái nói "tôi sắp đụng container", không phải "tôi đã đụng xong". Ghi sau thì mất điện đúng giữa hai dòng sẽ làm lần sau tưởng chưa đổi gì.

Vì sao bảng được tạo ở bước 4, khi bản cũ còn chạy, mà quay lui vẫn an toàn? Migration chỉ được **thêm**, và `TestMigrations_UpOnlyAdds` trong `migrations/migrations_test.go` đọc phần `Up` của mọi tệp mới để giữ điều đó.

## 3. Khái niệm Go mới

### Một lỗi bọc hai lỗi: hai `%w`

```go
return fmt.Errorf("%s, %w: %w", why, ErrRolledBack, err)
```

Từ Go 1.20, `Errorf` nhận nhiều `%w`, và `errors.Is` tìm trong **cả hai** nhánh:

```go
errors.Is(err, ErrRolledBack)         // true: siemctl biết bản cũ đã chạy lại
errors.Is(err, context.Canceled)      // true nếu err gốc là do Ctrl-C
```

`ExitCode` dùng đúng điều này: `errors.Is(err, installer.ErrRollbackFailed)` ra mã 2, lỗi khác ra 1. Ở NestJS bạn thường tạo class `RollbackError extends Error` rồi `instanceof`; một lỗi chỉ thuộc được một class, còn ở Go một lỗi mang được nhiều "nhãn".

Bẫy: viết `%v` thay `%w` thì câu in ra y hệt, mà `errors.Is` thành `false`. Không trình biên dịch nào nhắc.

### Khoá một thư mục bằng `syscall.Flock`

```go
// internal/installer/state.go, lockDir
f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
// …
if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
	_ = f.Close()
	return nil, fmt.Errorf("another siemctl command is changing %s; …", dir, err)
}
return func() {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // nhả khoá TRƯỚC
	_ = f.Close()
}, nil
```

Sao không chỉ `f.Close()`? Bản đầu làm vậy, và thỉnh thoảng lệnh kế tiếp bị từ chối oan. `flock` nằm trên **tệp đang mở**, không nằm trên số `fd`. Lúc một goroutine khác chạy lệnh con (`docker compose …`), tiến trình con được `fork` ra mang theo bản sao của mọi `fd` cho tới khi nó `exec`. Đóng ở cha đúng trong khoảng đó thì tệp vẫn còn người giữ, khoá vẫn còn:

```text
goroutine A: lockDir(dir)              // fd 7 giữ khoá
goroutine B: exec.Command(…).Run()     // fork: tiến trình con có bản sao fd 7
goroutine A: f.Close()                 // chỉ đóng phần của cha → khoá CÒN
goroutine A: lockDir(dir)              // "resource temporarily unavailable"
tiến trình con: exec                   // close-on-exec đóng fd 7 → lúc này mới nhả
```

`LOCK_UN` nhả khoá trên chính tệp đang mở, nên mọi bản sao `fd` đều hết khoá ngay. `TestLockDir_ReleaseWhileForking` lấy và nhả khoá liên tục trong lúc một goroutine khác chạy `/bin/true`; bỏ dòng `LOCK_UN` thì nó đỏ sau vài chục vòng.

`LOCK_NB` nghĩa là không chờ. Kernel giữ khoá theo tệp đang mở, nên tiến trình chết kiểu gì thì khoá cũng tự nhả. Vì thế không dùng "tạo tệp `.lock`, xong thì xoá": bị `kill -9` là tệp ở lại và lần sau bị từ chối mãi.

`sync.Mutex` chỉ khoá giữa các goroutine **trong một tiến trình**; hai lần gõ lệnh là hai tiến trình.

### Writer không bao giờ hỏng

`upgrade` in ra màn hình và chép vào `upgrade.log`. `io.MultiWriter` ghi vào nhiều nơi, nhưng **dừng ở lỗi đầu tiên**. Đĩa đầy làm ghi log hỏng thì `os/exec` coi lệnh Docker hỏng, kể cả lệnh đang quay lui. Nên log được bọc:

```go
// internal/installer/backup.go
type bestEffort struct{ w io.Writer }

func (b bestEffort) Write(p []byte) (int, error) {
	_, _ = b.w.Write(p)
	return len(p), nil                     // luôn nói "ghi đủ rồi"
}
// …
in.out = io.MultiWriter(screen, bestEffort{f})
```

`io.Writer` là interface một hàm, nên bọc nó chỉ mất năm dòng. So với `Writable` của Node, không có sự kiện `error` nào bắn ra ở chỗ khác: lỗi chỉ đi qua giá trị trả về, nên nuốt được đúng một chỗ.

`context.WithoutCancel` cho việc dọn dẹp đã có ở [bài 21 giai đoạn 2](../giai-doan-2/21-context-withoutcancel.md).

## 4. Vì sao không làm cách khác

**Quay lui thì nạp lại bản dump PostgreSQL.** Nghe như "trả mọi thứ về như cũ", nhưng mọi cảnh báo, ghi chú xử lý và luật sửa trong lúc bản mới chạy sẽ biến mất. Bản dump vì thế chỉ để người nạp tay ([các bước](../../van-hanh/tiep-quan.md)), và cái giá là bản cũ phải đọc được bảng của bản mới.

**Chạy lại thì làm tiếp từ bước dở.** Sau khi mất điện ở `swap`, không ai biết container đang ở nửa nào. Trả bản cũ về rồi làm lại từ đầu mất thêm vài giây, mà chỉ có một đường cần thử: `TestUpgrade_ResumeFromState` giết trước **từng** việc rồi chạy lại.

## 5. Thử phá

Đã làm cả ba, mỗi lần chạy `go test ./internal/installer/`:

1. Trong `rollback`, đổi `context.WithoutCancel(ctx)` thành `ctx`. `TestUpgrade_Interrupted` đỏ: Ctrl-C giết luôn lệnh quay lui.
2. Trong `step.changed` (`state.go`), bỏ `s == stepVerify`. `TestUpgrade_ResumeFromState` đỏ: bị giết lúc đang thử thì lần sau không quay lui mà coi bản mới, chưa thử đạt, là bản đang chạy.
3. Trong `checkUpgrade`, bỏ phép so `oldID != running`. `TestUpgrade_Refuses` đỏ: dựng lại image dưới cùng một tên thì quay lui sẽ gọi đúng bản mới.

Lúc viết bài, hai phá đầu **không** làm đỏ gì: Docker giả không nhìn `ctx`, và bài kiểm lấy chính `changed()` làm đáp án. Bài kiểm phải tự biết đáp án, không hỏi mã đang được thử.

## 6. Tự kiểm

1. Vì sao `saveProgress(stepSwap)` đứng trước `swap`, không đứng sau?
2. Bản mới hỏng ở bước `migrate` thì có gì để quay lui không?
3. `siemctl upgrade` trả mã thoát 2 khi nào?
4. Sao `lockDir` không dùng `sync.Mutex`?

<details>
<summary>Đáp án</summary>

1. Mất điện giữa hai dòng thì lần sau phải giả định container có thể đã đổi. Ghi sau thì nó tưởng chưa, làm lại từ đầu và lấy container bản mới làm "bản đang chạy".
2. Không. Container chưa bị đụng; bảng mới thêm không ảnh hưởng bản cũ. Lệnh xoá `stack.new` và dừng với mã 1.
3. Khi quay lui cũng hỏng (`ErrRollbackFailed`): lúc đó cần người.
4. Hai lần gõ lệnh là hai tiến trình; `Mutex` không nhìn qua được ranh giới đó.

</details>
