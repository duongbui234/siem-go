# Bài 03: Gọi chương trình ngoài, và để tệp nhớ hộ mình đang ở đâu

## 1. Ticket này làm gì

`siemctl install` nay đi tiếp sau bước kiểm máy: sinh mật khẩu, mã bản cài, CA và chứng chỉ, chép tệp Compose, bật ba kho rồi tạo bảng và topic. Bị giết ở đâu cũng chạy lại được. Thêm `siemctl compose …` để chạy lệnh Compose trên đúng bản cài đó. Ticket này dừng ở đó; bật siem-go là [bài 04](04-phien-ban-dang-chay.md).

```bash
go test -race ./internal/installer/
# thử thật, cạnh bản đang dùng: thư mục, dự án, dải mạng và cổng riêng
siemctl install -dir /tmp/thu/siem-go -project thu -subnet 10.91.97 -port-offset 20000
siemctl compose -dir /tmp/thu/siem-go ps
siemctl compose -dir /tmp/thu/siem-go down --volumes
```

Đã chạy đúng như vậy: ba kho khoẻ, 8 migration ClickHouse và 5 topic được tạo. Chạy lại lần hai thì không tệp nào đổi (nội dung, quyền, giờ sửa) và không container nào bị tạo lại.

## 2. Đi theo một đầu vào

Lần cài đầu bị giết sau khi ghi `secrets/SINGLE_POSTGRES_PASSWORD`. Người cài gõ lại lệnh.

```go
// internal/installer/files.go, writeConfig
if err := in.makeDirs(); err != nil {          // thư mục đã có: MkdirAll không làm gì, Chmod đặt lại đúng quyền
	return err
}
if err := in.write("compose.env", in.set.record(), 0o644); err != nil {
	return err                                  // nội dung y hệt lần trước → write trả sớm, không ghi
}
if err := in.makeSecrets(); err != nil {        // xem dưới
	return err
}
```

```go
// internal/installer/files.go, makeSecrets
for _, spec := range secretSpecs {             // 8 bí mật
	rel := "secrets/" + spec.name
	ok, err := in.has(rel)                      // hai tệp đầu có, không rỗng → true
	// …
	if ok {
		continue                                // giữ nguyên: mật khẩu mới cho ổ cũ là tự khoá mình ở ngoài
	}
	raw := make([]byte, spec.size)              // tệp thứ ba trở đi mới tới đây
	_, _ = rand.Read(raw)
	if err := in.write(rel, []byte(hex.EncodeToString(raw)), 0o600); err != nil {
		return err
	}
}
```

Không có tệp nào ghi "đã xong bước 3". Mỗi bước hỏi thẳng cái nó tạo ra: tệp có chưa, chứng chỉ có khớp CA chưa, container chạy chưa (Compose tự biết). Nhật ký bước thì nói dối ngay khi ai đó xoá một tệp sau đó.

Tới bước 5, bí mật đi vào Docker thế này:

```go
// internal/installer/compose.go, composeTo
env, err := composeEnvironment(in.env, in.dir, in.set)  // bỏ mọi SIEM_*, SINGLE_*, COMPOSE_* của shell, rồi thêm của bản cài
// …
return in.docker.Compose(ctx, Call{
	Args: composeArgs(in.dir, in.set.project, args...), // -p thu -f …/compose.yaml --env-file …/compose.env up -d …
	Env:  env,                                          // SIEM_INSTALL_KEY=… chỉ nằm ở đây
	// …
})
```

`ps` cho ai cũng thấy `Args`, còn môi trường của tiến trình thì chỉ chủ của nó đọc được. `compose.yaml` khai `secrets: {environment: SIEM_INSTALL_KEY}`, nên Compose chép giá trị thành tệp `/run/secrets/…` trong đúng container cần nó, và `docker inspect` không in ra.

## 3. Khái niệm Go mới

### `exec.CommandContext`, `cmd.Cancel`, `cmd.WaitDelay`

Gần giống `spawn` của Node kèm `AbortSignal`:

```go
// internal/installer/docker.go, CLI.Compose
cmd := exec.CommandContext(ctx, "docker", args...) // không qua shell: đối số không bị tách hay nội suy
cmd.Env = call.Env                                 // TOÀN BỘ môi trường; nil mới là "thừa kế của cha"
cmd.Stdin, cmd.Stdout, cmd.Stderr = call.Stdin, call.Stdout, call.Stderr
cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
cmd.WaitDelay = composeStopDelay                   // chờ 30 s rồi mới giết hẳn
```

Bẫy:

- Mặc định, `ctx` huỷ là **SIGKILL**. Compose bị giết ngang thì container nó đang chạy (`run --rm`) nằm lại.
- Có `Cancel` mà không có `WaitDelay` thì một tiến trình phớt lờ SIGTERM giữ `Wait` mãi.
- `cmd.Stdin = os.Stdin` (một `*os.File`) thì tiến trình con nhận thẳng terminal, hỏi mật khẩu được. Đưa một `io.Reader` khác thì Go dựng ống và chép, không còn là terminal.

### Ghi tệp: tạm, `fsync`, đổi tên

`atomicfile.Write` có sẵn từ giai đoạn 1 ([bài 06 giai đoạn 1](../giai-doan-1/06-zero-value-an-toan.md)). Ở đây nó làm nền cho "chạy lại được": người đọc thấy hoặc tệp cũ, hoặc tệp mới đủ, không bao giờ một nửa mật khẩu. Thiếu nó thì một tệp bí mật cụt sẽ được coi là "đã có".

### `embed.FS` và `fs.WalkDir`

```go
// deploy/embed.go
//go:embed single/compose.yaml kafka/log4j2.yaml clickhouse/config.d/siem.xml
var Stack embed.FS
```

Ba tệp nằm trong binary `siemctl`. `fs.WalkDir(deploy.Stack, ".", …)` duyệt chúng như một cây thư mục thật, và `writeStack` chép ra `stack/` đúng hình cây đó, vì `compose.yaml` gắn `../kafka/log4j2.yaml`. `go:embed` không đọc được thư mục cha, nên tệp `embed.go` phải nằm ở `deploy/`. `.dockerignore` cũng phải cho đúng ba tệp đó vào, nếu không image không dựng được.

### `flag.Visit`: "không gõ" khác "gõ đúng mặc định"

`-port-offset` không gõ thì lấy từ bản ghi của lần trước. Gõ `-port-offset 0` trên bản cài đang lệch 100 là lỗi. `flag` không phân biệt được bằng giá trị, nên hỏi nó cờ nào đã đặt:

```go
flags.Visit(func(f *flag.Flag) {           // chỉ các cờ đã gõ
	if f.Name == "port-offset" {
		o.PortOffset = &offset             // *int: nil là không gõ
	}
})
```

## 4. Vì sao không làm cách khác

- **Viết `compose.yaml` riêng cho bộ cài, bằng Go.** Hai bản của cùng một stack: ai sửa trần bộ nhớ ở một chỗ sẽ quên chỗ kia.
- **Sinh chứng chỉ bằng cách gọi `openssl` như `scripts/certs.sh`.** Máy người cài phải có đúng bản `openssl`, và kiểm lỗi là đọc chữ. `crypto/x509` làm được trong 100 dòng và thử được giới hạn tên bằng chính bộ kiểm chứng chỉ (`TestPKI_NameConstraints_T64`).
- **Ghi bí mật vào `compose.env`.** Đơn giản hơn, nhưng thêm một bản sao của mọi mật khẩu trên đĩa, và tệp đó đang là thứ ai cũng đọc được.
- **Tạo bảng ngay từ `siemctl` trên máy chủ.** Nó có thể khác bản với image sẽ chạy. Chạy `migrate` bằng `siemctl` trong image thì bảng và tiến trình luôn cùng bản.

## 5. Thử phá

Đã tự thử cả bốn:

1. Trong `makeSecrets` ([files.go](../../../internal/installer/files.go)) bỏ `continue` để luôn sinh mới. `TestInstall_Rerun` đỏ.
2. Trong `composeEnvironment` ([compose.go](../../../internal/installer/compose.go)) thôi bỏ biến của shell. `TestInstall_ComposeEnvironment` đỏ: DSN của lab lọt vào bản cài.
3. Trong `caTemplate` ([pki.go](../../../internal/installer/pki.go)) bỏ `PermittedDNSDomains` và `PermittedIPRanges`. `TestPKI_NameConstraints_T64` đỏ: CA ký được cho tên bất kỳ.
4. Trong `CLI.Compose` bỏ dòng `cmd.Cancel`. `TestCLI_Compose` đỏ: tiến trình bị giết, không kịp nói "dung".

## 6. Tự kiểm

1. Vì sao `compose.env` được ghi trước khi ký CA?

<details><summary>Đáp án</summary>Nó ghi lại tên và địa chỉ đã khai. Bị giết sau khi ký CA mà chưa ghi thì lần sau có thể ký theo một bộ tên và mở cổng theo một bộ khác.</details>

2. Vì sao <code>composeEnvironment</code> đặt cả <code>SINGLE_PROJECT</code> lẫn cổng dù đã có <code>--env-file</code>, và còn thêm <code>-p</code>?

<details><summary>Đáp án</summary><code>compose.yaml</code> mặc định tên dự án và cổng của bản cài bằng script. Thiếu một biến là đụng vào bản đang chạy hằng ngày.</details>

3. <code>go test</code> mô phỏng "bị giết giữa chừng" thế nào mà không giết tiến trình?

<details><summary>Đáp án</summary><code>Installer.checkpoint</code> được gọi trước mỗi việc có tác dụng ra ngoài. Test cho nó trả lỗi và huỷ context ở bước thứ i, rồi chạy lại bằng một <code>Installer</code> mới trên cùng thư mục.</details>
