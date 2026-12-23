# Bài 17. Giết tiến trình thật: `os/exec`, tín hiệu, test chạy lại chính nó

## 1. Ticket này làm gì

Không thêm tính năng nào: ticket chứng minh một lời hứa đã viết từ lâu. `normalizer` ghi `events.norm` rồi mới commit `ingest.raw`, nên chết ở giữa hai việc thì lô được đọc lại. Kho sẽ có dòng trùng, nhưng đếm theo `event_id` vẫn đúng (INV-11). Bài test giết hẳn tiến trình đúng ở khe đó rồi đếm trong kho.

```bash
make lab-up
go test -race -tags integration -run TestNormalizer_Killed -v ./internal/e2e/
```

```text
kill_test.go:67: tiến trình con chết sau khi ghi 200/200 bản ghi vào events.norm, chưa commit
kill_test.go:92: kho: 400 dòng, 200 event_id khác nhau
--- PASS: TestNormalizer_KilledBetweenProduceAndCommit_INV11 (51.71s)
```

Gần 45 giây trong số đó là chờ: tiến trình đã chết vẫn còn tên trong nhóm đọc tới khi hết session timeout, và tiến trình mới chưa được chia partition.

## 2. Đi theo một đầu vào

Đầu vào: 200 dòng log `sshd` gửi qua cửa syslog TLS.

Test chạy `ingest-gateway` và `event-sink` ngay trong tiến trình của nó, gửi 200 dòng, rồi **chờ** tới khi `ingest.raw` có đủ 200 bản ghi. Sau đó mới chạy `normalizer`, ở một tiến trình khác (tệp `internal/e2e/kill_test.go`):

```go
child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCrashHelper$", "-test.v")
// os.Args[0]: chính tệp chạy của bộ test này. Chỉ chạy đúng một hàm test.
child.Env = append(append(os.Environ(), in.env...), crashEnv+"=1") // cấu hình bản cài + cờ "mày là con"
out, err := child.CombinedOutput() // chờ tới khi tiến trình con kết thúc
```

Trong tiến trình con, `TestCrashHelper` thấy cờ nên không `Skip`, và chạy nguyên `app.Run` với `-target=normalizer`. Khác bản thật đúng một chỗ: kết nối tới Kafka được bọc trong `killOnCommit`.

`normalizer` đọc 200 bản ghi, chuẩn hoá, `ProduceSync` 200 sự kiện (Kafka xác nhận đủ), rồi gọi `Commit`. `franz-go` dựng yêu cầu `OffsetCommit` và gọi `Write`:

```go
func (c killOnCommit) Write(b []byte) (int, error) {
	// b dài 195 byte, bắt đầu bằng 00 00 00 bf | 00 08 | 00 0a | 00 00 00 03 | 00 0a …
	//                              độ dài 191   api 8   bản 10  mã yêu cầu 3   độ dài client id: "normalizer"
	if len(b) >= 6 && binary.BigEndian.Uint16(b[4:6]) == uint16(kmsg.OffsetCommit) { // b[4:6] = 00 08 → vào nhánh
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL) // nhân giết tiến trình
		select {}                                     // không để byte nào đi ra trước đó
	}
	return c.Conn.Write(b) // mọi yêu cầu khác (fetch, produce, heartbeat) đi qua đây
}
```

Tiến trình cha nhận `err` và kiểm nó đúng là bị `SIGKILL`, không phải test con tự hỏng:

```go
var exit *exec.ExitError
if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
	t.Fatalf("tiến trình con kết thúc với %v, muốn SIGKILL:\n%s", err, out)
}
```

Rồi kiểm tiến trình chết đúng khe: `events.norm` có 200 bản ghi, nhóm `normalizer` chưa commit offset nào. Sau đó chạy `normalizer` mới, ngay trong tiến trình test:

```text
normalizer mới đọc ingest.raw từ offset 0 (chưa ai commit)
  → ghi thêm 200 sự kiện: events.norm có 400, offset 200 bản đầu và 200 bản sau khác nhau
  → cùng event_id, vì event_id do ingest đặt và nằm sẵn trong bản ghi ingest.raw
  → commit
event-sink ghi cả 400: kho 400 dòng, uniqExact(event_id) = 200
```

## 3. Khái niệm Go mới

### `os/exec` và test tự chạy lại chính nó

`go test` biên dịch mỗi gói thành một tệp chạy, và `os.Args[0]` là đường dẫn tới nó. Gọi lại tệp đó với `-test.run=^TenHam$` là có một tiến trình riêng chạy đúng hàm ấy, với cùng mã, cùng cờ `-race`, không phải dựng thêm chương trình nào. Hàm trợ giúp phải tự `Skip` khi chạy trong lượt test thường, nếu không nó sẽ chạy cùng mọi người.

`exec.CommandContext` giết tiến trình con khi `ctx` hết hạn, nên con treo không làm cha treo theo. So với Node: gần giống `child_process.spawn(process.execPath, […], { signal })`.

### Tín hiệu

`SIGTERM` và `SIGINT` bắt được: `signal.NotifyContext` trong `cmd/siem-go` biến chúng thành huỷ `ctx`, và chương trình tắt êm, commit nốt lô dở. `SIGKILL` thì không bắt được, không chặn được: không `defer` nào chạy, không bộ đệm nào được xả. Đó là thứ xảy ra khi hết bộ nhớ hay mất điện một phần. NestJS cũng vậy: `enableShutdownHooks` nghe được `SIGTERM`, `SIGINT`, không nghe được `SIGKILL`.

Vì thế huỷ `ctx` trong test **không** thay được tiến trình thật: đường tắt êm cố commit nốt lô dở, nên không đi qua khe mà ta muốn thử.

`syscall.WaitStatus` cho biết tiến trình chết vì sao: thoát với mã nào, hay bị tín hiệu nào. `exit.Sys()` trả `any`, nên phải ép kiểu `.(syscall.WaitStatus)`.

### Nhúng `net.Conn` vào struct

```go
type killOnCommit struct{ net.Conn }
```

Trường không tên là **nhúng**: mọi phương thức của `net.Conn` thành phương thức của `killOnCommit`, và ta chỉ viết lại `Write`. Nhờ vậy nó vẫn thoả interface `net.Conn`. Giống `extends` rồi ghi đè một phương thức, nhưng không phải kế thừa: bên trong `net.Conn` không biết gì về `Write` mới, nên nếu nó tự gọi `Write` của mình thì không đi qua lớp bọc.

Bọc kết nối để chen vào giữa đã gặp ở [bài 04](04-chay-ca-chuong-trinh-trong-test.md).

## 4. Vì sao không làm cách khác

**Thêm một móc `BeforeCommit` vào `normalize.Service`.** Ngắn hơn đọc byte, và `event-sink` có móc kiểu đó. Nhưng ở đây `Config.Dial` đã có sẵn cho test, nên không phải thêm gì vào mã sản phẩm. Cái giá: bài test dựa vào việc `franz-go` ghi mỗi yêu cầu bằng một lần `Write`. Nếu bản sau đổi, tiến trình con không bị giết và test đỏ ở "muốn SIGKILL", không xanh nhầm.

**Giết từ bên ngoài khi thấy `events.norm` có dữ liệu.** Giữa xác nhận của produce và lệnh commit chỉ vài mili giây, nên lúc trúng lúc trượt. Bài test lúc đỏ lúc xanh thì không ai tin.

## 5. Thử phá

1. Trong `Write`, đổi `kmsg.OffsetCommit` thành `kmsg.Produce`: tiến trình chết trước khi ghi. Bài test đỏ ngay ở chỗ kiểm "chết đúng khe", chứ không xanh nhờ chẳng có gì trùng:

   ```text
   kill_test.go:65: lúc chết events.norm trống: tiến trình chết trước khi ghi
   ```

2. Trong `internal/normalize/normalize.go`, đặt `EventId` là một UUID ngẫu nhiên thay cho `env.GetEventId()`. Đây là lỗi hay gặp: sinh mã lúc xử lý thay vì lúc nhận.

   ```text
   kill_test.go:94: kho có 400 dòng, 400 event_id khác nhau; muốn 400 dòng và 200 event_id
   kill_test.go:116: 0 event_id bị trùng, <nil>; muốn 200
   ```

   Không có mã ổn định thì không còn cách nào biết 400 dòng kia thật ra là 200 sự kiện.

## 6. Tự kiểm

1. Vì sao test chờ `ingest.raw` có đủ 200 bản ghi rồi mới chạy tiến trình con?
2. `normalizer` commit **trước** khi ghi thì chết ở giữa sẽ ra sao?
3. Vì sao `Write` có `select {}` sau `syscall.Kill`?
4. Người dùng tìm kiếm thấy mỗi sự kiện hai lần. Đó có phải lỗi không?

<details><summary>Đáp án 1</summary>

`ingest` ghi Kafka không đồng bộ và syslog không trả lời. Chạy `normalizer` sớm thì lô đầu của nó có thể chỉ có vài bản ghi, hoặc chưa có gì, và số dòng trùng mỗi lần một khác. Chờ đủ thì lần nào cũng như nhau.

</details>

<details><summary>Đáp án 2</summary>

Mất log. Offset đã qua lô đó, không ai đọc lại, mà `events.norm` chưa có gì. Đó là "nhiều nhất một lần". SIEM chọn "ít nhất một lần": thà trùng còn hơn mất.

</details>

<details><summary>Đáp án 3</summary>

`select {}` chặn goroutine mãi. `syscall.Kill` gửi tín hiệu rồi trả về; nếu `Write` chạy tiếp trước khi tiến trình bị dọn, yêu cầu commit có thể đã ra dây, và bài test không còn kiểm đúng khe.

</details>

<details><summary>Đáp án 4</summary>

Đó là cái giá đã chọn, chỉ xảy ra sau một lần chết đột ngột. Phép đếm và luật phát hiện đếm theo `event_id` khác nhau nên không sai. Màn hình tìm kiếm thì sẽ thấy hai dòng.

</details>
