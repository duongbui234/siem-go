# Bài 58. UDP không có kết nối: một người đọc, chép byte ra trước khi đọc tiếp, và đếm cả hai chỗ mất gói

## 1. Ticket này làm gì

Tường lửa và bộ định tuyến chỉ biết UDP giờ gửi được syslog vào. Cổng tắt sẵn, bật bằng `ingest.syslog_udp_addr`. Một gói là một bản ghi, danh tính là địa chỉ gửi đã khai (như cửa TCP ở [bài 57](57-netip-dai-hep-nhat.md)). UDP không có Ack, không có cửa sổ, nên phần khó của ticket không phải là nhận mà là **nói được đã mất bao nhiêu**: trong chương trình (hàng đợi đầy) và trong nhân (bộ đệm nhận đầy). Mã mới: `internal/ingest/{udp,udpcount,udpkernel_linux}.go`, `internal/source/udpcounts.go`, `internal/monitor/udp.go`.

Chạy thử (lab đang chạy, `SIEM_INGEST_SYSLOG_UDP_ADDR=127.0.0.1:5514`):

```bash
siemctl source address add web-01 -channel udp -cidr 127.0.0.1/32
logger -d -n 127.0.0.1 -P 5514 thu
```

Đầu ra thật của một lần chạy ngày 29/12/2026 (bản cài tạm của bài e2e, nên cổng do hệ điều hành chọn chứ không phải 5514). Lệnh khai địa chỉ trả lời:

```text
127.0.0.1/32 on syslog_udp now belongs to source web-01. This is a weak identity: the port is not encrypted and a sender address can be spoofed
```

Dòng trong kho sau lệnh `logger`, và số đếm của cổng:

```text
source_id:   web-01
source_auth: address
parser:      sshd
raw_data:    <13>1 2026-12-29T03:33:34.126704+07:00 ddevtk ddevtk - - [timeQuality tzKnown="1" isSynced="1" syncAccuracy="191500"] thu

siem_ingest_udp_packets_total{result="taken"} 1
siem_ingest_udp_packets_total{result="queue_full"} 0
siem_ingest_udp_packets_total{result="kernel"} 0
```

Ba điều phải nhớ khi bật cổng này. Địa chỉ gửi **giả được**: một gói mang địa chỉ của thiết bị đã khai được nhận là của nó. Chạy trong container thì phải dùng mạng của máy (`network_mode: host`): qua cổng ánh xạ của Docker, địa chỉ gửi bị đổi, và gói rơi ở `docker-proxy` không ai đếm được. Con số mất gói chỉ là "trong số gói **đã tới socket**": gói rơi trên đường mạng thì bên nhận không biết.

## 2. Đi theo một đầu vào

Đầu vào: thiết bị `192.0.2.1` (đã khai cho nguồn `fw-01` trên cổng UDP) gửi một gói `<86>1 thu\n`.

`udpDoor.read` (`ingest/udp.go`) là **một** goroutine với **một** vùng đệm 64 KiB:

```go
buf := make([]byte, udpReadBytes)            // 65.536 byte, dùng lại cho mọi gói
// …
n, from, err := conn.ReadFromUDPAddrPort(buf) // n = 10, from = [::ffff:192.0.2.1]:40000
// …
u.handle(ctx, buf[:n], from, time.Now())      // buf[:n] chỉ đúng tới lượt đọc sau
```

`from` là `::ffff:…` vì cổng mở bằng `"udp"`, nghe cả IPv4 lẫn IPv6. `udpDoor.handle`:

```go
addr := from.Addr().Unmap().WithZone("")      // ::ffff:192.0.2.1 → 192.0.2.1
sourceID, verdict := u.dir.LookupAddr(identity.ChannelSyslogUDP, addr) // "fw-01", Known
if verdict != identity.Known {                // không vào
	u.count(now, udpUndeclared)
	u.rejectAddress(ctx, addr, verdict, now)
	return
}
data = bytes.TrimSuffix(data, []byte("\n"))   // "<86>1 thu\n" → "<86>1 thu" (chỉ bỏ một "\n")
if len(data) == 0 {                           // còn 9 byte → không vào
	// …
}
if ok, why := u.open(); !ok {                 // hàng đợi ingest.raw còn chỗ → không vào
	u.drop(ctx, now, why)
	return
}
c := u.conn                                   // phần chung: kênh SYSLOG_UDP, source_auth ADDRESS, mã "kết nối" của lần mở cổng
c.SourceID, c.PeerAddr = sourceID, netip.AddrPortFrom(addr, from.Port()).String() // "fw-01", "192.0.2.1:40000"
rec := envelope.Build(c, u.index, framing.Frame{Data: data, OriginalSize: len(data)}, now) // CHÉP byte ra; index = 0
u.index++                                     // 0 → 1
switch err := u.pub.Publish(ctx, rec, u.done); { // không chặn
case err == nil:
	u.count(now, udpTaken)                    // phút này: received +1
case errors.Is(err, publish.ErrBackpressure):
	u.drop(ctx, now, "ingest queue is full")  // phút này: received +1, queue_dropped +1
// …
}
```

Thứ tự "tra địa chỉ rồi mới hỏi hàng đợi" là có ý: gói từ địa chỉ lạ không được tính là "mất vì hàng đợi đầy".

Con số thứ hai, gói **nhân** bỏ, đi đường khác: `pollKernel` cứ 10 giây hỏi socket.

```go
cur, err := u.kernel()   // getsockopt(SO_MEMINFO) phần tử 8: nhân đã bỏ cur gói kể từ lúc mở
n := u.drops.delta(cur)  // phần tăng từ lần hỏi trước
u.m.udp.add(now, 0, 0, n)
```

Mỗi phút `app` lấy các số ra (`TakeUDPCounts`) và cộng vào `siem.udp_counts`. Việc nền `udp-check` (`monitor/udp.go`) đọc 5 phút đã chắc được ghi: từ 1.000 gói mỗi giây tới socket mà mất từ 0,1% thì mở sự cố gấp `udp-loss:<tên bản ingest>`.

## 3. Khái niệm Go mới

### `*net.UDPConn`: không có `Accept`, chỉ có một socket cho mọi người

TCP cho mỗi bên gửi một `net.Conn` và ta cho mỗi kết nối một goroutine. UDP không có kết nối: `net.PacketConn` (ở đây là `*net.UDPConn`) nhận gói của **mọi** bên gửi, mỗi lần đọc trả đúng một gói cùng địa chỉ của nó. Trong Node đó là `dgram`: `socket.on('message', (msg, rinfo) => …)`.

Khác Node ở một chỗ dễ sai: Node đưa cho bạn một `Buffer` mới mỗi gói, Go đổ gói vào **vùng đệm của bạn**. Giữ `buf[:n]` lại rồi đọc gói kế là hai "bản ghi" cùng trỏ vào byte của gói sau. `envelope.Build` gọi `bytes.Clone` chính vì vậy, và `TestUDP_PayloadCopied` giữ điều đó.

Một chỗ nữa: vùng đệm nhỏ hơn gói thì phần thừa **bị bỏ không báo lỗi**. 64 KiB lớn hơn gói UDP lớn nhất nên không xảy ra.

### Xin bộ đệm rồi phải đọc lại

Gói tới mà chương trình chưa kịp đọc nằm trong bộ đệm của nhân; đầy thì nhân vứt gói mới. `conn.SetReadBuffer(8<<20)` là lời **xin**: nhân cắt theo `net.core.rmem_max` mà không trả lỗi. Nên `tuneBuffer` đọc lại bằng `getsockopt(SO_RCVBUF)` và cảnh báo khi thiếu. Đọc ra 8 MiB khi `rmem_max` là 4 MiB là đúng: Linux nhân đôi số đã xin.

Thư viện chuẩn không có hàm cho `getsockopt`, nên mã đi xuống một tầng:

```go
rc, err := conn.SyscallConn()
// …
rc.Control(func(fd uintptr) { … syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF) … })
```

`Control` cho mượn file descriptor và giữ nó không bị đóng trong lúc hàm chạy.

### Build tag: cùng một hàm, hai tệp

`udpkernel_linux.go` mở đầu bằng `//go:build linux && (amd64 || arm64)`, `udpkernel_other.go` bằng điều kiện ngược lại. Trình biên dịch chọn một tệp; phần còn lại của gói gọi `socketDrops` mà không biết. TypeScript không có: ở đó bạn `if (process.platform === …)` lúc chạy.

### Bộ đếm quay vòng

Số của nhân là `uint32`, qua 4.294.967.295 thì về 0. Phép trừ trong `uint32` vẫn đúng:

```go
d := cur - k.last // cur = 4, k.last = 4_294_967_290 → d = 10
```

Đổi sang `int64` **trước** khi trừ thì ra số âm hơn bốn tỉ.

### Đánh thức một lời đọc đang chặn, và chờ việc đánh thức xong

```go
stop := context.AfterFunc(ctx, func() {
	defer close(woke)
	_ = conn.SetReadDeadline(time.Now()) // Read đang chặn trả về ngay
})
defer func() {
	if !stop() { // false: hàm kia đã bắt đầu chạy
		<-woke   // chờ nó xong
	}
}()
```

[Bài 57](57-netip-dai-hep-nhat.md) chỉ cần nửa đầu. Ở đây sau `read` còn `drain` đọc tiếp cùng socket và đặt hạn đọc mới; nếu `read` trả về khi hàm kia còn đang chạy, nó có thể đè hạn của `drain` bằng "ngay bây giờ", và những gói còn trong nhân mất mà không ai đếm.

## 4. Vì sao không làm cách khác

**Chặn khi hàng đợi đầy, như cửa TCP.** Với TCP, ngừng đọc làm bên gửi chậm lại. Với UDP không ai chậm lại: gói vẫn tới, bộ đệm nhân đầy, nhân bỏ. Chặn chỉ đổi chỗ mất sang nơi khó thấy hơn, và một nguồn đầy hàng đợi làm mất gói của **mọi** nguồn, vì chúng chung một người đọc.

**Nhiều goroutine đọc, hay nhiều socket (`SO_REUSEPORT`).** Phần việc sau lời đọc socket đo được 2,5 tới 4 µs mỗi gói (`BenchmarkUDP`, đo lúc máy đang tải rất nặng), dư cho tải thiết kế. Một người đọc thì `index` không cần khoá và thứ tự bản ghi là thứ tự đọc.

**Đếm gói nhân bỏ bằng `/proc/net/udp` hay `RcvbufErrors`.** Cái đầu phải phân tích chữ; cái sau là số của cả không gian mạng, gồm socket của chương trình khác. `SO_MEMINFO` là số của đúng socket này.

## Số đo trên mã thật

Đo ngày 29/12/2026 trên máy này (20 nhân, Linux 7.0, `net.core.rmem_max` 4194304 nên bộ đệm nhận thật đủ 8 MiB), mỗi mức 10 phút:

| Tải | Gửi | Tới socket | Mất trong số đã tới | Tải máy 1 phút (thấp nhất / trung bình / cao nhất) |
| --- | --- | --- | --- | --- |
| 1.000 gói mỗi giây | 599.995 | 599.995 | 0 | 6,6 / 17,8 / 43,3 |
| 3.000 gói mỗi giây | 1.799.985 | 1.799.985 | 0 | 4,8 / 14,0 / 39,1 |

Cuối bài kho có 2.399.980 dòng và 2.399.980 `event_id` khác nhau, đúng bằng tổng số đã gửi.

**Đo thế nào.** `ingest`, `normalizer`, `event-sink` là ba tiến trình riêng chạy mã của commit này (dựng không có `-race`), trên Kafka, ClickHouse, PostgreSQL của lab. Một chương trình gửi ở cùng máy, qua loopback, gói khoảng 310 byte, gửi đều: mỗi 5 ms một nhúm 5 gói (1.000) hay 15 gói (3.000). Số lấy từ `siem_ingest_udp_packets_total`; tới socket là tổng `taken`, `queue_full`, `kernel`, `undeclared`, `empty`; mất là `queue_full`, `kernel`, `failed`. Máy lúc đo đang chạy chung nhiều bài test khác, nên tải máy cao và thất thường.

**Được nói gì.** Chỉ "tỉ lệ mất trong số gói đã tới socket" bằng 0 ở hai mức này, trong 10 phút, trên loopback. Chưa đo card mạng thật, bên gửi ở máy khác, gửi dồn từng loạt lớn, Kafka chậm trong lúc đo, hay chạy nhiều giờ.

## 5. Thử phá

Ba thay đổi dưới đây đã làm thử, mỗi cái xong thì trả mã lại như cũ.

1. Trong `readKernel` (`ingest/udp.go`), thay `n := u.drops.delta(cur)` bằng `n := int64(cur)`, tức cộng cả số dồn mỗi lần hỏi. `go test -run TestUDP_KernelPoll ./internal/ingest/` đỏ: `sau 40 s: nhân bỏ thêm 20, muốn 7` và `metric kernel = 23, muốn 10`.
2. Trong `serve`, bỏ dòng gọi `u.drain`. `TestUDP_ShutdownBeforeReady_Counted` đỏ (nhận 0, muốn 10 nhận và 10 bỏ) và `TestUDP_EveryDatagramCounted` đỏ: đọc 1, nhân bỏ 486, muốn cộng lại đủ 500. Mười ba gói còn nằm trong nhân lúc đóng socket biến mất không dấu vết.
3. Trong `handle`, thay `Publish` bằng `PublishWait`. `go test -tags integration -run TestUDP_KafkaStuck ./internal/ingest/` không đỏ nhanh mà **treo** tới hạn 10 phút: người đọc đứng ở hàng đợi, và lúc tắt `drain` gọi `PublishWait` với một `ctx` không huỷ được nên tiến trình không tắt nổi.

## 6. Tự kiểm

1. Vì sao `drain` và `readKernel` lúc tắt chạy với `context.WithoutCancel(ctx)`?
2. Kafka chết một giờ. Log của thiết bị gửi UDP nằm ở đâu? Khác gì thiết bị gửi TCP?
3. Một gói từ địa chỉ chưa khai có được tính vào tỉ lệ mất không?
4. `net.core.rmem_max = 212992`. `SetReadBuffer(8<<20)` trả lỗi gì?

<details>
<summary>Đáp án</summary>

1. Lúc đó `ctx` đã bị huỷ, còn việc đọc nốt, đếm và ghi log vẫn phải chạy. `WithoutCancel` giữ giá trị của `ctx` mà bỏ tín hiệu huỷ; việc đọc nốt có hạn riêng (1 giây) nên không treo.
2. UDP: khi hàng đợi 8 MiB của nguồn đầy thì gói bị bỏ và đếm, không lấy lại được. TCP: nằm ở phía thiết bị, vì ta ngừng đọc.
3. Nó vào `received` (đã đọc khỏi socket) nhưng không vào `queue_dropped`: bỏ theo chính sách, không phải mất.
4. Không lỗi. Nhân lặng lẽ cho 425.984 byte; chỉ đọc lại `SO_RCVBUF` mới biết.

</details>
