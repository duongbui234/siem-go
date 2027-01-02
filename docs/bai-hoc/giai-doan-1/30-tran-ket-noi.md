# Bài 30. Trần số kết nối

## 1. Ticket này làm gì

Trước ticket này cửa syslog nhận bao nhiêu kết nối cũng được. Mỗi kết nối, kể cả chưa bắt tay xong, giữ một goroutine, bộ đệm đọc 64 KiB và trạng thái TLS, nên ai nối được tới cổng 6514 và mở đủ nhiều là làm cạn bộ nhớ của `ingest` (TD-29). Ticket này cho cửa syslog trần 1.024 kết nối, dùng lại đúng đoạn mã đã chặn cửa HTTP, nay nằm ở `internal/platform/connlimit` (ticket 49 của giai đoạn 3A dời nó ra đó, để cổng web và API dùng cùng).

```sh
make lab-up
go test -race -tags integration ./internal/ingest/ -run 'ConnectionLimit|HalfHandshake' -v
```

Kết nối quá trần **không bị từ chối**. TCP vẫn nối được, vì hệ điều hành giữ nó trong hàng đợi của cổng; nó chỉ chờ tới khi `ingest` gọi `Accept`.

## 2. Đi theo một đầu vào

Trần là 2. Ba nguồn A, B, C nối tới.

```go
func (l *listener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:   // A: kênh 0/2 → 1/2, đi tiếp
	                              // B: 1/2 → 2/2, đi tiếp
	                              // C: kênh đầy, câu gửi này chặn; không ai gọi Accept của hệ điều hành
	case <-l.closed:              // chỉ chạy khi đang tắt
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept() // A, B: trả kết nối TCP
	if err != nil {
		<-l.slots                 // không có kết nối thì trả chỗ ngay
		return nil, err
	}
	return &conn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
}
```

A đóng:

```go
func (c *conn) Close() error {
	defer c.release()     // kênh 2/2 → 1/2; câu gửi đang chặn của C chạy được, kênh lại 2/2
	return c.Conn.Close() // chạy trước release, vì release được defer
}
```

C lúc này mới được `Accept`, rồi mới bắt tay.

Listener này được bọc **dưới** TLS:

```go
func (g *Gateway) syslogListener(l net.Listener) net.Listener {
	return tls.NewListener(connlimit.Listener(l, g.syslogLimit), g.syslogTLS)
}
// Từ ticket 04 của giai đoạn 3C có thêm một lớp ở giữa, trong wrapSyslog: bộ đọc header PROXY.
// Phần dưới đây vẫn đúng; bài 04 của giai đoạn 3C giải thích lớp mới.
// l                          net.Listener, trả *net.TCPConn
// connlimit.Listener(l, …)   trả *connlimit.conn bọc *net.TCPConn
// tls.NewListener(…)         trả *tls.Conn bọc *connlimit.conn   ← serve đòi đúng kiểu này
```

`serve` đóng `*tls.Conn`, `tls.Conn` đóng thứ nó bọc, là `conn` của `connlimit`, và chỗ được trả. Trần nằm dưới nên kết nối đang bắt tay đã được tính. Bắt tay có hạn 10 giây, nên kết nối mở rồi im giữ chỗ nhiều nhất 10 giây. Lúc tắt, `ctx` huỷ làm bắt tay và vòng đọc dừng, còn `Close` của listener đánh thức `Accept` đang chờ chỗ.

## 3. Khái niệm Go mới

**Semaphore bằng kênh có đệm.** Kênh `chan struct{}` sức chứa n: gửi là lấy một chỗ, nhận là trả. Gửi vào kênh đầy thì chặn. `struct{}` không tốn byte nào vì ta chỉ cần đếm. Ở TypeScript bạn sẽ viết một `class Semaphore` với hàng đợi Promise, hay dùng `p-limit`; ở Go kênh đã là thứ đó. Vì đây là câu `select`, nó chờ được cùng lúc hai việc: có chỗ, hoặc đang tắt.

**Bọc một interface bằng cách nhúng.** `listener` của gói `connlimit` nhúng `net.Listener`:

```go
type listener struct {
	net.Listener // nhúng: mọi phương thức của listener gốc thành của listener
	slots  chan struct{}
	closed chan struct{}
}
```

`Addr` không phải viết lại; chỉ `Accept` và `Close` bị ghi đè. Vì thoả `net.Listener`, nó đưa thẳng vào `http.Server.Serve` hay `tls.NewListener` được. Gần với decorator của NestJS về ý, nhưng không có phép màu nào: chỉ là một struct giữ struct khác.

**Thứ tự các lớp bọc là một phần của hành vi.** Mỗi lớp thấy kiểu mà lớp trong trả ra. Đổi thứ tự thì trình biên dịch không kêu, vì cả hai lớp đều là `net.Listener`.

**`sync.OnceFunc`** trả một hàm chỉ chạy thân đúng một lần, gọi bao nhiêu lần cũng được. Cần nó vì một kết nối có thể bị đóng hai lần ngay trên đường thật: khi bắt tay quá hạn, `crypto/tls` tự đóng kết nối bên dưới, rồi `serve` lại đóng trong `defer`.

**Chờ goroutine kia xong rồi mới đọc kết quả của nó.** `crypto/tls` đóng kết nối quá hạn từ một goroutine riêng (`context.AfterFunc`), nên chỗ được trả **trước** khi `serve` kịp đếm lần bắt tay hỏng. Bản đầu của bài `HalfHandshake` đọc bộ đếm ngay khi client thứ hai vào: đỏ 82 trên 3.000 lượt ở máy dev, vậy mà CI của ticket 30 vẫn xanh. Sửa bằng một dòng:

```go
got := <-second    // client thứ hai đã vào, serve của client đầu có thể còn đang chạy
synctest.Wait()    // chờ mọi goroutine trong bong bóng đứng lại: serve đã đếm xong
counter(t, reg, "siem_ingest_rejected_total") // 1
```

Cùng gốc đó ở ca tắt: client đang chờ có thể được nhận trước khi listener kịp đóng, rồi bị đóng ngay. Mã không hứa thứ tự nào, nên bài chỉ đòi client không bị giữ lại. Ở TypeScript một luồng, thứ tự các callback thường tự ổn định; ở Go các goroutine chạy song song thật, nên thứ tự nào không được đồng bộ thì không có.

## 4. Vì sao không làm cách khác

**Một trần chung 1.024 cho cả hai cửa.** Đơn giản hơn để giải thích, nhưng kẻ mở 1.024 kết nối syslog không cần chứng chỉ nào sẽ làm cửa HTTP hết chỗ luôn. Nên mỗi cửa một `connlimit.Listener` riêng, và cổng web cũng vậy.

**Đóng ngay kết nối quá trần.** Nguồn syslog thấy lỗi và thử lại liên tục, tốn cả hai bên. Để nó chờ ở hàng đợi thì nó tự vào khi có chỗ.

**Đếm sau bắt tay.** Khi đó kết nối đang bắt tay không có trần, mà đó chính là loại ai cũng tạo được.

**Trần theo nguồn.** Chưa làm, và đây là chỗ yếu còn lại: một nguồn có chứng chỉ hợp lệ giữ được cả 1.024 chỗ, các nguồn khác không nối mới được (TD-33). Trần theo nguồn chỉ đếm được sau khi tra danh tính, cần một con số và một cách báo, nên đi cùng hạn mức theo nguồn ở giai đoạn 3C.

## 5. Thử làm hỏng

Đảo thứ tự bọc trong `syslogListener` thành `connlimit.Listener(tls.NewListener(l, g.syslogTLS), g.syslogLimit)`:

```text
server_test.go:420: kết nối thứ hai được nhận khi trần là 1
level=ERROR msg="listener returned non-tls connection" addr=127.0.0.1:48724
gateway_integration_test.go:678: kết nối 1: EOF
```

`serve` nhận kết nối của `connlimit` thay vì `*tls.Conn`, ép kiểu hỏng, đóng luôn. Không kết nối syslog nào dùng được, mà mã vẫn biên dịch sạch.

Thay `sync.OnceFunc(func() { <-l.slots })` bằng `func() { <-l.slots }`, rồi chạy `go test ./internal/ingest/ -run HalfHandshake`:

```text
--- FAIL: TestSyslog_HalfHandshakeAndStop_T22 (0.00s)
panic: deadlock: all goroutines in bubble are blocked
```

Lần đóng thứ hai của kết nối bắt tay hỏng lấy mất chỗ của kết nối đến sau. Tới lượt kết nối đó đóng thì kênh đã rỗng, câu nhận `<-l.slots` chặn mãi. Trên máy thật thì không có panic: một goroutine treo im, và trần lệch dần.

## 6. Tự kiểm tra

<details><summary>Kết nối thứ 1.025 thấy gì?</summary>

TCP nối được, vì hệ điều hành nhận hộ vào hàng đợi. Bắt tay TLS treo cho tới khi có chỗ, hoặc tới khi client hết kiên nhẫn. Hàng đợi của hệ điều hành cũng đầy thì gói SYN bị bỏ và client thử lại.

</details>

<details><summary>Một nguồn mất điện, không gửi FIN. Chỗ của nó có bị giữ mãi không?</summary>

Không. `net.ListenConfig` của Go bật TCP keepalive mặc định (15 giây rảnh, 15 giây một nhịp, 9 nhịp), nên sau khoảng hai phút rưỡi lần đọc trả lỗi và `serve` đóng kết nối. Con số này đọc từ tài liệu của thư viện chuẩn, bài này chưa thử cắt mạng để đo.

</details>

<details><summary>Thu hồi chứng chỉ của một nguồn đang giữ 1.024 kết nối im. Các chỗ có được trả không?</summary>

Không ngay. Danh tính được hỏi lại ở mỗi bản ghi, mà kết nối im không có bản ghi nào. Phải khởi động lại `ingest`, hoặc chờ nguồn gửi gì đó.

</details>

<details><summary>Vì sao bài `HalfHandshake` chạy trong `synctest` còn bài `ConnectionLimit` thì không?</summary>

Bài đầu cần chờ đúng 10 giây của `handshakeTimeout`: đồng hồ giả làm việc đó tức thì và so được bằng dấu `==`. Bài sau cần chứng chỉ client thật qua TCP thật và ghi vào Kafka, là thứ `synctest` không lái được.

</details>
