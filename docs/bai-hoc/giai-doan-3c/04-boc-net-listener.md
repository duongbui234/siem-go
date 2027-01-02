# Bài 04: Bọc `net.Listener` và `net.Conn`, và để việc chậm cho lần `Read` đầu

## 1. Ticket này làm gì

HAProxy đứng trước hai cửa syslog và chuyển thẳng byte, không giải mã. Nó mở một kết nối **mới** tới `ingest`, nên `ingest` chỉ thấy địa chỉ của HAProxy. Ở cửa TCP không mã hoá, địa chỉ gửi chính là danh tính của nguồn, nên thấy sai địa chỉ là gắn sai nguồn.

HAProxy chữa việc đó bằng PROXY protocol v2: trước byte đầu tiên của người gửi, nó viết một header nhị phân nói "kết nối này của ai". Gói `internal/platform/proxyproto` đọc header đó, và chỉ tin nó từ địa chỉ đã khai ở `ingest.trusted_proxies` (T-30).

```bash
go test -run 'TestListener|TestConn' -v ./internal/platform/proxyproto/
SIEM_INGEST_TRUSTED_PROXIES=172.31.86.11   # địa chỉ của chính HAProxy, không phải gateway của mạng Docker
```

Thử thật với HAProxy 3.4.11 ở `172.31.94.11` và rsyslog ở `172.31.94.21`, `172.31.94.22`: 500 dòng mỗi cửa, mọi bản ghi mang địa chỉ của rsyslog, không bản nào mang địa chỉ của HAProxy.

## 2. Đi theo một đầu vào

Một thiết bị ở `192.0.2.7`, cổng `40001`, gửi syslog TLS qua HAProxy `172.31.86.11`. Byte tới `ingest`:

```text
0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a   chữ ký, 12 byte: "\r\n\r\n\0\r\nQUIT\n"
21                                    bản 2, lệnh PROXY
11                                    TCP qua IPv4
00 0c                                 phần sau dài 12 byte
c0 00 02 07                           gửi từ 192.0.2.7
ac 1f 56 15                           tới 172.31.86.21
9c 41  19 72                          cổng gửi 40001, cổng nhận 6514
16 03 01 …                            byte đầu của bắt tay TLS, từ chính thiết bị
```

Ba lớp bọc, từ dưới lên, dựng ở `internal/ingest/gateway.go`:

```go
func (g *Gateway) syslogListener(l net.Listener) net.Listener {
	return tls.NewListener(g.wrapSyslog(l, doorSyslog), g.syslogTLS)
}
// l                       Accept trả *net.TCPConn
// connlimit.Listener      Accept trả *connlimit.conn          ┐ hai lớp này
// &proxyproto.Listener    Accept trả *proxyproto.Conn         ┘ ở trong wrapSyslog
// tls.NewListener         Accept trả *tls.Conn                ← serve nhận kiểu này
```

`Accept` của lớp giữa (`proxyproto.go`):

```go
c, err := l.Listener.Accept()              // *connlimit.conn; chưa đọc byte nào
return &Conn{
	Conn:    c,
	trusted: l.trusts(c.RemoteAddr()),     // 172.31.86.11 có trong Trusted → true
	due:     time.Now().Add(l.HeaderTimeout), // 5 giây nữa
	// …
}, nil                                     // trả về ngay
```

Kết nối sang một goroutine riêng, và `serve` (`conn.go`) gọi:

```go
if readProxyHeader(ctx, tc.NetConn()) != nil { // NetConn() của *tls.Conn trả lớp ngay dưới nó: *proxyproto.Conn
	return                                     // không vào: header đúng
}
peer := raw.RemoteAddr().String()              // "192.0.2.7:40001"
```

Bên trong, `readHeader` (`header.go`) đọc ba lần, mỗi lần đúng số byte cần:

```go
_, same, err := readSignature(r, head[:len(signature)], 0) // 12 byte, same = true
io.ReadFull(r, head[len(signature):])                      // thêm 4 byte: 21 11 00 0c
command, family, size := head[12], head[13], int(binary.BigEndian.Uint16(head[14:]))
// command = 0x21 → là PROXY, không vào nhánh lỗi
// size = 12      → 16 + 12 ≤ 4096, không vào nhánh too_long
// family = 0x11  → need = 12; size < need là 12 < 12, sai
rest := make([]byte, size)                                 // 12 byte
io.ReadFull(r, rest)                                       // dừng ngay trước byte 16 của TLS
ip := netip.AddrFrom4([4]byte(rest[:4]))                   // 192.0.2.7
binary.BigEndian.Uint16(rest[8:])                          // 0x9c41 = 40001
```

Đã đọc 28 byte, không hơn. Byte kế (`16`) là của bắt tay TLS, và `crypto/tls` đọc nó như chưa có gì xảy ra.

**Cùng header đó từ `203.0.113.9`**, một máy chưa khai: `trusted` là false, `ReadHeader` trả `nil` ngay mà không đọc gì. Lần `Read` đầu tiên của `crypto/tls` vào `sniff`:

```go
n, same, err := readSignature(c.Conn, c.peek[:], c.to) // n = 12, same = true
case same:
	c.err = &headerError{ReasonStranger, …}
	c.reject(ReasonStranger) // đóng, đếm, WARN
	return 0, c.err          // byte thứ 13 không bao giờ được đọc
```

**Một thiết bị nối thẳng, gửi `<13>1 …`:** `readSignature` đọc một lần, thấy `<` khác `\r`, trả `n = 12` (số byte đã lấy), `same = false`. `sniff` chép 12 byte đó cho người gọi rồi đặt `passing = true`. Từ lần sau, `Read` không đi qua đây nữa.

## 3. Khái niệm Go mới

### Nhúng interface để ghi đè vài phương thức

`net.Conn` là interface tám phương thức. Nhúng nó vào struct thì struct có sẵn cả tám, và ta chỉ viết lại cái cần đổi: `Read`, `RemoteAddr`, hai hàm đặt hạn. Cách bọc này đã gặp ở [bài 30 của giai đoạn 1](../giai-doan-1/30-tran-ket-noi.md); ở đây có thêm một cái bẫy.

**Nhúng che mất phương thức ngoài interface.** `*net.TCPConn` có `CloseWrite` (đóng chiều gửi, chiều đọc vẫn mở), nhưng `net.Conn` thì không. Bọc một `*net.TCPConn` vào struct nhúng `net.Conn` là người ngoài không còn thấy `CloseWrite`, và trình biên dịch không nói gì. Phải chuyển tiếp bằng tay, ở **mỗi** lớp:

```go
func (c *Conn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok { // hỏi lúc chạy: lớp dưới có hàm này không
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}
```

`connlimit.conn` thiếu nó từ giai đoạn 1 mà không ai biết, vì chưa ai cần. So với TypeScript: `class Wrapper implements Socket` giữ một `inner` cũng mất các hàm ngoài interface y như vậy; chỉ `Proxy` của JavaScript mới tự chuyển tiếp mọi thứ.

### Việc chậm không được nằm trong `Accept`

`Accept` chạy trong **một** vòng lặp cho cả cửa. Chờ header ở đó thì một người gửi mỗi giây một byte chặn mọi người khác. Nên `Accept` chỉ gói lại và trả về, còn header được đọc ở lần đầu có ai cần nó: `ReadHeader`, `Read`, hay `RemoteAddr`. Lúc đó đã ở goroutine riêng của kết nối.

`RemoteAddr` tự đọc header là có chủ đích: nó không nhận `ctx` và không trả lỗi, nên gọi thẳng thì không huỷ được lúc đang tắt, nhưng nó **không bao giờ trả địa chỉ sai**. Quên gọi `ReadHeader` chỉ chậm, không gắn nhầm nguồn.

### Hạn đọc là một ô duy nhất

Một kết nối có đúng một hạn đọc; đặt lần sau đè lần trước. Hai người cùng muốn đặt (header: 5 giây; người gọi: hạn của họ) thì phải có một chỗ giữ cả hai và tính ra hạn thật:

```go
func (c *Conn) applyReadLimit() error {
	t := c.readLimit                                         // hạn của người gọi; zero là không hạn
	if c.waiting && (t.IsZero() || c.due.Before(t)) {
		t = c.due                                            // đang chờ header: lấy hạn sớm hơn
	}
	return c.Conn.SetReadDeadline(t)
}
```

Người gọi đặt 10 giây, header xong ở giây 1: lúc chờ thì hạn thật là 5 giây, header xong thì áp lại 10 giây. Người gọi không đặt gì: header xong thì hạn về zero, và một kết nối syslog im ba giờ vẫn sống. Quên bước trả lại là lỗi khó tìm: kết nối nào cũng chạy tốt, rồi đứt đúng giây thứ 5.

`deadlineMu` tách khỏi `mu`, vì `mu` bị giữ suốt lúc chờ mạng, mà đặt hạn từ goroutine khác là cách duy nhất đánh thức lần chờ đó. Dùng chung một khoá thì người đánh thức lại phải chờ người đang ngủ.

### `atomic.Bool` cho đường nóng

Sau lần đầu, mỗi `Read` chỉ hỏi `c.passing.Load()` rồi đi thẳng. Đo bằng `BenchmarkConn_ReadDirect`: khoảng 1,7 ns khi không bọc, 2,7 ns khi bọc, 0 cấp phát. `passing` được ghi **sau cùng**, sau khi `claimed` đã đặt. Mô hình bộ nhớ của Go hứa: ai đọc thấy `true` thì cũng thấy mọi thứ đã ghi trước đó, nên `RemoteAddr` đọc `claimed` mà không cần khoá.

## 4. Vì sao không làm cách khác

- **Dùng thư viện `go-proxyproto`.** Chạy được, nhưng phần cần là chừng hai trăm dòng nằm đúng ở biên tin cậy, và phần khó (không tin ai, không đọc thừa byte nào) vẫn phải tự kiểm.
- **Header hỏng thì dùng tạm địa chỉ của HAProxy.** Một dòng cấu hình sai sẽ gom log của mọi thiết bị về một địa chỉ. Lỡ có ai khai địa chỉ đó cho một nguồn thì mọi log đội tên nguồn ấy. Đóng kết nối thì hỏng to và thấy ngay.
- **Không khai proxy nào thì không bọc.** Thiết kế bản đầu viết vậy. Khi đó người quên khai không thấy dòng nào nói ra, và header thành một dòng log rác. Bọc luôn thì cái giá là 1 ns mỗi lần đọc.
- **Đặt lớp này trên TLS.** Header nằm trước byte đầu của bắt tay, nên `crypto/tls` sẽ đọc nó trước và báo lỗi.

## 5. Thử phá

Đã chạy từng cái rồi trả mã về.

1. Trong `Accept`, gọi `ReadHeader(context.Background())` trước khi trả về. Đỏ: `TestListener_SlowHeaderDoesNotBlockAccept`.
2. Trong `header`, bỏ dòng `c.wait(false)`. Đỏ: `TestConn_KeepsCallerDeadline` (`hết hạn ở 5s, muốn 10s của người gọi`).
3. Trong `sniff`, đổi `case same:` thành `case same && false:`. Đỏ: `TestListener_UntrustedHeaderClosed_T30` (`Read = 12`).
4. Trong `readHeader`, bỏ `.Unmap()`. Lần đầu **vẫn xanh**: `net.TCPAddr` in `::ffff:192.0.2.7` ra thành `192.0.2.7`, nên bài so chuỗi không thấy gì. Thêm header đó làm hạt giống của `FuzzReadHeader`, sau đó đỏ.
5. Trong `wrapSyslog`, bỏ dòng `Trusted: g.trusted`. Đỏ: `TestSyslogTCP_IdentityFromProxyHeader_INV03`, `TestSyslogTLS_PeerFromProxyHeader_T30` (cần lab).

## 6. Tự kiểm

1. Vì sao `connlimit` nằm dưới `proxyproto` chứ không phải trên?
2. Người lạ gửi `\r\n\r\n` rồi đóng kết nối. Người gọi `Read` thấy gì?
3. HAProxy gửi lệnh `LOCAL` vào cửa TCP. Kết nối đó thành nguồn nào?
4. Vì sao `ctx` bị huỷ lúc đang chờ header thì không tăng số đo?
5. Chiếm được HAProxy thì giả được nguồn nào, không giả được nguồn nào?

<details>
<summary>Đáp án</summary>

1. Để kết nối đang chờ header cũng chiếm một chỗ trong 1.024. Đặt ngược lại vẫn đúng vì `Accept` không chờ, nhưng thứ tự này không phải dựa vào điều đó.
2. Bốn byte đó trước, rồi lần `Read` sau mới là `io.EOF`. Giống một phần không phải là header, nên không được nuốt byte nào.
3. Không nguồn nào. `LOCAL` giữ địa chỉ thật là địa chỉ của HAProxy, và không ai khai địa chỉ đó, nên kết nối bị đóng như mọi địa chỉ lạ.
4. Người gửi không làm gì sai; siem-go đang tắt. Đếm vào thì mỗi lần thay bản trông như có người tấn công.
5. Giả được mọi nguồn khai theo địa chỉ ở cửa TCP thường. Không giả được nguồn TLS: chứng chỉ client do `ingest` tự kiểm, HAProxy chỉ chuyển byte.

</details>
