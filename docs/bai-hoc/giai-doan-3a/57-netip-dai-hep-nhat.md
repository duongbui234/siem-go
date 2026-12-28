# Bài 57. Tra dải IP hẹp nhất bằng `netip`; ngừng đọc là một cách bắt bên gửi chậm lại

## 1. Ticket này làm gì

Thiết bị cũ không biết TLS giờ gửi được syslog qua TCP thường. Cổng này tắt sẵn; bật bằng `ingest.syslog_tcp_addr`. Danh tính là **địa chỉ gửi đã khai** cho một nguồn, một danh tính yếu (ADR-0023). Địa chỉ chưa khai thì kết nối bị đóng, địa chỉ được đếm và hiện ở trang nguồn. Mã mới: `internal/source/{address,addressstore}.go`, `internal/ingest/{plain,undeclared}.go`, `internal/siemctl/address.go`, `internal/web/addresses.go`.

Chạy thử (lab đang chạy, `SIEM_INGEST_SYSLOG_TCP_ADDR=127.0.0.1:5514`):

```console
$ siemctl source address add web-01 -channel tcp -cidr 127.0.0.1/32
127.0.0.1/32 on syslog_tcp now belongs to source web-01. This is a weak identity: the port is not encrypted and a sender address can be spoofed
$ siemctl source address list
SOURCE  CHANNEL     CIDR          CREATED
web-01  syslog_tcp  127.0.0.1/32  2026-12-28T19:21:43Z
$ logger -T -n 127.0.0.1 -P 5514 thu
```

Dòng tới kho với `source_id=web-01`, `source_auth=address`, `log_name=syslog_tcp`. `logger --octet-count` (khung đếm byte) cũng vậy. Khai xong phải chờ vài giây cho bản chụp mới tới tiến trình, không khởi động lại gì. Chạy trong container thì phải dùng mạng của máy (`network_mode: host`): qua cổng ánh xạ của Docker, địa chỉ gửi có thể bị đổi thành địa chỉ cầu nối, và danh tính theo địa chỉ sai theo.

**Một điều thấy khi chạy thật:** gửi từ địa chỉ **chưa** khai, `logger` vẫn thoát mã 0. Nó ghi vào bộ đệm của hệ điều hành rồi thoát trước khi thấy kết nối bị đóng. Syslog không có Ack, nên chỗ báo cho bạn biết là trang nguồn ("đang gửi mà chưa được khai"), không phải phía gửi.

## 2. Đi theo một đầu vào

Bảng địa chỉ đã khai, cổng `syslog_tcp`:

| Dải | Nguồn |
|---|---|
| `10.0.0.0/8` | `lon` |
| `10.1.0.0/16` | `vua` |
| `10.1.2.3/32` | `mot-may` |

Đầu vào: một thiết bị ở `10.1.2.3` nối tới cổng TCP thường và gửi một dòng.

`Gateway.Run` (`ingest/gateway.go`) mở cổng và giao mỗi kết nối cho `servePlain`:

```go
wg.Go(func() { g.acceptSyslog(ctx, plain, &wg, fail, g.servePlain) }) // cửa TLS dùng cùng vòng này với g.serve
```

`servePlain` (`ingest/plain.go`):

```go
peer := raw.RemoteAddr().String()   // "10.1.2.3:51022"
ap, err := netip.ParseAddrPort(peer) // ap.Addr() = 10.1.2.3, ap.Port() = 51022
addr := ap.Addr().Unmap()            // đã là IPv4 nên không đổi; "::ffff:10.1.2.3" thì thành 10.1.2.3
sourceID, verdict := g.dir.LookupAddr(identity.ChannelSyslogTCP, addr) // "mot-may", Known
if verdict != identity.Known {       // không vào
	g.rejectAddress(ctx, …)
	return
}
```

`g.dir` là `sourceDirectory` (`app/directory.go`). Nó dựng chỉ mục một lần cho mỗi bản chụp rồi hỏi `AddressIndex.Find` (`source/address.go`). Với bảng trên, `x.lengths` của (TCP, IPv4) là `[32 16 8]`, dài trước:

```go
addr = addr.Unmap()                       // 10.1.2.3
for _, bits := range x.lengths[lengthKey{ch, addr.Is4()}] { // bits = 32
	p, err := addr.Prefix(bits)           // 10.1.2.3/32
	if a, ok = x.ranges[rangeKey{ch, p}]; ok {
		return a, true                    // có → "mot-may". Không hỏi /16 và /8 nữa
	}
}
```

Cùng đoạn mã với địa chỉ khác:

| Địa chỉ | `Prefix(32)` | `Prefix(16)` | `Prefix(8)` | Kết quả |
|---|---|---|---|---|
| `10.1.9.9` | `10.1.9.9/32` không có | `10.1.0.0/16` có | không hỏi | `vua` |
| `10.200.0.1` | không có | `10.200.0.0/16` không có | `10.0.0.0/8` có | `lon` |
| `11.0.0.1` | không có | không có | không có | không dải nào |

Không dải nào chứa thì `LookupAddr` còn hỏi tuổi của bản chụp:

```go
if age <= staleForUnknown {           // bản chụp còn mới (≤ 60 s)
	return "", identity.Unknown       // chắc là lạ: đóng, đếm, nhớ cho trang nguồn
}
return "", identity.Unsure            // PostgreSQL chết đã lâu: có thể vừa được khai mà ta chưa đọc. Đóng, không nhớ
```

Địa chỉ **đã** khai thì được nhận kể cả khi bản chụp rất cũ (INV-15).

Với `mot-may`, `servePlain` gọi `readStream` (`ingest/conn.go`), vòng đọc chung với cửa TLS. Thứ riêng duy nhất là closure `recheck`, hỏi lại sau **mỗi** bản ghi:

```go
recheck: func() bool {
	now, v := g.dir.LookupAddr(identity.ChannelSyslogTCP, addr)
	if v == identity.Known && now == sourceID { // vẫn là "mot-may" → đọc tiếp
		return true
	}
	// …
	g.rejectAddress(ctx, log, addr, v)          // bỏ khai, hay địa chỉ sang nguồn khác → đóng
	return false
},
```

Bỏ khai `10.1.2.3/32` thì sao? Bản ghi kế tiếp hỏi lại, `Find` rơi xuống `/16` và ra `vua`, khác `sourceID` đang giữ. Kết nối bị đóng; kết nối mới sẽ mang `vua`. Không bản ghi nào đổi nguồn giữa chừng một kết nối.

## 3. Khái niệm Go mới

### `netip.Addr` và `netip.Prefix` là giá trị, so được bằng `==`

`net.IP` kiểu cũ là một slice byte: không so bằng `==`, không làm khoá map. `netip.Addr` và `netip.Prefix` là struct nhỏ, chép như số, làm khoá map được:

```go
rangeKey{ch, p}          // struct gồm Channel (chuỗi) và netip.Prefix
x.ranges[rangeKey{ch, p}] // map tra thẳng, không cấp phát
```

Trong TypeScript bạn sẽ đổi IP thành chuỗi để làm khoá `Map`, rồi tự lo chuyện cùng một địa chỉ viết hai kiểu. Ở đây địa chỉ đã phân tích thành bit, nên `2001:db8::1` và `2001:0db8:0:0:0:0:0:1` là cùng một giá trị.

`addr.Prefix(16)` cắt địa chỉ tới 16 bit đầu: `10.1.9.9` → `10.1.0.0/16`. Đó là toàn bộ mẹo: thay vì hỏi "dải nào chứa địa chỉ này" (phải duyệt cả bảng), ta hỏi "cắt tới /32 thì có trong map không, /16 thì sao", vài lần tra cho mỗi bản ghi. `BenchmarkAddressIndex` đo một cặp (một lần trúng, một lần trượt) trên bảng 1.024 dải `/24`: khoảng 150 ns, 0 lần cấp phát. Đó là trường hợp chỉ có một độ dài mặt nạ; ba độ dài thì một lần tra hỏi map nhiều nhất ba lần.

Ba cái bẫy, và chỗ mã xử lý:

- `::ffff:10.1.2.3` (IPv4-mapped, cổng nghe cả hai họ địa chỉ trả dạng này) **khác** `10.1.2.3`. `Find` và `servePlain` gọi `Unmap()` trước khi làm gì.
- `netip.ParsePrefix("10.1.2.3/8")` không lỗi: nó giữ nguyên các bit ngoài mặt nạ. `ParseCIDR` so `p != p.Masked()` và từ chối, vì người gõ thường muốn một máy, không phải 16 triệu địa chỉ.
- Địa chỉ IPv6 link-local mang zone (`fe80::5%eth0`). `Prefix` bỏ zone, nên tra vẫn khớp.

### Ngừng đọc là sức ép ngược

`readStream` không có `pause()` hay sự kiện `drain` như stream của Node. Nó chỉ là một vòng `for` trong một goroutine:

```go
f, err := r.Next()                              // đọc một khung từ socket
// …
if err := g.pub.PublishWait(ctx, rec, …); err != nil { // hàng đợi đầy thì đứng ở đây
	return
}                                               // chưa qua dòng này thì không có r.Next() kế tiếp
```

Kafka nghẽn thì goroutine đứng ở `PublishWait` ([bài 14](../giai-doan-0/14-suc-ep-nguoc.md)). Không ai gọi `Read`, bộ đệm nhận của TCP đầy, hệ điều hành báo cửa sổ 0, và `write` ở phía thiết bị chặn lại. Ta không viết dòng nào cho việc đó: TCP làm. Bên gửi giữ log của nó cho tới khi ta đọc tiếp.

UDP không có cửa sổ: gói tới mà không ai đọc thì mất. Vì vậy ticket 58 phải đếm số gói bỏ, còn TCP thì không.

Khi tắt, `context.AfterFunc` đặt hạn đọc về quá khứ, `Next` đang chặn trả về ngay, và phần đã vào hàng đợi được xả nốt.

### Hai thứ đã học, gặp lại

`g.servePlain` truyền vào `acceptSyslog` là giá trị phương thức, như `this.servePlain.bind(this)` ([bài 38](../giai-doan-2/38-bang-cac-chang.md)). `senderMemory` (`ingest/undeclared.go`) là map cộng `container/list` làm bộ nhớ có trần 100 ([bài 06](06-dem-truoc-khi-bam.md)): địa chỉ UDP giả được, không có trần thì kẻ gửi quyết ta tốn bao nhiêu RAM.

## 4. Vì sao không làm cách khác

**Duyệt cả bảng và giữ dải hẹp nhất.** Ngắn hơn chừng mười dòng. Nhưng mỗi bản ghi duyệt tới 1.024 dải, lại thêm một lần nữa ở `recheck`. Cây tiền tố (radix tree) thì nhanh khi có rất nhiều độ dài khác nhau; bảng địa chỉ của một tổ chức thường chỉ có một tới ba, nên map theo độ dài đủ và ít mã hơn.

**Đọc rồi bỏ dòng của địa chỉ lạ.** Thiết bị giữ kết nối sống và tin rằng log đã tới, trong khi ta vứt hết. Đóng ngay mà không đọc thì thiết bị giữ kết nối lâu sẽ gặp lỗi ở lần ghi sau và biết là có chuyện. Phần nó đã ghi trước khi thấy lỗi vẫn mất, như `logger` ở mục 1.

**Cho `ingest` tự ghi địa chỉ lạ vào PostgreSQL.** `ingest` không nói chuyện với PostgreSQL (F-20), và một lần ghi cho mỗi gói từ địa chỉ giả là cách dễ để kẻ gửi làm nghẽn kho. Nó nhớ trong bộ nhớ, `app` lấy ra mỗi phút và ghi một câu.

## 5. Thử phá

Ba thay đổi dưới đây đã làm thử, mỗi cái xong thì trả mã lại như cũ.

1. Trong `IndexAddresses` (`source/address.go`), xoá dòng `slices.Reverse(bits)`. Độ dài ngắn được hỏi trước, nên dải **rộng** nhất thắng. `go test ./internal/source/ ./internal/app/` đỏ ở `TestAddressIndex_NarrowestWins` và `TestUDP_NarrowestWins`: `Find(syslog_tcp, 10.1.2.3) = "lon", true; muốn "mot-may"`.
2. Trong `ParseCIDR`, tắt câu `if p != p.Masked()`. `TestParseCIDR_T35` đỏ: `ParseCIDR("10.1.2.3/8") lỗi = <nil>, muốn bad address`.
3. Trong `readStream` (`ingest/conn.go`), gọi `PublishWait` trong một goroutine riêng (`go func() { … }()`) để vòng đọc không chờ. `go test -tags integration -run KafkaDownStopsReading ./internal/ingest/` đỏ ở cả cửa TLS lẫn cửa TCP thường: `nguồn ghi hết 10000 bản ghi khi Kafka không nhận: gateway vẫn đọc socket`.

## 6. Tự kiểm

1. Khai `10.1.0.0/16` cho `vua` và `10.1.2.3/32` cho `mot-may`. Máy `10.1.2.4` thuộc nguồn nào?
2. Vì sao `LookupAddr` nhận địa chỉ đã khai khi bản chụp cũ một giờ, nhưng không dám gọi một địa chỉ là lạ?
3. Vì sao địa chỉ gửi được phép quyết nguồn, trong khi INV-03 cấm lấy nguồn từ nội dung log?
4. `ingest.raw` nghẽn một giờ. Dòng log của thiết bị gửi TCP thường nằm ở đâu?

<details>
<summary>Đáp án</summary>

1. `vua`. `Prefix(32)` = `10.1.2.4/32` không có trong map; `Prefix(16)` có.
2. Nhận một địa chỉ đã khai theo bảng cũ là giữ đúng điều người vận hành đã nói (INV-15). Còn "lạ" là khẳng định rằng không ai khai nó, mà bảng cũ không biết những gì khai sau đó.
3. Địa chỉ gửi là thuộc tính của **kết nối**, do hệ điều hành báo, không phải byte nào trong log. Nó yếu (giả được), nên mọi nơi hiện nó đều nói "danh tính yếu"; nhưng dòng log viết gì về mình cũng không đổi được nguồn.
4. Ở phía thiết bị (bộ đệm của nó và bộ đệm TCP hai đầu). Ta không đọc nên không giữ, và không bỏ. Thiết bị hết chỗ đệm thì việc mất hay không là do nó.

</details>
