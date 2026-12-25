# Bài 29. Kiểm địa chỉ ngay trước khi nối

## 1. Ticket này làm gì

Sắp tới siem-go gọi ra Internet: gửi webhook, tin Telegram, nhịp chuông. Địa chỉ đích do người khai kênh nhập vào. Khai `http://169.254.169.254/` hay `http://localhost:8123/` thì siem-go sẽ thay họ gọi vào dịch vụ metadata, hay vào chính ClickHouse. Đó là SSRF (T-37).

Gói `egress` là cửa duy nhất đi ra. Nó từ chối mọi địa chỉ nội bộ, trừ những địa chỉ khai ở `egress.allow` của máy.

## 2. Đi theo một đầu vào

Đầu vào: webhook `http://hook.vi-du.test/`. Kẻ tấn công giữ máy chủ DNS của tên đó: lần hỏi đầu trả `93.184.215.14`, từ lần thứ hai trả `127.0.0.1`.

Cách làm hiển nhiên:

```go
ips, _ := resolver.LookupNetIP(ctx, "ip", "hook.vi-du.test") // 93.184.215.14 → công cộng, cho qua
http.Get("http://hook.vi-du.test/")                          // hỏi DNS LẦN NỮA → 127.0.0.1 → nối vào trong
```

Cách của `egress`:

```go
dialer.Control = func(network, address string, _ syscall.RawConn) error {
	at, _ := netip.ParseAddrPort(address) // address đã là "127.0.0.1:80", không còn là tên
	return c.Check(at.Addr())             // ErrBlocked → chưa gói tin nào đi
}
```

`Control` chạy sau khi có socket và trước khi gọi `connect`, với đúng địa chỉ sắp nối. Không còn khoảng hở nào giữa lúc kiểm và lúc dùng.

## 3. Khái niệm Go mới

**`net.Dialer.Control`** nhận địa chỉ đã phân giải, chạy một lần cho mỗi địa chỉ được thử. Một tên có bốn IP thì có thể được gọi bốn lần, và chỉ cái nào bị từ chối mới bị bỏ. Trong Node, việc tương đương là tự viết hàm `lookup` cho `http.Agent`.

**`http.Client` giữ mọi thứ quan trọng ở ba chỗ,** và giá trị mặc định của cả ba đều sai cho việc này:

| Chỗ | Mặc định | Ở đây |
|---|---|---|
| `Transport.Proxy` | `http.DefaultTransport` đọc `HTTP_PROXY` | `nil`: qua proxy thì chỉ kiểm được địa chỉ của proxy |
| `CheckRedirect` | đi theo tối đa 10 lần | trả `http.ErrUseLastResponse`: đưa nguyên câu 302 cho người gọi |
| `Timeout` | không có hạn | 20 giây |

**`netip.Addr` có hai dạng cho cùng một IPv4.** `::ffff:100.64.0.1` là IPv4 viết trong IPv6. `Prefix.Contains` so theo dạng, nên dải `100.64.0.0/10` không chứa nó. `Unmap()` đưa về dạng gốc trước khi so.

**Lỗi của `net/http` là `*url.Error` và chép cả URL.** URL của bot Telegram là `https://api.telegram.org/bot<token>/sendMessage`, nên một dòng log lỗi mạng là lộ token. `Do` bóc lớp đó ra.

## 4. Vì sao không làm cách khác

- **Danh sách tên miền được phép.** Webhook chung thì không có danh sách nào đủ.
- **Chặn bằng tường lửa.** Đúng, và nên có. Nhưng kiểu cài một máy thì ClickHouse nằm ngay trên loopback, tường lửa không thấy.
- **Đi theo chuyển hướng rồi kiểm lại từng chặng.** Vẫn an toàn với mạng nội bộ, nhưng đem cả nội dung tin và chữ ký tới một nơi mà người khai kênh không biết.
- **Để từng gói tự tạo `http.Client`.** Chỉ cần một chỗ quên là hở. Nay `forbidigo` báo lỗi khi gói khác dùng `http.Client` hay `http.Get`.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Kiểm tên trước, bỏ `Control` | `TestEgress_NameChangesAddress_T37`: cổng nội bộ nhận 1 kết nối |
| Bỏ `CheckRedirect` | `TestEgress_AllowOneAddress`: siem-go tự nối tới đích của câu 302 |
| `Proxy: http.ProxyFromEnvironment` | `TestEgress_IgnoresProxyEnv`: proxy nhận kết nối, phép chặn không chạy |
| Bỏ `Unmap` | Lần đầu **không bài nào đỏ**, vì Go tự đổi dạng ở đường nối. Đã thêm ca hỏi thẳng `Check` |
| Bỏ nhánh NAT64 | `TestEgress_BlocksInternal_T37`: `64:ff9b::a9fe:a9fe`, tức `169.254.169.254`, được cho qua |
| Không bóc `*url.Error` | `TestEgress_ErrorsHideURL_T11`: bốn kiểu lỗi đều in token |

## 6. Tự kiểm

1. Máy chủ thư nằm ở `192.168.1.20`. Phải làm gì?
   <details><summary>Đáp</summary>Khai <code>egress.allow: [192.168.1.20]</code> trong tệp cấu hình của máy. Người khai kênh không tự mở được.</details>
2. Vì sao <code>egress.allow: [10.0.0.0/8]</code> bị từ chối lúc khởi động?
   <details><summary>Đáp</summary>Nó mở gần hết mạng nội bộ, tức là tắt phép chặn. Rộng nhất là /16.</details>
3. Kết nối được giữ lại để dùng lần sau. Lần sau có được kiểm lại địa chỉ không?
   <details><summary>Đáp</summary>Không, và không cần: kết nối đó vẫn đang nối tới đúng địa chỉ đã kiểm. Đổi DNS không đổi được một kết nối đang mở.</details>
