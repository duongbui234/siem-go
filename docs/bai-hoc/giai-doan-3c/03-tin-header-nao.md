# Bài 03: Tin header nào

## 1. Ticket này làm gì

Đứng sau HAProxy thì mọi kết nối tới siem-go đều từ địa chỉ của HAProxy. Kiểm toán mất địa chỉ người đăng nhập, và bộ chặn dò mật khẩu đếm chung cả tổ chức: một người gõ sai hai mươi lần là mọi người phải chờ. Ticket 03 thêm `ingest.trusted_proxies`, `api.trusted_proxies` và gói `internal/platform/clientaddr`: chỉ máy đã khai được nói hộ địa chỉ, bằng `X-Forwarded-For`. Mã đọc danh sách khai nằm ở `proxies.go`, mã thay địa chỉ ở `handler.go`.

```bash
go test -run 'TestHandler_|TestIngest_ForwardedFor' ./internal/platform/clientaddr ./internal/ingest
# cần lab:
go test -tags integration -run 'TestLogin_LimiterSeesClientBehindProxy_T30|TestE2E_AnyAPIInstance' ./internal/e2e
```

Khai thế nào trên máy thật: [sau-can-bang-tai.md](../../van-hanh/sau-can-bang-tai.md).

## 2. Đi theo một đầu vào

`trusted_proxies` là `["172.31.86.11"]`. Người gửi thật ở `192.0.2.7`, và tự đặt thêm một header để giả địa chỉ. HAProxy thêm một dòng nữa phía sau:

```text
RemoteAddr:      172.31.86.11:39518      (kết nối TCP tới siem-go, do hệ điều hành cho biết)
X-Forwarded-For: 9.9.9.9                 (client tự viết)
X-Forwarded-For: 192.0.2.7               (HAProxy viết)
```

`handler.ServeHTTP`:

```go
peer, err := netip.ParseAddrPort(r.RemoteAddr) // 172.31.86.11:39518, err = nil
proxy := peer.Addr().Unmap()                   // 172.31.86.11 (không có vỏ nên Unmap không đổi gì)
if err != nil || !h.trusts(proxy) {            // 172.31.86.11/32 chứa nó → trusts = true → không vào nhánh này
	h.next.ServeHTTP(w, r)
	return
}
values := r.Header.Values("X-Forwarded-For")   // ["9.9.9.9", "192.0.2.7"], đúng thứ tự trên dây
client, ok := lastHop(values)                  // 192.0.2.7:0, true
if !ok {                                       // không chạy
	// …
}
r = r.WithContext(r.Context())                 // một *http.Request khác, cùng Header và Body
r.RemoteAddr = client.String()                 // "192.0.2.7:0"; yêu cầu gốc vẫn là 172.31.86.11:39518
h.next.ServeHTTP(w, r)
```

Trong `lastHop`:

```go
last := values[len(values)-1]                                  // "192.0.2.7": dòng "9.9.9.9" không bao giờ được đọc
last = strings.Trim(last[strings.LastIndexByte(last, ',')+1:], " \t")
// không có dấu phẩy: LastIndexByte = -1, cắt từ 0 → vẫn "192.0.2.7"
addr, err := netip.ParseAddr(last)                             // 192.0.2.7, err = nil
port := uint16(0)
if err != nil {                                                // không chạy; chạy khi last là "192.0.2.7:51034"
	// …
}
if addr.Zone() != "" {                                         // "" → không chạy
	// …
}
return netip.AddrPortFrom(addr.Unmap(), port), true            // 192.0.2.7:0
```

Từ đây bản ghi thô, log của `ingest`, kiểm toán và bộ chặn đều đọc `r.RemoteAddr` như trước, và thấy `192.0.2.7`. Không chỗ nào trong số đó phải sửa.

Ba biến thể của cùng yêu cầu:

| Đổi gì | Nhánh | `RemoteAddr` mà phần sau thấy |
|---|---|---|
| Kết nối từ `172.31.86.99`, chưa khai | Nhánh đầu, header không được đọc | `172.31.86.99:40000` |
| Một dòng `9.9.9.9,` (phẩy thừa ở cuối) | `lastHop("")` hỏng: đếm, WARN | `172.31.86.11:39518` |
| `trusted_proxies` để trống | `Handler` trả thẳng `next`, không có lớp nào | Địa chỉ của kết nối, y như trước ticket |

## 3. Khái niệm Go mới

### Một header chỉ đáng tin theo người đưa nó

Đây không phải chuyện của Go, nhưng là lý do của cả gói. Hai thứ đến cùng một yêu cầu mà độ tin khác hẳn nhau:

- `RemoteAddr` do hệ điều hành cho biết. Muốn hoàn tất bắt tay TCP với địa chỉ giả thì phải nhận được gói trả về địa chỉ đó.
- `X-Forwarded-For` là chữ trong yêu cầu. `curl -H` là đặt được.

Nên phải hỏi `RemoteAddr` trước: máy này có được nói hộ không? Có thì cũng chỉ tin **phần do chính nó viết**, tức phần tử cuối. Express có cùng bài toán: `app.set('trust proxy', true)` lấy phần tử **đầu**, nên ai cũng khai được `req.ip`; phải đặt `trust proxy` thành địa chỉ cụ thể mới đúng.

### `netip.Addr` là giá trị, và `::ffff:172.31.86.11` không bằng `172.31.86.11`

`netip.Addr` so được bằng `==` và làm khoá map được ([bài 12 của giai đoạn 0](../giai-doan-0/12-json-va-netip.md)). Cái bẫy: cổng nghe trên `[::]` nhận cả IPv4, và máy IPv4 khi đó có thể hiện ra trong vỏ IPv6.

```go
addr := netip.MustParseAddrPort("[::ffff:172.31.86.11]:39518").Addr()
lb := netip.MustParsePrefix("172.31.86.11/32")
lb.Contains(addr)         // false
lb.Contains(addr.Unmap()) // true
```

Quên `Unmap` thì proxy đã khai thành người lạ, header bị bỏ qua, và không có lỗi nào hiện ra. Vì vậy `ParseProxies` bỏ vỏ lúc đọc cấu hình, còn `ServeHTTP` bỏ vỏ lúc so.

`Unmap` còn một điều ít ai để ý: nó bỏ luôn zone. `::ffff:192.0.2.7%eth0` có `Zone() == "eth0"`, sau `Unmap` thành `192.0.2.7` sạch sẽ. `lastHop` phải hỏi zone **trước** rồi mới `Unmap`.

Giá trị zero của `netip.Addr` là "không có địa chỉ", và `Prefix.Contains` trả `false` với nó. Không có `null` để quên.

### Sửa yêu cầu thì sửa trên bản sao

`http.Handler` không được sửa `*http.Request` nó nhận: `net/http` còn dùng nó sau khi handler trả về. `r.WithContext(ctx)` trả một bản sao **nông**: struct mới, còn `Header` (map) và `Body` vẫn là của chung. Gán `r.RemoteAddr` chỉ đổi bản sao; gán `r.Header["X"] = …` thì đổi cả bản gốc, lúc đó phải dùng `r.Clone`.

Trong NestJS, middleware thường gắn thêm vào chính `req` (`req.user = …`) và mọi người coi đó là bình thường. Ở Go, muốn thêm dữ liệu thì bọc bằng context; muốn đổi một trường có sẵn thì sao chép.

Giá của bản sao, đo bằng `BenchmarkHandler`: khoảng 250 ns và 2 lần cấp phát mỗi yêu cầu qua proxy; yêu cầu nối thẳng khoảng 50 ns, không cấp phát.

### `strings.LastIndexByte` trả −1, và ở đây −1 là đúng

`LastIndexByte` không thấy thì trả −1, nên `last[i+1:]` thành `last[0:]`, tức cả chuỗi. Một biểu thức lo cả hai trường hợp. `strings.Split(last, ",")` cũng ra kết quả đó, nhưng cấp phát một slice to theo số dấu phẩy mà người lạ gửi.

## 4. Vì sao không làm cách khác

- **Cất địa chỉ thật vào context.** Mỗi chỗ dùng phải nhớ đọc context thay vì `RemoteAddr`; quên một chỗ là một lỗ T-30, và không test nào của chỗ khác thấy.
- **Bỏ qua phần tử trống ở cuối rồi lấy phần trước nó.** Nghe có vẻ dễ tính, nhưng phần trước nó là lời của client. `9.9.9.9,` sẽ thành địa chỉ `9.9.9.9`.
- **Từ chối yêu cầu khi header hỏng.** Danh tính của nguồn là token, không phải địa chỉ. Từ chối thì một dòng cấu hình sai ở HAProxy làm ngừng nhận log. Cái mất khi vẫn nhận: lúc đó mọi người dùng web chung một địa chỉ, nên bộ chặn lại chặn chung. Vì vậy có số đo và WARN.
- **Cho khai cả dải.** `172.31.86.0/24` gồm luôn gateway của mạng Docker, mà kết nối từ ngoài vào cổng đã publish có thể mang đúng địa chỉ đó.

## 5. Thử phá

Đã chạy từng cái rồi trả mã về.

1. Trong `lastHop`, đổi `values[len(values)-1]` thành `values[0]`. Đỏ: `TestHandler_LastHopOnly` (`RemoteAddr = "9.9.9.9:0"`) và `FuzzLastHop_T30`.
2. Trong `ServeHTTP`, bỏ `.Unmap()` ở dòng `proxy := …`. Đỏ: `TestHandler_LastHopOnly/proxy_tới_dưới_dạng_IPv4_trong_vỏ_IPv6`, và chỉ bài đó.
3. Bỏ dòng `r = r.WithContext(r.Context())`. Đỏ: `TestHandler_LastHopOnly` (`yêu cầu của net/http bị sửa thành …`).
4. Trong `api.Service.Run`, thay `clientaddr.Handler(s.clients, s.handler)` bằng `s.handler`. Mọi bài không cần lab vẫn xanh; đỏ ở `TestLogin_LimiterSeesClientBehindProxy_T30` (`người kia đăng nhập = 429`). Lớp bọc đúng mà không ai nối nó vào thì chỉ bài chạy cả tiến trình thấy.

## 6. Tự kiểm

1. HAProxy của bản cài đã ghi đè header. Vì sao mã vẫn phải đọc phần tử cuối cho đúng?
2. Kẻ tấn công nối thẳng vào cổng của `api`, không qua HAProxy, và gửi `X-Forwarded-For: 172.31.86.11`. Chuyện gì xảy ra?
3. Header hỏng thì `Invalid` tăng ở mọi yêu cầu, còn WARN chỉ một dòng mỗi phút. Vì sao không ghi log mỗi lần?
4. Dòng WARN không nêu nội dung header. Vì sao, khi biết nội dung sẽ dễ sửa hơn?
5. Hai bản `api` mỗi bản đếm riêng số lần sai. Người dò mật khẩu được lợi gì?

<details>
<summary>Đáp án</summary>

1. Cấu hình HAProxy là tệp khác, người khác sửa, lúc khác. Đổi `set-header` thành `add-header` là đủ để dòng của client sống sót. Hai lớp cùng đúng thì một lớp sai vẫn chưa thành lỗ.
2. `RemoteAddr` là địa chỉ của hắn, chưa khai, nên header không được đọc. Kiểm toán ghi địa chỉ của hắn.
3. Cấu hình sai thì **mọi** yêu cầu hỏng; một dòng mỗi yêu cầu là đầy đĩa theo lượng log nhận vào. Số đo cho biết bao nhiêu, log cho biết chuyện gì.
4. Nội dung đó do người lạ viết được: nó có thể mang bí mật, hay ký tự giả dòng log. Dòng WARN nêu proxy nào và thiếu hay hỏng, đủ để biết mở cấu hình nào.
5. Tối đa gấp đôi số lần thử, vì mỗi yêu cầu có thể rơi vào bản kia. Số đếm theo tài khoản nằm ở PostgreSQL nên không bị thế. Kế hoạch 3C đã nhận cái giá này.

</details>
