# Bài 49: CA chỉ ký được cho đúng nhà mình

## 1. Ticket này làm gì

Trước ticket này web và REST chỉ nghe trên chính máy, vì không có TLS. CA mà bản cài sinh ra cho cửa nhận log thì ký được **mọi** tên, nên cài nó vào điện thoại là trao cho ai lấy được khoá quyền giả bất kỳ trang nào. Giờ CA chỉ ký được cho các tên và địa chỉ đã khai, web mở được ra mạng qua TLS, bản cài cũ đổi CA bằng một lệnh.

```bash
go test -race -count=1 ./internal/platform/tlsconf/ ./internal/platform/connlimit/
# Cổng web thật, trên PostgreSQL của lab (cần make lab-up):
go test -count=1 -tags integration -run 'TestAPI_TLS|TestAPI_ConnectionLimit' ./internal/api/
```

`TestCA_CannotSignOtherNames` chạy `setup.sh` thật, lấy đúng khoá CA nó sinh, ký thử một tên lạ, rồi hỏi `crypto/x509`: bị từ chối.

## 2. Đi theo một đầu vào

Người cài chạy:

```bash
deploy/single/setup.sh --name may-siem --ip 192.168.1.10
```

Máy tên `may-nha`. `certs_names` (`scripts/certs.sh`) gộp các tên luôn có với các tên được hỏi:

```text
localhost 127.0.0.1 ::1 may-nha may-siem 192.168.1.10
```

`certs_constraints` đổi danh sách đó thành giới hạn của CA:

```bash
for name; do
  certs_check_name "$name" || return 1          # "may-siem,DNS:evil" bị chặn ở đây: dấu phẩy không thuộc tên máy
  if certs_is_ip "$name"; then                  # 192.168.1.10: vào; may-siem: không
    mask=255.255.255.255                        # đúng một địa chỉ, không phải cả mạng
    # IPv6 thì mask là 128 bit
    out+=("permitted;IP:$name/$mask")
    ip=1
  else
    out+=("permitted;DNS:$name")                # tên này VÀ mọi tên con của nó
    dns=1
  fi
done
if [ -z "$dns" ] || [ -z "$ip" ]; then …        # thiếu một loại thì không làm CA: loại thiếu sẽ không bị giới hạn
```

Kết quả, một dòng (ở đây xuống dòng cho dễ đọc):

```text
critical,permitted;DNS:localhost,permitted;IP:127.0.0.1/255.255.255.255,
permitted;IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,permitted;DNS:may-nha,
permitted;DNS:may-siem,permitted;IP:192.168.1.10/255.255.255.255
```

`certs_ca` đưa nó vào `-addext "nameConstraints=$constraints"`. Chứng chỉ máy chủ thì mang đúng các tên đó ở `subjectAltName` (`certs_san`):

```text
DNS:localhost,IP:127.0.0.1,IP:::1,DNS:may-nha,DNS:may-siem,IP:192.168.1.10
```

`setup.sh` thấy có `--name` nên viết vào `siem.yaml`: `listen_addr: ":8087"`, `tls_cert`, `tls_key`.

### Lúc `siem-go` khởi động

`api.New` (`internal/api/service.go`) nạp chứng chỉ trước khi mở gì:

```go
certs, err = tlsconf.Load(tlsconf.Files{Cert: cfg.TLSCert, Key: cfg.TLSKey}) // khoá 0644 → lỗi "… run chmod 600 on it", target không chạy
tlsConfig = certs.HTTP()                                                      // TLS 1.2 trở lên, chỉ chào "http/1.1"
covers = func(host string) bool { return certs.Leaf().VerifyHostname(host) == nil } // hỏi chứng chỉ đang dùng
```

`Service.Run` bọc listener hai lớp:

```go
l = connlimit.Listener(l, s.maxConns)   // *net.TCPConn, tối đa 1.024 cái (bài 1-30)
if s.tls != nil {
    l = tls.NewListener(l, s.tls)       // *tls.Conn bọc kết nối đã tính vào trần
}
```

### Điện thoại mở `https://may-siem:8087/login`

1. **Bắt tay.** Máy chủ đưa chứng chỉ lá. Điện thoại đã cài CA, nên kiểm: chữ ký của CA đúng, còn hạn, `may-siem` có trong `subjectAltName`, và `may-siem` nằm trong giới hạn của CA. Thiếu một điều là trang cảnh báo đỏ.
2. **`Host`.** `Handler.ServeHTTP` (`internal/api/api.go`) hỏi `ownHost("may-siem:8087")`:

```go
host, _, err := net.SplitHostPort(hostport)          // "may-siem", "8087"
// … localhost, *.localhost, địa chỉ loopback: không phải
return h.certCovers != nil && host != "" && h.certCovers(host)   // VerifyHostname("may-siem") → nil → true
```

Với `Host: evil.example` thì `certCovers` trả `false` → 421.

3. **Cookie.** Đăng nhập đúng, `writeCookie` (`internal/web/web.go`) ghi:

```text
Set-Cookie: __Host-siem_session_7a1e4c52=…; Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax
```

Không có `Strict-Transport-Security`.

Cookie của bước chờ mã hai lớp (ticket 47) đi qua cùng `cookieName` và `writeCookie`, nên trên cổng TLS nó tên `__Host-siem_step_…` và cũng có `Secure`: token trong đó kèm một mã đúng thì đổi ra phiên.

## 3. Khái niệm Go mới

### Chuỗi tin cậy, và `crypto/x509` kiểm những gì

[Bài 1-10](../giai-doan-1/10-crypto-tls.md) đã nói client tin một CA chứ không tin một chứng chỉ. Bài này nhìn kỹ phép kiểm: `(*x509.Certificate).Verify` nhận một kho gốc và các điều kiện, rồi trả lỗi **có kiểu**:

```go
_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name})
var invalid x509.CertificateInvalidError
errors.As(err, &invalid) && invalid.Reason == x509.CANotAuthorizedForThisName
```

Nó kiểm chữ ký, hạn, mục đích dùng (`KeyUsages`, mặc định là `serverAuth`), tên, và `nameConstraints` của CA. Ở Node bạn ít khi gọi tay phép này: `tls.connect` làm hộ và chỉ đưa lại một chuỗi mã lỗi.

Hai điều dễ tưởng nhầm, cả hai có ca trong `TestCA_CannotSignOtherNames`:

- Giới hạn `DNS:may-siem.lan` cho luôn `x.may-siem.lan`.
- Giới hạn tên không xét `CN`. Chứng chỉ client của syslog chỉ có `CN`, nên CA bị giới hạn vẫn cấp được.

`critical` nghĩa là bên kiểm **không hiểu** phần mở rộng này thì phải từ chối cả chứng chỉ. Không có nó, một thư viện cũ được phép lờ giới hạn đi.

### Quyền tệp là bit

```go
if mode := info.Mode().Perm(); mode&0o077 != 0 {   // 0644 & 0077 = 0044 → khác 0 → từ chối
```

`Perm()` lấy chín bit `rwxrwxrwx`. `0o077` là mặt nạ cho nhóm và người khác, nên 0600 và 0400 qua, 0640 không. `%#o` in số bát phân có số 0 đứng đầu (`0644`), đúng dạng người ta gõ vào `chmod`.

### Đưa hành vi vào thay vì đưa dữ liệu

Phần kiểm `Host` cần biết "chứng chỉ có mang tên này không". `HandlerConfig` không nhận chứng chỉ, cũng không nhận danh sách tên, mà nhận một hàm:

```go
CertCovers func(host string) bool   // nil: cổng không có TLS
```

`api.New` tạo closure giữ `certs`. Handler không import gì của TLS, test đưa vào một hàm ba dòng, và khi ticket 50 cho đổi chứng chỉ lúc đang chạy thì chỉ thân hàm đổi: nó hỏi `certs.Leaf()` mỗi lần thay vì giữ một chứng chỉ. Ở NestJS bạn sẽ khai một interface và một provider; ở Go một kiểu hàm là đủ khi chỉ có một phương thức. Giá trị `nil` của kiểu hàm dùng được làm "không có", nhưng gọi nó thì panic, nên phải hỏi `!= nil` trước.

### `ServeTLS` tự bật HTTP/2

`http.Server.ServeTLS` tiện, nhưng nó tự thêm `h2` vào ALPN. Cổng này đặt hạn ghi theo từng yêu cầu trên một kết nối; HTTP/2 ghép nhiều yêu cầu trên một kết nối làm phép tính đó sai. Nên tự bọc bằng `tls.NewListener` rồi gọi `Serve`: cấu hình TLS chỉ chào đúng cái mình muốn.

## 4. Vì sao không làm cách khác

- **Chứng chỉ tự ký cho riêng máy chủ, không có CA.** Mỗi lần thêm tên hay gia hạn là phải cài lại trên mọi điện thoại. CA giới hạn tên thì cài một lần, chứng chỉ máy chủ đổi thoải mái.
- **Danh sách `Host` hợp lệ khai riêng trong cấu hình.** Hai chỗ khai cùng một thứ sẽ lệch: trình duyệt vào được mà cổng trả 421, hay ngược lại. Lấy từ chứng chỉ thì chỉ có một chỗ.
- **Đặt HSTS.** Nó áp cho cả tên máy, mọi cổng, nên một lần mở siem-go là ép `https` lên mọi dịch vụ khác trên máy đó. Cái mất: gõ `http://` vào cổng TLS chỉ nhận 400.
- **Mở web mà không trần kết nối.** Hạn đọc 5 giây chặn được kết nối im lâu, không chặn được người mở lại liên tục. Cổng loopback không cần; cổng mở ra mạng thì cần, như mọi cửa nhận.
- **Thay CA bằng cách xoá và sinh lại.** Vector đang chạy chỉ tin CA cũ nên không gửi được tới khi ai đó khởi động lại nó đúng lúc. `renew-ca.sh` cho bên gửi tin cả hai CA trước, đổi chứng chỉ máy chủ sau, rồi mới bỏ CA cũ.

## 5. Thử phá

Đã tự thử ngày 29/12/2026.

| Đổi | Thấy gì |
|---|---|
| `certs_ca`: bỏ dòng `-addext "nameConstraints=$constraints"` | `TestCA_CannotSignOtherNames` đỏ: tên lạ và IP lạ đều `Verify = <nil>` |
| `certs_constraints`: bỏ dòng thêm `permitted;IP:…` | `TestCA_CannotSignOtherNames` đỏ: CA không giới hạn địa chỉ nào, IP lạ được nhận |
| `renew-ca.sh` bước 2: chỉ đưa CA mới vào `ca.crt` | `TestRenewCA_SendersKeepTrust_T64` đỏ: `HONG sau 'restart vector'` (bên gửi không tin chứng chỉ đang đưa) |
| `renew-ca.sh`: bỏ dòng tạo lại `siem-go` | cùng bài đỏ: chứng chỉ đang đưa không do CA mới ký |
| `renew-ca.sh`: đổi `old_clients=1` thành `old_clients=` | cùng bài đỏ: CA cũ biến khỏi `client_ca` trong khi còn chứng chỉ client của nó |
| `setup.sh`: thêm `ingest.crt` vào lần `certs_publish` đứng trước `certs_ca` | `TestSetup_LeafRenewal` đỏ: xoá `certs/ingest.crt` rồi chạy lại mà chứng chỉ vẫn là bản cũ |
| `ownHost`: thay dòng cuối bằng `return false` | `TestHost_CertificateNames_T49` đỏ: `Host` có trong chứng chỉ nhận 421 |
| `Service.Run`: bỏ dòng bọc `connlimit.Listener` | `TestAPI_ConnectionLimit_T22` đỏ: kết nối vượt trần vẫn được phục vụ (cần lab) |

## 6. Tự kiểm

1. Vì sao giới hạn chỉ có DNS là chưa đủ?

<details><summary>Trả lời</summary>

Giới hạn áp theo **loại** tên. Chỉ khai loại DNS thì địa chỉ IP không bị giới hạn gì, nên CA vẫn ký được cho mọi IP, kể cả địa chỉ của router.
</details>

2. Vì sao trần kết nối nằm dưới TLS chứ không trên?

<details><summary>Trả lời</summary>

Để kết nối đang bắt tay cũng được tính; đó là loại ai cũng tạo được mà không cần khoá API. Và `net/http` chỉ tự bắt tay có hạn khi nó thấy đúng `*tls.Conn` ([bài 1-10](../giai-doan-1/10-crypto-tls.md)).
</details>

3. Vì sao `setup.sh` dừng lại khi bạn thêm `--name` mới trên một bản đã có CA?

<details><summary>Trả lời</summary>

Giới hạn tên nằm trong CA đã ký. Tên mới đòi một CA mới, mà CA mới phải được cài lại trên mọi máy đang tin CA cũ. Đó là việc của `renew-ca.sh`, người chạy phải biết mình đang làm.
</details>

4. Vì sao bật TLS lần đầu làm mọi người phải đăng nhập lại?

<details><summary>Trả lời</summary>

Tên cookie đổi từ `siem_session_…` thành `__Host-siem_session_…`. Cookie cũ không còn được đọc. Phiên cũ vẫn nằm trong database tới khi hết hạn.
</details>
