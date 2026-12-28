# Bài 10. `crypto/tls`: chứng chỉ, chuỗi tin cậy, kiểm cấu hình trước khi mở cổng

## 1. Ticket này làm gì

Cổng 8444 chạy TLS khi khai chứng chỉ, nên máy khác gửi HTTP tới được mà token không đi dạng rõ. Không khai thì cổng chỉ nghe trên chính máy, và cố mở ra ngoài là chương trình không chạy. Cửa syslog chỉ mở khi khai `ingest.client_ca`.

```console
$ env SIEM_INGEST_HTTP_ADDR=0.0.0.0:8444 bin/siem-go -target=ingest -config lab.yaml
siem-go: invalid config: ingest.http_addr "0.0.0.0:8444": without ingest.tls_cert and ingest.tls_key the HTTP door only listens on localhost or a loopback address
$ echo $?
2
```

## 2. Đi theo một đầu vào

`make run` khai ba tệp của lab: `ingest.crt`, `ingest.key`, `ca.crt`.

**Lúc khởi động.** `Config.validate` (tệp `internal/platform/config/config.go`):

```go
cert, key := c.Ingest.TLSCert != "", c.Ingest.TLSKey != "" // true, true
switch {
case cert && !key:                                // không
case key && !cert:                                // không
case !cert && !key && c.Ingest.ClientCA != "":    // không
}
// …
httpTLS := cert && key                            // true
// …
} else if !httpTLS && !loopback(host) {           // !true → false → không vào, host nào cũng được
```

`loadTLS` (tệp `internal/ingest/gateway.go`):

```go
// lỗi nếu khoá không khớp chứng chỉ, tệp khoá cho tài khoản khác đọc, hay client_ca hỏng
certs, err := tlsconf.Load(tlsconf.Files{Cert: ic.TLSCert, Key: ic.TLSKey, ClientCA: ic.ClientCA})

// trong ingest.New:
httpTLS = certs.HTTP()          // TLS 1.2 trở lên, chỉ chào "http/1.1"
if ic.ClientCA != "" {
	syslogTLS = certs.Server()  // thêm: đòi chứng chỉ client do CA này ký
}
```

Từ ticket 50 hai cấu hình này hỏi `certs` ở mỗi lần bắt tay, nên đổi chứng chỉ không phải khởi động lại ([bài 3A-50](../giai-doan-3a/50-getconfigforclient.md)).

Hai gói `platform/tlsconf` và `platform/connlimit` dùng chung với cổng web (giai đoạn 3A, ticket 49).

Trong `Gateway.Run`, TLS là một lớp bọc quanh listener:

```go
web := connlimit.Listener(hl, maxHTTPConnections)             // TCP, có trần kết nối
if g.httpTLS != nil {
	web = tls.NewListener(web, g.httpTLS)                     // mỗi Accept trả một *tls.Conn
}
```

Log khi chạy:

```json
{"level":"INFO","msg":"http ingest listening","target":"ingest","addr":"127.0.0.1:8444","tls":true}
```

**Ba client gọi tới:**

```console
$ curl -i --cacert deploy/lab/certs/ca.crt https://127.0.0.1:8444/ingest …
HTTP/1.1 200 OK
{"batch":"b-10","accepted":2}

$ curl https://127.0.0.1:8444/ingest …          # không đưa CA của lab
curl: (60) SSL certificate problem: unable to get local issuer certificate

$ curl -i http://127.0.0.1:8444/ingest …        # HTTP thường vào cổng TLS
HTTP/1.0 400 Bad Request

Client sent an HTTP request to an HTTPS server.
```

Hai ca hỏng không tới handler. Mỗi ca thêm một vào `siem_ingest_rejected_total{reason="tls_handshake"}`, và chỉ ghi log ở mức DEBUG.

Ở ca thứ ba, token đã đi trên dây ở dạng rõ trước khi máy chủ kịp từ chối. TLS phía máy chủ không cứu được client cấu hình sai: token đó phải thu hồi.

## 3. Khái niệm Go mới

### `tls.Config` và `tls.NewListener`

`tls.Config` là một struct mô tả cả hai phía của TLS. Zero value đã an toàn ở phần lớn chỗ; ta chỉ đặt cái cần: `Certificates` (mình là ai), `MinVersion`, `ClientAuth` và `ClientCAs` (đòi bên kia là ai), `NextProtos` (ALPN: chào giao thức nào).

`tls.NewListener` nhận một `net.Listener` và trả một `net.Listener`. Đây là kiểu ghép của Go: mỗi lớp chỉ thêm một việc và giữ nguyên interface, như `bufio` bọc `io.Reader`. NestJS thì đưa `httpsOptions` vào `NestFactory.create`, và Node lo phần còn lại.

### Thứ tự bọc có nghĩa

`net/http` hỏi `conn.(*tls.Conn)` để biết kết nối có TLS không: nếu có thì tự bắt tay, **có hạn** (ở đây là `ReadHeaderTimeout`, 5 giây), điền `r.TLS`, và trả câu "Client sent an HTTP request to an HTTPS server". Bọc thêm một lớp **bên ngoài** TLS thì type assertion thất bại: TLS vẫn chạy, nhưng những việc trên mất. Vì vậy trần kết nối nằm **dưới**. Nằm dưới còn có nghĩa là kết nối đang bắt tay dở cũng được tính vào trần.

### Chuỗi tin cậy

Client không tin một chứng chỉ, nó tin một **CA** rồi kiểm rằng chứng chỉ máy chủ do CA đó ký, còn hạn, và đúng tên. Chứng chỉ lab có tên `localhost`, `ingest.lab`, `127.0.0.1`; gọi bằng địa chỉ khác là bị từ chối dù CA đúng. CA của lab không nằm trong kho của hệ điều hành, nên phải đưa `--cacert`.

Trong test, `testkit.NewPKI` dựng một CA mới cho mỗi bài, còn client chỉ tin CA đó:

```go
roots := x509.NewCertPool()
roots.AppendCertsFromPEM(caPEM)
tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
```

`InsecureSkipVerify: true` tắt cả ba phép kiểm. Nó chỉ xuất hiện ở bài chạy trong `synctest`, nơi đồng hồ giả bắt đầu năm 2000 nên chứng chỉ nào cũng "chưa tới hạn".

### Bắt lỗi của thư viện qua `ErrorLog`

`http.Server` không trả lỗi bắt tay cho ai: nó ghi vào `ErrorLog`, một `*log.Logger`. `log.Logger` ghi vào bất kỳ `io.Writer`, nên `serverLog` là một writer đọc từng dòng:

```go
if strings.HasPrefix(msg, handshakeError) { // "http: TLS handshake error"
	s.handshake.Inc()
	s.log.Debug("tls handshake rejected", logging.KeyError, msg)
} else {
	s.log.Warn("http server error", logging.KeyError, msg)
}
```

So chuỗi là cách yếu: một bản Go đổi câu là phép đếm mất. Không có móc nào khác, nên `TestIngest_TLSNonLoopback_T21` kiểm bộ đếm thật để bản Go mới làm đỏ CI chứ không im lặng.

## 4. Vì sao không làm cách khác

- **Cho mở ra ngoài không TLS rồi ghi cảnh báo.** Cảnh báo trong log dễ bị bỏ qua, còn token lộ thì người gửi giả được log. Không khởi động là câu không bỏ qua được.
- **Kiểm địa chỉ lúc mở cổng thay vì lúc đọc cấu hình.** Khi đó cổng quản trị đã mở và target khác đã chạy. `validate` chạy trước mọi thứ, và gom mọi lỗi cấu hình vào một lượt.
- **Phân giải tên máy rồi xem có phải loopback.** DNS đổi được sau khi đã kiểm. Chỉ nhận `localhost` và địa chỉ IP loopback.

## 5. Thử phá

Ba phép đã chạy.

1. Trong `config.go`, thêm `&& false` vào nhánh `!loopback(host)`. Đỏ: `TestIngest_PlainNonLoopbackRefused_T21` với `Run = <nil> (mã 0)`.
2. Trong `Gateway.Run`, đặt trần kết nối **ngoài** TLS: `connlimit.Listener(tls.NewListener(hl, g.httpTLS), …)`. Đỏ (`go test -tags integration`): `TestIngest_TLSNonLoopback_T21`, client gửi HTTP thường nhận `EOF` thay vì 400.
3. Ngay sau dòng bọc TLS trong `Gateway.Run`, gán lại `web = connlimit.Listener(hl, maxHTTPConnections)`, tức là bỏ TLS. Đỏ: `TestIngest_HTTPReachesKafka_INV01` và `TestIngest_TLSNonLoopback_T21` với `server gave HTTP response to HTTPS client`.

## 6. Tự kiểm

1. Vì sao khai `tls_cert` mà quên `tls_key` là lỗi, chứ không phải "chạy không TLS"?
2. Cửa HTTP không đòi chứng chỉ client. Máy chủ biết người gửi là ai bằng gì?
3. Một client gửi HTTP thường kèm token vào cổng TLS và nhận 400. Người vận hành cần làm gì?

<details>
<summary>Đáp án</summary>

1. Người vận hành tin là đã có TLS. Chạy tiếp không TLS là làm khác điều họ viết mà không nói.
2. Token trong header `Authorization`, tra trong bản chụp (bài 08). Chứng chỉ chỉ để client biết nó nói chuyện với đúng máy chủ và để mã hoá đường truyền.
3. Thu hồi token đó (`siemctl token revoke`), cấp token mới và sửa URL của client thành `https`.

</details>
