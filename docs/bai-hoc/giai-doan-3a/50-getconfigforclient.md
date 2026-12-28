# Bài 50: đổi chứng chỉ mà không ai rớt kết nối

## 1. Ticket này làm gì

Trước đây thay chứng chỉ của `ingest` phải khởi động lại, và không gì nhắc trước khi nó hết hạn (TD-28). Giờ ba cổng (web, cửa nhận HTTP, syslog TLS) đọc lại tệp mỗi 30 giây: chép chứng chỉ mới vào là kết nối mới dùng ngay, kết nối đang mở không bị đụng. Tệp mới hỏng thì cổng giữ bản cũ. Sắp hết hạn thì siem-go báo trước ba tuần, và trang `/health` có hạn của cả ba cổng.

```bash
go test -race -count=1 ./internal/platform/tlsconf/
# Đổi chứng chỉ trong lúc cửa syslog đang chạy (cần make lab-up; chờ một nhịp 30 giây thật):
go test -count=1 -v -tags integration -run TestIngest_ReloadsCertificate_T21 ./internal/ingest/
# Trên container thật, ở một bản cài dựng tạm rồi xoá (cần Docker, không cần lab):
make single-check
```

`TestIngest_ReloadsCertificate_T21` mở một kết nối syslog, ghi chứng chỉ mới đè lên tệp, chờ tới khi kết nối mới thấy chứng chỉ khác, rồi gửi tiếp trên kết nối cũ: dòng vẫn vào.

`make single-check` đi đường của người vận hành: xoá `certs/ingest.crt`, chạy lại `setup.sh`, rồi hỏi từng cổng bằng `openssl s_client`. Lượt ngày 29/12/2026 cho:

```text
ok    cấp lại chứng chỉ: cả ba cổng đổi sau 14 giây
ok    không container nào phải khởi động lại để đổi chứng chỉ
ok    siem.cert_status mang hạn mới của cả ba cổng
```

## 2. Đi theo một đầu vào

Người vận hành gia hạn chứng chỉ máy chủ của bản cài một máy:

```bash
rm ~/siem-go-single/certs/ingest.crt          # xoá liên kết; bản đang dùng còn ở certs/public/
deploy/single/setup.sh ~/siem-go-single       # cấp chứng chỉ mới bằng khoá cũ, đổi tên vào certs/public/
```

Trong `ingest`, `Gateway.Run` đã bật `g.certs.Run(ctx, g.log)`. Ở nhịp kế tiếp, `reload` (`internal/platform/tlsconf/watcher.go`) chạy:

```go
current := w.live.Load()                      // thế hệ đang dùng: nội dung ba tệp và hai *tls.Config
read, err := readFiles(w.files)               // khoá còn 0400 → không lỗi; đọc ingest.crt, ingest.key, ca.crt
if err == nil && !read.equal(current.pems) {  // ingest.crt khác byte → vào nhánh này
	next, err = parse(w.files, read)          // khối PEM trọn, khoá khớp, ca.crt đọc được → thế hệ mới
	// … bản mới còn trong hạn → không đặt err
}
// err == nil → bỏ qua nhánh giữ bản cũ
if next != nil {
	w.live.Store(next)                        // từ đây mọi lần bắt tay mới thấy chứng chỉ mới
	log.InfoContext(ctx, "tls certificate reloaded", logging.KeyNotAfter, next.leaf.NotAfter)
}
```

Listener vẫn giữ đúng một `*tls.Config` từ lúc khởi động. Nó được dựng bởi `asking`:

```go
return &tls.Config{
	MinVersion: tls.VersionTLS12,
	GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return pick(w.live.Load()), nil       // gọi ở MỖI lần bắt tay: trả cấu hình của thế hệ lúc này
	},
}
```

Một nguồn nối mới: `crypto/tls` nhận ClientHello, gọi `GetConfigForClient`, nhận cấu hình của `next`, đưa chứng chỉ mới. Kết nối mở từ trước đã bắt tay xong nên hàm này không chạy lại cho nó.

Giờ thử đầu vào hỏng: ai đó đang chép đè `ingest.crt` và nhịp đọc rơi vào giữa. Tệp có một khối PEM trọn cùng 200 byte của khối kế.

```go
next, err = parse(w.files, read)
// whole(read.cert): pem.Decode lấy được khối 1, phần còn lại còn "-----BEGIN" → "incomplete PEM block at the end"
if err != nil {
	if msg := err.Error(); msg != w.problem {   // lần đầu thấy → ghi log một lần
		log.WarnContext(ctx, "tls files are unusable, keeping the certificate in use", logging.KeyError, err)
	}
	if w.since.IsZero() {
		w.since = time.Now()                     // mốc để đếm "hỏng quá 5 phút"
	}
	return                                       // w.live không đổi: cổng vẫn đưa chứng chỉ cũ
}
```

Dòng log thật (đường dẫn rút gọn):

```json
{"level":"WARN","msg":"tls files are unusable, keeping the certificate in use","error":"certificate …/server.crt: incomplete PEM block at the end"}
```

Các lỗi khác cùng đường này:

```text
certificate …/server.crt and private key …/server.key: tls: private key does not match public key
new certificate …/server.crt is not valid now (valid from 2026-12-26T20:09:12Z to 2026-12-27T20:09:12Z)
```

Mỗi phút `app.reportCerts` ghi `Status()` vào `siem.cert_status`; việc `certs` của `jobs` (`internal/monitor/certs.go`) đọc bảng đó:

```text
instance  port         not_after           problem                        problem_since   → sự cố
single    ingest_http  còn 397 ngày        (rỗng)                         NULL            → không có
single    ingest_http  còn 19 ngày         …incomplete PEM block at …     6 phút trước    → cert-expiry:ingest_http (nhẹ)
                                                                                          → cert-file:ingest_http (nhẹ)
```

## 3. Khái niệm Go mới

### `GetConfigForClient`: cấu hình chọn lúc bắt tay

`tls.Config` là một struct, và listener giữ con trỏ tới nó suốt đời. Sửa trường của nó khi đang phục vụ là data race: goroutine đang bắt tay đọc đúng trường đó. `crypto/tls` cho sẵn các hàm gọi lại:

| Hàm | Trả | Đổi được |
|---|---|---|
| `GetCertificate` | một chứng chỉ | chỉ chứng chỉ máy chủ |
| `GetConfigForClient` | cả một `*tls.Config` | mọi thứ, kể cả `ClientCAs` |

Ở đây phải đổi cả CA của chứng chỉ client, nên dùng cái sau. Ở Node bạn gọi `server.setSecureContext(...)` để thay; Go làm ngược lại, mỗi lần bắt tay đi hỏi.

### Thế hệ bất biến sau một con trỏ nguyên tử

`keyset` chứa nội dung tệp, lá, và hai cấu hình; dựng xong thì không sửa. Đổi nghĩa là dựng cái mới rồi `w.live.Store(next)`. Người đọc lúc nào cũng thấy trọn một thế hệ: không có lúc nào chứng chỉ mới đi với CA cũ. `atomic.Pointer` đã giảng ở [bài 1-04](../giai-doan-1/04-con-tro-nguyen-tu-va-generics.md); `mu` trong `Watcher` chỉ giữ `problem`, `since` và để hai lượt đọc không chạy chồng.

### Đọc một tệp đang được ghi

`pem.Decode` trả khối đầu và phần còn lại; gặp khối chưa đóng thì nó trả `nil` chứ không báo lỗi. `tls.X509KeyPair` và `AppendCertsFromPEM` cũng lặng lẽ bỏ phần dở. Nên một tệp CA hai chứng chỉ đang chép dở được nhận như tệp một chứng chỉ. `whole` đọc hết các khối rồi hỏi phần thừa còn `-----` không.

### Phiên TLS nối tiếp qua một lần đổi

Client đã nối một lần giữ "vé phiên" và lần sau bắt tay tắt. Khoá mở vé thuộc cấu hình ngoài, cái không bao giờ đổi, nên vé cũ vẫn mở được sau khi đổi chứng chỉ. `crypto/tls` kiểm lại chứng chỉ client trong vé theo `ClientCAs` của cấu hình mà `GetConfigForClient` vừa trả: CA đã bỏ thì vé cũ không cứu được.

### Bẫy khi test TLS qua `net.Pipe`

`net.Pipe` không có bộ đệm: mỗi `Write` chờ bên kia `Read`. Với chứng chỉ client, server TLS 1.3 gửi vé phiên *sau* khi nhận chứng chỉ, đúng lúc client bắt đầu ghi dữ liệu. Hai bên cùng ghi, không ai đọc, test treo tới hết hạn. `dial` trong `watcher_test.go` dùng TCP ở loopback và đặt hạn 30 giây, để một lỗi kiểu đó đỏ chứ không treo.

## 4. Vì sao không làm cách khác

- **Nghe sự kiện của hệ tệp (`inotify`).** Phải thêm thư viện, và tệp đổi qua thư mục gắn vào container không phải lúc nào cũng báo. Đọc ba tệp nhỏ mỗi 30 giây không tốn gì; cái mất là chậm tối đa 30 giây.
- **So giờ sửa của tệp.** `cp -p` giữ giờ cũ, đồng hồ có thể bị chỉnh. So nội dung thì không lỡ.
- **`jobs` đọc tệp chứng chỉ rồi tính hạn.** `jobs` sẽ cần đường vào thư mục chứng chỉ, và nó đọc cái nằm trên đĩa chứ không phải cái cổng đang đưa. Để cổng tự khai qua PostgreSQL thì ba máy cũng thấy cả ba.
- **Cấp chứng chỉ 397 ngày dù CA sắp hết.** siem-go chỉ canh hạn của chứng chỉ máy chủ. CA hết trước thì mọi nguồn bị từ chối mà không gì báo. `certs.sh` giờ cắt hạn theo CA.

## 5. Thử phá

Đã tự thử ngày 29/12/2026.

| Đổi | Thấy gì |
|---|---|
| `asking`: trả thẳng `pick(w.live.Load())` thay vì cấu hình có `GetConfigForClient` | `TestWatcher_OpenConnSurvivesReload` đỏ: client của CA đã bỏ vẫn vào được; client của CA mới nhận `remote error: tls: unknown certificate authority` |
| `whole`: bỏ phần kiểm `-----` | `TestTLS_BadNewFileKeepsOld` đỏ ở hai ca ghi dở |
| `reload`: bỏ kiểm hạn của bản mới | ca "chứng chỉ mới đã hết hạn" đỏ, và client thật báo `certificate has expired` |
| `Gateway.Run`: bỏ dòng `wg.Go(func() { g.certs.Run(ctx, g.log) })` | `TestIngest_ReloadsCertificate_T21` đỏ sau 75 giây (cần lab) |
| `readCerts`: bỏ vế lấy dòng mới nhất của cổng | `TestCertsJob_Thresholds` đỏ ở bước "tiến trình thôi ghi": sự cố tự đóng (cần lab) |
| `problems`: bỏ điều kiện `r.BrokenFor > certsBroken` | cùng bài đỏ ở bước "tệp lệch 4 phút" (cần lab) |

## 6. Tự kiểm

1. Vì sao đổi chứng chỉ không cắt kết nối syslog đang mở?

<details><summary>Trả lời</summary>

Chứng chỉ chỉ được dùng lúc bắt tay. Sau đó kết nối mã hoá bằng khoá phiên riêng của nó, và `GetConfigForClient` không chạy lại.
</details>

2. Vì sao chứng chỉ đã hết hạn thì nạp được lúc khởi động mà không được nạp khi đang chạy?

<details><summary>Trả lời</summary>

Đang chạy thì có một bản còn hạn để giữ: nhận bản hết hạn là tự làm mọi nguồn bị từ chối. Lúc khởi động không có bản nào khác; tiến trình không chịu chạy thì mất luôn trang sức khoẻ và tin báo nói vì sao.
</details>

3. Việc `certs` đọc dòng mới trong 10 phút. Vì sao còn đọc thêm dòng mới nhất của một cổng đã cũ?

<details><summary>Trả lời</summary>

Tiến trình mang chứng chỉ hết hạn chết thì sau 10 phút không còn dòng mới, và sự cố tự đóng đúng lúc mọi thứ đang hỏng. "Không biết" không được tính là "đã ổn" (INV-06).
</details>

4. Ai đổi được khoá riêng mà không tạo lại container ở bản cài một máy?

<details><summary>Trả lời</summary>

Không ai. Khoá vào container bằng Compose secret, chép lúc tạo container. Gia hạn bằng khoá cũ thì chỉ `.crt` đổi nên nạp nóng được; đổi khoá (như `renew-ca.sh`) phải tạo lại.
</details>
