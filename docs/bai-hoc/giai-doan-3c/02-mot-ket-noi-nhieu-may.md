# Bài 02: Một kết nối, nhiều máy

## Ticket này làm gì

Ticket dựng lab nhiều bản: 13 tiến trình siem-go trong container, sau một HAProxy. Người gửi log chỉ thấy một địa chỉ; HAProxy giải TLS, chia **từng yêu cầu** cho ba `ingest`, rồi mã hoá lại. Mã Go của ticket là các bài thử ở `test/multi/`: chúng giết container, cắt Kafka, thu token, rồi so kho với sổ của người gửi.

```bash
make lab-up && make lab-multi-up
make lab-multi-test RUN=NineRequests
# 9 yêu cầu, 1 kết nối; mỗi ingest nhận [3 3 3]     ← HTTP/1.1
# 9 yêu cầu, 1 kết nối; mỗi ingest nhận [2 5 2]     ← HTTP/2
```

Một kết nối TCP, ba máy. Bài này giải thích hai nửa của câu đó: làm sao Go giữ đúng một kết nối, và vì sao một kết nối vẫn tới được ba máy.

## Đi theo một đầu vào

Chín lô, gửi lần lượt bằng HTTP/1.1. Bài là `TestMulti_NineRequestsOneConn` ở `test/multi/multi_test.go`:

```go
client, conns := l.client(t, 1, false), map[string]bool{} // tối đa 1 kết nối tới một địa chỉ, chỉ HTTP/1.1
ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
	// Transport gọi hàm này mỗi lần có kết nối cho một yêu cầu, mới hay cũ
	GotConn: func(info httptrace.GotConnInfo) { conns[info.Conn.LocalAddr().String()] = true },
})
before := answered(t, http.StatusOK)                       // đọc /metrics từng máy, trước khi gửi
```

Lô đầu, trong `send` ở `test/multi/lab_test.go`:

```go
resp, err := client.Do(req)           // kho rảnh trống → bắt tay TCP và TLS với 172.31.86.11:8444
                                      // conns = {"172.31.86.1:<cổng>"}: một mục
defer func() { _ = resp.Body.Close() }()
body, err := io.ReadAll(resp.Body)    // {"batch":"nine-…","accepted":1}; đọc hết → kết nối về kho rảnh
```

Cùng lúc đó ở HAProxy (`deploy/lab/lb/haproxy.cfg`):

```text
frontend ingest_http   giải TLS, đọc trọn một yêu cầu HTTP
backend ingest_any     leastconn: máy nào ít yêu cầu đang dở nhất? 0, 0, 0 → lấy một máy, ví dụ ingest-2
                       mở (hay lấy lại) kết nối TLS của chính HAProxy tới 172.31.86.22:8444, gửi yêu cầu
```

Lô hai tới lô chín:

```go
resp, err := client.Do(req)           // kho rảnh có một kết nối → dùng lại, không bắt tay
                                      // conns vẫn một mục; HAProxy lại chọn máy từ đầu cho yêu cầu này
```

Cuối bài:

```go
got = minus(answered(t, http.StatusOK), before) // [3 3 3]
// vòng lặp: min(3,3,3) không phải 0 → không cần chín lô nữa
if len(conns) != 1 { … }                        // 1 → không vào
if got[0]+got[1]+got[2] != sent || … { … }      // 9 == 9, ba máy đều có → không vào
l.reconcile(t, acked)                           // kho có đúng các event_id tính lại từ sổ
```

Để thấy nửa kia, tôi đổi `ingest_http` sang chia ở tầng 4 (`mode tcp`, không giải TLS) rồi gửi đúng chín yêu cầu trên một kết nối bằng `curl`. Số yêu cầu của từng máy, trước và sau:

```text
trước   8 5 5
sau     8 5 14    ← cả chín vào ingest-3
```

Ở tầng 4, HAProxy chỉ thấy byte đã mã hoá. Nó chọn máy một lần, lúc kết nối mở, rồi chuyển byte qua lại. Một bộ chuyển log mở một kết nối rồi giữ cả ngày thì cả ngày chỉ dùng một máy, và hai máy kia ngồi không.

## Khái niệm Go mới

### `http.Transport` giữ kết nối thay bạn

`http.Client` không giữ kết nối nào. Việc đó của `Transport`: nó có một kho kết nối rảnh theo địa chỉ. `client.Do` lấy một cái ở đó, không có thì mở mới. Kết nối trở về kho khi thân trả lời đã đọc hết hay đã đóng.

Hai hệ quả:

- **Mỗi `Transport` một kho.** Tạo `&http.Transport{}` mới trong từng lần gọi là mỗi lần bắt tay TLS lại. Tôi đã thử tạo client mới cho mỗi lô: `9 yêu cầu, 9 kết nối`. Tạo một client rồi dùng chung; nó an toàn cho nhiều goroutine.
- **Quên `resp.Body.Close()` là mất kết nối.** Bỏ cả phần đọc lẫn phần đóng (và bỏ trần `MaxConnsPerHost`): HTTP/1.1 ra 9 kết nối cho 9 yêu cầu. HTTP/2 thì vẫn một, vì nhiều yêu cầu chạy xen nhau trên một kết nối, mỗi yêu cầu một luồng riêng.

Ở Node, `fetch` có sẵn kho này (undici), và `http.Agent({ keepAlive: true })` là cách cũ. Khác ở chỗ Go cho bạn tự giữ `Transport`, nên cũng tự chịu trách nhiệm đóng thân.

Bài [13 của giai đoạn 1](../giai-doan-1/13-http-client.md) dạy phải đọc hết thân. Từ Go 1.27, `Close` tự đọc nốt phần còn lại nếu nó dưới 256 KB và tới trong 50 mili giây (`maybeDrainBody` trong `net/http/transport.go`). Tôi thử bỏ riêng `io.ReadAll`, giữ `Close`: vẫn một kết nối. Đọc hết vẫn là thói quen đúng, vì thân lớn hay chậm thì kết nối vẫn bị bỏ.

### `MaxConnsPerHost` là trần, không phải lời hứa

Đặt nó bằng 1 nghĩa là **cùng lúc** không quá một kết nối. Kết nối bị đóng rồi mở lại chín lần vẫn đúng với trần đó. Vì vậy bài không tin vào trần mà đếm bằng `httptrace`:

```go
GotConn: func(info httptrace.GotConnInfo) { conns[info.Conn.LocalAddr().String()] = true },
```

`httptrace.ClientTrace` là một struct gồm các hàm gọi lại, đi vào `Transport` bằng `context`. Không cần bọc hay thay `Transport`. Cổng phía mình của mỗi kết nối một khác, nên dùng nó làm khoá của map là đếm được số kết nối thật. `info.Reused` cũng nói kết nối cũ hay mới.

### `http.Protocols`

```go
var only http.Protocols
only.SetHTTP1(!h2)
only.SetHTTP2(h2)
```

Mặc định, client và máy chủ tự chọn HTTP/2 hay HTTP/1.1 lúc bắt tay TLS. Bài cần thử **cả hai**, nên khoá lại từng cái, rồi vẫn kiểm `resp.ProtoMajor`: nếu không, một bài tên "HTTP/2" có thể lặng lẽ chạy bằng HTTP/1.1.

## Vì sao không làm cách khác

**Chia ở tầng 4, TLS đi thẳng tới `ingest`.** HAProxy sẽ không đọc được token và log, chặt hơn. Cái mất là số `8 5 14` ở trên: tải lệch theo người gửi, và giết một máy thì mọi yêu cầu trên kết nối của nó đứt. Dự án chọn tầng 7 cho HTTP và ghi rõ cái mất ở T-102; nguồn cần chặt hơn có syslog TLS, đi ở tầng 4.

**Chia vòng (`roundrobin`) cho đều tuyệt đối.** Chín yêu cầu sẽ luôn ra ba, ba, ba. Nhưng khi một `ingest` mất Kafka, nó giữ mỗi yêu cầu 10 giây; chia vòng vẫn đưa cho nó một phần ba. `leastconn` thấy nó đang ôm nhiều việc dở và tự đưa ít đi. Cái giá: khi mọi máy đều rảnh, nó chọn gần như ngẫu nhiên. Tôi chạy 30 lượt chín yêu cầu: máy ít nhất nhận từ 1 tới 3. Tức là sẽ có lượt một máy không nhận gì, và một bài đòi "cả ba đều có" sau đúng chín yêu cầu thỉnh thoảng đỏ oan. Vì vậy bài gửi thêm chín, tối đa 27, trên cùng kết nối đó.

## Thử phá

Sửa `deploy/lab/lb/haproxy.cfg` thì chạy `scripts/lab-multi.sh replace haproxy-1` để nó đọc lại; thử xong trả tệp về và chạy lại lệnh đó.

1. Đổi `balance leastconn` thành `balance source` (chọn máy theo địa chỉ người gửi). `make lab-multi-test RUN=NineRequests` đỏ: `mỗi ingest nhận [0 0 9]`.
2. Đổi mọi `ssl verify required` thành `ssl verify none`, và `ssl-server-verify required` thành `none`. `RUN=WrongIngestCert` đỏ: `mỗi ingest nhận [3 4 5], muốn ingest-2 không nhận gì`. Máy mang chứng chỉ của máy khác vừa nhận được token.
3. Đổi `timeout server 15s` ở `ingest_any` thành `5s`. `RUN=KafkaStalled` đỏ: `trả 504 …; muốn 503 kèm Retry-After`. HAProxy bỏ cuộc trước khi `ingest` kịp nói lý do.

## Tự kiểm

1. Chín yêu cầu đi trên một kết nối tới HAProxy. Từ HAProxy tới ba `ingest` có ít nhất mấy kết nối?
2. Vì sao quên `Close` làm HTTP/1.1 mở thêm kết nối mà HTTP/2 thì không?
3. `/readyz` của `ingest-2` là 200 và HAProxy ghi nó "UP", nhưng mọi yêu cầu chia vào đó nhận 503. Nhìn vào đâu?
4. Trong `TestMulti_KillIngest`, vì sao không đòi `loggen` phải có ít nhất một lần gửi lại?

<details>
<summary>Đáp án</summary>

1. Ba, mỗi máy một. Đó là các kết nối khác hẳn, do HAProxy mở và mã hoá lại; kết nối của người gửi kết thúc ở HAProxy.
2. Ở HTTP/1.1, câu trả lời chiếm trọn kết nối cho tới byte cuối, nên kết nối chưa xong thì không giao cho yêu cầu khác được. Ở HTTP/2, mỗi yêu cầu là một luồng trên cùng kết nối.
3. Chứng chỉ của nó. Phép kiểm sức khoẻ hỏi cổng quản trị bằng HTTP thường, không qua TLS, nên không thấy chứng chỉ sai tên.
4. `ingest` trả lời trong vài mili giây, nên cú giết có thể không trúng yêu cầu nào đang bay; yêu cầu **chưa nối được** thì HAProxy tự đưa sang máy khác. Lượt đo ngày 02/01/2027 có 8.000 yêu cầu và 0 lần gửi lại. Điều phải đúng là không lô nào bị bỏ và kho đủ từng dòng.

</details>
