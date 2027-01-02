# LLD 15c. Địa chỉ người gửi sau HAProxy, sổ kết nối, cách tắt và đóng êm (giai đoạn 3C, đợt 1)

**Trạng thái:** Đã duyệt theo uỷ quyền 27/12/2026 ([quy trình](../quy-trinh-ky-thuat.md) mục 2.4, 2.5). Mục 12 ghi những chỗ người viết tự chọn.

**Thuộc giai đoạn:** [giai đoạn 3C](../ke-hoach/giai-doan-3c.md), đợt 1: phần mã của 3C.1, trọn 3C.3. **Spec:** [.scratch/giai-doan-3c/spec.md](../../.scratch/giai-doan-3c/spec.md). **Ticket:** 03, 04, 10, 12, 13, và phần `loggen` của 14, trong [.scratch/giai-doan-3c/issues/](../../.scratch/giai-doan-3c/issues/).

**Thay đổi 02/01/2027:** bản đầu. Ticket 03: nói rõ phần cuối trống của `X-Forwarded-For` là hỏng; ghi phần đã chạy của mục "Yêu cầu kế rơi vào `api` khác".

**Thay đổi 02/01/2027 (2), khi viết ticket 04:** mục 3.3: hai cửa syslog **luôn** bọc `proxyproto`, kể cả khi không khai proxy nào (trước đó ghi "không bọc", trái với mục 6); `OnReject` nhận thêm địa chỉ bên nối tới. Mục 3.0 thêm lần chạy với siem-go thật.

Đọc trước: [kế hoạch 3C](../ke-hoach/giai-doan-3c.md) mục 3C.1, 3C.3; [ADR-0029](../adr/0029-can-bang-tai-va-san-sang.md). Hai tài liệu đi cùng:

- **LLD 15:** compose, HAProxy, keepalived, chứng chỉ của lab, các bài `make drill-…`.
- **[LLD 15b](15b-nhip-song-va-han-muc.md):** bảng `siem.instances`, hạn mức, trần byte, **mọi** migration và trường REST, kể cả cột của công tắc đóng êm.

Tài liệu này giữ mọi khoá cấu hình của đợt 1, trừ thứ thuộc hạn mức.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 10)
- [x] 3. Hợp đồng đã chạy thử (mục 3.0)
- [x] 4. Trình tự có nhánh lỗi; phụ thuộc chết hoặc chậm thì sao (mục 3, 6)
- [x] 5. Danh tính lấy từ đâu; `T-xx` (mục 3.2, 3.3; T-30 đã có trong mô hình đe doạ)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test (mục 9)
- [x] 9. Chuyển từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. Không còn chỗ nào phải hỏi riêng ddevtk trước khi viết mã (mục 12)

## 1. Phạm vi

**Mục tiêu:**

- Sau HAProxy, siem-go vẫn thấy địa chỉ thật của người gửi và người dùng web; người lạ không khai hộ được địa chỉ nào (T-30).
- Một nguồn không chiếm hết chỗ kết nối syslog; thu quyền thì cả kết nối đang im cũng đóng (trả TD-33).
- Tắt một `ingest` hay `api` mà người gửi HTTP không thấy yêu cầu lỗi nào.
- Đóng kết nối syslog sao cho dòng đang bay ít mất nhất, lúc tắt và sau mỗi 48–72 phút.
- `loggen` có chế độ nói thật: mỗi yêu cầu lỗi là một yêu cầu lỗi.

**Không phải mục tiêu:** chuỗi nhiều proxy; PROXY protocol ở cửa HTTP, ở UDP, hay bản 1 dạng chữ; đọc TLV của header; HTTP có mTLS (TD-142); dùng chung bộ chặn dò mật khẩu giữa các `api` (kế hoạch đã chốt: đếm riêng).

**Bất biến và yêu cầu:** INV-01 (200 là đã bền), INV-03 (nguồn từ danh tính kết nối), INV-09 (thu quyền trong 10 giây), INV-10 (chạm trần phải báo), INV-15 (PostgreSQL chết vẫn nhận), NFR-26; F-20 (`ingest` không import `pgx`).

**Lời hứa:** "0 yêu cầu lỗi, 0 mất" **chỉ áp cho HTTP**. Syslog không có trả lời "đã nhận": phần đó chỉ đo và công bố.

## 2. Chạy thử khi xong

```bash
# Sau HAProxy của lab nhiều bản (LLD 15):
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" --data-binary @lo.log https://<địa chỉ ảo>:8444/ingest
#   log của ingest: addr=<máy gõ lệnh>:0, không phải địa chỉ của HAProxy
curl -H "X-Forwarded-For: 9.9.9.9" …            # vẫn là địa chỉ máy gõ lệnh
siemctl source cert revoke <id>                   # kết nối syslog đang im của web-01 đóng trong 10 giây
docker kill -s TERM <một ingest>                  # /readyz 503 ngay; 8 giây nữa mới đóng cổng
loggen -url … -token-file … -no-retry -duration 60s   # failed=0, mã thoát 0
```

## 3. Thiết kế

### 3.0 Những gì đã chạy thử

Chạy ngày 02/01/2027 trong container tạm: HAProxy 3.4.11, rsyslog 8.2610.0, Go 1.27.5. Đầu nhận là chương trình Go nhỏ mang đúng các lớp bọc của mục 3.3, **không phải** siem-go.

| Câu hỏi | Kết quả |
|---|---|
| HAProxy gửi header v2 thế nào | IPv4: 28 byte, `…21 11 000c` + 4+4+2+2. IPv6: 52 byte, `…21 21 0024` + 16+16+2+2. Không có TLV khi cấu hình chỉ có `send-proxy-v2`. Bộ đọc của mục 3.3 đọc đúng cả hai |
| `check` không kèm `port` cùng `send-proxy-v2` | Mỗi lần hỏi là một kết nối lệnh `LOCAL` vào **cổng syslog**, rồi RST: mỗi 2 giây một bắt tay hỏng |
| `check port 9464` | Không mang header PROXY; cổng syslog không thấy gì |
| Người chưa khai gửi chữ ký v2 | Đóng sau 12 byte. Mở đầu giống 5 byte rồi khác thì không mất byte nào |
| `option forwardfor` khi client tự đặt `X-Forwarded-For: 9.9.9.9` | Hai dòng header: `["9.9.9.9", "172.20.0.5"]`. Dòng cuối là của HAProxy |
| Header `Host` qua HAProxy | Giữ nguyên, kể cả khi client nói HTTP/2 với HAProxy |
| Máy chủ trả `Connection: close` | HAProxy đóng chặng phía sau, chặng client vẫn sống và yêu cầu kế đi bằng kết nối mới |
| Hạn đọc đặt khi thân đang đọc dở | Thân tới kịp thì xử lý tiếp được 4 giây, context không bị huỷ. Go 1.27 tự xoá hạn đọc khi thân đã hết |
| `http.Transport` có tự gửi lại không | Có `Idempotency-Key` và `GetBody`: kết nối dùng lại bị đứt giữa chừng thì nó **lặng lẽ gửi lại**, người gọi thấy 200. Bỏ `GetBody`: trả `EOF` |

**Đóng êm qua HAProxy với rsyslog thật**, đầu nhận đóng mỗi kết nối sau 1,3 giây, đọc tiếp 5 giây:

| Cách đóng | Dòng | Mất | Trùng | Số kết nối | Nhận xét |
|---|---|---|---|---|---|
| TCP, `CloseWrite` | 25.000 | 0 | 0 | 20 | rsyslog thấy ngay |
| TCP, `Close` thẳng | 25.000 | 0 | 0 | 20 | Lượt đo trước của kế hoạch mất 3 |
| TLS, `tls.Conn.CloseWrite` + FIN | 25.000 | **270** | 22 | 4 | rsyslog **không thấy**, gửi tiếp tới khi hết 5 giây rồi mới bị cắt |
| TLS, `Close` thẳng | 25.000 | **1.220** | 180 | 19 | |
| TLS, **chỉ FIN, không session ticket** | 3 × 25.000 | **0** | 0 | 20 mỗi lượt | 380 dòng mỗi lượt tới sau khi báo đóng và được đọc |

Dòng cuối chạy thêm với `gtls` thay `ossl`, TLS 1.2, và có chứng chỉ client (mỗi kiểu 6.000 dòng, 4–5 lần nối): 0 mất. Ba thử nghiệm ngắn cho thấy điều kiện là **cả hai**: chỉ FIN mà còn ticket thì rsyslog không thấy; bỏ ticket mà còn gửi `close_notify` cũng không thấy.

**Vì sao (suy từ kết quả, chưa đọc mã rsyslog).** rsyslog chỉ ghi, không đọc. Trước khi ghi, nó ngó socket: số byte là 0 thì biết bên kia đã đóng. `close_notify` và session ticket của TLS 1.3 đều là byte chưa ai đọc nằm trong socket, nên phép ngó thấy "còn dữ liệu" và FIN phía sau không bao giờ lộ ra. Đây là lý do mục 3.6 không dùng `tls.Conn.CloseWrite` như kế hoạch gợi ý.

**siem-go thật (ticket 04).** HAProxy 3.4.11 với cấu hình syslog của LLD 15 mục 3.5 (một máy, `inter 1s`), rsyslog 8.2612.1, tiến trình `ingest` riêng:

| Câu hỏi | Kết quả |
|---|---|
| Chỉ có `check port`, 6 giây | Mọi số đo từ chối là 0, không kết nối syslog nào được mở, HAProxy báo máy UP |
| rsyslog gửi 500 dòng qua 5514 | 500 bản ghi, nguồn khai theo địa chỉ của rsyslog, `peer_addr` là rsyslog |
| rsyslog gửi 500 dòng qua 6514, có chứng chỉ client | 500 bản ghi, nguồn theo chứng chỉ, `peer_addr` là rsyslog |
| Chính máy đã khai cho một nguồn nối thẳng và gửi header giả | Đóng, `stranger` = 1, một dòng WARN nêu địa chỉ nó, 0 bản ghi |
| `timeout client`, `timeout server` 2 giây, `timeout tunnel` 25 giây | Im 15 giây rồi gửi: vẫn nhận. Im tiếp: đứt đúng 25 giây sau lần gửi đó |

**Chưa thử:** đóng êm với siem-go thật (ticket 13); thiết bị nào ngoài rsyslog; HAProxy đang tự tắt; hạn 30 giây (chỉ thử 5); kết nối im hai giờ.

### 3.1 Cấu hình

```go
// config.Config
// ShutdownDrainDelay là khoảng vẫn nhận việc sau SIGTERM, để máy cân bằng tải kịp thôi gửi tới. Chỉ có nghĩa với tiến
// trình chạy ingest hay api. Không khai thì theo kiểu cài: single 0, lab và cluster 8 giây.
ShutdownDrainDelay time.Duration `koanf:"shutdown_drain_delay"`

// config.Ingest và config.API, mỗi bên một trường
// TrustedProxies là địa chỉ của từng máy cân bằng tải. Rỗng là không tin ai.
TrustedProxies []string `koanf:"trusted_proxies"`
```

| Khoá | Biến môi trường | Mặc định | Kiểm lúc nạp |
|---|---|---|---|
| `ingest.trusted_proxies` | `SIEM_INGEST_TRUSTED_PROXIES` | rỗng | Mỗi mục là một địa chỉ, hoặc `/32`, `/128`. Rộng hơn, tên máy, có zone, `0.0.0.0`, `::`, quá 16 mục: không khởi động, mã 2 |
| `api.trusted_proxies` | `SIEM_API_TRUSTED_PROXIES` | rỗng | Như trên |
| `shutdown_drain_delay` | `SIEM_SHUTDOWN_DRAIN_DELAY` | `single` `0s`; `lab`, `cluster` `8s` | Không âm. Lớn hơn 0 thì `shutdown_drain_delay + 22s ≤ shutdown_timeout` |

- **Tên khoá phẳng**, không phải `shutdown.drain_delay` như kế hoạch viết. `shutdown_timeout` đang phẳng và đang được dùng; thêm một nhóm `shutdown:` bên cạnh nó thì người đọc tệp phải nhớ khoá nào nằm đâu. Đổi `shutdown_timeout` vào nhóm là phá tệp cấu hình cũ.
- Hai khoá danh sách thêm vào `envKeys`, `listKeys`, và vào nhóm "biến rỗng là danh sách rỗng" cạnh `egress.allow`.
- Mặc định theo kiểu cài đặt **sau khi** đã gộp tệp và biến môi trường: `if !k.Exists("shutdown_drain_delay")` thì chọn theo `install.profile`. Không đặt trong `defaults`, vì ở đó chưa biết kiểu cài.
- **22 giây** là việc phải xong sau khoảng chờ: 18 cho cửa và hàng đợi, 2 ghi nốt số đếm, 1 đóng pool, 1 dư. Người đặt `shutdown_timeout: 20s` ở lab nhận lỗi nêu cả hai khoá, thay vì một lần tắt bị cắt giữa chừng.
- `clientaddr.ParseProxies` làm việc kiểm; `config.validate` gọi nó, như đang gọi `egress.ParseAllow`.

Một khoá `ingest.trusted_proxies` dùng cho cả hai cách: `X-Forwarded-For` ở cửa HTTP, header PROXY ở hai cửa syslog. Cùng một HAProxy đứng trước cả ba cửa.

**Dặn người khai:** khai địa chỉ của chính container hay máy HAProxy, đừng khai cổng ra (gateway) của mạng Docker. Kết nối vào cổng đã publish có thể mang địa chỉ gateway; khai nó là tin mọi máy bên ngoài.

### 3.2 Địa chỉ người gửi ở HTTP (ticket 03)

**Một chỗ tính duy nhất:** gói mới `internal/platform/clientaddr`.

```go
// Package clientaddr trả địa chỉ thật của client HTTP đứng sau máy cân bằng tải đã khai (T-30).
package clientaddr

// ParseProxies đọc trusted_proxies. Lỗi nêu mục sai và cách viết đúng.
func ParseProxies(list []string) ([]netip.Prefix, error)

type Config struct {
	Trusted []netip.Prefix     // rỗng: Handler trả thẳng next
	Invalid prometheus.Counter // đếm yêu cầu từ proxy đã khai mà thiếu hay hỏng header
	Log     *slog.Logger
}

// Handler thay r.RemoteAddr bằng địa chỉ mà proxy đã khai ghi lại, rồi gọi next. Phải là lớp ngoài cùng.
func Handler(cfg Config, next http.Handler) http.Handler
```

Trình tự cho một yêu cầu:

```text
RemoteAddr = 172.31.86.11:39518           // HAProxy
X-Forwarded-For: 9.9.9.9                  // client tự đặt
X-Forwarded-For: 192.0.2.7                // HAProxy thêm

172.31.86.11 có trong Trusted?  có        // không có → next(r) nguyên vẹn, không đọc header
dòng header cuối, phần tử cuối → 192.0.2.7
đọc được là IP?  có                       // Unmap; nhận cả "ip:cổng", "[v6]:cổng"; có zone là hỏng
r2 := r.WithContext(r.Context())          // bản sao nông; không sửa r của net/http
r2.RemoteAddr = "192.0.2.7:0"             // không có cổng thì ghi 0
next(w, r2)
```

- **Chỉ lấy phần tử cuối.** Đó là thứ duy nhất do proxy đã khai ghi. Mọi phần trước nó là lời client. HAProxy của LLD 15 ghi đè header, nên bình thường chỉ có một phần tử; lấy phần cuối để cấu hình HAProxy lỡ sai vẫn an toàn.
- **Header thiếu hay hỏng từ proxy đã khai:** giữ địa chỉ proxy, `Invalid` tăng, log WARN nhiều nhất một dòng mỗi phút. Không từ chối yêu cầu: danh tính nguồn là token, không phải địa chỉ, và từ chối thì một dòng cấu hình HAProxy sai làm ngừng nhận log. **Cái mất:** lúc đó mọi người dùng web mang chung một địa chỉ, nên bộ chặn dò mật khẩu chặn chung.
- **Phần cuối trống là hỏng.** `9.9.9.9,` hay một dòng cuối trống không được lùi về phần tử trước: phần đó là lời client.
- **Chuỗi hai proxy** thì chỉ thấy proxy trong. Chưa ai cần.
- Thay `RemoteAddr` thay vì cất vào context: mọi chỗ đang đọc nó tự đúng, và không có chỗ thứ hai để quên.

Mọi chỗ đang dùng `RemoteAddr`:

| Chỗ | Dùng để | Đổi |
|---|---|---|
| `internal/api/api.go` (log yêu cầu; `caller()` thành `ClientIP`) | Log, kiểm toán, bộ chặn | Không sửa; nhận địa chỉ đã thay |
| `internal/web/web.go` (`origin()`) | Kiểm toán, bộ chặn lúc đăng nhập | Không sửa |
| `internal/auth/limiter.go` | Không đọc `RemoteAddr`; nhận `netip.Addr` từ `Origin.ClientIP` | Không sửa |
| `internal/ingest/http.go` (`PeerAddr`, log) | Bản ghi thô, log | Không sửa. `PeerAddr` có cổng 0 khi qua proxy |
| `internal/ingest/conn.go` (`serve`) | `PeerAddr`, log | Ticket 04: gọi `ReadHeader` trước |
| `internal/ingest/plain.go` (`servePlain`) | **Danh tính** | Ticket 04, như trên |

Nối dây: `newHTTPServer` ở `ingest` bọc ngoài `recoverPanic`; `api.Service.Run` bọc `s.handler` lúc dựng `http.Server`.

`PeerAddr` chỉ nằm trong `RawRecord` của `ingest.raw`. Nó không vào kho sự kiện và không vào `event_id`. Bài thử "sự kiện mang đúng địa chỉ" của ticket 03, 04 kiểm ở `RawRecord` và ở log của `ingest`.

**Yêu cầu kế rơi vào `api` khác.** `TestE2E_AnyAPIInstance` chạy hai `api` thật trong tiến trình test, TLS ở cả hai chặng, sau một proxy nhỏ của bài (02/01/2027): đăng ký và đăng nhập hai bước, con trỏ trang, câu tìm, tiến độ, huỷ. Lượt OIDC sang `api` khác mới chỉ đọc mã; đường qua HAProxy thật chạy ở lab nhiều bản.

| Thứ | Nằm ở | Sang `api` khác |
|---|---|---|
| Phiên, bước hai lớp, mã TOTP đã dùng, lượt OIDC, làm mới OIDC | PostgreSQL | Được |
| Cookie `__Host-`, `Secure` | Theo TLS của chính cổng `api`; HAProxy mã hoá lại nên vẫn là TLS | Được |
| `CrossOriginProtection` | So `Sec-Fetch-Site`, rồi `Origin` với `Host`; HAProxy giữ `Host` | Được. HAProxy **không được** viết lại `Host` |
| Kiểm tên máy (`ownHost`) | Tên trong chứng chỉ của `api` | Được, nếu chứng chỉ của **cả hai** `api` mang địa chỉ ảo (LLD 15) |
| `oidc.redirect_url` | Cấu hình | Phải khai tên của địa chỉ ảo |
| Câu tìm, tiến độ, huỷ | PostgreSQL; bản đang chạy thấy lời huỷ sau khoảng 1 giây | Được. SSE đọc tiến độ từ PostgreSQL |
| Con trỏ trang | Khoá dẫn xuất từ bí mật của bản cài | Được |
| Bộ chặn theo địa chỉ, bộ đếm lượt OIDC | Bộ nhớ từng `api` | Hai `api` là gấp đôi lượt thử. Đã chốt ở kế hoạch |
| Cache trang bảng số, cache kiểm chuỗi kiểm toán, trần 200 luồng SSE | Bộ nhớ từng `api` | Không hỏng; có khi tính hai lần |
| Trần câu cùng lúc của `siem_search` | ClickHouse, 16 ở `lab` và `cluster` | Hai `api` dùng nhiều nhất 2 × (4 câu tìm + 3 ô bảng số) = 14. **Ba `api` là 21, vượt**; đợt này chỉ có hai |

### 3.3 PROXY protocol v2 cho syslog (ticket 04)

Gói mới `internal/platform/proxyproto`. Thứ tự lớp, từ dưới lên:

```text
net.Listener → connlimit (1.024) → proxyproto → tls (chỉ cửa TLS)
```

`connlimit` ở dưới để kết nối còn đang chờ header cũng chiếm chỗ. `proxyproto` ở dưới TLS vì header nằm trước byte đầu của bắt tay.

```go
// Listener bọc một cổng nghe đứng sau máy cân bằng tải. Accept trả về ngay, không chờ header: người gửi chậm chỉ làm
// chậm chính nó.
type Listener struct {
	net.Listener
	Trusted       []netip.Prefix // phải gửi header; nơi khác không được gửi
	HeaderTimeout time.Duration  // 5 giây, tính từ lúc Accept
	OnReject      func(from net.Addr, reason string) // gọi đúng một lần cho một kết nối bị đóng vì header; không được chặn
}

func (l *Listener) Accept() (net.Conn, error) // luôn trả *Conn

// Conn đọc header một lần, lúc ReadHeader, Read hay RemoteAddr được gọi lần đầu.
type Conn struct{ … }

// ReadHeader đọc header nếu kết nối tới từ địa chỉ đã khai; nơi khác thì trả nil ngay. Lỗi thì kết nối đã đóng, và mọi
// Read sau đó trả cùng lỗi. ctx huỷ thì thôi chờ. Gọi lại nhiều lần được.
func (c *Conn) ReadHeader(ctx context.Context) error
func (c *Conn) CloseWrite() error // chuyển xuống lớp dưới; không có thì errors.ErrUnsupported

// readHeader là phần thuần, để fuzz. Đọc đúng 16 + len byte, không thừa byte nào.
func readHeader(r io.Reader) (addr netip.AddrPort, local bool, err error)
```

`from` là địa chỉ thật của bên nối tới, để dòng WARN nêu được nó.

`Trusted` rỗng thì hai cửa syslog **vẫn bọc**, và mọi header đều là từ nơi chưa khai. Không bọc thì người quên khai proxy không thấy dòng nào nói ra; tệ hơn, ở cửa TCP trang nguồn mời họ khai địa chỉ của HAProxy, và khai rồi thì log của mọi máy sau nó đội tên một nguồn, với header thành một dòng rác ở đầu. Giá của lớp bọc: khoảng 1 ns mỗi lần đọc socket, không cấp phát (`BenchmarkConn_ReadDirect`). Kết nối thẳng không đổi gì khác.

**Từ địa chỉ đã khai:**

| Byte | Nhận | Khác thì |
|---|---|---|
| 1–12 | Chữ ký `\r\n\r\n\0\r\nQUIT\n` | `malformed`. Gồm cả bản 1 dạng chữ |
| 13 | `0x21` PROXY, `0x20` LOCAL | `malformed` |
| 14 | Với PROXY: `0x11` (TCP/IPv4), `0x21` (TCP/IPv6) | `family`. UDP, UNIX, không rõ: đặc tả cho phép từ chối, và danh tính theo địa chỉ thì không đoán |
| 15–16 | Độ dài `len`, 16 + `len` ≤ 4.096 | `too_long` |
| Khối địa chỉ | `len` ≥ 12 hay ≥ 36 | `malformed` |
| Phần còn lại | TLV: đọc rồi bỏ | |
| Hết 5 giây, hay đứt | | `timeout`, `malformed`. Cổng đang tắt thì đóng mà không đếm. Hạn đọc của người gọi tới trước 5 giây thì cũng là `timeout` |

LOCAL thì bỏ qua cả khối địa chỉ và giữ địa chỉ thật. Địa chỉ IPv4 gói trong IPv6 được `Unmap`, để khớp dải đã khai.

**Từ nơi chưa khai.** Không đòi header, và không đặt hạn mới: kết nối thẳng hôm nay được phép im lâu. Lần `Read` đầu đọc tối đa 12 byte rồi so dần với chữ ký:

```text
đọc "\x16"            (TLS)            → khác ngay byte đầu: trả byte đó cho người gọi, từ nay Read đi thẳng
đọc "<13>1 2027-…"    (syslog thường)  → như trên
đọc "\r\n\r\n\0", rồi đọc tiếp "ab…"   → giống 5 byte rồi khác: trả đủ 7 byte đã đọc
đọc đủ 12 byte giống chữ ký            → đóng, OnReject("stranger"), không đọc thêm byte nào
EOF khi mới giống một phần             → trả các byte đó trước, lần Read sau mới là EOF
```

**Chi tiết dễ sai:**

- Hạn đọc do người gọi đặt (`SetReadDeadline`, `SetDeadline`) được **nhớ lại**. Trong lúc chờ header thì dùng hạn sớm hơn của hai hạn; xong header thì trả lại hạn của người gọi. Không làm vậy thì hạn 5 giây còn dính lại và cắt một kết nối lành, hoặc hạn 10 giây của bắt tay nới hạn header.
- `OnReject` tăng `siem_ingest_proxy_rejected_total{door, reason}`. `stranger` ghi WARN, nhiều nhất một dòng mỗi phút cho mỗi cửa; lý do khác ghi DEBUG.
- `connlimit.conn` hôm nay che mất `CloseWrite` của `*net.TCPConn`. Thêm vào nó một phương thức `CloseWrite` chuyển tiếp như trên.
- `serve` và `servePlain` gọi `ReadHeader(ctx)` **trước** `raw.RemoteAddr()`. Cửa TLS lấy lớp này bằng `tc.NetConn()`. Lỗi thì `return`; số đo đã tăng trong `OnReject`. Quên gọi cũng không sai danh tính: `RemoteAddr` tự đọc header, và header hỏng thì kết nối đã đóng.
- Vòng `Accept` không được gọi `RemoteAddr` hay `Read`.

**Danh tính (INV-03, T-30).** Cửa TLS: vẫn chỉ từ chứng chỉ client. Cửa TCP thường: từ địa chỉ trong header, vì header đó do một proxy đã khai viết; địa chỉ ấy vẫn phải được khai cho một nguồn như hôm nay. Một nguồn không thể là chính HAProxy: kết nối LOCAL mang địa chỉ HAProxy, không nguồn nào khai địa chỉ đó nên bị đóng.

**Fuzz.** `FuzzReadHeader`: mọi đầu vào; không panic; byte đã tiêu thụ ≤ 4.096 và đúng bằng 16 + `len` khi thành công; địa chỉ trả về hợp lệ khi không phải LOCAL. Hạt giống là hai header thật ở mục 3.0.

### 3.4 Sổ kết nối syslog đang mở (ticket 10)

`Gateway` sở hữu hai sổ, mỗi cửa một sổ, tạo trong `Run`. Tệp mới `internal/ingest/conns.go`. Gói khác không thấy.

```go
// openConn là một kết nối syslog đã có danh tính. Mọi trường không đổi sau khi vào sổ, trừ retireAt.
type openConn struct {
	source string
	raw    net.Conn                // kết nối để đọc; đóng bằng cut
	check  func() identity.Verdict // hỏi lại danh tính; chỉ đọc bộ nhớ
	reject func(identity.Verdict)  // đếm và ghi log, đúng một lần cho một kết nối (sync.Once)

	taking context.Context // huỷ khi bắt đầu đóng êm (mục 3.6); cũng là cờ "đang đóng"
	alive  context.Context // huỷ khi phải ngừng hẳn; mọi chỗ chặn của vòng đọc nhìn nó
	// hai hàm huỷ tương ứng
	retireAt time.Time // chỉ vòng quét đọc và ghi
}

type openConns struct {
	perSource int // maxSyslogPerSource = 256; test hạ xuống
	mu        sync.Mutex
	count     map[string]int // nguồn → số kết nối; về 0 thì xoá khoá
	all       map[*openConn]struct{}
}

func (o *openConns) add(c *openConn) bool // false: nguồn đã đủ; không thêm gì
func (o *openConns) remove(c *openConn)   // gọi đúng một lần cho mỗi add trả true
func (o *openConns) list() []*openConn    // bản sao, để quét không giữ khoá
```

Trình tự của một kết nối, chung cho hai cửa:

```text
Accept → ReadHeader → (TLS) bắt tay → tra danh tính
  Known → sổ.add
     false → đếm source_limit, WARN, đóng            // nguồn đủ 256 ở cửa này
     true  → defer: sổ.remove, huỷ taking và alive; readStream
```

- **Chỉ biết nguồn sau bắt tay**, nên trần 256 chỉ tính được từ đó. Kết nối chưa biết nguồn vẫn do trần 1.024 của `connlimit` giữ.
- Trần 256 là của **mỗi cửa ở mỗi `ingest`**. Bốn nguồn hỏng cùng lúc vẫn lấp đầy được một cửa.
- `maxSyslogPerSource` là hằng riêng, không tính từ `syslogLimit`: test hạ `syslogLimit` xuống 1 hay 2.
- WARN của `source_limit`: nhiều nhất một dòng mỗi phút cho một nguồn.

**Vòng quét.** Một goroutine cho mỗi cửa, mỗi giây một lượt, trong `wg` của `Run`; dừng khi cổng bắt đầu tắt.

| `check()` trả | Làm gì |
|---|---|
| `Known`, cùng nguồn | Xét tuổi (mục 3.7) |
| `Revoked`, `Blocked`, `Unknown`, hay đã sang nguồn khác | `reject`, rồi **đóng cứng** |
| `Unsure` | **Không làm gì.** Đó là phần thiếu của siem-go; đóng hàng loạt lúc PostgreSQL chết là tự gây sự cố (INV-15) |

Đóng cứng là đóng socket bên dưới (`tc.NetConn().Close()` ở cửa TLS), không gọi `tls.Conn.Close`: hàm đó gửi một tin báo và có thể chặn tới 5 giây, trong khi vòng quét còn phải lo kết nối khác. Người đã mất quyền không được đọc nốt.

**Đủ 10 giây (INV-09):** bản chụp nguồn cách nhau 5 giây, mỗi lượt đọc tối đa 4 giây, quét 1 giây. Xấu nhất là 10 giây khi PostgreSQL sống.

Vòng đọc vẫn hỏi lại danh tính ở mỗi bản ghi như hôm nay, kể cả đóng khi `Unsure`. Hai nơi cùng thấy một lúc thì `reject` chỉ đếm một lần.

`recheck func() bool` của `stream` tách thành `check` và `reject` ở trên; `serve` và `servePlain` mỗi bên dựng một cặp.

### 3.5 Tắt có thứ tự (ticket 12)

**Tiến trình.** Hôm nay `runCtx` là con của `ctx` mang tín hiệu, nên target bị huỷ **ngay lúc** SIGTERM, trước cả khi `/readyz` thành 503. Chèn một khoảng chờ giữa `ShuttingDown()` và `cancel()` mà không sửa chỗ đó thì không có tác dụng gì.

```go
func (p *process) run(ctx context.Context, adminFailed <-chan error, watchers ...) error {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx)) // tín hiệu không còn tự huỷ target
	…
	asked := e.until(ctx.Done(), false)                              // e gom kết quả của target, watcher, cổng quản trị

	p.stopping = time.Now()
	stopCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), p.timeout) // dời LÊN đây: hạn gồm cả khoảng chờ
	p.checker.ShuttingDown() // /readyz 503, đóng kênh Draining
	p.leaving()              // live.Counter.Leave: xoá dòng nhịp sống; không chặn (LLD 15b mục 3.2)
	if asked && p.drainDelay > 0 {
		e.until(<hết drainDelay>, true) // vẫn nghe ba kênh đó; có lỗi thì thôi chờ
	}
	cancel()
	… // một vòng chờ cả target lẫn watcher, trong hạn stopCtx
}
```

- `Target` thêm cờ `Drains bool`; chỉ `ingest` và `api` đặt. `p.drainDelay` là `cfg.ShutdownDrainDelay` khi **có ít nhất một** target được chọn mang cờ, ngược lại là 0.
- **`-target=all`:** cả tiến trình chờ. `normalizer`, `event-sink` chạy tiếp trong lúc đó, nên log vừa nhận được xử lý nốt.
- **Tắt vì lỗi** (target chết, Guard, cổng quản trị hỏng): không chờ. Cái còn lại có thể đang hỏng; giữ nó nhận thêm 8 giây là sai.
- **Trong lúc chờ mà có lỗi:** ghi lỗi, thôi chờ, đi tiếp. Kết quả nhận trong lúc này phải đánh dấu đã nhận (`done`, `waiting`), không thì bước sau chờ mãi.
- Target trả `nil` **trước khi** `cancel()` chạy là `errExitedEarly`, kể cả khi tín hiệu đã tới. Không cần hỏi `ctx.Err()` nữa: cả hai lần gọi `until` đều đứng trước `cancel()`.
- Watcher nhận `runCtx`, nên bản chụp nguồn vẫn làm mới trong 8 giây.
- **Watcher trả `nil`:** trước khi tắt là lỗi `background check: exited before shutdown`; trong khoảng chờ thì bỏ qua, vì vòng nhịp sống trả về ngay sau `leaving` và không được cắt ngắn 8 giây.
- Chờ watcher cũng nằm trong `shutdown_timeout`. Trước đây đoạn đó không có hạn: một watcher treo giữ tiến trình tới `SIGKILL`. Lỗi quá hạn nêu `N background check(s)`.
- `New` của target vẫn nhận `ctx` gốc. Đã đọc `geoip.start`, `runFlushing`, `countedIngest.Run`: đều tự tách bằng `WithoutCancel`. Target nào giữ `ctx` của `New` cho việc nền thì dừng sớm 8 giây và lộ ra thành `errExitedEarly`.

**`health`:**

```go
// Draining trả kênh đóng lúc tiến trình bắt đầu tắt, trước khi ctx của target bị huỷ.
func (p *Probe) Draining() <-chan struct{}

// CloseWhenDraining thêm "Connection: close" vào trả lời của mọi yêu cầu TỚI sau khi draining đóng.
func CloseWhenDraining(draining <-chan struct{}, next http.Handler) http.Handler
```

`ShuttingDown()` đóng kênh bằng `sync.Once`. Lớp này đặt **ngoài** `recoverPanic`; `ingest` và `api` bọc trong `Run`, nơi có `Probe`. Trong hay ngoài `clientaddr` không khác nhau: nó không đọc địa chỉ.

Yêu cầu đã vào **trước** khi draining đóng thì trả lời không có header. Muốn có thì phải bọc `ResponseWriter`, mà bọc thì `http.MaxBytesReader` mất hàm riêng (`requestTooLarge`) nó dùng để bảo `net/http` đóng kết nối sau một thân quá lớn. Kết nối đó nhận header ở yêu cầu kế, hoặc bị `Shutdown` đóng khi rảnh ở giây 8.

Không dùng `SetKeepAlivesEnabled(false)`: nó đóng ngay mọi kết nối rảnh, đúng lúc HAProxy có thể đang đẩy một yêu cầu vào đó. `Connection: close` để câu trả lời kế tiếp tự khép kết nối.

Sức khoẻ của HEC giữ nguyên "khoẻ" trong khoảng chờ: HAProxy có thể còn gửi câu hỏi đó tới trong 6 giây, và 503 là một yêu cầu lỗi thật.

**Theo giây**, `lab` và `cluster`; ở `single` mọi mốc trừ đi 8:

```text
 0      /readyz 503; xoá dòng nhịp sống; từ nay mọi trả lời kèm "Connection: close"
 0 – 8  vẫn Accept, vẫn 200; UDP vẫn đọc; HAProxy thôi gửi tới sau 4 – 6 giây (inter 2s, fall 3)
 8      huỷ runCtx: đóng bốn cổng; http.Server.Shutdown; SSE đóng; syslog báo đóng
 8 – 11 thân đang đọc dở được đọc tiếp, tối đa 3 giây
 8 – 13 syslog đọc tiếp, tối đa 5 giây
 8 – 23 yêu cầu đang chờ Kafka (mỗi cái tối đa 10 giây); quá 15 giây thì cắt
   – 26 producer.Flush, hạn 18 giây tính từ giây 8
   – 28 ghi nốt số đếm vào PostgreSQL (2 giây)
   – 29 Close: producer, pool (1 giây)
 30     hết shutdown_timeout: thoát mã 1
 35     stop_grace_period của compose: SIGKILL
```

Các bước nối nhau, không chờ cho đủ mốc: bình thường xong ở khoảng giây 9. `drainTimeout` của `gateway.go` giảm từ 20 xuống **18 giây** để hai bước cuối còn chỗ; với kiểu `single`, hàng đợi cũng mất 2 giây đó.

**Cửa HTTP lúc huỷ:**

- **Thân nhỏ giọt.** Hôm nay `readBody` cắt ngay lúc tắt. Đổi: `bodyGrace = 3 * time.Second`, và `AfterFunc` đặt `SetReadDeadline(time.Now().Add(bodyGrace))`.

  ```go
  ran := make(chan struct{})
  stopWatch := context.AfterFunc(d.stop, func() { defer close(ran); _ = rc.SetReadDeadline(time.Now().Add(bodyGrace)) })
  … đọc thân …
  if !stopWatch() {
  	<-ran // hàm đã chạy hay đang chạy: chờ xong rồi mới xoá, không thì hạn đặt sau cùng huỷ lời chờ Kafka
  	if err == nil { _ = rc.SetReadDeadline(time.Time{}) }
  }
  ```

  `net/http` cũng tự gỡ hạn đọc khi thân vừa hết, nên phần gỡ ở đây chỉ có tác dụng khi lệnh đóng tới **đúng lúc** thân vừa đọc xong; `TestIngest_ShutdownAsBodyEnds` dựng lại khe đó.

  Thân tới đủ thì đi tiếp bình thường và **được nhận 200**. Chưa đủ sau 3 giây, mà cổng đang tắt, thì 503 `shutting down`. 3 + 10 giây chờ Kafka vẫn dưới 15.
- Yêu cầu chờ Kafka nghẽn nhận 503 sau tối đa 10 giây như hôm nay. Không đường nào trả 200 khi Kafka chưa xác nhận (INV-01).
- **SSE.** `StopStreams` đã gắn vào `RegisterOnShutdown`, chạy ở giây 8. Không đóng sớm hơn: ở giây 0 HAProxy còn gửi trình duyệt về đúng `api` này. `EventSource` tự nối lại, rơi vào `api` kia, đọc tiến độ từ PostgreSQL.
- `api` dùng `httpDrain` 10 giây, xong ở giây 18. Không đổi.

**Flush không xong:** lỗi trả về là `drain ingest queue: N records (M bytes) not confirmed by kafka: …`. `publish.Publisher` thêm `Pending() (records int, bytes int64)`, đọc `inflight` và tổng đang giữ. Với HTTP, các bản ghi đó chưa từng được trả 200; với syslog và UDP là mất.

**Ctrl+C lần hai** vẫn không cắt ngang, như hôm nay. Chạy tay ở kiểu `lab` mà không muốn chờ thì đặt `SIEM_SHUTDOWN_DRAIN_DELAY=0s`.

### 3.6 Đóng êm một kết nối syslog (ticket 13)

```go
// closeGently báo cho người gửi là siem-go thôi gửi, rồi để vòng đọc đọc nốt tối đa grace. Không chặn. Gọi lần hai thì
// không làm gì. reason là nhãn của số đo: closeAge hay closeShutdown.
func (c *openConn) closeGently(reason string, grace time.Duration)
```

Làm theo thứ tự này:

1. Huỷ `taking`. Từ đây vòng đọc không chờ hạn mức nữa.
2. `CloseWrite` của **socket bên dưới**: cửa TLS gọi trên `tc.NetConn()`, cửa TCP gọi trên `raw`. Không gọi `tls.Conn.CloseWrite` (mục 3.0).
3. `SetReadDeadline(now + grace)`.
4. Hẹn `grace` rồi huỷ `alive`, để thức dậy cả vòng đọc đang chờ hàng đợi hay chờ chỗ.

Lỗi ở bước 2 (bên kia đã đi, hay lớp dưới không có `CloseWrite`) thì vẫn làm tiếp bước 3, 4.

**Cấu hình TLS của cửa syslog thêm `SessionTicketsDisabled = true`**, đặt ở `gateway.go` lúc dựng `syslogTLS`, không đặt trong `tlsconf`: cửa HTTP vẫn cần ticket.

| Được | Mất |
|---|---|
| rsyslog thấy lời báo đóng; 0 mất trên 75.000 dòng thay vì 270 trên 25.000 | Dòng TLS kết thúc không có `close_notify`. Bên gửi chặt chẽ có thể ghi một cảnh báo "bị cắt". siem-go không gửi dữ liệu nào xuống, nên không có gì để bị cắt thật |
| Mỗi kết nối bắt tay đầy đủ, nên luôn trình chứng chỉ | Tốn thêm một bắt tay đầy đủ mỗi lần nối lại, khoảng một lần mỗi giờ |

**Vòng đọc.** Ba chỗ chặn, mỗi chỗ nhìn đúng một context:

```go
func (g *Gateway) readStream(ctx context.Context, c *openConn, s stream, fail context.CancelCauseFunc) {
	if kafkax.Await(c.taking, g.ready) != nil { return } // chưa đọc gì nên không bỏ gì
	stop := context.AfterFunc(ctx, func() {
		if errors.Is(context.Cause(ctx), kafkax.ErrTopicRecreated) { c.cut(); return } // hàng đợi đã hỏng: đọc thêm là vứt
		c.closeGently(closeShutdown, shutdownRead) // 5 giây
	})
	defer stop()
	for index := uint64(0); ; index++ {
		if c.taking.Err() == nil {
			_, err := g.quota.Wait(c.taking, c.source)           // LLD 15b; bỏ qua khi đang đóng êm
			if err != nil && c.alive.Err() != nil { return }      // bị cắt hẳn. Chỉ bắt đầu đóng êm thì đi tiếp
		}
		if g.fill.Wait(c.alive) != nil { return }                 // hàng đợi đầy thì vẫn không đọc, kể cả đang đóng
		f, err := r.Next()                                        // hạn đọc do closeGently đặt
		…
		if g.pub.PublishWait(c.alive, rec, …) != nil { return }
	}
}
```

- **`ctx` không còn cắt thẳng vòng đọc.** Hôm nay nó đặt hạn đọc về quá khứ, nên mọi dòng còn trong bộ đệm TCP mất ngay. Nay nó chỉ khởi động `closeGently`.
- `onPublished` vẫn nhận `ctx` của cổng, vì nó hỏi `context.Cause` để biết topic bị tạo lại.
- `alive` tạo bằng `context.WithCancel(context.WithoutCancel(ctx))`, nếu không nó chết cùng `ctx`.
- Chưa viết ticket 08 thì dòng `quota.Wait` chưa có; phần còn lại không đổi.
- Mọi đường thoát gọi `framing.Reader.Close()` khi ticket 11 đã có (LLD 15b mục 3.10).

**Producer đóng sau cùng.** `Gateway.Run` giữ nguyên trình tự `wg.Wait()` → `producer.Flush` → trả về; `Close` mới đóng producer. Vòng đọc nằm trong `wg`, mà mọi chỗ chặn của nó đều nhìn `alive`, nên sau 5 giây không còn ai gọi `PublishWait`.

**Ví dụ**, tắt lúc rsyslog đang gửi 1.000 dòng/giây qua TLS:

```text
t = 8,000   FIN tới HAProxy, HAProxy chuyển FIN cho rsyslog
t = 8,00x   rsyslog đã ghi tới dòng 5.020; siem-go mới đọc tới 5.000
            dòng 5.001 … 5.020 tới sau FIN → vẫn đọc, vẫn vào Kafka      ← hôm nay mất 20 dòng này
t = 8,01    rsyslog ngó socket, thấy đóng → nối lại qua HAProxy, sang ingest khác, gửi từ 5.021
            siem-go đọc được EOF → drained{outcome="peer_closed"}
```

Người gửi lờ đi thì hết hạn, siem-go đóng hẳn, dòng nó ghi sau đó mất: `outcome="timeout"`.

Bên kia chỉ nhận ra lúc nó **gửi lần kế**. Một rsyslog đang im thì luôn kết thúc bằng `timeout`, và không mất gì: đã thử, 0 mất.

### 3.7 Tuổi của kết nối (ticket 13)

- Lúc vào sổ: `retireAt = now + 48 phút + ngẫu nhiên [0, 24 phút)`, bằng `math/rand/v2`. `Gateway` giữ hàm `lifetime func() time.Duration` để test thay.
- Vòng quét thấy quá `retireAt`:

| Lúc đó | Làm gì |
|---|---|
| `policy.Recycle(source)` là false | Bốc `retireAt` mới, không đóng. Bật lại công tắc thì kết nối đóng rải trong tối đa 72 phút, không dồn một lúc |
| Hàng đợi đang đóng (`fill.Open()` là false) | Để lượt quét sau. Đóng lúc không được đọc là chắc chắn mất phần đang nằm trong bộ đệm |
| Còn lại | `closeGently(closeAge, 30 giây)` |

- Công tắc đọc lúc tới tuổi, nên đổi khi kết nối đang mở có tác dụng ngay ở lần xét kế. **Lúc tắt tiến trình thì không hỏi công tắc.**
- `Policy.Recycle func(sourceID string) bool` do LLD 15b khai; nil là true. Cột `siem.sources.syslog_recycle` và trường `NoRecycle` vào cùng ticket 08. Cờ `siemctl`, trường REST, ô trên web viết ở ticket 13, theo hợp đồng của LLD 15b.
- Kết nối đang đóng êm vẫn nằm trong sổ và vẫn tính vào 256. Một nguồn nối lại 256 kết nối cùng lúc khi 256 cái cũ chưa đóng hẳn thì bị từ chối tạm; tuổi ngẫu nhiên làm ca đó không xảy ra vì tuổi.
- Kiểu `single` cũng làm vậy dù chỉ có một `ingest`: G3C-10 chốt mọi kết nối.

### 3.8 `loggen -no-retry` (ticket 14)

```bash
loggen -url https://<địa chỉ ảo>:8444/ingest -token-file t -ca-file ca.crt -rate 1000 -duration 120s -ledger so.jsonl -no-retry
```

- Cờ `-no-retry` cần `-url`, và không đi cùng `-resend` lớn hơn 1. `HTTPConfig.NoRetry bool`.
- Mỗi lô gửi **đúng một yêu cầu**. Lỗi loại nào cũng đếm rồi sang lô kế, kể cả 401 hay sai chứng chỉ; không dừng ở lỗi đầu, không chờ `Retry-After`.
- **Chặn `http.Transport` tự gửi lại:** đặt `req.GetBody = nil`. Giữ header `Idempotency-Key`, vì nó là mã lô. Không có `GetBody` thì với HTTP/1.1, Transport cũng thôi tự đổi kết nối khi chưa ghi byte nào (đã đọc mã Go 1.27.5, `shouldRetryRequest`): kết nối rảnh vừa bị bên kia đóng thành một lỗi `broken`. Đó là số đếm chặt hơn, không phải nhẹ hơn.
- Kết nối vẫn được dùng lại, như người gửi thật. Tắt keep-alive là bỏ mất đúng ca dễ lỗi nhất.

`HTTPStats` thêm `Failed int` và `FailedBy map[string]int`. Mỗi yêu cầu lỗi vào đúng một loại. Câu trả lời khác 200 xếp theo mã, kể cả khi thân của nó đọc dở:

| Loại | Khi nào |
|---|---|
| `connect` | Chưa nối được: từ chối, hết hạn nối, bắt tay TLS hỏng |
| `timeout` | Đã nối, quá `-write-timeout` |
| `broken` | Đã nối, đứt trước khi có trọn câu trả lời |
| `429`, `5xx`, `4xx` | Theo mã trả lời |
| `bad_reply` | 200 mà thân không đúng số dòng, hay một mã dưới 400 khác 200 (202, 301) |

Dòng tổng kết `loggen stopped` thêm `failed=0` và một khoá `failed.<loại>` cho mỗi loại khác 0. Bài drill đọc `failed`, rồi tự in "yêu cầu lỗi 0".

Lô đang bay lúc hết `-duration` được chờ trả lời như hôm nay. Lô bị huỷ vì người chạy bấm Ctrl+C không tính là lỗi.

| Mã thoát | Nghĩa |
|---|---|
| 0 | Không yêu cầu nào lỗi |
| 1 | Như hôm nay: tham số sai, sổ không ghi được, lỗi khác |
| 3 | Chỉ ở `-no-retry`: chạy trọn, có ít nhất một yêu cầu lỗi |

Sổ `-ledger` giữ nghĩa cũ: chỉ ghi lô đã nhận 200. Nhờ vậy đối soát vẫn đúng khi có yêu cầu lỗi. Không có `-no-retry` thì không dòng mã nào đổi đường chạy.

## 4. Dữ liệu

Tài liệu này không thêm bảng, cột, topic hay trường nào. Cột của công tắc ở LLD 15b.

Một giá trị đổi cách ghi: `PeerAddr` của lô HTTP qua proxy là `ip:0`. Không ai đọc nó ngoài test.

## 5. Trần

| Trần | Số | Chạm thì |
|---|---|---|
| Kết nối mỗi cửa | 1.024 (không đổi) | Nằm ở hàng đợi của hệ điều hành |
| Kết nối của một nguồn, mỗi cửa syslog, mỗi `ingest` | 256 | Đóng ngay sau khi biết nguồn; đếm, WARN |
| Header PROXY | 4.096 byte, 5 giây từ lúc Accept | Đóng, đếm |
| `trusted_proxies` | 16 mục, mỗi mục một địa chỉ | Không khởi động |
| Khoảng chờ khi tắt | 0 hay 8 giây | |
| Thân đang đọc dở lúc đóng cổng | 3 giây | 503 |
| Tắt cửa HTTP | 15 giây (`ingest`), 10 giây (`api`) | Cắt kết nối; không có 200 nào được gửi |
| Đọc nốt syslog | 5 giây lúc tắt, 30 giây khi tới tuổi | Đóng hẳn; dòng đến sau mất |
| Cửa và hàng đợi | 18 giây từ lúc huỷ | Trả lỗi nêu số bản ghi còn lại |
| Cả tiến trình | 30 giây từ SIGTERM | Mã thoát 1 |
| Tuổi kết nối syslog | 48–72 phút | Đóng êm |
| Dòng WARN | Một dòng mỗi phút cho mỗi loại (mỗi nguồn với `source_limit`) | Số đo vẫn đếm đủ |

## 6. Khi lỗi

| Chuyện | Điều gì xảy ra |
|---|---|
| Quên khai `ingest.trusted_proxies` mà HAProxy gửi header | Mọi kết nối syslog qua nó bị đóng. Cửa TLS: `reason="stranger"`, WARN nêu địa chỉ HAProxy. Cửa TCP: địa chỉ HAProxy chưa khai cho nguồn nào nên bị đóng trước khi đọc, và hiện ở trang nguồn là địa chỉ lạ; lỡ khai nó cho một nguồn thì thành `stranger`. HTTP vẫn nhận, nhưng log ghi địa chỉ HAProxy |
| Khai mà HAProxy thiếu `send-proxy-v2` | Syslog bị đóng, `malformed`. Không bao giờ lấy nhầm địa chỉ HAProxy làm danh tính |
| HAProxy bị chiếm | Khai được địa chỉ tuỳ ý cho **syslog TCP thường** (danh tính yếu, T-35) và cho log HTTP. Không giả được nguồn TLS: chứng chỉ do `ingest` kiểm. Token HTTP thì đọc được (G3C-1, TD-142) |
| PostgreSQL chết | Vòng quét không đóng ai. Kết nối gửi tiếp vẫn nhận theo bản chụp cũ, như hôm nay. Lúc tắt: dòng nhịp sống tự hết hạn, việc ghi nốt số đếm mất 2 giây |
| Kafka nghẽn đúng lúc tắt | HTTP: 503 sau tối đa 10 giây. Syslog: vòng đọc dừng ở `alive`. `Flush` hết hạn ở giây 26, mã thoát 1, lỗi nêu số bản ghi |
| `SIGKILL` | Như mất điện: HTTP chưa trả 200 thì người gửi gửi lại; syslog đang bay thì mất |
| HAProxy chưa kịp loại máy ở giây 8 | Kết nối mới bị từ chối; HAProxy có thử lại sang máy khác hay không là của LLD 15 |
| Người gửi lờ FIN | Hết 5 hay 30 giây thì cắt; `outcome="timeout"` |
| Bản chụp nói nguồn đã mất, thật ra là lỗi của bản chụp | Kết nối bị đóng, người gửi nối lại và bị từ chối tới khi bản chụp đúng. Như hôm nay |

## 7. Quan sát

| Số đo | Nhãn | Nghĩa |
|---|---|---|
| `siem_ingest_proxy_rejected_total` | `door`; `reason`: `stranger`, `malformed`, `family`, `too_long`, `timeout` | Kết nối đóng vì header PROXY. `stranger` tăng là có người giả làm HAProxy, hay quên khai |
| `siem_ingest_forwarded_invalid_total`, `siem_api_forwarded_invalid_total` | | Yêu cầu từ proxy đã khai mà thiếu hay hỏng `X-Forwarded-For`. Hai tên vì `-target=all` dùng chung một sổ đăng ký |
| `siem_syslog_closed_total` | `door`; `reason`: `source_limit`, `identity`, `age`, `shutdown` | siem-go chủ động đóng. `identity` cũng đã có ở `siem_ingest_auth_rejected_total`, kèm verdict |
| `siem_syslog_drained_total` | `door`; `outcome`: `peer_closed`, `timeout`, `cut` | Kết cục của mỗi lần đóng êm. `cut`: kết thúc khi khung còn dở |

`siem_ingest_framing_errors_total` không tăng vì khung dở lúc đang đóng êm: đó không phải lỗi của nguồn.

Log:

- INFO `shutting down`, có `delay`; INFO `stopped` đang có, kèm thời gian.
- INFO lúc mở cổng nêu số proxy đã khai.
- WARN theo mục 3.2, 3.3, 3.4. Không dòng nào mang nội dung log, token, hay byte của header hỏng.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `internal/platform/config` | Ba khoá của mục 3.1 | 03 thêm hai khoá danh sách; 12 thêm khoảng chờ |
| `internal/platform/clientaddr` (mới) | Mục 3.2 | 03 |
| `internal/ingest/server.go`, `internal/api/service.go` | Bọc `clientaddr.Handler` | 03 |
| `internal/platform/proxyproto` (mới) | Mục 3.3 | 04 |
| `internal/platform/connlimit` | `conn.CloseWrite` | 04 |
| `internal/ingest/gateway.go` (`syslogListener`, chỗ dựng `plain`) | Một hàm `wrapSyslog(l, door)` cho cả hai cửa | 04 |
| `internal/ingest/conn.go`, `plain.go` | `ReadHeader` ở đầu `serve`, `servePlain` | 04 |
| `internal/ingest/conns.go` (mới) | Sổ, vòng quét; `check` và `reject` thay `recheck` | 10 |
| `internal/app/app.go` | `Target.Drains`, khoảng chờ, thứ tự context | 12 |
| `internal/platform/health` | `Draining`, `CloseWhenDraining` | 12 |
| `internal/ingest/http.go` | `readBody` | 12 |
| `internal/ingest/gateway.go` (`drainTimeout`), `publish/publish.go` (`Pending`) | 18 giây; lỗi nêu số còn lại | 12 |
| `internal/ingest/conns.go`, `conn.go` (`readStream`, `endOfStream`) | `closeGently`, hai context, tuổi | 13 |
| `internal/ingest/gateway.go` (`syslogTLS`) | `SessionTicketsDisabled` | 13 |
| `internal/siemctl/source.go`, `internal/api`, `internal/web` | Công tắc, theo LLD 15b mục 3.8 | 13 |
| `internal/loggen/http.go`, `cmd/loggen/main.go` | `-no-retry` | 14 |
| `docs/kien-truc.md` (bảng gói), `docs/mo-hinh-de-doa.md` (T-30, T-35) | Hai gói mới; T-30 chuyển sang đã có | 03, 04 |
| `docs/no-ky-thuat.md`, bài học 30 của giai đoạn 1 | Trả TD-33; bài đang nói trần chung | 10 |

**Làm song song.** Thứ tự chặn của ticket là 04 → 10, 07 → 12, và 04 cùng 12 → 13. Để ít giẫm nhau:

- **03 với 04:** chỉ chung `config.go` và `internal/ingest/gateway.go`. 04 cần khoá `ingest.trusted_proxies` và `ParseProxies`, nên **03 vào trước với commit đầu chỉ gồm config và `ParseProxies`**.
- **10 với 12:** không chung hàm nào. 10 tạo `openConn` đủ trường như mục 3.4, nhưng `taking` và `alive` cùng bị huỷ khi `ctx` huỷ: hành vi lúc tắt chưa đổi.
- **12 với 03, 04:** cùng sửa chỗ dựng `http.Server`; ai sau thì thêm một lớp bọc.
- **13** chỉ thay ruột: nội dung `AfterFunc` của `readStream`, và một nhánh của vòng quét.
- **08, 09 của LLD 15b** sửa `ingest.New`, `httpDoor.handle` và `readStream`. 09 và 13 cùng sửa vòng đọc: ai sau thì theo đoạn mã ở mục 3.6.
- **14** chỉ đụng `loggen` và script; viết được ngay.

**Bài đang có phải sửa:**

| Bài | Vì sao |
|---|---|
| Mọi bài dựng tiến trình `ingest`, `api` hay `all` với kiểu `lab` (`internal/e2e`, `internal/app/*_integration_test.go`, `test/benchsearch`) | Mỗi lần tắt chậm thêm 8 giây. Đặt `SIEM_SHUTDOWN_DRAIN_DELAY=0s` ở hàm dựng env chung; chỉ bài của ticket 12 bỏ dòng đó |
| `TestIngest_GracefulStop`, `TestIngest_SlowBodyOverTLS_T22` (ca tắt) | Thân dở nhận 503 sau 3 giây, không phải ngay |
| `TestSyslogTCP_ShutdownCloses`, `TestSyslog_HalfHandshakeAndStop_T22`, và bài còn mở kết nối syslog lúc dừng cổng | Bài đầu chậm thêm tới 5 giây; hạn 15 giây của nó vẫn đủ. Bài khác nên đóng kết nối trước khi dừng |
| `config_test.go` | Mặc định theo kiểu cài |

## 9. Test

| Bài | Kiểm | Ticket |
|---|---|---|
| `TestParseProxies` | Bảng: địa chỉ, `/32`, `/128`, IPv4 gói trong IPv6, `/24`, tên máy, zone, 17 mục | 03 |
| `TestHandler_LastHopOnly` | Nhiều dòng, nhiều phần tử, có cổng, IPv6, hỏng, thiếu; danh sách rỗng thì request không bị sao chép | 03 |
| `TestIngest_ForwardedForFromStranger_T30` | Từ nơi chưa khai: header bị bỏ qua | 03 |
| `TestLogin_LimiterSeesClientBehindProxy_T30` | Hai client sau một proxy: người này bị chặn, người kia đăng nhập được | 03 |
| `FuzzLastHop_T30` | Phần trước phần tử cuối không bao giờ đổi kết quả | 03 |
| `TestHandler_WarnsOncePerMinute_T17` | `synctest`: đếm đủ, một WARN mỗi phút, không chép nội dung header | 03 |
| `TestIngest_TrustedProxies_T30` | Khoá cấu hình tới cửa HTTPS thật rồi vào `RawRecord`; không khai thì như trước | 03 |
| `TestE2E_AnyAPIInstance` | Hai `api`, mỗi yêu cầu sang bản kia: đăng nhập hai bước, đặt câu, xem tiến độ, huỷ | 03 |
| `TestListener_TrustedHeader`, `TestListener_LocalCommand` | IPv4, IPv6, có TLV; byte sau header còn nguyên | 04 |
| `TestListener_SlowHeaderDoesNotBlockAccept` | `synctest`: kết nối thứ hai được phục vụ ngay; cái đầu đóng ở giây 5 | 04 |
| `TestListener_UntrustedHeaderClosed_T30` | Đóng, đếm một lần, không đọc byte thứ 13 | 04 |
| `TestConn_KeepsCallerDeadline` | Hạn đọc người gọi đặt trước và trong lúc chờ header đều được giữ | 04 |
| `TestConn_PartialSignature` | Giống một phần rồi khác; giống một phần rồi EOF: không mất byte nào | 04 |
| `FuzzReadHeader` | Mục 3.3 | 04 |
| `TestListener_BadHeaderClosed` | Mỗi dòng của bảng mục 3.3 một ca: đóng ngay, đếm một lần, đúng lý do | 04 |
| `TestConn_ReadHeaderCancelled` | Tắt lúc đang chờ header: thôi chờ ngay, không đếm | 04 |
| `TestSyslog_StrangerProxyHeader_T30` | Không khai proxy nào: vẫn đóng, đếm đủ, WARN một dòng mỗi phút | 04 |
| `TestSyslogTLS_PeerFromProxyHeader_T30` | Header trước bắt tay thật; nguồn vẫn từ chứng chỉ | 04 |
| `TestSyslogTCP_IdentityFromProxyHeader_INV03` | Nguồn khai theo địa chỉ nhận đúng; header hỏng thì 0 bản ghi | 04 |
| `TestSyslog_PerSourceLimit` | Trần hạ còn 2: cái thứ ba của nguồn A đóng, nguồn B vẫn vào; đóng một cái thì A vào lại được | 10 |
| `TestSyslog_IdleConnClosedOnRevoke_INV09` | Cả hai cửa; không gửi byte nào; đóng trong 10 giây | 10 |
| `TestSyslog_UnsureKeepsIdleConn_INV15` | `Unsure` kéo dài: không đóng | 10 |
| `TestRun_DrainDelayKeepsAccepting` | `synctest`: giây 5 vẫn 200 kèm `Connection: close`, giây 9 cổng đóng | 12 |
| `TestRun_FailureSkipsDrainDelay`, `TestRun_TargetDiesWhileDraining` | Không chờ; lỗi được trả về | 12 |
| `TestRun_DrainDelayWhere` | Kiểu cài nào, target nào chờ: `single` với `-target=all` là đúng 0 giây | 12 |
| `TestProcess_LeavingAtOnce`, `TestProcess_Watchers` | `leaving` chạy ở giây 0, kể cả khi tắt vì lỗi; watcher trả `nil` không cắt ngắn khoảng chờ | 12 |
| `TestRun_StreamDoesNotHoldShutdown` | Hai `api` thật (`internal/e2e`): SSE sống suốt khoảng chờ, đóng cùng cổng, nối lại được vào `api` kia; thoát dưới 30 giây | 12 |
| `TestIngest_SIGTERMUnderLoad_INV01` | Tiến trình thật, `SIGTERM` thật, tám người gửi không gửi lại: không lỗi nào trong khoảng chờ; đối soát từng dòng đã trả 200 với `ingest.raw` | 12 |
| `TestIngest_SIGTERMWhileKafkaStalled_INV01` | Tiến trình thật, Kafka nghẽn: thoát dưới 30 giây, mã khác 0, nêu đúng số bản ghi | 12 |
| `TestIngest_ShutdownAsBodyEnds` | Lệnh đóng tới đúng lúc thân vừa xong: không còn hạn đọc nào | 12 |
| `TestIngest_ShutdownWhileKafkaStalled_INV01` | Mọi trả lời là 503; lỗi của `Run` nêu số bản ghi | 12 |
| `TestIngest_SlowBodyAtShutdown` | Thân xong ở giây 2 thì 200; không bao giờ xong thì 503 ở giây 3 | 12 |
| `TestConn_HalfCloseReadsPendingLines` | TCP và TLS, qua đủ lớp bọc, socket thật: client ghi thêm **sau khi** đọc được EOF, dòng đó vào Kafka | 13 |
| `TestSyslogTLS_HalfCloseIsBareFIN` | Client đọc thẳng từ socket sau bắt tay: byte đầu tiên thấy được là EOF, không phải một bản ghi TLS | 13 |
| `TestConns_AgeIsSpread` | `synctest`, 200 kết nối: đều đóng trong 48–72 phút, không phút nào quá 20 cái | 13 |
| `TestConns_RecycleOff` | Tắt công tắc: 3 giờ vẫn mở; tắt tiến trình thì đóng êm; bật lại thì đóng trong 72 phút | 13 |
| `TestHTTPSender_NoRetry` | Mỗi loại lỗi một ca; máy chủ thấy đúng một yêu cầu cho mỗi lô, kể cả khi kết nối dùng lại bị đứt | 14 |
| `BenchmarkConn_ReadDirect` | Lớp bọc sau lần đọc đầu không cấp phát | 04 |

Bài tay, ghi số vào `docs/nghien-cuu/`: rsyslog thật với **siem-go thật**, TCP và TLS, ít nhất ba lần đóng (ticket 13); kết nối im hơn hai giờ qua HAProxy (ticket 04).

`TestSyslogTLS_HalfCloseIsBareFIN` giữ một điều dễ bị "sửa cho đúng": người đọc mã sau này sẽ muốn gọi `tls.Conn.CloseWrite`. Comment của `closeGently` phải nói lý do và trỏ về mục 3.0.

## 10. Phương án đã loại

| Câu | Loại | Vì sao |
|---|---|---|
| Đóng êm TLS | `tls.Conn.CloseWrite`, có hay không kèm FIN | rsyslog không thấy: mất 270 dòng trên 25.000 |
| Địa chỉ HTTP | Cất vào context, mỗi chỗ tự đọc | Sáu chỗ phải nhớ; quên một chỗ là một lỗ T-30 |
| | Tin phần tử đầu của `X-Forwarded-For` | Client tự đặt được |
| | PROXY protocol cho cả cửa HTTP | HAProxy dùng lại một kết nối cho nhiều client ở L7 |
| | Từ chối yêu cầu có header hỏng | Một dòng cấu hình sai làm ngừng nhận log |
| `trusted_proxies` nhận cả dải | Nới tới `/24` | Kế hoạch ghi "từng máy"; cả dải thì gồm luôn gateway của mạng Docker |
| Đọc header PROXY | Trong `Accept` | Một người gửi chậm chặn mọi người |
| | Thư viện `go-proxyproto` | Khoảng 150 dòng, và là thứ nên tự viết (`docs/plan.md` mục 8) |
| Thu quyền | Huỷ từng kết nối từ bản chụp nguồn | `identity.Directory` phải có đường báo ngược; quét 1.024 mục trong bộ nhớ mỗi giây rẻ hơn |
| Trần theo nguồn | Cho chờ thay vì đóng | Kết nối chờ vẫn chiếm chỗ trong 1.024 |
| Khoảng chờ | Ngủ trong từng target | `-target=all` chờ nhiều lần; app không biết đang ở bước nào |
| | `SetKeepAlivesEnabled(false)` | Đóng kết nối rảnh đúng lúc HAProxy có thể dùng nó |
| | Chờ cả khi tắt vì lỗi | Giữ một tiến trình hỏng nhận việc thêm 8 giây |
| Ctrl+C lần hai cắt ngay | | Một tín hiệu lặp từ trình quản lý sẽ bỏ hàng đợi syslog |
| `loggen` không gửi lại | Dùng công cụ tải HTTP có sẵn | Không có sổ để đối soát từng bản ghi |

## 11. Nợ và việc còn mở

- Ba `api` trở lên: trần 16 câu của `siem_search` không đủ (mục 3.2). Xem lại khi thêm `api`.
- Thiết bị khác rsyslog có hiểu FIN trần không thì chưa biết. Công tắc theo nguồn là đường thoát.
- Kết nối đang chờ vì hàng đợi đầy quá lâu thì không được chia lại tới khi hàng đợi mở.
- Thân dài hơn 3 giây sau giây 8 nhận 503. Người gửi tốt gửi lại cùng mã lô; `loggen -no-retry` đếm là một lỗi. Gặp thì tăng khoảng chờ, không tăng 3 giây.
- HAProxy mặc định chào HTTP/2 với client ở chặng ngoài; `ingest` và `api` vẫn chỉ thấy HTTP/1.1.

**LLD 15 phải khớp:**

- `option forwardfor` **không** kèm `if-none`, sau khi xoá header client gửi; giữ nguyên `Host`.
- Syslog: `send-proxy-v2` và `check port 9464`. Thiếu `port` thì mỗi lần hỏi là một bắt tay hỏng ở cửa syslog.
- **Không** đặt `on-marked-down shutdown-sessions`: máy bị đánh dấu chết ở giây 6, và HAProxy sẽ cắt thẳng kết nối syslog trước khi siem-go kịp đóng êm ở giây 8.
- `timeout client-fin`, `timeout server-fin` không đặt, hoặc lớn hơn 30 giây; `timeout tunnel 2h`.
- `trusted_proxies` khai đúng địa chỉ cố định của hai container HAProxy.
- Chứng chỉ của cả hai `api` mang địa chỉ ảo. `stop_grace_period: 35s`.
- Drill đọc `failed` ở dòng `loggen stopped`, và mã thoát 3. Ca phải đỏ đặt `SIEM_SHUTDOWN_DRAIN_DELAY=0s`.

**LLD 15b phải khớp:** `Leave()` không chặn; `Policy.Recycle`; vòng đọc theo mục 3.6. Hai điều 15b đòi đã có: context riêng cho từng kết nối (`alive`), cờ đang đóng êm (`taking`).

## 12. Cần ddevtk xem

Không mục nào yếu hơn điều đã chốt ở mục 9 của kế hoạch, và không mục nào cần ADR mới. Những chỗ khác lời kế hoạch:

| Chỗ | Kế hoạch | Ở đây | Cái mất |
|---|---|---|---|
| Khoá khoảng chờ | `shutdown.drain_delay` | `shutdown_drain_delay` | Không |
| Đóng êm TLS | "Đóng chiều gửi" | Chỉ FIN, không `close_notify`; tắt session ticket ở cửa syslog | Bên gửi chặt chẽ có thể ghi cảnh báo; mỗi giờ thêm một bắt tay đầy đủ |
| Hạn đẩy hàng đợi | Giây 20–25 | Tới giây 26, tính từ lúc đóng cổng; hằng số giảm từ 20 xuống 18 giây | Kiểu `single` mất 2 giây đẩy hàng đợi khi Kafka rất chậm |
| Thân đang đọc dở lúc tắt | "Đặt hạn đọc" | 3 giây, trước đây cắt ngay | Không |

**Nên biết:** trần 256 tính theo **nguồn**. Một nguồn khai cả dải địa chỉ, với hơn 256 thiết bị cùng nối syslog TCP vào một `ingest`, sẽ có thiết bị bị từ chối. Cách tránh là khai thành nhiều nguồn.
