# Giai đoạn 5: Khoá kín, cài được, biết giới hạn

**Trạng thái:** Nháp để grill (23/12/2026). Chưa có mã.

**Cần xong trước:** giai đoạn 4, nhất là 4.4 (PostgreSQL ba bản) và 4.7 (nền triển khai). Dùng lại 2.3–2.5 (xuất Parquet, sao lưu, khôi phục) và 3B.10 (cài bằng một lệnh).

**ADR:** [0005](../adr/0005-mot-binary-nhieu-target.md), [0016](../adr/0016-mot-schema-postgresql.md), [0021](../adr/0021-kafka-la-diem-ben.md), [0026](../adr/0026-tang-luu-tru-va-sao-luu.md), [0029](../adr/0029-can-bang-tai-va-san-sang.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md), [0032](../adr/0032-cai-xong-la-dung-duoc.md). **Tag khi xong:** `v0.5.0`.

## 1. Xong thì bạn làm được gì

- Chép một tệp khoảng 0,7 GB sang máy không có mạng, gõ một lệnh, 30 phút sau có siem-go chạy với đủ luật, parser, GeoIP.
- Ai vào được mạng nội bộ mà không có chứng chỉ thì không đọc, không ghi được gì. Tiến trình nào chỉ chạm được đúng topic của nó.
- Đổi chứng chỉ khi hệ đang chạy, không mất log.
- Trả lời được "máy này chịu bao nhiêu log một giây" bằng số đã đo, và "mất cả máy thì bao lâu chạy lại" bằng số đã bấm giờ.

Giai đoạn này không thêm tính năng nào cho người trực. Kết quả trong mọi khối lệnh của tệp này là **dự kiến**, chưa chạy.

```sh
sha256sum -c SHA256SUMS                      # mọi dòng OK
./siemctl install --bundle . --profile single
#   máy: 8 luồng, 16 GB RAM, đĩa trống 120 GB                 đạt
#   Docker 29.x                                               đạt
#   đĩa Kafka có mã hoá                                       CẢNH BÁO: không
#   nạp 4 image                                               4/4 khớp mã trong bundle.json
#   tạo 2 CA, cấp 11 chứng chỉ                                hết hạn sau 90 ngày
#   gửi sự kiện thử                                           tìm thấy sau 3 giây
#   gói khôi phục: khoi-phuc.siemkit                          CHÉP RA NGOÀI MÁY NÀY

./siemctl cert status
#   normalizer     nội bộ    còn 89 ngày    đang dùng: đúng bản trên đĩa
./siemctl cert renew --all                   # tải vẫn chạy, 0 yêu cầu lỗi
./siemctl doctor                             # hạn chứng chỉ, quyền Kafka, đĩa, phiên bản
```

## 2. Hôm nay có gì

| Có trong mã | Còn thiếu |
|---|---|
| `internal/ingest/gateway.go`, hàm `serverTLS`: syslog TLS từ 1.2 trở lên, bắt buộc chứng chỉ client | Chứng chỉ và CA nạp một lần lúc `New`; đổi là phải khởi động lại |
| `internal/platform/kafkax`: producer `acks=all`, consumer tự commit bằng tay | `Config` chỉ có `Brokers` và `ClientID`. Không TLS, không quyền |
| `internal/storage/chquery/internal/chconn`: mở kết nối bằng tài khoản và mật khẩu | `Options` không có TLS |
| `internal/platform/pgdb`: mở pool từ DSN, che mật khẩu trong lỗi | Lab đang dùng `sslmode=disable` |
| `internal/platform/testkit/pki.go`: tạo CA và cấp chứng chỉ bằng `crypto/x509`, khoá PKCS#8 | Chỉ cho test. Việc cấp thật nằm ở `scripts/lab-certs.sh`, gọi `openssl`, khoá CA trong thư mục lab (TD-07) |
| `internal/platform/errclass`: phân loại lỗi theo kiểu | Lỗi "không có quyền" của Kafka và lỗi kiểm chứng chỉ đều ra `Bug`, tức dừng việc, không thử lại |
| `internal/siemctl`: một lệnh `migrate up`, `migrate down` | Chạy bằng tài khoản quản trị của cả hai kho (TD-11) |
| `internal/app`: cổng quản trị có `/healthz`, `/readyz`, `/metrics` | Không có `pprof` |
| `deploy/lab/compose.yaml`: image ghim digest | Kafka `PLAINTEXT` ở cả ba cổng; chưa có Dockerfile, chưa có image của siem-go |
| `loggen`: ghi ra màn hình, tệp, hoặc syslog TLS; sáu benchmark ở đường nóng | Chưa gửi HTTP (khối 1.4), chưa tự tăng tải; benchmark chưa có mốc để so (F-05 bắt đầu ở giai đoạn 1) |

## 3. Làm và không làm

**Làm:**

- TLS hai chiều và phân quyền giữa siem-go, Kafka, ClickHouse, PostgreSQL, gồm cả giữa các bản sao của từng hệ.
- Một chỗ cấp, đổi và canh hạn chứng chỉ. Trả TD-07, TD-11.
- Bộ cài không cần mạng cho `single`, và cho `cluster` thử bằng container.
- Đo tới khi gãy, giữ một giờ, dựng lại từ sao lưu, và biên bản cho từng lần.

**Không làm:**

| Việc | Ở đâu |
|---|---|
| Chữ ký của bộ cài, danh sách thành phần, giấy phép nội dung | 6.6 |
| Gói nội dung có chữ ký, cập nhật luật rời binary | Sau 1.0 ([ADR-0008](../adr/0008-goi-noi-dung-co-chu-ky.md)) |
| Thử ba máy thật, đo 1.000 và 3.000 EPS khi thiếu một máy | 7.1, 7.2 |
| Đăng nhập, quyền của người dùng | Đã xong ở 3A.1, 3A.2 |
| Thu hồi chứng chỉ bằng CRL hay OCSP | Không làm: bỏ quyền Kafka, hoặc xoá nguồn khỏi bảng nguồn, là chặn được ngay |

Không ca nào trong 24 ca nano và không ý nào trong mười ý của [báo cáo AiSOC](../nghien-cuu/2026-12-23-aisoc-tai-lieu.md) gắn khối 5.x. Ba ca của 3B.10 (ca nano số 5, 20, 21) phải chạy lại ở 5.2, vì đường cài đổi.

## 4. Đi theo một ví dụ

Đi theo **chứng chỉ của `normalizer`** trên một máy, từ lúc sinh tới lúc cả máy mất. Ngày và số là giả định.

```text
A. Cài, không có mạng (5.2, 5.1)
1. siemctl nạp image từ bộ cài                → kafka, clickhouse, postgres, siem-go; mã khớp bundle.json
2. siemctl tạo CA nội bộ và CA cửa vào        → hai khoá CA, 0600, chủ là root, không gắn vào container nào
3. siemctl cấp chứng chỉ                      → tls/normalizer.pem: CN=normalizer, hạn 01/06, còn 90 ngày
4. siemctl đặt quyền Kafka cho CN=normalizer  → đọc ingest.raw, ghi events.norm và ingest.raw.dlq, nhóm normalizer

B. Chạy (5.1)
5. normalizer nối Kafka, trình chứng chỉ      → broker thấy User:normalizer
6. ghi events.norm                            → được
7. (bài thử) ghi ingest.raw                   → TOPIC_AUTHORIZATION_FAILED, không bản ghi nào vào topic
8. (bài thử) client không có chứng chỉ        → đứt ngay lúc bắt tay, chưa đọc được tên topic nào

C. Còn 30 ngày (5.1)
9.  bộ hẹn giờ của máy gọi siemctl cert renew → ghi tệp mới, đổi tên đè lên tls/normalizer.pem
10. normalizer xem tệp mỗi 30 giây            → băm khác bản cũ, khoá khớp chứng chỉ, chuỗi đúng CA → đổi con trỏ
    khoá không khớp chứng chỉ                 → KHÔNG đổi, giữ bản cũ, đếm lỗi, báo động (nhánh này không chạy)
11. kết nối đang mở                           → vẫn dùng chứng chỉ cũ tới khi đóng
    kết nối kế tiếp                           → chứng chỉ mới, hạn 31/07

D. Thử tải (5.3)
12. loggen tăng 500 → 1.000 → 2.000 → 4.000   → phần chưa đọc của nhóm normalizer tăng suốt 3 phút ở 4.000
    chia đôi 3.000, 3.500                     → gãy giữa 3.000 và 3.500; giữ một giờ ở 2.100

E. Mất cả máy (5.4)
13. máy trống, gói khôi phục, bản sao lưu     → install_id cũ, PostgreSQL về 60 giây cuối
14. chứng chỉ của normalizer                  → KHÔNG khôi phục: CA nội bộ tạo mới, cấp mới
    CA cửa vào                                → CÓ khôi phục: tường lửa ngoài kia vẫn tin nó
15. ingest nhận log lại                       → mốc thứ nhất, bấm giờ
16. nạp xong 30 ngày Parquet                  → mốc thứ hai, bấm giờ
```

Bước 14 là lý do có hai CA. Chứng chỉ nội bộ vứt đi được; chứng chỉ mà nguồn bên ngoài đang tin thì mất là phải đi sửa từng thiết bị.

## 5. Các lát, theo thứ tự làm

| Khối | Lát | Cần trước | Số ticket dự kiến |
|---|---|---|---|
| 5.1 | mTLS, phân quyền, đổi chứng chỉ khi đang chạy | Giai đoạn 4 | 7 |
| 5.5 | Khuôn biên bản, viết trước khi đo | Không | 1 |
| 5.2 | Bộ cài không cần mạng, kiểu `cluster` | 5.1, 3B.10, 4.7 | 4 |
| 5.3 | Thử tải tới khi gãy, giữ một giờ | 5.1, 5.2, 5.5 | 4 |
| 5.4 | Xoá sạch, dựng lại, bấm giờ | 5.2, 5.5, 2.5 | 2 |

5.3 đứng sau 5.1 vì TLS tốn CPU: Kafka [không dùng được sendfile khi bật TLS](https://kafka.apache.org/44/design/design/), nên số đo lúc chưa có TLS là số sai. 5.3 đứng sau 5.2 vì phải đo bản cài mà người dùng sẽ có, không phải lab.

**Khái niệm Go của giai đoạn:** `crypto/tls` và đổi chứng chỉ không khởi động lại, `embed` cho bộ cài, tối ưu theo `pprof` và `benchstat`, `GOMEMLIMIT`.

### 5.1 mTLS và phân quyền giữa mọi phần; đổi chứng chỉ khi đang chạy

**Việc:** TLS hai chiều (mTLS) là cả hai đầu cùng trình chứng chỉ. Kafka, ClickHouse, PostgreSQL chỉ nhận client có chứng chỉ do CA nội bộ ký, và lấy tên trong chứng chỉ làm danh tính. Mật khẩu của các tài khoản dịch vụ biến mất. Điểm khó: T-29, và hết hạn chứng chỉ là một sự cố tự gây.

Bảy ticket: cấp chứng chỉ; gói `tlsconf`; Kafka và quyền; ClickHouse; PostgreSQL và TD-11; giữa các bản sao; đổi chứng chỉ khi có tải và canh hạn.

**Chỗ chạm:** mới là lệnh `cert` của `siemctl`, bảng quyền trong `kafkax`. Mở rộng `internal/platform/tlsconf`, gói 3A.6d tạo cho chứng chỉ máy chủ của cửa vào. Sửa `kafkax`, `chconn`, `pgdb`, `ingest`, `api`, `errclass`, `migrations/`, `deploy/`. Xoá `scripts/lab-certs.sh`: `make lab-certs` gọi `siemctl cert init`, nên lab và bản cài đi chung một đường.

**Hợp đồng.** Hai CA, đều do `siemctl` tạo bằng `crypto/x509`:

| CA | Ký cho | Mất máy thì |
|---|---|---|
| Nội bộ | Từng target, `siemctl`, broker, ClickHouse, Keeper, PostgreSQL, HAProxy | Bỏ, tạo mới |
| Cửa vào | Máy chủ ở 8444, 6514, 8086; chứng chỉ client của nguồn syslog TLS | Phải khôi phục |

Nơi cài đã có CA riêng thì đưa tệp chứng chỉ cửa vào của họ vào, siem-go không đòi dùng CA của mình.

```text
siemctl cert init                    tạo hai CA, cấp mọi danh tính
siemctl cert renew --all | <tên>     cấp lại, báo từng hệ nạp lại, chờ tới khi thấy bản mới
siemctl cert status                  hạn trên đĩa và hạn mà từng máy chủ đang trình ra
siemctl cert issue --source fw-01    chứng chỉ client cho một nguồn syslog TLS
```

Khoá cấu hình mới: `tls.dir`. Mỗi danh tính Go một tệp `<tên>.pem` gồm khoá và chuỗi chứng chỉ. Một tệp thì đổi bằng một lần đổi tên, không có lúc nào khoá mới đi với chứng chỉ cũ.

```go
// Source giữ chứng chỉ và tập CA của một danh tính, tự nạp lại khi tệp đổi.
func Load(dir, identity string) (*Source, error)
func (s *Source) Server() *tls.Config            // GetConfigForClient trả bản mới nhất cho mỗi kết nối
func (s *Source) Client(host string) *tls.Config // dựng mới cho đúng một lần nối
func (s *Source) Run(ctx context.Context) error  // xem tệp mỗi 30 giây; bản hỏng thì giữ bản cũ
```

- `tls.Config` đã dùng thì [không được sửa](https://pkg.go.dev/crypto/tls#Config). `GetCertificate` đổi được chứng chỉ, không đổi được tập CA, nên phía máy chủ dùng `GetConfigForClient`.
- Phía client dựng cấu hình ở từng lần nối: `kgo.Dialer`, `Options.DialContext` của clickhouse-go, `BeforeConnect` của `pgxpool`. Đã đọc cả ba trong mã thư viện đang ghim. Với `pgx` phải thay cả trong `Fallbacks`, vì chuỗi kết nối nhiều máy có một cấu hình TLS cho mỗi máy.
- Cửa cần chứng chỉ client tắt nối lại phiên TLS (session ticket): phiên cũ có thể bỏ qua lần kiểm mới.

Quyền Kafka, `allow.everyone.if.no.acl.found=false`, danh tính lấy từ `CN` qua [`ssl.principal.mapping.rules`](https://kafka.apache.org/44/security/authorization-and-acls/):

| Danh tính | Đọc topic | Ghi topic | Nhóm của mình | Xem tiến độ của nhóm |
|---|---|---|---|---|
| `ingest` | | `ingest.raw` | | `normalizer` |
| `normalizer` | `ingest.raw` | `events.norm`, `ingest.raw.dlq` | `normalizer` | `event-sink` |
| `event-sink` | `events.norm` | `events.norm.dlq` | `event-sink` | |
| `matcher` | `events.norm` | `alert` | `matcher` | |
| `jobs` | `alert`, `events.norm`, hai topic lỗi | `events.norm` | `jobs` | cả ba nhóm kia |
| `api` | Không có quyền nào | | | |

- Cột cuối cần cho mức dừng 90% (2.2). `ingest` và `normalizer` còn cần `Describe` trên cụm để hỏi cỡ topic và chỗ trống của ổ; thiếu thì [Kafka không trả cỡ nào](https://kafka.apache.org/43/security/authorization-and-acls/), và phép đo coi đó là đo hỏng nên không mở cửa nhận. Mọi danh tính được đọc cấu hình của topic nó dùng, để F-14 còn chạy. Bên ghi được thêm `IdempotentWrite`, vì producer của ta là idempotent và bảng quyền của Kafka 4.4 ghi là cần.
- `siemctl` và các broker là siêu người dùng. Khoá của `siemctl` chỉ root đọc được, không nằm trong container nào.
- Quyền chặn theo topic, không theo nguồn: ai chiếm được `jobs` hay `normalizer` thì vẫn bịa được sự kiện trong `events.norm`.

ClickHouse và PostgreSQL:

- ClickHouse: `verificationMode` là `strict`, tài khoản khai bằng [`IDENTIFIED WITH ssl_certificate`](https://clickhouse.com/docs/guides/sre/ssl-user-auth). Cổng không mã hoá đóng hẳn.
- PostgreSQL: `hostssl … cert map=siem` ([tài liệu](https://www.postgresql.org/docs/18/auth-cert.html)). Superuser bị từ chối từ mạng, chỉ vào được qua socket trong máy.
- **TD-11:** superuser và quản trị ClickHouse chỉ dùng một lần lúc cài, để tạo role. Sau đó migration chạy bằng `siem_ops`: đăng nhập được, không phải superuser, chỉ được `SET ROLE siem_migrate`. `siem_migrate` vẫn không đăng nhập, đúng ADR-0016.
- **TD-07:** trả khi `lab-certs.sh` bị xoá và khoá CA do `siemctl` giữ theo câu G5-2.

Báo từng hệ nạp lại chứng chỉ: Kafka thì đặt lại cấu hình broker với cùng đường dẫn tệp PEM ([tài liệu](https://kafka.apache.org/44/configuration/broker-configs/) nói đổi được khi đang chạy, [mã 4.4.0](https://github.com/apache/kafka/blob/4.4.0/core/src/main/scala/kafka/server/metadata/DynamicConfigPublisher.scala) nạp lại tệp dù đường dẫn không đổi); ClickHouse [tự theo dõi tệp](https://clickhouse.com/docs/guides/sre/configuring-ssl); PostgreSQL nạp lại cấu hình, [gặp tệp hỏng thì giữ bản cũ](https://www.postgresql.org/docs/18/ssl-tcp.html). Keeper và controller Kafka chưa chắc, xem mục 8.

**Khi hỏng:**

| Chuyện | Kết quả |
|---|---|
| Tệp mới hỏng, khoá không khớp | Giữ bản cũ, đếm lỗi, báo động. Hệ vẫn chạy |
| Tự đổi không chạy | Còn 21 ngày là sự cố nhẹ, 7 ngày là sự cố gấp |
| Chứng chỉ của một target hết hạn | Kết nối mới lỗi. `ingest` trả 503; `normalizer`, `event-sink` giữ offset và thử lại. Không mất log. `siemctl cert renew` chạy được dù mọi hệ đang chết |
| Quyền Kafka đặt thiếu | Như trên: `errclass` xếp lỗi quyền và lỗi chứng chỉ vào nhóm hạ tầng, giữ mốc (INV-07), log nêu tên danh tính và topic |
| Khoá của một target bị lấy | Bỏ quyền của danh tính đó ở Kafka, khoá tài khoản ở hai kho, rồi cấp danh tính mới. Kết nối TLS đang mở không tự đứt khi chứng chỉ hết hạn, nên không trông vào hạn để chặn |

**Test:**

- `TestKafkaACL_Matrix_T29`: mỗi danh tính thử mọi thao tác trên mọi topic; bảng mong đợi viết tay trong test, không sinh từ bảng quyền.
- `TestNormalizer_WriteRawDenied_T29`, `TestKafka_NoClientCertRefused_T29`.
- `TestSource_BadPairKeepsOld`, `TestSource_CABundleSwap`: đổi CA theo ba bước tin cả hai, cấp lại, bỏ CA cũ; không lần nối nào lỗi.
- `TestRotateAll_UnderLoad_INV01`: đổi mọi chứng chỉ khi có tải, đếm đủ (F-04).
- `TestExpiredCert_HoldsOffset_INV07`: chứng chỉ hết hạn giữa lúc ghi; cấp lại thì chạy tiếp, không thiếu, không trùng. Đây là ca nano số 1 ở dạng mới: hết mật khẩu ClickHouse để đổi thì đổi chứng chỉ.
- `TestSyslogTLS_RemovedCANoResume_INV03`: bỏ CA cũ thì phiên cũ không nối lại được.
- `TestMigrate_WithoutSuperuser_T12`: migrate hết lên rồi xuống bằng `siem_ops`; `siem_ops` tạo superuser thì bị từ chối.

**Bài học Go:** callback của `tls.Config`, `atomic.Pointer` cho thứ đọc nhiều đổi ít, `crypto/x509`, vì sao struct "không sửa sau khi dùng" lại là cách chia sẻ an toàn giữa goroutine. Trong NestJS, `httpsOptions` nạp một lần lúc `NestFactory.create`; ở đây mỗi kết nối hỏi lại một hàm.

**Xong khi:** `siemctl cert renew --all` chạy trong lúc `loggen` đang gửi, 0 yêu cầu lỗi, và `siemctl cert status` báo mọi máy chủ đang trình bản mới.

### 5.5 Biên bản

**Việc:** khuôn cho mọi lần đo và diễn tập. Viết trước 5.3 để biết phải ghi gì, thay vì đo xong mới nhớ ra là thiếu. Ghi cả lần thất bại.

**Chỗ chạm:** `docs/van-hanh/bien-ban/` (có từ giai đoạn 4), một script kiểm trong `make docs-check`.

**Hợp đồng:** tệp `YYYY-MM-DD-<việc>.md`, đủ các mục:

```text
1. Kết luận        một câu, kể cả "gãy ở phút 12"
2. Bản             commit, phiên bản siem-go, Kafka, ClickHouse, PostgreSQL, kiểu cài
3. Máy             CPU, số luồng, RAM, loại đĩa, cắm điện hay pin. KHÔNG tên máy, đường dẫn, địa chỉ
4. Cách chạy       lệnh nguyên văn, hạt giống, cỡ dòng trung bình, tỉ lệ loại log, số luật đang bật
5. Số đo           bảng của 5.3 hoặc các mốc giờ của 5.4
6. Chỗ hỏng        cái gì gãy trước, bằng chứng, sửa ở commit nào hay thành TD nào
7. Không chứng minh được gì
```

**Khi hỏng:** thiếu mục thì `make docs-check` đỏ. Câu có EPS trong README mà không trỏ tới biên bản thì cũng đỏ.

**Test:** script chạy với một biên bản đủ và một biên bản thiếu mục 7. **Bài học Go:** không có, đây là script.

**Xong khi:** `make docs-check` đỏ với biên bản thiếu mục, xanh với biên bản đủ.

### 5.2 Bộ cài không cần mạng

**Việc:** lệnh cài của 3B.10 chạy không cần mạng, kèm luật, parser, GeoIP; thêm kiểu cài ba máy. Điểm khó: kiểu ba máy chỉ thử được bằng container.

Bốn ticket: đóng gói và kiểm; cài và nâng cấp từ gói; kiểu `cluster`; thử trên máy ảo không mạng.

**Chỗ chạm:** `siemctl` (`install`, `upgrade`, `doctor`), `deploy/`, `Makefile` (`make bundle`), Dockerfile.

**Hợp đồng:**

```text
siem-go-0.5.0-linux-amd64/
├── siemctl            chạy ngay, có sẵn mẫu Compose, migration, luật, parser, dashboard bằng embed
├── images/            siem-go, kafka, clickhouse, postgres kèm công cụ sao lưu
├── geoip/             DB-IP Lite thành phố và ASN, kèm dòng ghi công
├── docs/              tài liệu cài, đọc được khi không có mạng
├── licenses/
├── bundle.json        tên, cỡ, SHA-256 từng tệp; mã từng image
└── SHA256SUMS
```

| Phần | Cỡ nén | Từ đâu |
|---|---|---|
| Kafka 4.4.0, ClickHouse 26.8.62, PostgreSQL 18.7 | 229, 238 và 117 MiB | Tổng các lớp amd64 trên Docker Hub, 23/12/2026; chưa kể công cụ sao lưu. Kafka nay là 4.3.2 (ADR-0038), đo lại khi làm |
| DB-IP thành phố, ASN | 57 và 5 MiB | Bản tháng 12/2026 |
| siem-go và `siemctl` | 20–60 MiB | Đoán, chưa build |
| **`single`** | **khoảng 0,7 GB** | Giải nén chiếm thêm khoảng 2–3 GB, đoán |
| Thêm cho `cluster`: HAProxy | 19 MiB | Keeper dùng chung image ClickHouse; phần điều phối PostgreSQL tuỳ 4.7 |

Prometheus (113 MiB) và Grafana (493 MiB) không vào bộ cài: chúng gần gấp đôi cỡ. Trang sức khoẻ trong web của siem-go phải đủ dùng khi không có chúng. Nơi cài có Prometheus thì tự lấy số ở cổng 9464.

- Mẫu Compose của bộ cài gọi image theo tag riêng của siem-go và cấm tải về. `siemctl` so mã image sau khi nạp với `bundle.json`. Không trông vào digest của registry, xem mục 8.
- `siemctl install --profile cluster --inventory may.yaml` sinh **ba thư mục**, mỗi máy một cái, có đủ cấu hình và chứng chỉ của riêng máy đó. Người vận hành chép đi rồi chạy cùng một lệnh ở từng máy. `siemctl` không SSH, không giữ khoá của máy khác. Lệnh đòi cờ `--accept-untested-cluster` tới khi giai đoạn 7 cắt máy thật.
- `siemctl upgrade --bundle` dùng lại đường nâng cấp của 3B.10.
- Trần bộ nhớ đặt trong Compose, và `GOMEMLIMIT` bằng 90% trần của container siem-go. Go tự đọc trần CPU của container [từ bản 1.25](https://go.dev/doc/go1.25), còn trần bộ nhớ thì ta phải tự đặt; [hướng dẫn GC](https://go.dev/doc/gc-guide) khuyên chừa 5–10%.

**Khi hỏng:** tệp sai băm hay thiếu image thì dừng trước khi tạo gì trên máy. Thiếu đĩa, thiếu RAM thì dừng, in số cần và số có. Bị ngắt giữa chừng thì chạy lại là đi tiếp, không sinh lại bí mật hay `install_id`. Còn dữ liệu cũ mà mất khoá thì dừng (ca nano số 21).

**Chỗ yếu tới 6.6:** `SHA256SUMS` đi cùng bộ cài chỉ bắt được tệp hỏng, không bắt được kẻ thay cả hai. Vì vậy, và vì chưa rà giấy phép của phần mềm phát lại (HAProxy là GPL), tệp đóng sẵn **chưa đưa lên công khai** trước 6.6. Ai cũng tự đóng được bằng `make bundle`. Cái mất: phản hồi của người ngoài về việc cài tới muộn hơn.

**Test:**

- `TestInstall_OfflineNoEgress`: máy ảo chặn mọi gói đi ra và đếm; cài xong, sự kiện thử tìm thấy, **số gói bị chặn bằng 0**. Cài được mà vẫn âm thầm gọi ra ngoài thì cũng là hỏng.
- `TestInstall_KillAtEachStep`: giết ở từng bước rồi chạy lại.
- `TestInstall_VerifyRunningVersion` (ca nano số 20), `TestInstall_RefuseLostKey` (ca nano số 21), `TestStart_WrongDataVolume` (ca nano số 5): chạy lại với bộ cài.
- `TestCluster_ThreeBundlesOneHost`: ba nhóm container, mỗi nhóm một thư mục cài; E2E xanh; giết một nhóm thì vẫn nhận 200. Cần khoảng 17–24 GB RAM (ADR-0030), nên chạy riêng ban đêm.

Bài `cluster` này chứng minh tệp sinh ra đúng và ba nhóm nối được với nhau. Nó không chứng minh gì về ba đĩa, ba nguồn điện hay mạng thật.

**Bài học Go:** `embed` với `fs.FS`, `text/template` cho tệp cấu hình, `io.TeeReader` để băm khi đang chép, build tĩnh bằng `CGO_ENABLED=0`. `embed` giống `import` tệp tĩnh của bundler, nhưng có sẵn trong ngôn ngữ và kết quả là một tệp chạy được.

**Xong khi:** trên máy ảo trống không mạng, `siemctl install --bundle .` kết thúc bằng "tìm thấy sự kiện thử", và bộ đếm gói đi ra bằng 0.

### 5.3 Thử tải tới khi gãy

**Việc:** kiểu `single`, tăng dần tới khi gãy, rồi giữ một giờ ở 70% mức đó. Biết nó gãy ở đâu. Bộ tạo tải chạy cùng máy nên số đo là **cận dưới**.

Bốn ticket: `loggen` gửi theo bậc và ghi số; bài chạy và thu số tự động; tìm chỗ nghẽn và sửa; lần đo chính thức kèm biên bản.

**Chỗ chạm:** `loggen`, `internal/app` (`pprof`), script chạy bài, benchmark ở các gói có đường nóng.

**Hợp đồng:** `loggen` gửi theo **nhịp cố định**, không chờ câu trả lời trước mới gửi câu sau. Chờ rồi mới gửi thì hệ chậm bao nhiêu, `loggen` chậm theo bấy nhiêu, và số độ trễ đẹp một cách sai ([giải thích ở wrk2](https://github.com/giltene/wrk2)). Không theo kịp nhịp thì nó ghi "bộ tạo tải thiếu sức" và lần đo bị loại.

```text
loggen -url https://localhost:8444/ingest -ramp 500,1000,2000,4000,8000 -step 5m -report so-do.json
```

Mỗi bậc 5 phút, bỏ 2 phút đầu. "Gãy" là chạm **một** trong năm mức suốt 3 phút còn lại:

| Dấu hiệu | Mức |
|---|---|
| Yêu cầu 503 hoặc 429 | Trên 0,1% |
| Thời gian tới 200, p99 | Trên 1 giây |
| Phần chưa đọc của `normalizer` hoặc `event-sink` | Tăng liên tục |
| Sự kiện thử từ lúc gửi tới lúc tìm thấy | Trên 60 giây (NFR-03) |
| Luật theo lịch | Trễ hơn chu kỳ cộng 60 giây (NFR-04) |

Số phải ghi ở mỗi bậc: EPS và **MB mỗi giây**; cỡ dòng trung bình; p50, p95, p99 tới 200; số 200, 429, 503; phần chưa đọc từng nhóm; CPU, RAM từng tiến trình; phần CPU cho GC; MB ghi đĩa mỗi giây; byte mỗi sự kiện ở Kafka và ClickHouse; số thiếu sau đối soát. Sau giờ đo có thêm một bài: vẫn ở 70%, dừng ClickHouse 10 phút rồi bật lại, đo sức ghi lúc đuổi kịp.

Bài chạy với mọi thứ một bản cài thật có: 31 luật bật sẵn, `matcher`, GeoIP, TLS, `flush.messages=1`, và một người đang mở dashboard.

**Vì sao một giờ là bài toán đĩa.** Đĩa còn khoảng 31 GB, chừa 10 GB cho hệ điều hành, còn 21 GB. Tính theo hệ số ở [kien-truc.md mục 6](../kien-truc.md#cỡ-máy), dòng 1 KB, một bản, thì mỗi sự kiện tốn khoảng 1,4 KB: `ingest.raw` 256 B, `events.norm` 640 B, ClickHouse 171 B × 2 (lúc gộp giữ cả phần cũ), Parquet 171 B. Một giờ ở 1.000 EPS là 3,6 triệu sự kiện, khoảng 5,1 GB.

| Cách chạy | Mỗi 1.000 EPS trong một giờ | Phần cố định | Tải cao nhất vừa 21 GB |
|---|---|---|---|
| Kafka giữ hết, Parquet cùng đĩa | 5,1 GB | 0 | Khoảng 4.100 EPS |
| Kafka cắt ở 7,5 GB, Parquet cùng đĩa | 1,8 GB | 7,5 GB | Khoảng 7.300 EPS |
| Kafka cắt ở 7,5 GB, Parquet ra ngoài máy | 1,2 GB | 7,5 GB | Khoảng 11.000 EPS |

Chọn dòng thứ hai: hạ `retention.bytes` của hai topic cho riêng bài đo. Lượng ghi xuống đĩa mỗi giây không đổi nên EPS vẫn đúng. Cái mất: bài này không chứng minh giữ được 72 giờ ở tải đó, và biên bản phải ghi đĩa cần có để giữ 72 giờ. Còn dưới 10 GB trống thì bài tự dừng.

Hai điều làm số đo lệch, phải ghi vào biên bản:

- **Dòng của `loggen` nhỏ và quá đều.** Đo 23/12/2026: trung bình 314 byte, `zstd -3` nén 9 lần. Kien-truc giả định 1 KB. Vì vậy EPS luôn đi kèm MB mỗi giây; xem G5-7.
- **CPU là loại laptop, có nhân lớn và nhân nhỏ.** Ghim `loggen` vào nhân nhỏ, cắm điện, và so 5 phút đầu với 5 phút cuối của giờ đo để thấy máy có tự hạ xung vì nóng không.

**Tối ưu:** lấy `pprof` ở bậc ngay trước khi gãy, sửa chỗ tốn nhất, so bằng `benchstat`. Tối đa ba chỗ, mỗi chỗ một commit có số trước và sau; còn lại ghi TD. Sau đó chụp lại mốc của F-05, để từ đây đường nóng không chậm đi quá 10%. `pprof` tắt mặc định, bật bằng `admin.pprof`, chỉ nghe loopback.

**Khi hỏng:** gãy mà mất sự kiện thì không phải kết quả đo, mà là lỗi INV-01: dừng, sửa, đo lại. Tiến trình bị hệ điều hành giết vì hết bộ nhớ thì chỉnh trần và `GOMEMLIMIT` trước khi nói về EPS.

**Test:** `TestLoggen_OpenLoop` (máy chủ giả trả lời chậm, nhịp gửi không đổi), `TestLoggen_ReportsOwnLag`, `TestOverload_NoLoss_INV01` (vượt mức gãy 10 phút, mọi lô đã 200 đều có trong kho, F-04), `TestOverload_503HasRetryAfter`.

**Bài học Go:** đọc `pprof` CPU và heap, `benchstat`, `GOMEMLIMIT` là giới hạn mềm (GC chạy dày hơn chứ không từ chối cấp phát), `time.Ticker` cho nhịp cố định. `GOMEMLIMIT` khác `--max-old-space-size` của Node ở chỗ vượt thì chậm đi, không chết.

**Xong khi:** có biên bản ghi mức gãy, cái gì gãy trước, một giờ ở 70% với số thiếu bằng 0, và EPS được công bố theo G5-4.

### 5.4 Xoá sạch rồi dựng lại

**Việc:** xoá sạch rồi dựng lại từ bản sao lưu, bấm giờ. 2.5 đã khôi phục hằng tuần vào một hệ trống để **so số**; ở đây hệ trống đó phải thành hệ **đang chạy**: nguồn gửi vào được, luật chạy, người đăng nhập được.

**Chỗ chạm:** `siemctl restore`, `siemctl install` (tạo gói khôi phục), `reconcile`, `detect`, runbook trong `docs/van-hanh/`.

**Hợp đồng:** thứ tự khôi phục, mỗi bước chạy lại được:

```text
siemctl restore --kit khoi-phuc.siemkit --into-new
1. mở gói khôi phục         → install_id, khoá đọc bản sao lưu, CA cửa vào
2. PostgreSQL               → về bản ghi cuối đã đẩy ra ngoài, cách lúc chết tối đa khoảng 60 giây
3. Kafka trống, topic mới   → topic_id mới, nên trạng thái đối soát cũ bị đóng lại, không so tiếp
4. CA nội bộ mới, chứng chỉ mới
5. ghi khoảng hở từ lần xuất cuối tới lúc này       → mọi luật đều thấy (INV-06)
   bật mọi target, bộ lập lịch luật còn dừng        → MỐC 1: nhận log, đăng nhập được, luật tức thời chạy
6. nạp Parquet, ngày mới trước, giữ nguyên ingest_time cũ
7. mở bộ lập lịch luật                              → MỐC 2: tìm được 30 ngày, luật theo lịch chạy
```

- Giữ `ingest_time` cũ ở bước 6 là bắt buộc: luật hỏi "có gì mới" theo cột đó, ghi giờ mới thì mọi cửa sổ cũ bị tính lại.
- Luật theo lịch chờ tới mốc 2 vì nhiều luật nhìn lại nhiều giờ, chạy lúc kho còn trống thì cho kết quả sai. Cái mất: trong lúc nạp chỉ có luật tức thời canh.
- Mất tối đa: xuất mỗi 30 phút, chỉ xuất phần đã đối soát (mỗi 5 phút), nên khoảng 35–45 phút. Dưới một giờ của NFR-23, nhưng không dư nhiều.
- Token thu hồi trong khoảng 60 giây cuối sẽ **sống lại**. Lệnh in thời điểm PostgreSQL quay về, và runbook bắt người vận hành xem lại mọi lần thu hồi sau thời điểm đó.
- Máy cũ bật lại thì có hai hệ cùng `install_id` ghi vào một kho lưu. Runbook đổi khoá kho lưu trước khi bật hệ mới.

**Khi hỏng:** thiếu một tệp Parquet hay tệp sai băm thì nạp phần còn lại, ghi khoảng hở, và kết thúc bằng mã lỗi. Khôi phục bị ngắt thì không bao giờ in "thành công".

**Test:** `TestRestore_IntoLive_NFR23` (dựng lại rồi gửi log mới, có cảnh báo mới, cảnh báo cũ không ra lần hai, INV-05), `TestRestore_KillAtEachStep`, `TestRestore_CorruptParquet_INV06`, `TestRestore_SourceStillTrustsServer` (client syslog giữ CA cửa vào cũ vẫn nối được).

**Cỡ dữ liệu:** dùng lại kho của bài một giờ ở 5.3, vài GB. Chừng đó không nói được gì về 12 tháng, nên biên bản ghi **GB mỗi giờ** và cỡ lớn nhất vừa 8 giờ. Để so: 30 ngày ở 1.000 EPS là khoảng 440 GB Parquet, cần 55 GB mỗi giờ.

**Bài học Go:** lệnh nhiều bước chạy lại được (ghi mốc sau từng bước), `errors.Join` để báo mọi chỗ thiếu một lần, `context` có hạn riêng cho từng bước.

**Xong khi:** biên bản có hai mốc giờ, số sự kiện khớp bản kê, và khoảng mất đo được dưới một giờ.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số này từ đâu |
|---|---|---|---|
| Hạn chứng chỉ | 90 ngày, tự đổi khi còn 30 | 21 ngày: sự cố nhẹ; 7 ngày: sự cố gấp | Người viết chọn, xem G5-2 |
| Hạn CA | 10 năm | Báo trước một năm; đổi theo ba bước | Người viết chọn |
| Nhịp xem tệp chứng chỉ | 30 giây | | Người viết chọn |
| Bắt tay TLS | 10 giây | Đóng kết nối | Có sẵn trong `ingest` |
| Bộ nhớ Go | `GOMEMLIMIT` bằng 90% trần container | GC chạy dày, chậm lại | Hướng dẫn GC của Go |
| Cỡ bộ cài `single` | 1 GB; không tệp nào tới 2 GiB | `make bundle` lỗi | Cộng từ image thật; 2 GiB là [trần một tệp của GitHub Releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) |
| Đĩa phải chừa khi đo | 10 GB | Bài đo tự dừng | Người viết chọn |
| Hai topic Kafka khi đo | 7,5 GB cả hai | Kafka xoá đoạn cũ nhất; mức dừng 90% giữ cho phần chưa đọc không bị xoá. Chứa khoảng 14 phút ở 5.000 EPS | 256 MB cho mỗi trong 24 partition, cộng đoạn đang ghi |

## 7. Bài thử để thoát giai đoạn

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Người chưa từng cài làm theo tài liệu, không có mạng | Máy ảo trống, người ngồi cạnh chỉ ghi chép, không nhắc | Trong 30 phút có sự kiện của mình trong kho | |
| 2 | Danh tính của `normalizer` ghi `ingest.raw` | Bài ma trận quyền trên bản đã cài | Bị từ chối | T-29 |
| 3 | Con số EPS của kiểu một máy trên máy đã ghi cấu hình | Bài 5.3 đầy đủ | Có biên bản: mức gãy, một giờ ở 70%, thiếu 0 | INV-01, F-04, F-13 |
| 4 | Dựng lại từ sao lưu | Bài 5.4 đầy đủ | Mất tối đa 1 giờ, xong trong 8 giờ | NFR-23, F-18 |
| 5 | Đổi mọi chứng chỉ, và cả CA nội bộ, khi có tải | `siemctl cert renew --all`, rồi đổi CA | 0 yêu cầu lỗi, đếm đủ | INV-01, T-29 |
| 6 | Để một chứng chỉ hết hạn | Cấp chứng chỉ hạn 5 phút cho `event-sink` | Giữ offset, có báo động, cấp lại thì tự chạy tiếp | INV-07 |
| 7 | Không còn tài khoản quản trị trong đường chạy | Tìm trong cấu hình đã cài; migrate bằng `siem_ops` | Không có mật khẩu quản trị nào trên đĩa | T-12, TD-11 |
| 8 | Bộ E2E cũ với TLS bật | Kiểu `single` và kiểu `lab` | Xanh cả hai | ADR-0030 |
| 9 | Kiểu `cluster` bằng container | Ba thư mục cài, ba nhóm container | E2E xanh, giết một nhóm vẫn nhận 200 | |

Bốn bài đầu là bốn dòng "thoát khi" của kế hoạch. Chín bài đều phải có biên bản, kể cả lần hỏng.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

| # | Câu hỏi | Cách thử | Đổi thiết kế khi |
|---|---|---|---|
| 1 | clickhouse-go có đăng nhập được chỉ bằng chứng chỉ qua giao thức native không? Tài liệu ClickHouse nói giao thức này được, không nói về thư viện Go | Chương trình 30 dòng trên lab | Không được: TLS hai chiều **cộng** mật khẩu, vẫn phải giữ và đổi mật khẩu |
| 2 | Một tài khoản ClickHouse nhận được nhiều `CN` không (`jobs` và `api` cùng là tài khoản đọc)? | Như trên | Không: mỗi target một tài khoản |
| 3 | Đổi PEM cùng đường dẫn ở cổng giữa các broker và cổng của controller có nạp lại không? | Lab giai đoạn 4, đổi khi đang ghi | Không: khởi động lại lần lượt; kiểu một máy sẽ có vài chục giây trả 503 mỗi lần đổi |
| 4 | Keeper có tự nạp chứng chỉ mới không? [Trang cấu hình](https://clickhouse.com/docs/guides/sre/configuring-ssl) nói có, [trang bản riêng cho đám mây](https://clickhouse.com/docs/cloud/clickhouse-private/explanation/pki-and-mtls) nói không | Đổi tệp, xem chứng chỉ nó trình ra | Không: khởi động lại từng Keeper |
| 5 | `docker load` xong thì gọi image theo `tag@sha256` có được không? Docker 29 cài mới [dùng kho image kiểu khác](https://docs.docker.com/engine/release-notes/29/) bản cũ, và có báo cáo digest mất sau khi nạp | Nạp trên máy ảo với cả hai kiểu kho | Đã tránh bằng tag riêng; thử để chắc Compose không cố ra mạng |
| 6 | TLS tốn bao nhiêu trên đường Kafka? | 3.000 EPS, có và không có TLS, cùng máy | Mất trên 30% EPS: xem lại G5-1 |
| 7 | Nạp Parquet vào ClickHouse được bao nhiêu MB mỗi giây trên máy này? | Vài GB từ bài 2.3 | Dưới 15 MB mỗi giây: 8 giờ không đủ cho 30 ngày ở 1.000 EPS, phải sửa NFR-23 hoặc nạp song song |
| 8 | pgBackRest còn đáng dựa vào không? Nó [bị ngừng tháng 4/2026 rồi có nhà tài trợ trở lại](https://www.percona.com/blog/keeping-pgbackrest-open-healthy-and-community-driven/); ngày 23/12/2026 kho mã đang mở và có commit | Xem lại lúc làm 2.4 và lúc đóng gói | Ngừng lần nữa: đổi công cụ trước khi đóng vào bộ cài |

**Rủi ro khác:**

- **Đĩa.** Máy ảo cho 5.2 cần khoảng 20 GB, bài đo cần 21 GB, nên không chạy cùng lúc. Bộ đệm build của Docker trên máy đang giữ khoảng 29 GB (đo 23/12/2026); dọn được hay không là ddevtk quyết, vì có thể của dự án khác.
- **Khối 4.7 chọn Kubernetes** thì phần `cluster` của 5.2 không còn là ba thư mục Compose mà là một bộ cấu hình cho Kubernetes, và số ticket tăng.
- **Hai mối đe doạ mới** phải vào [mô hình đe doạ](../mo-hinh-de-doa.md): khoá CA bị lấy, và bộ cài bị thay trước khi có chữ ký.

## 9. Câu cần chốt khi grill

### Vòng 1

**G5-1. mTLS bật ở mọi kiểu cài, hay chỉ ở `cluster`?** Kiểu `single` để mọi thứ trong một máy, trên mạng riêng của Docker.

- **A.** Bật ở mọi kiểu, không có công tắc tắt. Được: một đường mã, một bộ test; container khác trên cùng máy không đọc được log. Mất: tốn CPU, và một chứng chỉ hết hạn làm dừng cả bản cài nhỏ nhất.
- **B.** Chỉ `cluster` bật; `single` dựa vào mạng riêng của Docker. Được: bản một máy đơn giản và nhanh hơn. Mất: hai đường phải test; bài thoát T-29 không đúng với kiểu cài mà mọi người dùng ở 1.0.

➡️ **Đề nghị: A**, vì 1.0 là bản một máy, nên thứ không bật ở `single` là thứ không ai chạy thật. **Cái mất:** một phần EPS, đo ở mục 8 dòng 6. Mức riêng của `single`: mọi target chung một tiến trình nên giữ đủ mọi khoá; quyền theo topic ở đó chặn được người ngoài và lỗi trong mã, không chặn được kẻ đã chiếm tiến trình.

**G5-2. Khoá CA để ở đâu, chứng chỉ sống bao lâu?**

- **A.** Khoá CA trên máy cài, chỉ root đọc được. Chứng chỉ 90 ngày, bộ hẹn giờ của hệ điều hành tự đổi khi còn 30 ngày. Được: không ai phải nhớ. Mất: ai có root trên máy đó thì cấp được mọi danh tính.
- **B.** Khoá CA cất ngoài máy, chứng chỉ 2 năm, đổi tay. Được: chiếm máy cũng không cấp được danh tính mới. Mất: hai năm sau hệ dừng nếu không ai nhớ; khoá lộ thì dùng được tới hai năm.

➡️ **Đề nghị: A** cho `single`; với `cluster` khoá CA nằm ở máy của người vận hành, `siemctl` cấp rồi đưa đi. Ai có root trên máy `single` thì đã đọc được mọi thứ rồi, nên B gần như không thêm bảo vệ ở đó. **Cái mất:** ở `cluster`, tự đổi không chạy được: người vận hành phải chạy lệnh mỗi 60 ngày, dựa vào cảnh báo.

**G5-3. `ingest` dùng role PostgreSQL nào?** `ingest` là phần mở ra ngoài nhiều nhất, và nó đọc PostgreSQL để chụp bảng nguồn.

- **A.** Role riêng `siem_ingest`: chỉ `SELECT` các bảng của bản chụp, và ghi đúng một bảng báo mình còn sống (3C.2). Được: chiếm được `ingest` thì chỉ thấy tên nguồn và mã băm token. Mất: thêm một role. **Khác [ADR-0016](../adr/0016-mot-schema-postgresql.md) (một role ứng dụng), cần ADR mới.**
- **B.** Giữ `siem_app` chung. Được: đúng ADR hiện tại. Mất: chiếm được `ingest` là đọc được bảng người dùng, sửa được luật, xoá được cảnh báo.
- **C.** `ingest` không nối PostgreSQL; `jobs` đẩy bản chụp qua một topic Kafka. Được: tách hẳn. Mất: thêm một topic, viết lại phần bản chụp đã chạy từ giai đoạn 1.

➡️ **Đề nghị: A**, vì khi mỗi target đã có chứng chỉ riêng thì thêm role gần như không tốn gì. **Cái mất:** mỗi bảng mới mà bản chụp cần thì phải nhớ cấp quyền; test migration bắt lỗi quên. Ở `single` thì ít ích, vì mọi target chung một tiến trình.

**G5-4. "Chạy được X EPS" là số nào?** Ví dụ giả định: gãy ở 6.000 EPS; lúc đuổi kịp, `event-sink` ghi được 9.000 EPS.

- **A.** Số nhỏ hơn giữa 70% mức gãy (4.200) và một phần ba sức ghi lúc đuổi (3.000). Công bố 3.000. Được: kho chết 10 giờ thì 5 giờ sau đuổi kịp, đúng yêu cầu gấp 3 lần ở [kien-truc.md](../kien-truc.md#cỡ-máy). Mất: số nhỏ nhất trong ba cách.
- **B.** 70% mức gãy: 4.200. Được: đúng con số đã giữ một giờ. Mất: kho chết 10 giờ thì gần 9 giờ mới đuổi kịp.
- **C.** Mức gãy: 6.000. Được: số to. Mất: chạy ở mức đó là đang gãy.

➡️ **Đề nghị: A**, vì X là mức người ta sẽ đặt tải vào hằng ngày, và hằng ngày thì có lúc kho phải khởi động lại. **Cái mất:** con số quảng bá có thể chỉ còn một nửa mức gãy. Biên bản vẫn ghi đủ cả ba số.

**G5-5. Bộ cài có mang theo Docker không?**

- **A.** Không. Docker là điều kiện có trước, `siemctl` kiểm phiên bản. 30 phút tính từ lúc máy đã có Docker. Được: không phải nuôi bản vá Docker cho từng hệ điều hành. Mất: máy không mạng, chưa có Docker thì người cài phải tự tìm gói.
- **B.** Có, kèm gói cho đúng một bản Ubuntu LTS. Được: từ máy trống tới chạy chỉ cần một thư mục. Mất: thêm khoảng 100 MB (đoán) và một thứ phải cập nhật bảo mật thay người ta.

➡️ **Đề nghị: A**, tài liệu có một trang chỉ cách tải gói Docker ở máy có mạng rồi chép sang. **Cái mất:** câu "cài trong 30 phút không cần mạng" phải kèm "trên máy đã có Docker".

**G5-6. Đĩa chứa Kafka chưa mã hoá thì làm gì?** [ADR-0021](../adr/0021-kafka-la-diem-ben.md) và T-29 đòi đĩa broker mã hoá, vì Kafka giữ log gốc 72 giờ. Kafka không tự làm; phải mã hoá ở tầng hệ điều hành (LUKS) trước khi cài. Máy đang dùng để phát triển cũng chưa mã hoá. **Chọn A là nới điều ADR-0021 nêu, cần ADR mới.**

- **A.** Cảnh báo lúc cài, hiện ở `siemctl doctor` và trang sức khoẻ, vẫn cho cài. Được: cài được ở mọi nơi. Mất: nhiều nơi sẽ bỏ qua cảnh báo.
- **B.** Từ chối cài. Được: đúng thiết kế. Mất: phần lớn máy đang có không cài được, kể cả máy này.

➡️ **Đề nghị: A**, vì B chỉ làm người ta đi tìm cách tắt phần kiểm. **Cái mất:** lấy được ổ đĩa của một bản cài như vậy là đọc được log.

**G5-7. Thử tải bằng log nào?** Dòng của `loggen` trung bình 314 byte và nén 9 lần; log thật dài hơn và nén kém hơn, nên số đo sẽ đẹp hơn thực tế.

- **A.** `loggen` để tìm mức gãy, thêm một lượt bằng log thật của chính máy ddevtk để đo byte mỗi sự kiện và EPS ở cỡ dòng thật. Log thật không vào repo. Được: có cả bài lặp lại được lẫn số gần thật. Mất: lượt thứ hai người khác không chạy lại được.
- **B.** Chỉ `loggen`, chỉnh cho dòng dài khoảng 1 KB và ngẫu nhiên hơn. Được: ai cũng chạy lại được. Mất: "giống thật" là do ta tự nghĩ ra.

➡️ **Đề nghị: A.** **Cái mất:** phải chọn và xem trước log thật nào được dùng, kể cả khi nó chỉ nằm trên máy của mình.

### Vòng 2

**G5-8. Gói khôi phục để ở đâu?** (Sau G5-2.) Mất cả máy mà khoá giải mã bản sao lưu cũng chỉ nằm trên máy đó thì bản sao lưu vô dụng. Gói gồm `install_id`, khoá đọc và giải mã bản sao lưu, CA cửa vào.

- **A.** Một tệp mã hoá bằng cụm mật khẩu của người cài. Lệnh cài nhắc chép ra ngoài, và `siemctl doctor` báo đỏ cho tới khi có người xác nhận đã chép. Được: đơn giản, không phụ thuộc ai. Mất: quên cụm mật khẩu hoặc mất tệp là mất mọi bản sao lưu.
- **B.** Như A, và đặt thêm một bản trong kho lưu, vẫn mã hoá. Được: mất tệp thì còn bản kia. Mất: ai vào được kho lưu thì có cả bản sao lưu lẫn gói khoá để thử đoán mật khẩu.

➡️ **Đề nghị: A**, vì với B sức mạnh của cả bản sao lưu tụt xuống bằng độ khó của một cụm mật khẩu. **Cái mất:** siem-go không cứu được người làm mất tệp này. Bài thử 4 phải bắt đầu từ đúng gói đó, không được lấy gì khác từ máy cũ.

**G5-9. "Chạy lại trong 8 giờ" tính tới lúc nào?** (Sau G5-8.) Nhận log lại được có thể chỉ mất vài phút; nạp xong 30 ngày dữ liệu mới lâu.

- **A.** Tính tới mốc 2: tìm được 30 ngày và luật chạy. Ghi riêng mốc 1. Phần cũ hơn 30 ngày vẫn đọc được từ Parquet, không nạp lại. Được: con số có nghĩa với người điều tra. Mất: dữ liệu lớn thì có thể không đạt.
- **B.** Tính tới mốc 1. Được: gần như luôn đạt. Mất: "chạy lại" mà không tìm được chuyện hôm qua, đúng lúc vừa có sự cố.

➡️ **Đề nghị: A**, kèm GB mỗi giờ đo được và cỡ lớn nhất vừa 8 giờ. **Cái mất:** với kho lớn, câu trả lời thật sẽ là "không kịp 8 giờ", và ta phải ghi như vậy.

**G5-10. "Người chưa từng cài" là ai?** Bạn đã đọc mọi tài liệu nên không tính được.

- **A.** Một người quen biết Linux và Docker, ngồi trước máy ảo trên máy này; bạn chỉ ghi chép. Trước đó chạy thử một lượt bằng một phiên Claude mới, chỉ được đọc tài liệu cài. Được: đúng bài thử, và lượt chạy trước lọc hết lỗi thô. Mất: phải hẹn được người.
- **B.** Chỉ phiên Claude mới. Được: làm lúc nào cũng được. Mất: nó không mệt, không đọc lướt, không gõ nhầm như người, nên không chứng minh được "người lạ cài được".

➡️ **Đề nghị: A.** **Cái mất:** giai đoạn này chờ lịch của một người khác. Không tìm được ai thì bài thử 1 ghi "chưa đạt" và dời sang 6.8, không coi như đã xong.

## 10. Được phép nói

Thêm "Chạy được X EPS trên một máy có cấu hình Y, đo ngày D, bản C."

- Khi 5.2 chạy lại được F-17 trên bản cài nhiều bản, thêm: "Nâng cấp phần ứng dụng khi đang chạy, không mất log gửi qua HTTP, ở bản cài chạy nhiều bản." ([ADR-0069](../adr/0069-hai-phien-ban-chay-lan.md)).
- X chọn theo G5-4; D, C, Y lấy từ biên bản, và README trỏ thẳng tới biên bản đó. Con số lớn hơn chỉ công bố sau khi đo ([ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md)).
- Câu của giai đoạn 2 giờ điền được số thật từ 5.4: "mất tối đa X phút, chạy lại trong Y giờ với Z GB."
- Vẫn chưa được dùng chữ "HA", "sẵn sàng 99,9%", "chạy được trên ba máy".
