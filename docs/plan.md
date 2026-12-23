# Kế hoạch siem-go

**Trạng thái:** Chờ duyệt. Viết lại 22/12/2026 theo hướng ddevtk chốt cùng ngày: sản phẩm SIEM hoàn chỉnh, có HA, giữ Kafka. Thay kế hoạch "một máy, bỏ Kafka" đã duyệt trước đó trong ngày.

**Thay đổi 23/12/2026:** ddevtk chốt hạ tầng là một máy hiện có, và tính năng dùng hằng ngày phải đủ như nano bản mở. Vì vậy: thêm khối 3B (luật, parser, GeoIP, IP xấu, dashboard đi kèm); phần dùng hằng ngày đi trước phần nhân bản; giai đoạn 5 và 6 làm trọn trên một máy; việc cắt máy thật và đo 99,9% thành giai đoạn 7, sau 1.0. Cùng ngày, sau khi đọc hết tài liệu nano: thêm ADR-0033 đến 0035, các khối 3B.10, 6.2, 6.10, 6.11, và [24 ca thử lấy từ lỗi nano đã gặp](nghien-cuu/2026-12-23-nano-tai-lieu-chinh-thuc.md#4-ca-thử-lấy-từ-lỗi-của-nano). Ticket của khối nào phải có ca thử của khối đó.

Đích là một SIEM cài xong là dùng được, thiết kế để chạy trên ba máy và mất một máy vẫn không mất log đã nhận ([ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md)). Mọi thứ tới bản 1.0 làm và thử trên một máy của ddevtk. Claude viết mã, ddevtk đọc, chạy thử và duyệt. Mỗi ticket có mã kèm một bài học Go.

**Đang ở:** chưa bắt đầu giai đoạn 0. Đang chờ ddevtk duyệt ADR-0020 đến 0035, [kien-truc.md](kien-truc.md) và tài liệu này. 15 ticket của [lát cắt 1 cũ](../.scratch/lat-cat-1/spec.md) đã ngừng.

## 1. Đích

Ba điều phải cùng đúng thì mới gọi là 1.0:

1. **Đủ việc.** Mọi dòng trong bảng "phải có ở 1.0" của [ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md) chạy được: log vào, làm giàu, tìm, phát hiện, cảnh báo, xử lý, báo cáo, lưu giữ. Bảng "so với nano bản mở" trong ADR đó không có dòng nào tụt lại so với điều đã hứa.
2. **Chịu được mất một tiến trình.** Đã giết thật từng tiến trình của mọi hệ khi đang có tải, trên một máy, và số sự kiện mất bằng 0.
3. **Dùng thật 30 ngày.** Chạy với log thật do ddevtk chọn, và có ít nhất một người ngoài dự án tự cài và dùng.

Chịu được mất **một máy** và "sẵn sàng 99,9%" không thuộc 1.0; chúng là giai đoạn 7, làm khi có ba máy.

Và một điều cho riêng dự án này: ddevtk giải thích được từng phần đang làm gì và vì sao.

## 2. Nhịp làm việc

1. **Thiết kế.** Mỗi giai đoạn mở đầu bằng một LLD trong `docs/thiet-ke/` và các ticket trong `.scratch/`. ddevtk duyệt trước khi có mã.
2. **Ticket.** Mỗi ticket là một lát nhỏ chạy được. Mã, test, sửa LLD (nếu khác) và bài học nằm trong cùng commit.
3. **Đọc.** ddevtk đọc bài học, chạy phần "Thử phá", hỏi lại chỗ chưa rõ.
4. **Thoát giai đoạn.** Chạy đủ bài thử để thoát, ghi kết quả vào spec, cập nhật "Đang ở" và câu "được phép nói" trong README.

Ba quy tắc rút từ lần thiết kế hỏng ngày 22/12/2026:

- Chọn cách nào **yếu đi** về HA, độ bền hay một phần thường có của SIEM thì phải nói riêng ra, kèm cái mất. Không gộp vào "duyệt hết".
- Giai đoạn sau chỉ thiết kế chi tiết khi giai đoạn trước gần xong. Bảng dưới là khối việc, không phải ticket.
- Không xoá phần đang chạy và có test trước khi phần thay nó chạy được.

## 3. Tài liệu

| Tài liệu | Trả lời |
|---|---|
| [kien-truc.md](kien-truc.md) | Hình dạng chung, bất biến, khi một phần chết, cỡ máy |
| [mo-hinh-de-doa.md](mo-hinh-de-doa.md) | Ai có thể làm gì xấu, chặn ở đâu |
| [adr/](adr/README.md) | Vì sao chọn thế này mà không phải thế kia |
| [thiet-ke/](thiet-ke/) | LLD của từng giai đoạn |
| [bai-hoc/](bai-hoc/README.md) | Bài học theo ticket |
| [quy-tac-code.md](quy-tac-code.md), [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md) | Viết mã thế nào, làm việc thế nào |
| [no-ky-thuat.md](no-ky-thuat.md) | Chỗ cố ý làm tạm |

Từ giai đoạn 4 thêm `docs/van-hanh/`: runbook và biên bản diễn tập.

## 4. Các bước

Tài liệu cũ gọi là "bước 0–11"; từ 22/12/2026 là "giai đoạn 0–6" và hai bộ số **không** khớp nhau. Gặp "bước N" ở tài liệu cũ thì hiểu là kế hoạch đã bỏ.

| Giai đoạn | Một câu | Chạy ở đâu | Tag |
|---|---|---|---|
| 0 | Chốt những thứ sửa sau là phải viết lại dữ liệu | Máy hiện có | |
| 1 | Một dòng log đi hết đường, ra đúng một cảnh báo | Máy hiện có | `v0.1.0` |
| 2 | Tự biết mình thiếu gì, và khôi phục được | Máy hiện có, thêm một chỗ lưu ngoài máy | `v0.2.0` |
| 3 | Con người dùng được hằng ngày: web, luật, GeoIP, IP xấu, dashboard; phần Go chạy nhiều bản | Máy hiện có, dọn đĩa trước | `v0.3.0` |
| 4 | Kafka, ClickHouse, PostgreSQL chạy nhiều bản | Máy hiện có, từng hệ một, phá ban đêm | `v0.4.0` |
| 5 | Cài được, khoá kín, biết giới hạn | Máy hiện có | `v0.5.0` |
| 6 | Đủ việc, có chữ ký, có người dùng thật | Máy hiện có | `v1.0.0` |
| 7 | Ba máy thật, khi cần chữ "HA" | Ba máy ảo thuê | `v1.1.0` |

Giai đoạn 0–2 cho phần lớn độ tin cậy. Giai đoạn 3 là lúc nó thành thứ người ta muốn mở lên mỗi sáng. Giai đoạn 4 là chỗ gánh vận hành tăng vọt.

### Giai đoạn 0: chốt hợp đồng dữ liệu

Mã đường ống Kafka hiện có chạy được, nhưng có tám chỗ mà sửa sau khi đã có dữ liệu là phải viết lại dữ liệu hoặc phá lời hứa. Sửa hết trước khi thêm tính năng.

| Khối | Việc | Vì sao phải là bây giờ | Trả nợ |
|---|---|---|---|
| 0.1 | Bỏ tenant, thêm `install_id`: protobuf, kiểu Go, lược đồ ClickHouse và PostgreSQL, `loggen` | `tenant_id` đứng đầu khoá sắp xếp; đổi khoá là chép lại cả bảng | TD-02, TD-23 |
| 0.2 | Công thức định danh v2, ghép theo độ dài, có băm nội dung dòng ([ADR-0024](adr/0024-dinh-danh-on-dinh-va-doi-soat.md)) | Đổi công thức là mọi `event_id` cũ mất nghĩa. Công thức hiện tại làm mất cảnh báo khi giá trị có dấu gạch đứng (T-27) | |
| 0.3 | Bảng sự kiện thêm `topic_id`, `partition`, `offset`; luật và truy vấn đếm theo `event_id` khác nhau | Không có ba cột này thì không đối soát được | TD-20 |
| 0.4 | Token khối ghi thêm mã topic và số lần đọc bù | Tạo lại topic là dữ liệu mới bị ClickHouse bỏ im lặng | TD-17 |
| 0.5 | Topic: 12 partition, cả hai topic chính giữ 72 giờ theo dung lượng; tiến trình từ chối topic sai cấu hình | Giảm partition là phải tạo topic mới. `events.norm` đang giữ 24 giờ, kho chết lâu hơn là mất | TD-18, TD-21 |
| 0.6 | `/readyz` của cửa nhận không hạ khi Kafka nghẽn ([ADR-0029](adr/0029-can-bang-tai-va-san-sang.md)) | Có ba bản thì cả ba cùng bị loại | TD-19 |
| 0.7 | Sửa test chập chờn `TestService_StopDuringOutage`; sửa thông điệp `depguard` còn trỏ ADR cũ; sửa comment sai trong `internal/normalize/service.go` | CI đỏ ngẫu nhiên thì không ai còn tin CI | TD-22 |

- **Khái niệm Go:** kiểu riêng để trình biên dịch bắt lỗi, `encoding/binary` và `append`, `hash.Hash`, refactor lớn theo lỗi biên dịch, golden test, `testing/synctest` để trị test chập chờn.
- **Thoát khi:**
  - Mọi test Kafka cũ xanh sau khi đổi hợp đồng; CI xanh 20 lần liền.
  - Giết `normalizer` giữa lúc ghi `events.norm` và commit: kho có dòng trùng, số `event_id` khác nhau vẫn đúng (`_INV11`).
  - Xoá rồi tạo lại topic cùng tên: dữ liệu mới vào kho đủ.
  - Topic có 1 bản sao ở kiểu cài ba máy: tiến trình thoát, lỗi nêu tên topic (F-14).
  - Kafka nghẽn 60 giây: `/readyz` vẫn 200.
- **Được phép nói:** chưa nói gì.

### Giai đoạn 1: lát cắt dọc

loggen → HTTP có token → Kafka → parser sshd → ClickHouse → một luật theo lịch → đúng một cảnh báo → đọc qua API. LLD 01 cũ dùng lại được khoảng một nửa: token, API nhận log, ngôn ngữ truy vấn, luật, API cảnh báo.

| Khối | Việc | Điểm khó |
|---|---|---|
| 1.1 | Nguồn và token trong PostgreSQL, `siemctl source`, `siemctl token` | Chỉ lưu băm; hiện token một lần |
| 1.2 | Bản chụp nguồn và token: làm mới mỗi 5 giây, từ chối bản bất thường, lưu đĩa ([ADR-0023](adr/0023-ban-chup-nguon-va-token.md)) | Khởi động khi PostgreSQL đang chết |
| 1.3 | `POST /ingest`: NDJSON, `Idempotency-Key`, trần theo byte, 503 khi không chắc | Hết hạn chờ Kafka là "không biết", không phải "thất bại" |
| 1.4 | `loggen` gửi HTTP, gửi lại đúng mã lô và nội dung cũ | |
| 1.5 | Ngôn ngữ truy vấn bản nhỏ: lọc, `stats`, `where` | Ngữ nghĩa phải viết ra trước mã |
| 1.6 | Dịch sang ClickHouse khi dịch được trọn, `siemctl query` ([ADR-0031](adr/0031-kho-clickhouse-va-nhanh-hoc.md)) | Test so hai đường tính |
| 1.7 | Cảnh báo: khoá, upsert, trạng thái; API đọc và đóng cảnh báo | |
| 1.8 | Luật theo lịch, có quyền chạy và số thế hệ **ngay từ đầu** dù mới chạy một bản ([ADR-0027](adr/0027-luat-theo-lich-nhieu-ban.md)) | Thêm sau là đổi lược đồ và đổi giao dịch |
| 1.9 | Đổi tên target: `ingest`, `jobs`, `api`; bỏ `alertcase` | Đổi tên nhóm Kafka là mất offset; phải giữ tên nhóm cũ |
| 1.10 | E2E và bộ giết tiến trình ngẫu nhiên có hạt giống (F-15) | Lặp lại được đúng ca vừa hỏng |
| 1.11 | Quét đầu ra: nội dung log và bí mật không lọt ra log, metric (F-11) | |

- **Khái niệm Go:** `net/http` và middleware, `context`, interface nhỏ ở phía dùng, `atomic.Pointer`, `select`, lexer và parser đệ quy, `iter.Seq2`, giao dịch `pgx`, `os/exec` và tín hiệu, `testing/synctest`, fuzz.
- **Thoát khi:**
  - Một đợt dò mật khẩu: đúng một cảnh báo, đúng IP (F-07).
  - Dừng ClickHouse 10 phút: vẫn 200; bật lại thì kho đủ (F-04).
  - Dừng PostgreSQL 10 phút và khởi động lại `ingest`: vẫn 200 (`_INV15`).
  - Giết ở 1.000 điểm ngẫu nhiên: 0 sự kiện mất, 0 cảnh báo trùng.
  - Đường tính Go và đường ClickHouse cho cùng kết quả trên 10.000 câu ngẫu nhiên (`_INV08`).
- **Được phép nói:** "Log đã nhận không mất khi một tiến trình bị giết."

### Giai đoạn 2: khôi phục, đo, biết mình mù

Một SIEM im lặng có hai nghĩa: không có tấn công, hoặc nó đã hỏng. Giai đoạn này làm cho hai nghĩa đó phân biệt được.

| Khối | Việc | Điểm khó |
|---|---|---|
| 2.1 | Đối soát offset và đọc bù ([ADR-0024](adr/0024-dinh-danh-on-dinh-va-doi-soat.md)) | Phải dùng token mới, đã đo; bộ đối soát sai thì tệ hơn không có |
| 2.2 | Hàng đợi: đo phần chưa đọc, báo ở 50% và 80%, dừng ghi ở 90% ([ADR-0021](adr/0021-kafka-la-diem-ben.md)) | Cả `ingest` lẫn `normalizer` đều phải dừng; thiếu một là Kafka xoá phần chưa vào kho |
| 2.3 | Xuất Parquet theo dải đã đối soát, bản kê có băm, ra ngoài máy ([ADR-0026](adr/0026-tang-luu-tru-va-sao-luu.md)) | Chạy lại không thiếu, không thừa |
| 2.4 | Sao lưu PostgreSQL liên tục, quay về một thời điểm | |
| 2.5 | Mỗi tuần tự khôi phục vào hệ trống và so với bản kê (F-18) | Chạy được không cần người |
| 2.6 | Sự kiện thử gửi đều 10 giây một lần, đo từ đầu tới cuối; bảng số liệu và báo động theo tốc độ tiêu ngân sách lỗi | Báo động ít mà đúng |
| 2.7 | Nguồn im lặng, đếm log hỏng theo nguồn và lý do | "Im lặng" của máy in khác của tường lửa |
| 2.8 | Gửi email và webhook qua outbox, kèm mẫu cho Slack và Teams; địa chỉ gọi ra phải qua bộ chặn mạng nội bộ (T-37) | Có thể gửi trùng, không được không gửi |
| 2.9 | Chuông canh **ngoài** hệ thống: hết nhịp thì nó báo | Phải sống khi siem-go chết hẳn |
| 2.10 | Thử mất điện: máy ảo bị cắt nguồn, hoặc LazyFS (hệ tệp cố ý bỏ phần chưa fsync) | `kill -9` không bắt được lỗi quên fsync |

- **Khái niệm Go:** `errgroup` và semaphore, `time.Ticker`, Prometheus collector tự viết, `io.Reader` nối ống và `io.TeeReader` để băm khi đang chép, `net/smtp`, `hash`, giao dịch và outbox, HTTP client có thử lại.
- **Thoát khi:**
  - Xoá tay một khối trong kho: 15 phút sau nó tự có lại, số thiếu về 0 (`_INV12`, F-13).
  - ClickHouse chết tới khi hàng đợi 90%: `ingest` trả 503, không đoạn chưa đọc nào bị xoá.
  - Khôi phục tự động đạt bốn tuần liền, có ghi thời gian và phần mất.
  - Tắt một nguồn: đúng một thông báo trong 10 phút; bật lại thì tự đóng.
  - Tắt hẳn siem-go: chuông canh báo trong 5 phút.
  - Cắt điện kiểu cài một máy khi đang ghi: 0 mất.
- **Được phép nói:** thêm "Khôi phục được từ bản lưu ngoài cụm, thử lại hằng tuần: mất tối đa X phút, chạy lại trong Y giờ với Z GB."

### Giai đoạn 3: dùng được hằng ngày, rồi nhân bản phần Go

Ba nhánh, làm theo thứ tự A, B, C. A và B cần cho con người; C cần cho HA. Mỗi nhánh có LLD riêng.

**3A. Màn hình và con người.**

| Khối | Việc | Điểm khó |
|---|---|---|
| 3A.1 | Người dùng, phiên, vai trò tự định nghĩa, quyền xem theo nguồn, khoá API có quyền riêng; trả TD-04 | Một chỗ kiểm quyền duy nhất, có test quét mọi handler; điều kiện quyền nằm trong câu truy vấn, không kiểm sau |
| 3A.2 | Đăng nhập qua OIDC; MFA cho quản trị; một tài khoản khẩn cấp khi nhà cung cấp đăng nhập chết | |
| 3A.3 | Kiểm toán chỉ thêm, chuỗi băm, đẩy bản sao ra ngoài | Ghi cả câu tìm kiếm |
| 3A.4 | 16 lệnh, mọi phép so và hàm của [ADR-0033](adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md); tìm kiếm chạy nền, tiến độ, huỷ, lưu | Trạng thái ở PostgreSQL, để `api` nào cũng trả lời được |
| 3A.5 | Bốn chế độ của luật, tín hiệu, thời gian nguội, ngoại lệ có hạn, sức khoẻ từng luật ([ADR-0034](adr/0034-hanh-vi-va-tep-luat.md)); thử trên dữ liệu cũ; cửa sổ gối nhau | Trả TD-15, TD-16 |
| 3A.6 | Web: cảnh báo, tìm kiếm, luật, nguồn, sức khoẻ ([ADR-0019](adr/0019-web-html-template.md)) | Mã độc trong log không chạy được (T-04) |
| 3A.7 | Cửa nhận còn lại: syslog UDP và TCP, OTLP/HTTP, Splunk HEC; mẫu cấu hình rsyslog, Vector, Fluent Bit, OpenTelemetry Collector | Danh tính yếu phải hiện ra; HEC và OTLP cũng chỉ 200 khi đã bền |

**3B. Nội dung đi kèm** ([ADR-0032](adr/0032-cai-xong-la-dung-duoc.md)). Đây là phần làm cho siem-go ngang nano bản mở khi dùng hằng ngày.

| Khối | Việc | Điểm khó |
|---|---|---|
| 3B.1 | Bộ chạy parser khai báo bằng YAML; sáu cổng kiểm; trang thử parser với dòng mẫu; báo khi định dạng đổi; che bí mật trong dòng log; chuyển `sshd` sang dạng khai báo (trả TD-09) | Không chậm hơn bản viết bằng Go quá 10% (F-05) |
| 3B.2 | Khoảng 20 parser phủ sáu nhóm, trong đó có Windows Security và Sysmon, nginx, FortiGate, CEF, LEEF | Mỗi parser có dòng mẫu và kết quả đúng (F-21) |
| 3B.3 | GeoIP và nhà mạng: tự viết bộ đọc MMDB, ghi vào sự kiện lúc chuẩn hoá, thay tệp khi đang chạy | Tệp hỏng không làm dừng chuẩn hoá |
| 3B.4 | `matcher` và luật tức thời ([ADR-0022](adr/0022-luat-tuc-thoi-doc-kafka.md)); `jobs` ghi topic `alert` vào PostgreSQL | Ngắt riêng từng luật hỏng |
| 3B.5 | Bảng tra và lệnh `lookup`; tải danh sách IP, tên miền, mã băm xấu; máy quan trọng, tài khoản quản trị, địa chỉ được miễn | Cùng kết quả ở ba nơi tính (INV-08); danh sách bị đầu độc (T-36) |
| 3B.6 | Dò lùi: mục mới trong danh sách thì tìm trong 30 ngày đã qua; bảng "lần đầu thấy" | Chạy ở làn nền, không làm chậm luật |
| 3B.7 | Tệp luật và `siemctl rule validate`, `test`, `diff`, `sync`; bộ dịch Sigma; kho luật: khoảng 30 luật chọn kỹ bật sẵn, phần còn lại ở dạng nháp | Giữ tên tác giả trên cảnh báo (DRL 1.1); luật không dịch được phải có lý do |
| 3B.8 | Dashboard: sáu trang có sẵn, tự tạo, biến, chia sẻ, xuất nhập; hình SVG do Go vẽ; trang độ phủ ATT&CK; hồ sơ một máy, người, IP | Chỉ tô màu khi luật bật và nguồn đang gửi |
| 3B.9 | Đo chất lượng phát hiện: mỗi luật chạy với mẫu phải khớp và mẫu không được khớp, cộng kịch bản tấn công mới trong `loggen` | Báo sai cũng là lỗi |
| 3B.10 | Cài một máy bằng một lệnh: kiểm máy, sinh bí mật, tạo bảng, tạo quản trị, gửi sự kiện thử tới khi tìm thấy; lệnh sao lưu và nâng cấp | Cài lại trên dữ liệu cũ mà mất khoá thì dừng |

**Xong 3B là có bản tự cài dùng hằng ngày được trên máy này.** 3C và giai đoạn 4 làm nó khó chết hơn, không thêm tính năng.

**3C. Nhân bản phần Go.** Kafka vẫn ba broker trên một máy, ClickHouse và PostgreSQL vẫn một bản.

| Khối | Việc | Điểm khó |
|---|---|---|
| 3C.1 | Hai HAProxy, một địa chỉ ảo; ba `ingest`; PROXY protocol chỉ từ địa chỉ đã khai ([ADR-0029](adr/0029-can-bang-tai-va-san-sang.md)) | T-30 |
| 3C.2 | Hạn mức theo nguồn, chia theo số máy sống; trần byte của cả tiến trình | Chết một bản thì hạn mức tự chia lại |
| 3C.3 | Tắt có thứ tự; đóng êm kết nối syslog sống lâu | 0 yêu cầu lỗi khi triển khai |
| 3C.4 | Hai `jobs`, hai `matcher`: cướp quyền, dừng hình, lệch giờ | INV-14 |
| 3C.5 | Chạy lẫn hai phiên bản, nâng rồi lùi (F-17) | Lược đồ chỉ được thêm trước, xoá sau |

- **Khái niệm Go:** 3A: `html/template`, SSE, `go/ast` để viết test quét mã, `crypto/*`, `net.PacketConn`, máy trạng thái bằng kiểu. 3B: `embed`, biên dịch cấu hình thành closure, cây nhị phân trên `[]byte`, `encoding/xml`, `net/netip` và cây tiền tố, `net.Dialer.Control` để chặn địa chỉ nội bộ, vẽ SVG, `recover` ở đúng chỗ. 3C: `http.Server.Shutdown`, `http.ResponseController`, `net.Listener` tự bọc, `FOR UPDATE SKIP LOCKED`, `runtime/metrics`.
- **Thoát khi:**
  - Trên trình duyệt: thấy cảnh báo, xem sự kiện, đóng kèm kết luận; mọi thao tác có dòng kiểm toán.
  - Bộ 20 câu tìm trên 86 triệu sự kiện: 95% dưới 3 giây.
  - **Cài trên máy trống, nối một nguồn Linux và một nguồn Windows:** trong 30 phút có dashboard hiện số, có vị trí của IP ngoài, có luật đang chạy.
  - Bật một danh sách IP xấu: kết nối mới tới IP đó ra cảnh báo trong 30 giây; IP vừa thêm mà đã xuất hiện ba ngày trước ra cảnh báo "phát hiện muộn".
  - Kho luật: ít nhất 80% luật SigmaHQ thuộc loại log đã có parser dịch được; mọi luật bật sẵn đạt cả mẫu khớp lẫn mẫu không khớp.
  - Mọi nguồn tải trả lỗi, trả rỗng, trả `0.0.0.0/0`: log vẫn vào kho, danh sách cũ được giữ, có báo động (`_T36`).
  - Một luật panic và một luật quá nặng: bị ngắt, có báo động, việc nhận log không chậm đi (`_T16`).
  - Giết từng tiến trình Go khi đang có tải: 0 mất, 0 cảnh báo trùng, yêu cầu HTTP có gửi lại đều thành công.
  - Thay lần lượt mọi tiến trình sang bản mới rồi lùi lại, đang có tải: 0 yêu cầu lỗi.
  - Dừng hình một `jobs` 60 giây: lần ghi muộn bị từ chối (`_INV14`).
- **Được phép nói:** thêm "Nâng cấp phần ứng dụng khi đang chạy, không mất log."

### Giai đoạn 4: nhân bản phần giữ trạng thái

Làm trên máy hiện có: mỗi "máy" là một nhóm container. Cách này thử được việc chết tiến trình, đứt mạng, đầy đĩa, lệch giờ; không thử được mất điện hay mất máy.

**Từng hệ một.** Mỗi hệ: dựng tay, thử hỏng tay, viết runbook, rồi mới tự động. Không làm hai hệ cùng lúc: hỏng thì không biết tại ai.

| Khối | Việc | Điểm khó |
|---|---|---|
| 4.1 | Kafka: tách controller khỏi broker; đo `flush.messages=1` ở 3.000 EPS rồi quyết bật hay không | [ADR-0021](adr/0021-kafka-la-diem-ben.md) nêu ngưỡng |
| 4.2 | ClickHouse: hai bản sao, ba Keeper; `event-sink` ưu tiên một bản, lỗi thì sang bản kia ([ADR-0025](adr/0025-clickhouse-hai-ban-sao.md)) | Bản sao trễ không được làm luật sót |
| 4.3 | Runbook bản sao ClickHouse mất hẳn: đọc bù, bỏ bản sao, dựng lại | Đã đo một lần; làm lại với dữ liệu lớn |
| 4.4 | PostgreSQL: ba bản, ghi đồng bộ, tự chuyển ([ADR-0028](adr/0028-postgresql-ba-may.md)) | Mất kết nối đúng lúc commit |
| 4.5 | Tầng lạnh trên S3, vòng đời dữ liệu, giữ theo yêu cầu | |
| 4.6 | Bộ phá đêm: giết, dừng hình, cắt mạng, đầy đĩa, lệch giờ; có bộ kiểm lịch sử (F-16) | Bộ kiểm phải tự bắt được lỗi cài sẵn |
| 4.7 | ADR nền triển khai: Kubernetes với operator, hay máy ảo với Patroni và keepalived | Chọn sau khi đã dựng tay cả hai kiểu |

- **Khái niệm Go:** chọn máy đích và chuyển máy trong client, `errors.Join`, `context.WithoutCancel`, kiểm lịch sử thao tác (một bản nhỏ của ý tưởng Jepsen), `pprof`, build tag cho mã chèn lỗi.
- **Thoát khi:**
  - 28 đêm phá liền nhau (không tính đêm máy tắt) không vi phạm bất biến nào; mỗi vi phạm trước đó đã thành một test lặp lại được.
  - Đối soát thiếu 0 sau mỗi đêm.
  - Mỗi hệ có runbook, và một người chưa viết nó (ddevtk) làm theo được.
  - Có số đo cho ba con số đổi được cả bảng cỡ máy: byte mỗi sự kiện sau nén, EPS mỗi nhân, thời gian dựng lại một bản sao.
- **Được phép nói:** thêm "Chạy tiếp khi một tiến trình của bất kỳ hệ nào chết. Chưa thử với ba máy thật."

### Giai đoạn 5: cài được, khoá kín, biết giới hạn

Vẫn trên máy hiện có.

| Khối | Việc | Điểm khó |
|---|---|---|
| 5.1 | mTLS và phân quyền giữa mọi phần; đổi chứng chỉ khi đang chạy | T-29; hết hạn chứng chỉ là một sự cố tự gây |
| 5.2 | Bộ cài của 3B.10 chạy không cần mạng, kèm luật, parser, GeoIP; thêm kiểu cài ba máy | Bộ cài kiểu ba máy chỉ thử được bằng container |
| 5.3 | Thử tải kiểu một máy: tăng dần tới khi gãy, rồi giữ một giờ ở 70% mức đó | Biết nó gãy ở đâu; bộ tạo tải chạy cùng máy nên số đo là cận dưới |
| 5.4 | Xoá sạch rồi dựng lại từ bản sao lưu, bấm giờ | |
| 5.5 | Biên bản: ngày, mã commit, cấu hình máy, số đo, chỗ hỏng | Ghi cả lần thất bại |

- **Khái niệm Go:** `crypto/tls` và đổi chứng chỉ không khởi động lại, `embed` cho bộ cài, tối ưu theo `pprof` và `benchstat`, `GOMEMLIMIT`.
- **Thoát khi:**
  - Người chưa từng cài làm theo tài liệu, không có mạng, trong 30 phút.
  - Danh tính của `normalizer` ghi `ingest.raw` thì bị từ chối (T-29).
  - Có con số EPS của kiểu một máy trên máy đã ghi cấu hình.
  - Dựng lại từ sao lưu: mất tối đa 1 giờ, xong trong 8 giờ (NFR-23).
- **Được phép nói:** thêm "Chạy được X EPS trên một máy có cấu hình Y, đo ngày D, bản C."

### Giai đoạn 6: bản 1.0

| Khối | Việc |
|---|---|
| 6.1 | Vụ việc: gộp cảnh báo, phân công, dòng thời gian, kết luận |
| 6.2 | Luật theo chuỗi; bảy lệnh truy vấn còn lại; điểm rủi ro theo thực thể (ADR-0034) |
| 6.3 | Ba connector: AWS CloudTrail qua S3, Microsoft 365, Google Workspace. Thử với máy chủ giả; thử thật cần tài khoản của ddevtk |
| 6.4 | Chuẩn hoá lại log cũ bằng parser mới |
| 6.5 | Báo cáo PDF và CSV, chạy theo lịch |
| 6.6 | Bản phát hành: chữ ký, danh sách thành phần, giấy phép của nội dung đi kèm, nâng cấp có đường lùi, tài liệu cài |
| 6.7 | Bảng "đạt, chưa đạt" theo TCVN 14733, mỗi dòng trỏ tới test |
| 6.8 | Dùng thật 30 ngày với log thật; ít nhất một người ngoài dự án tự cài và dùng hai tuần |
| 6.9 | Một người ngoài kiểm tra bảo mật; sửa hết lỗi mức cao |
| 6.10 | Sinh nháp parser từ dòng chưa hiểu, không cần AI, người duyệt mới chạy |
| 6.11 | `siemctl mcp` cho agent bên ngoài ([ADR-0035](adr/0035-ai-qua-mcp.md)) |

6.8 và 6.9 làm cuối cùng, sau 6.10 và 6.11.

- **Khái niệm Go:** JSON-RPC qua stdin và stdout, máy trạng thái cho chuỗi, mốc bền và quyền chạy cho connector, build tất định, `runtime/debug.ReadBuildInfo`, giữ tương thích API.
- **Thoát khi:** mọi dòng "phải có" của ADR-0020 có test hoặc biên bản; 30 ngày không mất sự kiện nào sau 200; không còn lỗi bảo mật mức cao.
- **Được phép nói:** "SIEM đủ dùng hằng ngày cho một tổ chức, chạy trên một máy. Hỏng máy là mất phần log chưa sao lưu."

### Giai đoạn 7: ba máy thật (sau 1.0, khi cần chữ "HA")

Thuê ba máy ảo ở ba khu vực. Trước khi thuê: mọi bài thử đã chạy trơn trong lab, và có danh sách việc theo giờ.

| Khối | Việc | Điểm khó |
|---|---|---|
| 7.1 | Thử tải: 1.000 EPS đều 24 giờ, 3.000 trong 1 giờ, 10.000 trong 1 giờ | Mốc cuối để biết giới hạn, chưa phải lời hứa |
| 7.2 | Cắt từng máy lúc tải đỉnh; cắt hai máy; cắt mạng giữa các máy (F-19) | |
| 7.3 | Mất cả ba: dựng lại từ sao lưu ở nơi khác, bấm giờ | |
| 7.4 | Chạy liên tục ba tháng, diễn tập mỗi quý | Tốn tiền thuê suốt ba tháng; bỏ khối này thì bỏ luôn câu "99,9%" |

- **Thoát khi:**
  - Cắt từng máy lúc 3.000 EPS: 0 mất, chạy lại trong 2 phút (NFR-22, NFR-24).
  - Cắt hai máy: 503, không có 200 giả nào.
  - Ba tháng nằm trong mọi mức ở [kien-truc.md mục 6](kien-truc.md#6-yêu-cầu-và-cách-đo).
- **Được phép nói:** "Chịu được mất một máy ở X EPS, đo ngày D, bản C." **Lần đầu được dùng chữ HA.** Sau khối 7.4 thêm "Sẵn sàng 99,9%, đã đo ba tháng."

### Sau đó

Theo thứ tự hữu ích, chưa có thiết kế: trợ lý AI trong web, chạy được với mô hình cục bộ (ràng buộc ở ADR-0035); sổ tay điều tra và playbook dạng danh sách việc; săn tìm theo giả thuyết, không cần AI; tự động hoá nhỏ có bước duyệt; tin tình báo qua STIX/TAXII; thêm connector; gói nội dung có chữ ký ([ADR-0008](adr/0008-goi-noi-dung-co-chu-ky.md)); luật so với mức nền; nối nhiều bản cài.

### Nhánh học

WAL và kho cột tự viết, ở thư mục `hoc/` với `go.mod` riêng ([ADR-0031](adr/0031-kho-clickhouse-va-nhanh-hoc.md)). Bắt đầu lúc nào cũng được từ sau giai đoạn 1, không chặn và không tính vào tiêu chí thoát nào.

| Bài | Dạy | Xong khi |
|---|---|---|
| WAL nhỏ | `os.File.Sync`, `encoding/binary`, `hash/crc32`, gom fsync bằng channel | Cắt điện ở 100 điểm ngẫu nhiên, đọc lại đúng phần đã hứa |
| Kho cột thu nhỏ | `io.ReaderAt`, mã hoá cột, `container/heap`, `sync.Pool`, `pprof` | Cùng bộ câu hỏi, cùng kết quả với ClickHouse trên 10 triệu dòng |

## 5. Phụ thuộc giữa các giai đoạn

```mermaid
flowchart LR
  G0[0 Hợp đồng dữ liệu] --> G1[1 Lát cắt dọc]
  G1 --> G2[2 Khôi phục, đo]
  G1 --> G3A[3A Màn hình, con người]
  G2 --> G3A
  G3A --> G3B[3B Nội dung đi kèm]
  G2 --> G3C[3C Nhân bản phần Go]
  G3B --> G3C
  G3C --> G4[4 Nhân bản phần giữ trạng thái]
  G4 --> G5[5 Cài, khoá kín, thử tải]
  G5 --> G6[6 Bản 1.0]
  G6 -.-> G7[7 Ba máy thật]
  G1 -.-> H[Nhánh học]
```

3A chỉ thật sự cần giai đoạn 1, nên muốn thấy web sớm thì làm 3A trước giai đoạn 2 cũng được. Cái giá: có giao diện đẹp trên một hệ chưa biết tự báo khi nó hỏng. Thứ tự đề nghị là 2 trước.

Giai đoạn 4 phải sau giai đoạn 2: nhân bản kho mà chưa có đối soát thì không biết nhân bản có làm mất gì không.

**Rủi ro lớn nhất của kế hoạch này là phạm vi.** Giai đoạn 3 giờ là giai đoạn lớn nhất. Hai điểm dừng tự nhiên: sau giai đoạn 2 là một bản nhận và giữ log bền, có luật, chưa có web; sau 3B là một SIEM tự cài, dùng được hằng ngày trên một máy, chưa có nhiều bản.

## 6. Việc xong khi

Một ticket xong khi:

- `make check` xanh; phần chạm Kafka, kho hay PostgreSQL thì `make test-integration` cũng xanh.
- Có test cho đường bình thường và ít nhất một điểm hỏng, ghi mã `INV-xx`, `T-xx` trong tên khi test bảo vệ chúng.
- Mọi hàm có comment đầy đủ (`quy-tac-code.md` mục 7).
- LLD, bảng gói ở [kien-truc.md mục 3](kien-truc.md#3-target-và-gói) và sơ đồ khớp mã.
- Bài học đi kèm nằm trong cùng commit.
- Nợ mới đã vào sổ; chạm biên tin cậy thì mô hình đe doạ đã cập nhật.
- Từ giai đoạn 3: bản cũ và bản mới chạy lẫn được trong lúc thay.

Một giai đoạn xong khi mọi bài thử để thoát đạt và kết quả đã ghi vào spec, kể cả lần thất bại.

## 7. Cổng của lab

Lệch khỏi mặc định để không đụng dự án khác trên cùng máy. Mọi cổng chỉ nghe trên 127.0.0.1.

| Dịch vụ | Cổng |
|---|---|
| `ingest` HTTP | 8444 |
| `api` REST và web | 8086 |
| Cổng quản trị (`/healthz`, `/readyz`, `/metrics`) | 9464 |
| syslog TLS | 6514 |
| syslog UDP, TCP (giai đoạn 3) | 5514 |
| Kafka, ba broker | 19092, 29092, 39092 |
| ClickHouse HTTP, native | 8124, 19001 |
| PostgreSQL | 5433 |
| Kho đối tượng S3 (giai đoạn 2) | 8334 |
| Prometheus | 9091 |
| Grafana | 3001 |
| Jaeger UI, OTLP gRPC, OTLP HTTP | 16687, 14317, 14318 |

Ba cỡ lab, và vì sao phải dọn đĩa trước khi dựng cỡ thứ hai: [ADR-0030](adr/0030-ba-mien-loi-hai-kieu-cai.md).

## 8. Thư viện

Mặc định dùng thư viện chuẩn. Thêm thư viện mới thì ghi lý do trong commit; thứ dạy được Go thì tự viết.

| Việc | Dùng |
|---|---|
| HTTP, JSON, log, test | `net/http`, `encoding/json`, `log/slog`, `testing` |
| So sánh trong test | `go-cmp` |
| Kafka | `franz-go`, chỉ trong `platform/kafkax` |
| Hợp đồng giữa các target | `google.golang.org/protobuf`, sinh bằng `buf` |
| ClickHouse | `clickhouse-go/v2`, chỉ trong `storage/chquery` |
| PostgreSQL, migration | `pgx/v5`, `goose` |
| Cấu hình, YAML | `koanf`, `go.yaml.in/yaml/v3` |
| Metric | `prometheus/client_golang` |
| Đồng thời | `sync`, `golang.org/x/sync` |
| OIDC (giai đoạn 3) | `go-oidc`, `golang.org/x/oauth2` |

Tự viết, không dùng thư viện: parser ngôn ngữ truy vấn, bộ khớp luật, bộ lập lịch và quyền chạy, bản chụp, đối soát, bộ gom lô, PROXY protocol, bộ đọc MMDB, bộ dịch Sigma, bộ chạy parser khai báo, hình SVG, bộ phá và bộ kiểm lịch sử.

**Không tự viết**, vì sai là lộ dữ liệu: mật mã, TLS, giao thức OIDC. Không tự viết, vì là dự án nhiều năm: nhật ký có nhân bản, kho cột cho sản phẩm.

## 9. Việc còn mở

| # | Việc | Khi nào |
|---|---|---|
| 1 | LLD 02 và ticket của giai đoạn 0 | Ngay sau khi bộ ADR được duyệt |
| 2 | Đĩa máy còn 35 GB; bài thử 86 triệu sự kiện và lab đủ bản sao cần dọn trước | Trước giai đoạn 3 |
| 3 | Chỗ lưu ngoài máy cho giai đoạn 2: ổ ngoài, máy khác, hay kho đối tượng thuê | Khi thiết kế giai đoạn 2 |
| 4 | Jaeger trong lab chưa có gì gửi tới. Giữ hay bỏ | Giai đoạn 2 |
| 5 | Kubernetes hay máy ảo | Giai đoạn 4, khối 4.7 |
| 6 | Khoá tệp chống xoá (WORM) của SeaweedFS chưa thử | Giai đoạn 2 |
| 7 | Parser lấy theo nguồn từ bản chụp, hay `ingest` ghi tên parser vào bản ghi | LLD của giai đoạn 1 |
| 8 | Đọc lại giấy phép của DB-IP, SigmaHQ, ATT&CK trước khi đóng kèm | 3B, và lại ở 6.6 |
| 9 | Người ngoài dùng thử và người kiểm tra bảo mật là ai | Trước giai đoạn 6 |
