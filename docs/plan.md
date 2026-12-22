# Kế hoạch siem-go

**Trạng thái:** Chờ duyệt. Viết lại 22/12/2026 theo hướng ddevtk chốt cùng ngày: sản phẩm SIEM hoàn chỉnh, có HA, giữ Kafka. Thay kế hoạch "một máy, bỏ Kafka" đã duyệt trước đó trong ngày.

Đích là một SIEM chạy trên ba máy, mất một máy bất kỳ vẫn chạy và không mất log đã nhận ([ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md)). Claude viết mã, ddevtk đọc, chạy thử và duyệt. Mỗi ticket có mã kèm một bài học Go.

**Đang ở:** chưa bắt đầu giai đoạn 0. Đang chờ ddevtk duyệt ADR-0020 đến 0031, [kien-truc.md](kien-truc.md) và tài liệu này. 15 ticket của [lát cắt 1 cũ](../.scratch/lat-cat-1/spec.md) đã ngừng.

## 1. Đích

Ba điều phải cùng đúng thì mới gọi là 1.0:

1. **Đủ việc.** Mọi dòng trong bảng "phải có ở 1.0" của [ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md) chạy được: log vào, tìm, phát hiện, cảnh báo, xử lý, báo cáo, lưu giữ.
2. **Chịu được mất một máy.** Đã cắt thật từng máy trong ba máy khi đang có tải, và số sự kiện mất bằng 0.
3. **Đo thật ba tháng.** Các mức phục vụ ở [kien-truc.md mục 6](kien-truc.md#6-yêu-cầu-và-cách-đo) có số, không phải ước lượng.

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
| 3 | Phần Go chạy nhiều bản; con người dùng được hằng ngày | Lab đủ bản sao | `v0.3.0` |
| 4 | Kafka, ClickHouse, PostgreSQL chạy nhiều bản | Lab đủ bản sao, phá mỗi đêm | `v0.4.0` |
| 5 | Ba máy thật | Ba máy ảo thuê theo ngày | `v0.5.0` |
| 6 | Đủ việc, có chữ ký, ba tháng số đo | Ba máy chạy liên tục | `v1.0.0` |

Giai đoạn 0–2 cho phần lớn độ tin cậy và làm trọn trên máy hiện có. Giai đoạn 4 là chỗ gánh vận hành tăng vọt.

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
| 2.8 | Gửi email và webhook qua outbox | Có thể gửi trùng, không được không gửi |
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

### Giai đoạn 3: nhân bản phần Go, và dùng được hằng ngày

Hai nhánh độc lập, xen kẽ được. Nhánh A cần cho HA; nhánh B cần cho con người.

**3A. Nhân bản phần Go.** Kafka vẫn ba broker trên một máy, ClickHouse và PostgreSQL vẫn một bản.

| Khối | Việc | Điểm khó |
|---|---|---|
| 3A.1 | Hai HAProxy, một địa chỉ ảo; ba `ingest`; PROXY protocol chỉ từ địa chỉ đã khai ([ADR-0029](adr/0029-can-bang-tai-va-san-sang.md)) | T-30 |
| 3A.2 | Hạn mức theo nguồn, chia theo số máy sống; trần byte của cả tiến trình | Chết một máy thì hạn mức tự chia lại |
| 3A.3 | Tắt có thứ tự; đóng êm kết nối syslog sống lâu | 0 yêu cầu lỗi khi triển khai |
| 3A.4 | Hai `jobs`: cướp quyền, dừng hình, lệch giờ | INV-14 |
| 3A.5 | `matcher` và luật tức thời ([ADR-0022](adr/0022-luat-tuc-thoi-doc-kafka.md)); `jobs` ghi topic `alert` vào PostgreSQL | Ngắt riêng từng luật hỏng |
| 3A.6 | Chạy lẫn hai phiên bản, nâng rồi lùi (F-17) | Lược đồ chỉ được thêm trước, xoá sau |

**3B. Dùng được hằng ngày.**

| Khối | Việc | Điểm khó |
|---|---|---|
| 3B.1 | Người dùng, phiên, vai trò tự định nghĩa; trả TD-04 | Một chỗ kiểm quyền duy nhất, có test quét mọi handler |
| 3B.2 | Đăng nhập qua OIDC; MFA cho quản trị; một tài khoản khẩn cấp khi nhà cung cấp đăng nhập chết | |
| 3B.3 | Kiểm toán chỉ thêm, chuỗi băm, đẩy bản sao ra ngoài | Ghi cả câu tìm kiếm |
| 3B.4 | Ngôn ngữ truy vấn đủ 12 lệnh; tìm kiếm chạy nền, tiến độ, huỷ, lưu | Trạng thái ở PostgreSQL, để `api` nào cũng trả lời được |
| 3B.5 | Vòng đời luật: nháp, chỉ ghi nhận, bật, tạm dừng; thử trên dữ liệu cũ; ngoại lệ có hạn; cửa sổ gối nhau | Trả TD-15, TD-16 |
| 3B.6 | Web: cảnh báo, tìm kiếm, luật, nguồn, sức khoẻ ([ADR-0019](adr/0019-web-html-template.md)) | Mã độc trong log không chạy được (T-04) |
| 3B.7 | Syslog UDP, TCP cạnh TLS đã có; mẫu cấu hình relay rsyslog, Vector, Fluent Bit | Danh tính yếu phải hiện ra |

- **Khái niệm Go:** `http.Server.Shutdown`, `http.ResponseController`, `net.Listener` tự bọc, máy trạng thái bằng kiểu, `FOR UPDATE SKIP LOCKED`, `recover` ở đúng chỗ, `runtime/metrics`, `html/template`, SSE, `go/ast` để viết test quét mã, `crypto/*`, `net.PacketConn`.
- **Thoát khi:**
  - Giết từng tiến trình Go khi đang có tải: 0 mất, 0 cảnh báo trùng, yêu cầu HTTP có gửi lại đều thành công.
  - Thay lần lượt mọi tiến trình sang bản mới rồi lùi lại, đang có tải: 0 yêu cầu lỗi.
  - Dừng hình một `jobs` 60 giây: lần ghi muộn bị từ chối (`_INV14`).
  - Một luật panic và một luật quá nặng: bị ngắt, có báo động, việc nhận log không chậm đi (`_T16`).
  - Bộ 20 câu tìm trên 86 triệu sự kiện: 95% dưới 3 giây.
  - Trên trình duyệt: thấy cảnh báo, xem sự kiện, đóng kèm kết luận; mọi thao tác có dòng kiểm toán.
- **Được phép nói:** thêm "Nâng cấp phần ứng dụng khi đang chạy, không mất log."

### Giai đoạn 4: nhân bản phần giữ trạng thái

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
  - Bốn tuần phá đêm liền không vi phạm bất biến nào; mỗi vi phạm trước đó đã thành một test lặp lại được.
  - Đối soát thiếu 0 sau mỗi đêm.
  - Mỗi hệ có runbook, và một người chưa viết nó (ddevtk) làm theo được.
  - Có số đo cho ba con số đổi được cả bảng cỡ máy: byte mỗi sự kiện sau nén, EPS mỗi nhân, thời gian dựng lại một bản sao.
- **Được phép nói:** thêm "Chạy tiếp khi một tiến trình của bất kỳ hệ nào chết. Chưa thử với ba máy thật."

### Giai đoạn 5: ba máy thật

Thuê ba máy ảo ở ba khu vực, theo ngày. Trước khi thuê: mọi bài thử đã chạy trơn trong lab, và có danh sách việc theo giờ.

| Khối | Việc | Điểm khó |
|---|---|---|
| 5.1 | mTLS và phân quyền giữa mọi phần; đổi chứng chỉ khi đang chạy | T-29; hết hạn chứng chỉ là một sự cố tự gây |
| 5.2 | Bộ cài không cần mạng, cho cả hai kiểu cài | |
| 5.3 | Thử tải: 1.000 EPS đều 24 giờ, 3.000 trong 1 giờ, rồi tăng tới khi gãy | Biết nó gãy ở đâu |
| 5.4 | Cắt từng máy lúc tải đỉnh; cắt hai máy; cắt mạng giữa các máy (F-19) | |
| 5.5 | Mất cả ba: dựng lại từ sao lưu ở nơi khác, bấm giờ | |
| 5.6 | Biên bản: ngày, mã commit, cấu hình máy, số đo, chỗ hỏng | Ghi cả lần thất bại |

- **Khái niệm Go:** `crypto/tls` và đổi chứng chỉ không khởi động lại, `embed` cho bộ cài, tối ưu theo `pprof` và `benchstat`, `GOMEMLIMIT`.
- **Thoát khi:**
  - Cắt từng máy lúc 3.000 EPS: 0 mất, chạy lại trong 2 phút (NFR-22, NFR-24).
  - Cắt hai máy: 503, không có 200 giả nào.
  - Dựng lại từ sao lưu: mất tối đa 1 giờ, xong trong 8 giờ (NFR-23).
- **Được phép nói:** "Chịu được mất một máy ở X EPS, đo ngày D, bản C." **Lần đầu được dùng chữ HA.**

### Giai đoạn 6: bản 1.0

| Khối | Việc |
|---|---|
| 6.1 | Vụ việc: gộp cảnh báo, phân công, dòng thời gian, kết luận |
| 6.2 | Luật theo chuỗi; nhập luật Sigma |
| 6.3 | Parser khai báo bằng YAML cho 6 nhóm nguồn; chuẩn hoá lại log cũ (trả TD-09) |
| 6.4 | Báo cáo PDF và CSV, chạy theo lịch |
| 6.5 | Bản phát hành: chữ ký, danh sách thành phần, nâng cấp có đường lùi, tài liệu cài |
| 6.6 | Bảng "đạt, chưa đạt" theo TCVN 14733, mỗi dòng trỏ tới test |
| 6.7 | Chạy liên tục ba tháng, diễn tập mỗi quý |

- **Khái niệm Go:** biên dịch cấu hình thành closure, máy trạng thái cho chuỗi, build tất định, `runtime/debug.ReadBuildInfo`, giữ tương thích API.
- **Thoát khi:** ba tháng nằm trong mọi mức ở [kien-truc.md mục 6](kien-truc.md#6-yêu-cầu-và-cách-đo); mọi dòng "phải có" của ADR-0020 có test hoặc biên bản.
- **Được phép nói:** "Sẵn sàng 99,9%, đã đo ba tháng."

### Sau 1.0

Theo thứ tự hữu ích, chưa có thiết kế: tin tình báo và săn lại dữ liệu cũ; connector kéo log từ dịch vụ đám mây; gói nội dung có chữ ký ([ADR-0008](adr/0008-goi-noi-dung-co-chu-ky.md)); điểm rủi ro theo thực thể; che trường nhạy cảm; luật so với mức nền; trợ lý AI chỉ đọc; nối nhiều bản cài.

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
  G1 --> G3B[3B Dùng hằng ngày]
  G2 --> G3A[3A Nhân bản phần Go]
  G3A --> G4[4 Nhân bản phần giữ trạng thái]
  G4 --> G5[5 Ba máy thật]
  G5 --> G6[6 Bản 1.0]
  G3B --> G6
  G1 -.-> H[Nhánh học]
```

3B chỉ cần giai đoạn 1, nên muốn thấy web sớm thì làm 3B trước giai đoạn 2 cũng được. Cái giá: có giao diện đẹp trên một hệ chưa biết tự báo khi nó hỏng. Thứ tự đề nghị là 2 trước.

Giai đoạn 4 phải sau giai đoạn 2: nhân bản kho mà chưa có đối soát thì không biết nhân bản có làm mất gì không.

**Rủi ro lớn nhất của kế hoạch này là công vận hành**, không phải công viết mã. Điểm dừng tự nhiên là sau giai đoạn 2: một bản cài một máy bền, có sao lưu, biết tự báo, và nói thật về giới hạn của nó.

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

Tự viết, không dùng thư viện: parser ngôn ngữ truy vấn, bộ khớp luật, bộ lập lịch và quyền chạy, bản chụp, đối soát, bộ gom lô, PROXY protocol, bộ phá và bộ kiểm lịch sử.

**Không tự viết**, vì sai là lộ dữ liệu: mật mã, TLS, giao thức OIDC. Không tự viết, vì là dự án nhiều năm: nhật ký có nhân bản, kho cột cho sản phẩm.

## 9. Việc còn mở

| # | Việc | Khi nào |
|---|---|---|
| 1 | LLD 02 và ticket của giai đoạn 0 | Ngay sau khi bộ ADR được duyệt |
| 2 | Đĩa máy còn 37 GB; lab đủ bản sao cần dọn trước | Trước giai đoạn 3 |
| 3 | Chỗ lưu ngoài máy cho giai đoạn 2: ổ ngoài, máy khác, hay kho đối tượng thuê | Khi thiết kế giai đoạn 2 |
| 4 | Jaeger trong lab chưa có gì gửi tới. Giữ hay bỏ | Giai đoạn 2 |
| 5 | Kubernetes hay máy ảo | Giai đoạn 4, khối 4.7 |
| 6 | Khoá tệp chống xoá (WORM) của SeaweedFS chưa thử | Giai đoạn 2 |
| 7 | Parser lấy theo nguồn từ bản chụp, hay `ingest` ghi tên parser vào bản ghi | LLD của giai đoạn 1 |
