# ADR-0013. Bỏ Kafka: ghi bền vào kho rồi mới trả 200; PostgreSQL giữ trạng thái

- **Trạng thái:** Bị thay bởi ADR-0021 (ddevtk, 23/12/2026). Trước đó: Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0004

Việc bỏ Kafka do ddevtk chốt ngày 22/12/2026.

## Bối cảnh và vấn đề

Kafka trong thiết kế cũ làm ba việc: chỗ ghi bền trước khi xác nhận với người gửi, vùng đệm khi kho chết, và đường nối giữa các dịch vụ. Với một tổ chức và một máy, đường nối là lời gọi hàm. Còn lại hai việc đầu.

## Yếu tố quyết định

- INV-01: trả 200 nghĩa là đã bền.
- Vận hành: lab hiện chạy ba broker chỉ để giữ đúng cấu hình bền.
- Học Go: tự viết phần ghi bền (WAL) dạy nhiều hơn cấu hình một broker.

## Phương án đã cân nhắc

1. Ghi thẳng ClickHouse rồi mới trả 200; thêm WAL tự viết ở bước 4.
2. Viết WAL ngay ở lát cắt đầu.
3. Giữ Kafka.

## Quyết định

Chọn **phương án 1**.

- Cửa nhận gom các yêu cầu đang chờ vào **một** câu INSERT, chờ ClickHouse nhận xong, rồi trả 200 cho tất cả. ClickHouse chết thì trả 503 và người gửi giữ log để gửi lại.
- Bảng sự kiện bật `fsync_after_insert` và `fsync_part_directory`. Mặc định ClickHouse trả lời khi dữ liệu mới ở bộ nhớ đệm của hệ điều hành: đủ để sống qua `kill -9`, không đủ khi mất điện.
- PostgreSQL giữ mọi trạng thái cần giao dịch: nguồn, token, mốc của luật, cảnh báo, sau này là người dùng và kiểm toán. Phần này của ADR-0004 không đổi.
- Trong một tiến trình, các phần nối nhau bằng interface Go nhỏ. Không có bus thay thế.

### Hệ quả

- Tốt: bớt ba container, protobuf, và bốn thư viện.
- Tốt: đường lỗi ngắn: một yêu cầu, một câu trả lời.
- Xấu: ClickHouse dừng thì không nhận được log, cho tới khi có WAL. Người gửi phải biết gửi lại.
- Xấu: 503 hoặc mất kết nối không có nghĩa là "chưa ghi". Gửi lại có thể tạo bản trùng, cho tới khi có khoá idempotency (TD-14).
- Xấu: gom lô làm mỗi yêu cầu chờ thêm tối đa 200 ms.

### Xác nhận

- Test `_INV01`: `kill -9` tiến trình ngay sau khi client nhận 200, bật lại, đếm đủ sự kiện.
- Test: cắt đường tới ClickHouse, client nhận 503, không có 200 nào; nối lại thì chạy tiếp.
- `depguard` cấm `franz-go`, `sarama`, `confluent-kafka-go` trong toàn repo.

## Ưu nhược của từng phương án

### ClickHouse trước, WAL sau

- Ưu: có lát cắt chạy được sớm; khi viết WAL đã có hệ thống để kiểm nó.
- Nhược: có một giai đoạn phụ thuộc cứng vào ClickHouse.

### WAL ngay

- Ưu: chịu được ClickHouse chết từ đầu.
- Nhược: phần khó nhất của độ bền phải viết khi chưa có truy vấn hay luật để biết nó đúng hay sai.

### Giữ Kafka

- Ưu: mã đã viết và test.
- Nhược: ba broker, một tầng định dạng, một tầng offset, để phục vụ một tiến trình.
