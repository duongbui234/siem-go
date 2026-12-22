# ADR-0004. Apache Kafka làm bus, PostgreSQL làm kho điều khiển

- **Trạng thái:** Bị thay bởi ADR-0013 (ddevtk, 22/12/2026). Trước đó: Chấp nhận (ddevtk, 12/12/2026)
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (2):** khách tại chỗ chỉ có một máy chạy profile Lab và không được cam kết NFR-05; không thêm profile thứ ba. Sửa theo: grill Phase 0 vòng 2 (12/12/2026) Q5.

## Bối cảnh và vấn đề

Ingest Gateway chỉ Ack cho nguồn sau khi bản ghi đã nằm bền ở một chỗ (NT-02, F-04). Chỗ đó phải chịu 100k EPS ở đỉnh, giữ dữ liệu vài ngày để Normalizer, Event Sink, Matcher đọc lại sau sự cố, và cho nhiều nhóm tiêu thụ độc lập. Ngoài dữ liệu sự kiện, hệ thống có trạng thái điều khiển (tenant, nguồn, luật, checkpoint, cảnh báo, vụ việc) cần giao dịch và ràng buộc.

## Yếu tố quyết định

- "Không mất sau Ack" (F-04).
- Giấy phép cho bản cài tại chỗ và SaaS, không giới hạn quy mô.
- Vận hành được tại chỗ, không phụ thuộc cloud của hãng.
- Trạng thái điều khiển cần giao dịch, khoá hàng (`SKIP LOCKED`), khoá ngoại.

## Phương án đã cân nhắc

Bus:

1. Apache Kafka 4.x (KRaft).
2. Redpanda.
3. NATS JetStream.
4. AutoMQ, WarpStream (Kafka trên object storage).

Kho điều khiển:

1. PostgreSQL.
2. Lưu luôn trong ClickHouse.

## Quyết định

Chọn **Apache Kafka 4.x làm bus** (client `franz-go`), và **PostgreSQL làm kho điều khiển** (một cụm, schema theo dịch vụ).

Cấu hình bắt buộc, đặt tường minh để cấu hình xung đột làm lỗi khởi động thay vì tắt âm thầm (NC-3 mục 3.1):

- Topic RF 3, `min.insync.replicas=2` (mặc định của Kafka là 1), `unclean.leader.election.enable=false`.
- Producer `acks=all`, `enable.idempotence=true`.
- Ba broker ở ba miền lỗi (`broker.rack`), vì Kafka không fsync mỗi lần ghi: độ bền dựa vào bản sao ở nhiều miền lỗi.
- Khách tại chỗ chỉ có **một máy** thì chạy profile **Lab** (kể cả khi chạy ba broker trên máy đó) và **không được cam kết NFR-05**: mất máy là mất dữ liệu chưa sao lưu. Không có profile thứ ba "nhỏ", để NFR-05 chỉ có một nghĩa. Ghi trong giới hạn công bố của HLD mục 2.

### Hệ quả

- Tốt: giấy phép Apache 2.0; hệ sinh thái lớn; nhóm tiêu thụ độc lập cho Normalizer, Sink, Matcher, Archiver.
- Tốt: PostgreSQL cho outbox, lease bằng `SKIP LOCKED`, checkpoint luật trong cùng giao dịch.
- Xấu: Kafka nặng hơn Redpanda ở cụm nhỏ (JVM, nhiều tham số); bản tại chỗ nhỏ vẫn cần ba broker để giữ cam kết không mất.
- Xấu: hai hệ lưu trữ trạng thái (Kafka, PostgreSQL) cộng ClickHouse: ba thứ phải sao lưu và giám sát.

### Xác nhận

- F-04: không mất sau Ack, đếm theo tenant và giờ; chaos test tắt một rồi hai broker.
- Khi khởi động ở profile khác Lab, mỗi target đọc cấu hình topic nó dùng và từ chối chạy nếu `min.insync.replicas < 2` hoặc RF < 3; có test.
- `depguard` cấm client Kafka khác `franz-go` (ví dụ `confluent-kafka-go`, `sarama`), thông điệp trỏ ADR này.

## Ưu nhược của từng phương án

### Apache Kafka

- Ưu: Apache 2.0, chuẩn de facto, Mimir 3.0 cũng dựa vào Kafka cho đường nhận.
- Nhược: vận hành nặng hơn.

### Redpanda

- Ưu: nhanh, một binary, không JVM.
- Nhược: từ 26.3.1 bản Community chỉ miễn phí tới 50 nhân trên toàn tổ chức; tệp `bsl.md` trên GitHub vẫn ghi BSL cấm dùng làm "Streaming or Queuing Service"; hai nguồn chính thức ghi khác nhau, cần pháp chế đọc (NC-3 mục 3.4). Tiered Storage là tính năng Enterprise.

### NATS JetStream

- Ưu: nhẹ.
- Nhược: hệ sinh thái cho log quy mô lớn nhỏ hơn; ít công cụ kết nối.

### AutoMQ, WarpStream

- Ưu: rẻ đĩa nhờ object storage.
- Nhược: độ trễ hàng trăm ms trên S3 (AutoMQ); control plane ở cloud của hãng (WarpStream), không hợp tự vận hành.

### Lưu trạng thái điều khiển trong ClickHouse

- Nhược: không có giao dịch, khoá hàng, khoá ngoại.

## Thông tin thêm

- [NC-3 mục 3](../nghien-cuu/2026-12-11-nen-tang-du-lieu-va-phat-hien.md), HLD mục 4, 9, 10.
- Xét lại Redpanda chỉ khi điều khoản giấy phép được pháp chế xác nhận và có lý do hiệu năng đo được.
