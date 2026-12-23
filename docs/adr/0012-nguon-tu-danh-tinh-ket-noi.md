# ADR-0012. Nguồn lấy từ danh tính kết nối, không từ nội dung

- **Trạng thái:** Bị thay bởi ADR-0023 (ddevtk, 23/12/2026). Trước đó: Chấp nhận (ddevtk, 22/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0003

## Bối cảnh và vấn đề

ADR-0003 nói tenant và nguồn chỉ lấy từ danh tính của kết nối. siem-go chỉ còn một tổ chức (ADR-0011), nên phần tenant hết nghĩa. Phần về **nguồn** vẫn đúng: nguồn quyết định parser nào chạy, và sau này quyết định ai được xem sự kiện. Nếu nội dung log tự khai được nguồn thì máy bị chiếm có thể đội tên tường lửa, chọn parser khác, hoặc giả bản ghi kiểm toán.

## Yếu tố quyết định

- T-01: giả nguồn bằng nội dung log. T-05: lộ token. T-19: giả trường hệ thống.
- Thu hồi có hiệu lực ở yêu cầu kế tiếp (INV-09).
- Client đơn giản: `curl` phải gửi được log.

## Phương án đã cân nhắc

1. Token ngẫu nhiên gắn đúng một nguồn, lưu băm trong PostgreSQL.
2. Chứng chỉ client (mTLS) cho mọi kênh.
3. Một token chung, nguồn khai trong header hoặc thân.

## Quyết định

Chọn **token gắn đúng một nguồn** cho HTTP. Kênh syslog TLS (nối lại ở bước 4) dùng vân tay chứng chỉ client với cùng nguyên tắc: danh tính → nguồn.

- Token có 256 bit ngẫu nhiên từ `crypto/rand`, tiền tố `sgo_`, chỉ hiện một lần lúc tạo. Kho chỉ giữ SHA-256 của nó.
- Một nguồn có thể có nhiều token, để đổi token mà không ngừng nhận log.
- Mỗi yêu cầu tra PostgreSQL một lần, không cache. PostgreSQL chết thì cửa nhận trả 503.
- Tên nguồn `audit` và `findings` dành cho sự kiện nội bộ; ràng buộc `CHECK` ở bảng từ chối chúng.
- Trường hệ thống (`source_id`, `event_id`, `parser`, `received_at`…) luôn do siem-go ghi, sau khi parser chạy xong. Parser không nhận được chúng trong đầu vào.

### Hệ quả

- Tốt: không có đường nào để nội dung log đổi nguồn; phần này kiểm được bằng một test.
- Tốt: thu hồi token có hiệu lực ngay, không cần cơ chế đẩy.
- Xấu: cửa nhận phụ thuộc PostgreSQL ở mỗi yêu cầu. Khi đo thấy là vấn đề mới thêm cache, và cache phải kèm cách giữ INV-09.
- Xấu: ai cầm token thì gửi được log thay nguồn đó, cho tới khi token bị thu hồi.

### Xác nhận

- Test `_INV03_T01`: thân yêu cầu tự khai `source_id` khác, sự kiện vẫn thuộc nguồn của token.
- Test `_INV09`: thu hồi token giữa hai yêu cầu, yêu cầu sau nhận 401.
- `ocsf.Event` không có trường nào để parser ghi nguồn: `parsers.Input` không mang danh tính.

## Ưu nhược của từng phương án

### Token gắn một nguồn

- Ưu: `curl` dùng được; thu hồi đơn giản.
- Nhược: là bí mật dùng chung, phải có TLS khi ra khỏi máy.

### mTLS cho mọi kênh

- Ưu: không có bí mật đi trên đường truyền.
- Nhược: phải phát và xoay chứng chỉ cho từng nguồn; học về PKI nhiều hơn về Go.

### Nguồn khai trong yêu cầu

- Ưu: một token cho mọi máy.
- Nhược: đúng là mối đe doạ T-01.
