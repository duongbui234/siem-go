# ADR-0028. PostgreSQL chạy một bản chính và hai bản dự phòng, ghi đồng bộ

- **Trạng thái:** Đề xuất. Suy ra từ ADR-0020; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0016 (một schema, một role, vẫn hiệu lực)

**Người viết chọn, cần xem:** khi mất cả hai bản dự phòng thì ngừng ghi, thay vì chạy tiếp với một bản. Công cụ điều phối (Patroni hay CloudNativePG) để tới giai đoạn 4 mới chọn.

## Bối cảnh và vấn đề

PostgreSQL giữ thứ không dựng lại được từ log: tài khoản, luật, mốc của luật, cảnh báo và ghi chú xử lý, bản ghi kiểm toán. Khối lượng nhỏ nhưng không được mất. Lab hiện có một bản.

ADR-0023 đã bỏ phụ thuộc của đường nhận log vào PostgreSQL. Còn lại: khi nó chết, luật theo lịch dừng, cảnh báo chờ trong Kafka, người dùng không vào được web.

## Yếu tố quyết định

- NFR-22: mất một máy, dữ liệu đã xác nhận không mất, chạy lại trong 2 phút.
- Một cảnh báo hay một dòng kiểm toán đã báo ghi xong thì không được biến mất sau khi chuyển máy.
- Không có người trực để bấm chuyển máy.

## Phương án đã cân nhắc

1. Một chính, hai dự phòng, chờ ít nhất một bản dự phòng ghi xong.
2. Một chính, một dự phòng.
3. Nhân bản không đồng bộ.
4. Database phân tán nói giao thức PostgreSQL (CockroachDB, YugabyteDB).

## Quyết định

Chọn **phương án 1**, PostgreSQL 18 (bản 19 mới ra ngày 19/11/2026, chờ vài bản vá).

| Cài đặt | Giá trị | Nghĩa |
|---|---|---|
| `synchronous_standby_names` | `ANY 1 (pg-2, pg-3)` | Commit chờ một trong hai bản dự phòng |
| `synchronous_commit` | `on` | Bản dự phòng đã fsync mới tính |
| Chế độ nghiêm | Bật | Mất cả hai bản dự phòng thì **ngừng ghi** |
| Checksum trang | Bật | Phát hiện đĩa hỏng |

- **Ngừng ghi** chứ không tự hạ xuống một bản: hạ xuống thì cảnh báo vừa ghi có thể mất ở lần chết kế tiếp. Nhận log không bị ảnh hưởng.
- **Chuyển máy tự động** cần một bên thứ ba biết ai đang là chính, để không có hai bản chính. Trên máy ảo: Patroni cộng etcd. Trên Kubernetes: CloudNativePG (từ bản 1.30.3, vì nó vá một lỗi chuyển máy có thể mất giao dịch đã xác nhận). Chọn cùng lúc với ADR nền triển khai ở giai đoạn 4. Mã Go không phụ thuộc vào lựa chọn này.

### Phía ứng dụng

- `pgx` nhận danh sách nhiều máy với `target_session_attrs=read-write`: tự tìm bản chính sau khi chuyển.
- Mọi thứ cần đúng tức thì đọc từ **bản chính**: quyền chạy, mốc, phiên, quyền người dùng. Chỉ báo cáo và danh sách dài được đọc bản dự phòng.
- **Không huỷ giữa lúc COMMIT.** `ctx` hết hạn đúng lúc đó thì không biết đã ghi hay chưa. Tệ hơn: nếu lệnh bị huỷ khi PostgreSQL đang chờ bản dự phòng, thay đổi vẫn hiện ra cho người khác dù chưa nhân bản, rồi mất khi chuyển máy ([Patroni](https://patroni.github.io/latest/replication_modes.html)). Lần commit dùng `ctx` riêng có hạn ngắn, và mọi giao dịch đều có cách đọc lại để biết kết quả (ADR-0027).
- Mất kết nối, bị từ chối vì đang ở bản chỉ đọc: thử lại cả giao dịch với thời gian chờ tăng dần có ngẫu nhiên. Mọi giao dịch vì vậy phải ghi lặp được.
- Khoá có hạn và outbox dùng chính PostgreSQL. **Không thêm Redis.**

### Bao lâu thì chạy lại

Khoá của bản chính trong Patroni hết hạn sau 30 giây, thêm vài giây bầu và nối lại. Ước tính **30–45 giây** ở ca máy chết đột ngột. Đây là số từ mô hình ([Pigsty](https://pigsty.io/docs/concept/ha/failure/passive/)), chưa đo; giai đoạn 4 đo và ghi số thật.

### Sao lưu

pgBackRest, theo ADR-0026.

### Hệ quả

- Tốt: mất một máy không mất cảnh báo nào.
- Tốt: nâng phiên bản nhỏ từng máy, chuyển chủ ý.
- Xấu: mỗi commit chờ thêm một vòng mạng và một lần fsync. Tải của siem-go vào PostgreSQL thấp nên không đáng kể.
- Xấu: thêm etcd hoặc Kubernetes.
- Xấu: mất hai trong ba máy thì không ghi được.

### Xác nhận

- F-19: tắt máy chính khi đang ghi cảnh báo; mọi cảnh báo đã báo xong đều còn; `jobs` chạy lại trong 2 phút.
- `_INV15`: trong lúc chuyển máy, `ingest` vẫn trả 200.
- Test: cắt kết nối đúng lúc commit; không có cảnh báo hay thông báo trùng.

## Ưu nhược của từng phương án

### Một chính, hai dự phòng, đồng bộ

- Ưu: mất một máy bất kỳ vẫn ghi được và không mất.
- Nhược: ba bản dữ liệu.

### Một dự phòng

- Ưu: ít máy hơn.
- Nhược: ghi đồng bộ thì máy dự phòng chết là ngừng ghi; ghi không đồng bộ thì có thể mất.

### Không đồng bộ

- Ưu: nhanh nhất.
- Nhược: chuyển máy là mất vài giây cuối, tức là mất cảnh báo đã báo cho người trực.

### Database phân tán

- Ưu: không có khái niệm máy chính.
- Nhược: thêm một hệ lớn cho vài GB dữ liệu; giấy phép và khác biệt cú pháp.
