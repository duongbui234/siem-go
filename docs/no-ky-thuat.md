# Sổ nợ kỹ thuật

**Trạng thái:** các sửa ngày 22/12/2026 theo hướng mới, chờ ddevtk duyệt.

**Thay đổi 22/12/2026 (4):** viết lại theo siem-go: cột "Trả ở" trỏ tới bước hoặc ticket mới; TD-14, 15, 16 là nợ biết trước của lát cắt đầu. Lịch sử thay đổi trước đó xem trong git.

Nợ là chỗ cố ý làm tạm để đi nhanh, kèm lúc trả. Mã TD-xx cố định, không dùng lại kể cả khi đã trả. Trả xong thì đổi Trạng thái, không xoá dòng.

**Mức:**

- **Đỏ:** chặn thoát bước ghi ở cột "Trả ở".
- **Vàng:** nên trả ở bước đó, dời được nếu ghi lý do.
- **Xanh:** trả khi tiện.

TD-03, 05, 06, 08 chưa từng sinh ra; mã không dùng lại.

| Mã | Nợ | Vì sao chấp nhận | Trả ở | Mức | Trạng thái |
|---|---|---|---|---|---|
| TD-01 | Nguồn khai trong tệp YAML, không thu hồi được khi đang chạy | Lát cắt cũ chưa có kho điều khiển | Lát cắt 1, ticket 04 | Đỏ | Đang nợ |
| TD-02 | `loggen` ghi tenant vào STRUCTURED-DATA của syslog | Có từ thời dự án học 30 ngày | Lát cắt 1, ticket 02 | Đỏ | Đang nợ |
| TD-04 | API dùng một token tĩnh trong cấu hình: không hạn, không thu hồi, không biết ai làm gì; khoá ký con trỏ phân trang sinh theo tiến trình | Cần đọc cảnh báo trước khi có người dùng | Bước 5 | Đỏ | Đang nợ |
| TD-07 | Khoá CA lab nằm trong tệp cục bộ (`deploy/lab/certs/ca.key`, gitignore) | Chỉ dùng cho test TLS của lab | Bước 4, khi syslog TLS quay lại | Xanh | Đang nợ |
| TD-09 | Parser viết bằng Go, gán thẳng cho nguồn; thêm một loại log là phải build lại | Cần dòng `sshd` thành OCSF trước khi có parser khai báo | Bước 7 | Đỏ | Đang nợ |
| TD-10 | `go.mod` còn Go 1.25, đã hết hỗ trợ | Có từ thời dự án học 30 ngày | | | Đã trả 12/12/2026 |
| TD-11 | Migration chạy bằng tài khoản quản trị của ClickHouse và superuser của PostgreSQL | Lab một người vận hành | Khi có cách chạy ngoài lab | Vàng | Đang nợ |
| TD-12 | Phân loại lỗi PostgreSQL riêng của Alert & Case | Hai ticket làm song song | | | Đã trả 22/12/2026 |
| TD-13 | Gặp `TOO_MANY_PARTS` chỉ thử lại, không tự gom lô to hơn | Một INSERT tại một lúc còn xa ngưỡng; ticket 08 đo | Bước 4 | Vàng | Đang nợ |
| TD-14 | Gửi lại sau 503 hoặc mất kết nối có thể nhân đôi sự kiện, vì chưa có khoá idempotency | Chỗ đúng để khử trùng là WAL | Bước 4 | Đỏ | Sẽ sinh ở ticket 06 |
| TD-15 | Đợt tấn công vắt qua ranh giới cửa sổ có thể thành hai cảnh báo, hoặc không có cảnh báo nào | Cần cửa sổ gối nhau và thời gian nguội | Bước 3 | Đỏ | Sẽ sinh ở ticket 13 |
| TD-16 | Luật dạng "ít hơn N" báo sai trên cửa sổ đang mở | Lát cắt đầu chỉ có luật "ít nhất N" | Bước 3 | Vàng | Sẽ sinh ở ticket 13 |
