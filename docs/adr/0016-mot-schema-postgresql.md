# ADR-0016. Một schema và một role ứng dụng trong PostgreSQL

- **Trạng thái:** Đề xuất
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0010 (khi ADR này được Chấp nhận)

## Bối cảnh và vấn đề

ADR-0010 cho mỗi dịch vụ một schema và một role, để khoảng mười dịch vụ không đọc bảng của nhau. siem-go có một tiến trình với ba target. Bộ lập lịch cần ghi cảnh báo và tiến mốc của luật; tách schema chỉ thêm quyền phải cấp và mật khẩu phải quản lý.

## Yếu tố quyết định

- Một người vận hành, một tiến trình.
- T-12: tài khoản ứng dụng không được đổi lược đồ.
- Sau này sự kiện kiểm toán phải là bảng chỉ thêm (T-07).

## Phương án đã cân nhắc

1. Một schema `siem`, hai role: `siem_migrate` sở hữu, `siem_app` đọc ghi dữ liệu.
2. Giữ mỗi phần một schema và một role.
3. Một role sở hữu tất cả.

## Quyết định

Chọn **một schema `siem`, hai role**.

- `siem_migrate` (không đăng nhập) sở hữu schema và bảng; chỉ `siemctl migrate` dùng.
- `siem_app` có `SELECT, INSERT, UPDATE, DELETE`, không có `CREATE` hay `ALTER`.
- Ranh giới giữa các phần do gói Go giữ: chỉ gói `source` viết SQL lên bảng nguồn, chỉ `alert` lên bảng cảnh báo, chỉ `detect` lên trạng thái luật.
- Bảng kiểm toán ở bước 5 sẽ bị thu lại quyền `UPDATE`, `DELETE`.

ClickHouse theo cùng ý: hai tài khoản, `siem_writer` chỉ `INSERT`, `siem_reader` chỉ `SELECT`.

### Hệ quả

- Tốt: một DSN, một bộ migration, một mật khẩu.
- Xấu: database không còn chặn được mã của phần này đọc bảng phần kia. Ranh giới chỉ còn ở mã và người đọc.

### Xác nhận

- Test migration: `siem_app` tạo bảng thì bị từ chối (T-12).
- Test migration: `siem_reader` không ghi được, `siem_writer` không đọc được.

## Ưu nhược của từng phương án

### Một schema, hai role

- Ưu: đơn giản mà vẫn tách được quyền đổi lược đồ.
- Nhược: không có ranh giới ở database giữa các phần.

### Mỗi phần một schema

- Ưu: database giữ ranh giới.
- Nhược: ba role, ba mật khẩu, ba bộ migration cho một tiến trình.

### Một role sở hữu tất cả

- Ưu: ít cấu hình nhất.
- Nhược: một lỗi SQL injection xoá được cả bảng.
