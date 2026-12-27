# 01: `api` có tài khoản PostgreSQL riêng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, api, ops
**Thiết kế:** mục 3.9, 4 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/01-quyen-o-database.md`, quyền ở database thay cho câu `if`, `GRANT` theo cột, test đăng nhập bằng từng role; `errors.Join` cho cấu hình thiếu nhiều chỗ

**What to build:** `api` đăng nhập PostgreSQL bằng `siem_api`, chỉ đọc cảnh báo và đổi được trạng thái của nó. Bảng mới không role nào tự có quyền. Bản cài cũ lên bản này mà người vận hành không phải thêm gì.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/pgdb/... ./internal/api/... && make single-config-check`

- [ ] `TestRoles_NewTableHasNoGrants_T05`: tạo một bảng dưới `siem_migrate`, cả hai role bị từ chối
- [ ] `siem_api` đóng được cảnh báo, không sửa được `event_count`, không tạo hay xoá được cảnh báo
- [ ] `api.postgres_dsn` trống thì tiến trình không khởi động và nêu tên khoá; bỏ đường dùng nhờ `siem_app`
- [ ] `install-key.sh` thành `missing-secrets.sh`: bản cài sinh trước ticket này có thêm hai dòng, mọi dòng cũ y nguyên, tệp vẫn 0600; chạy lần hai không đổi gì
- [ ] Danh sách bí mật mà `scripts/single-config-check.sh` canh có thêm DSN mới; container `siem-go` vẫn không cầm mật khẩu quản trị nào
- [ ] `make lab-up`, `make run`, CI, `make single-check`, `make recovery-test` xanh với role mới
- [ ] ADR-0046 đoán phiếu khôi phục có thêm mật khẩu; nói lại ở LLD 05 mục phiếu là không cần, và vì sao
