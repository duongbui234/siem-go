# 01: `api` có tài khoản PostgreSQL riêng

**Status:** done
**Loại:** feat
**Khu vực:** platform, api, ops
**Thiết kế:** mục 3.9, 4 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/01-quyen-o-database.md`, quyền ở database thay cho câu `if`, `GRANT` theo cột, test đăng nhập bằng từng role; `errors.Join` cho cấu hình thiếu nhiều chỗ

**What to build:** `api` đăng nhập PostgreSQL bằng `siem_api`, chỉ đọc cảnh báo và đổi được trạng thái của nó. Bảng mới không role nào tự có quyền. Bản cài cũ lên bản này mà người vận hành không phải thêm gì.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/pgdb/... ./internal/api/... && make single-config-check`

- [x] `TestRoles_NewTableHasNoGrants_T05`: tạo một bảng dưới `siem_migrate`, cả hai role bị từ chối
- [x] `siem_api` đóng được cảnh báo, không sửa được `event_count`, không tạo hay xoá được cảnh báo
- [x] `api.postgres_dsn` trống thì tiến trình không khởi động và nêu tên khoá; bỏ đường dùng nhờ `siem_app`
- [x] `install-key.sh` thành `missing-secrets.sh`: bản cài sinh trước ticket này có thêm hai dòng, mọi dòng cũ y nguyên, tệp vẫn 0600; chạy lần hai không đổi gì
- [x] Danh sách bí mật mà `scripts/single-config-check.sh` canh có thêm DSN mới; container `siem-go` vẫn không cầm mật khẩu quản trị nào
- [x] `make lab-up`, `make run`, CI, `make single-check`, `make recovery-test` xanh với role mới
- [x] ADR-0046 đoán phiếu khôi phục có thêm mật khẩu; nói lại ở LLD 05 mục phiếu là không cần, và vì sao

## Comments

27/12/2026: `make check`, test integration của `pgdb`, `api`, `app`, `siemctl`, `recovery`, `make single-check` và `make recovery-test` xanh. Lab của máy này còn topic 48 partition cũ nên bước migrate của `make lab-up` không chạy được ở đây; `make run` được thử bằng binary cùng bộ biến trên một database riêng trong lab (nhận và đóng cảnh báo qua REST bằng `siem_api`). `make lab-up` từ đầu do CI chạy.
