# 02: Bốn bảng nguồn; `siemctl source create`, `update`, `list`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** source, siemctl, ops
**Thiết kế:** mục 3.2, 4.1 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/02-loi-sentinel-va-giao-dich.md`, Lỗi canh gác và `%w`, giao dịch pgx, đọc mã lỗi của PostgreSQL bằng `errors.As`

**What to build:** Tạo, sửa và xem nguồn bằng một lệnh, dữ liệu nằm trong PostgreSQL. Chưa tiến trình nào đọc nó.

**Blocked by:** không

**Kiểm nhanh:** `go test -race -tags integration ./internal/source/... ./internal/siemctl/...`

- [ ] Migration `siem/00003_nguon.sql` đúng như mục 4.1, chạy lên, xuống, lên lại đều qua
- [ ] `TestSourceCreate_ReservedNames`, `TestSourceCreate_RejectsBadInput`: parser, múi giờ, lớp thời hạn sai thì mã thoát 2 và chưa ghi gì
- [ ] `TestAppRole_CannotIssueToken_T05`: `siem_app` đọc được, không ghi được cả bốn bảng
- [ ] Mỗi hàm ghi tăng số phiên bản trong cùng giao dịch
- [ ] Chạm trần 10.000 nguồn thì `siemctl` từ chối
- [ ] `siemctl.Run` có stderr riêng; `make lab-env` in các dòng `export` của lab

## Comments
