# 02: Bốn bảng nguồn; `siemctl source create`, `update`, `list`

**Status:** done
**Loại:** feat
**Khu vực:** source, siemctl, ops
**Thiết kế:** mục 3.2, 4.1 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/02-loi-sentinel-va-giao-dich.md`, Lỗi canh gác và `%w`, giao dịch pgx, đọc mã lỗi của PostgreSQL bằng `errors.As`

**What to build:** Tạo, sửa và xem nguồn bằng một lệnh, dữ liệu nằm trong PostgreSQL. Chưa tiến trình nào đọc nó.

**Blocked by:** không

**Kiểm nhanh:** `go test -race -tags integration ./internal/source/... ./internal/siemctl/...`

- [x] Migration `siem/00003_nguon.sql` đúng như mục 4.1, chạy lên, xuống, lên lại đều qua
- [x] `TestSourceCreate_ReservedNames`, `TestSourceCreate_RejectsBadInput`: parser, múi giờ, lớp thời hạn sai thì mã thoát 2 và chưa ghi gì
- [x] `TestAppRole_CannotIssueToken_T05`: `siem_app` đọc được, không ghi được cả bốn bảng
- [x] Mỗi hàm ghi tăng số phiên bản trong cùng giao dịch
- [x] Chạm trần 10.000 nguồn thì `siemctl` từ chối
- [x] `siemctl.Run` có stderr riêng; `make lab-env` in các dòng `export` của lab

## Comments

24/12/2026, xong.

**Khác thiết kế ban đầu, đã sửa LLD 03 trong cùng commit.** Câu tăng số phiên bản chạy **đầu** giao dịch, không phải cuối: nó khoá dòng `config_versions` nên đếm trần rồi chèn không bị chen ngang. Thêm `source.NewStore` và `Store.Sources`.

**Chạy tay.** `siemctl migrate up` rồi các lệnh `source` chạy trên một bản cài tạm của lab (tiền tố topic và database riêng, đã xoá sau đó). `make migrate` mặc định trên máy này vẫn hỏng vì volume lab còn topic 48 partition, chưa đụng tới.
