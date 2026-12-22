# 02: Sự kiện chỉ còn nguồn

**Status:** needs-triage
**Loại:** refactor
**Khu vực:** normalize, storage, loggen
**Bài học:** `docs/bai-hoc/lat-cat-1/02-kieu-du-lieu.md`, "Kiểu dữ liệu chặn lỗi, refactor theo trình biên dịch"

**What to build:** Một bản ghi thô đi thẳng thành `ocsf.Event` trong bộ nhớ, không qua protobuf, không có tenant. Không đầu vào nào làm mất sự kiện hay làm hỏng việc tính định danh.

**Blocked by:** 01

- [ ] `normalize.Process` theo LLD mục 6.1; đủ các giá trị `parse_error`; không trả lỗi, không có DLQ
- [ ] Parser panic: Base Event `panic`, log ERROR có stack, không có giá trị panic (`_T17`)
- [ ] Thời gian lệch quá +15 phút hoặc −365 ngày: dùng `received_at`, có `time_suspect` và `original_time`; ca đúng biên cho cả hai phía (`_T28`)
- [ ] `internal/ocsf` theo mục 6.2; golden của `sshd` chỉ đổi các chỗ đã liệt kê ở đó, xem diff và ghi vào Comments
- [ ] `ids` phiên bản 2 theo mục 6.3, đúng ba giá trị mẫu; `root|admin` băm được (`_T27`); không còn `ErrComponent` ở hai hàm mới
- [ ] `sink/row` chuyển thành `chstore.toRow` nhận `ocsf.Event`; giữ mọi ca kiểm miền giá trị; danh sách cột khớp mục 7.1
- [ ] `loggen` bỏ tenant khỏi STRUCTURED-DATA; tệp đáp án có `src_ip`; TD-02 đổi thành "Đã trả"
- [ ] Xoá `gen/`, `api/proto/`, cấu hình `buf`, `scripts/proto-check.sh`, target `proto` và `proto-gen`; `go list -deps ./...` không còn `google.golang.org/protobuf` trong mã của repo (nếu thư viện khác kéo theo thì ghi rõ thư viện nào)
- [ ] Benchmark `Process` trước và sau, ghi vào Comments

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
