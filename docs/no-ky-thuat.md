# Sổ nợ kỹ thuật

**Thay đổi 22/12/2026 (3):** trả TD-12. Sửa theo: 06-7 mục 8, 9; 06-12 mục 3.

**Thay đổi 22/12/2026 (2):** thêm TD-13 (Event Sink chưa tự giảm tải khi ClickHouse quá nhiều part). Sửa theo: ticket `.scratch/phase-1/issues/07-event-sink-va-watermark.md`.

**Thay đổi 22/12/2026:** TD-04 sinh thật ở ticket 09 (Alert & Case); thêm TD-12 (phân loại lỗi PostgreSQL riêng của Alert & Case). Sửa theo: ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`.

**Thay đổi 13/12/2026 (3):** thêm TD-11 (tài khoản chạy migration). Sửa theo: ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 13/12/2026 (2):** TD-01 sinh thật ở ticket 04 (Ingest Gateway). Sửa theo: ticket `.scratch/phase-1/issues/04-ingest-gateway.md`.

**Thay đổi 13/12/2026 (1):** thêm TD-09 (parser `syslog3164`, `syslog5424`, `sshd` viết bằng Go trong Normalizer). Sửa theo: ticket `.scratch/phase-1/issues/05-normalizer-va-parser-sshd.md`.

**Thay đổi 12/12/2026:** mở sổ với TD-01, TD-02 (dự kiến từ kế hoạch triển khai mục 15) và TD-10 (đang có). Sửa theo: việc 0.10, ticket `.scratch/phase-0/issues/10-so-no-va-quy-uoc.md`.

Nợ là chỗ cố ý làm tạm để đi nhanh, kèm hạn trả. Mã TD-xx cố định, không dùng lại kể cả khi đã trả. Danh sách dự kiến cho mọi phase ở [kế hoạch triển khai mục 15](07-ke-hoach-trien-khai.md#15-sổ-nợ-dự-kiến); một mục chỉ vào sổ này khi nợ thật sự sinh ra, hoặc khi đã biết chắc sẽ sinh và cần nhắc từ sớm.

**Mức:**

- **Đỏ:** chặn thoát phase ghi ở cột "Trả ở"; phase không thoát khi còn nợ Đỏ của nó.
- **Vàng:** phải trả trước 1.0.
- **Xanh:** trả khi tiện.

Khoảng 20% mỗi chu kỳ dành cho trả nợ (`plan.md` mục 6). Trả xong thì đổi Trạng thái thành "Đã trả" kèm commit, không xoá dòng.

| Mã | Nợ | Vì sao chấp nhận | Sinh ở | Trả ở | Mức | Trạng thái |
|---|---|---|---|---|---|---|
| TD-01 | Registry tenant là tệp YAML (`identity.Static` trong `internal/ingest/identity`, nạp lúc khởi động), không phải PostgreSQL: không thu hồi, không theo dõi thay đổi, đổi tệp phải khởi động lại | Lát cắt mỏng Phase 1 cần tenant mà chưa cần Registry đầy đủ | 1.4 | 2.1 | Đỏ ở Phase 2 | Đang nợ (ticket 04) |
| TD-02 | `loggen` gắn tenant trong STRUCTURED-DATA của syslog, trái ADR-0003 | Có sẵn từ thời dự án học; chưa có gateway để gắn tenant theo danh tính | có sẵn | 2.8 | Đỏ ở Phase 2 (trước test cách ly tenant) | Đang nợ |
| TD-04 | `GET /v1/alerts` dùng một token tĩnh trong cấu hình, gắn đúng một tenant: không hạn, không thu hồi (đổi token phải khởi động lại), không phạm vi quyền, chỉ có log yêu cầu thay cho kiểm toán; cổng REST là HTTP không TLS; khoá ký con trỏ phân trang sinh theo tiến trình nên chưa chạy được nhiều bản (06-7 mục 3.2, việc mở 4) | Lát cắt mỏng Phase 1 cần đọc cảnh báo trước khi có Identity & Access và API Gateway | 1.9 | 4.4 | Đỏ ở Phase 4 | Đang nợ (ticket 09) |
| TD-07 | Khoá CA lab nằm trong tệp cục bộ (`deploy/lab/certs/ca.key`, gitignore) | Lab cần mTLS ngay ở Phase 1, chưa có dịch vụ ký riêng hay HSM | 0.8 | 7.7 | Đỏ ở Phase 7 | Đang nợ |
| TD-09 | Parser `syslog3164`, `syslog5424`, `sshd` viết bằng Go trong Normalizer (`internal/normalize/parsers`), gán thẳng cho nguồn, chưa qua gói nội dung; chưa có giới hạn 5 ms CPU mỗi bản ghi (06-5 mục 2.3) | Lát cắt mỏng Phase 1 cần dòng `sshd` thành OCSF trước khi có Content Service; parser Phase 1 chỉ dùng regex RE2 nên thời gian tuyến tính theo độ dài dòng | 1.5 | 3.1 | Đỏ ở Phase 3 | Đang nợ |
| TD-10 | `go.mod` còn Go 1.25, đã hết hỗ trợ | Có sẵn từ thời dự án học | có sẵn | 0.11 | Đỏ ở Phase 0 | Đã trả 12/12/2026 (Go 1.27.0, toolchain go1.27.5; ticket 11) |
| TD-11 | Migration ClickHouse chạy bằng tài khoản quản trị của lab, chưa có `siem_ddl`; bootstrap PostgreSQL chạy bằng superuser `siem_lab` (LLD 06-13 mục 1.2) | Lab một người vận hành; tách quyền cần installer và quản lý bí mật | 1.6 | 7.7 | Vàng | Đang nợ |
| TD-12 | Alert & Case tự phân loại lỗi PostgreSQL (`store.Classify`) thay vì gọi `errclass.Of`, và chưa có `OutageTracker`: sự cố PostgreSQL kéo dài chỉ có WARN mỗi lần thử, không có dòng ERROR sau 5 phút (quy-tac-code mục 3, 4) | `errclass` do ticket 07 viết, làm song song với ticket 09; hai bản cùng gói thì xung đột lúc gộp | 1.9 | Ngay khi ticket 07 vào `main` | Vàng | Đã trả 22/12/2026 (`1fe0127`, kèm sửa `errclass` ở `522d332`; ticket 09) |
| TD-13 | Event Sink gặp `TOO_MANY_PARTS` lặp lại chỉ thử lại có backoff và báo; chưa tự giảm số INSERT song song và tăng kích thước lô (06-5 mục 3.2, việc mở 9) | Lab một shard, lô 2 s với 4 INSERT song song còn xa ngưỡng; tham số phải đo mới chọn được | 1.7 | 3.x (cùng lúc đo tham số mục 3.1) | Vàng | Đang nợ (ticket 07) |
