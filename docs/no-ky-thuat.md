# Sổ nợ kỹ thuật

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
| TD-07 | Khoá CA lab nằm trong tệp cục bộ (`deploy/lab/certs/ca.key`, gitignore) | Lab cần mTLS ngay ở Phase 1, chưa có dịch vụ ký riêng hay HSM | 0.8 | 7.7 | Đỏ ở Phase 7 | Đang nợ |
| TD-09 | Parser `syslog3164`, `syslog5424`, `sshd` viết bằng Go trong Normalizer (`internal/normalize/parsers`), gán thẳng cho nguồn, chưa qua gói nội dung; chưa có giới hạn 5 ms CPU mỗi bản ghi (06-5 mục 2.3) | Lát cắt mỏng Phase 1 cần dòng `sshd` thành OCSF trước khi có Content Service; parser Phase 1 chỉ dùng regex RE2 nên thời gian tuyến tính theo độ dài dòng | 1.5 | 3.1 | Đỏ ở Phase 3 | Đang nợ |
| TD-10 | `go.mod` còn Go 1.25, đã hết hỗ trợ | Có sẵn từ thời dự án học | có sẵn | 0.11 | Đỏ ở Phase 0 | Đã trả 12/12/2026 (Go 1.27.0, toolchain go1.27.5; ticket 11) |
| TD-11 | Migration ClickHouse chạy bằng tài khoản quản trị của lab, chưa có `siem_ddl`; bootstrap PostgreSQL chạy bằng superuser `siem_lab` (LLD 06-13 mục 1.2) | Lab một người vận hành; tách quyền cần installer và quản lý bí mật | 1.6 | 7.7 | Vàng | Đang nợ |
