# 06: Migration kho và `chquery`

**Status:** done
**Loại:** feat
**Khu vực:** storage

**What to build:** Một lệnh áp lược đồ ClickHouse và PostgreSQL của Phase 1 lên lab, với đúng tài khoản, quyền và row policy của thiết kế; mọi truy vấn ClickHouse đi qua `chquery` có tenant bắt buộc, và CI chặn đường vòng (F-01, F-02).

**Blocked by:** 02

- [x] Migration ClickHouse theo 06-1 mục 6.2, 6.4 bản một node (đã chạy thử trên 26.8, 12/12/2026); cấu hình máy chủ mục 6.1 (cụm `siem`, `access_control_improvements`) nạp vào lab
- [x] Migration PostgreSQL theo ADR-0010: database `siem`, schema `detection`, `alertcase`, role `svc_detection`, `svc_alertcase`, `siem_migrate`; `goose` (tạm); mỗi tệp chạy hai lần không lỗi
- [x] `chquery`: hàm đọc nhận `tenant.ID` sau `ctx`, tự đặt `SQL_siem_tenants`, chỉ SQL tham số; `forbidigo` cấm `fmt.Sprintf` trong gói
- [x] depguard: gói khác import driver ClickHouse thì CI đỏ (F-02); ranh giới gói theo F-01. Điểm hỏng ghi vào Comments
- [x] Test `integration` row policy: phiên `acme` chỉ thấy `acme`; không đặt tenant thấy 0 dòng; tài khoản không có policy thấy 0 dòng
- [x] Test quyền PostgreSQL: `svc_alertcase` đọc bảng `detection` bị từ chối (ADR-0010)
- [x] `testkit` thêm ClickHouse (database tên ngẫu nhiên) và schema PostgreSQL tên ngẫu nhiên

## Comments

- 13/12/2026: chưa có LLD cho phần này nên viết LLD 06-13 (bản nháp) trước mã (`08671f9`). **Cần ddevtk duyệt LLD 06-13** (tiêu chí 11 còn trống); mã làm theo bản nháp, đổi gì thì sửa cả hai.
- Lệnh: `make migrate` (= `siemctl migrate up` với giá trị lab), `siemctl migrate down` gỡ một bước. Migration nhúng vào binary (`migrations/`), ClickHouse ở `migrations/clickhouse/` (`accounts.sql` chạy lại mỗi lần, `0001_events`, `0002_access`), PostgreSQL ở `migrations/postgres/` (`bootstrap.sql` cho role, schema; `goose` mỗi schema một thư mục, `SET ROLE siem_migrate`).
- **Lab dùng chung chưa nạp cấu hình mục 6.1.** `deploy/lab/compose.yaml` gắn `deploy/clickhouse/config.d/siem.xml` và `CLICKHOUSE_INTERSERVER_SECRET`, nhưng tôi không tạo lại container ClickHouse của lab đang dùng chung (agent khác đang chạy test; tạo lại từ worktree sẽ gắn đường dẫn của worktree). Sau khi merge, ở `main`: `docker compose -f deploy/lab/compose.yaml up -d --no-deps clickhouse` (tạo lại riêng `clickhouse`, volume giữ nguyên), `docker compose -f deploy/lab/compose.yaml start` cho các service còn lại, rồi `make lab-topics`, `make lab-check` và `make test-integration`. Đừng chạy `make lab-up` nếu cần giữ dữ liệu Kafka của lab: từ `6564393` (đổi `restart`) nó tạo lại cả tám container, mà Kafka ghi ở `/tmp/kafka-logs`, ngoài volume (`docs/docker-mini-siem.md` mục 9 và 14). Trước bước đó, `make test-integration` trên lab đỏ ở `chmigrate`, `chquery` (thiếu cụm `siem`), đúng như mong đợi. CI dựng lab từ Compose nên có cấu hình ngay.
- Bằng chứng (ClickHouse 26.8.62.8 tạm, cùng image và `siem.xml`, cổng 19011/18123, đã xoá sau; PostgreSQL của lab trên database ngẫu nhiên):
  - `SIEM_TEST_CLICKHOUSE_ADDR=localhost:19011 SIEM_TEST_CLICKHOUSE_HTTP=http://localhost:18123 make test-integration`: xanh mọi gói. Sau đó không còn database, quyền, row policy, tài khoản `test_*` nào trên máy chủ (testkit gỡ quyền và row policy trước khi xoá database, vì ClickHouse không tự gỡ: thấy khi thử).
  - `siemctl migrate up` hai lần, `down`, `up` trên database riêng (`t06_siemctl`): mã 0, phiên bản ClickHouse 2, mỗi schema PostgreSQL 1; `siemctl migrate` thiếu đối số mã 2; mật khẩu quản trị sai báo lỗi xác thực.
  - `make check` xanh. Bước `gitleaks git` không đọc được lịch sử trong worktree (`.git` trỏ ra ngoài thư mục gắn vào container), lỗi môi trường, không phải phát hiện.
- Test: `TestRowPolicy_F03` (phiên `acme` qua `chquery` chỉ thấy `acme` dù SQL không lọc), `TestReaderWithoutTenantSeesNothing_F03` (`siem_search` không đặt tenant thấy 0; `siem_archive` thấy 2), `TestNoPolicyUserSeesNothing_T15`, `TestReaderCannotLoosenSettings_F03` (`serialize_query_plan`, `use_query_cache`, `readonly`, INSERT bị từ chối), `TestUpRerunDownUp` (ClickHouse), `TestUpTwiceDownUp` (PostgreSQL, mỗi tệp chạy lại lần hai), `TestServiceRoleIsolation_ADR0010` (`svc_alertcase` đọc `detection` ra SQLSTATE 42501), quét `migrations/postgres/<schema>/` theo ADR-0010, test đơn vị `chquery.Query` (thiếu tenant, thiếu `{tenant:String}`, ghi đè `tenant` trả lỗi trước khi gửi).
- Điểm hỏng đã thử:
  - F-02: tệp trong `internal/sink` import `clickhouse-go` thì `make lint-go` đỏ (luật `clickhouse`); import `chquery/chmigrate` cũng đỏ (luật mới `chmigrate`).
  - F-01: `internal/alertcase` import `internal/storage/chquery` thì đỏ (luật `alertcase`).
  - `fmt.Sprintf` trong `chquery` thì `forbidigo` đỏ.
  - `TestServerConfig` và `lab-check` chạy trên lab hiện tại (thiếu `siem.xml`) thì đỏ: "cụm siem: 0 bản sao", "chưa nạp deploy/clickhouse/config.d/siem.xml".
  - Bỏ `SELECT` khỏi default privileges của `detection` thì `TestServiceRoleIsolation_ADR0010` đỏ ở ca `svc_detection` (permission denied).
- Câu hỏi cho ddevtk:
  1. Duyệt LLD 06-13 (gồm chọn bộ chạy viết tay cho ClickHouse thay `goose`, và `chquery` từ chối SQL thiếu `{tenant:String}` thay vì tự chèn vị từ như HLD mục 12 lớp một: dời sang Phase 4, LLD 06-13 việc mở 2).
  2. Khuôn tệp PostgreSQL: quy-trinh-ky-thuat mục 3.1 ghi `{up,down}.sql`, 06-1 mục 8 chọn `goose` (không đọc tệp tách). Tôi theo 06-1 (khuôn một tệp của `goose`) và sửa cây ở quy-trinh mục 3.1 (Thay đổi 10). Đồng ý không?
  3. DDL tài khoản ở 06-1 mục 6.4 đổi cách viết (`CREATE … IF NOT EXISTS` rồi `ALTER`, `sha256_hash`), ghi ở 06-1 Thay đổi 13/12/2026 (2). Có coi là đổi hợp đồng DDL cần RFC không? Tôi cho là không: bảng, cột, quyền, policy giữ nguyên.
- Nợ mới: TD-11 (migration chạy bằng tài khoản quản trị của lab). Mã TD lấy số kế tiếp; nếu ticket chạy song song cũng lấy TD-11 thì đánh lại số khi rebase.
- 22/12/2026, ddevtk trả lời ba câu hỏi trên:
  1. Duyệt LLD 06-13 (tiêu chí 11, cả phần vận hành mục 7). Bộ chạy migration ClickHouse viết tay; `chquery` từ chối SQL thiếu `{tenant:String}`, tự chèn vị từ dời sang Phase 4 (LLD 06-13 việc mở 2).
  2. Đồng ý khuôn một tệp của `goose` cho PostgreSQL.
  3. Đổi cách viết DDL tài khoản không cần RFC: bảng, cột, quyền, policy giữ nguyên.
