# 09: Alert & Case và `GET /v1/alerts`

**Status:** done
**Loại:** feat
**Khu vực:** alertcase

**What to build:** Cảnh báo trên topic `alert` được lưu vào PostgreSQL với số lần khớp đúng sự thật (bản phát lại không làm tăng), và analyst đọc được cảnh báo của tenant qua `GET /v1/alerts`.

**Blocked by:** 03, 06

- [x] Một giao dịch: chèn `alertcase.alert_signals` `ON CONFLICT DO NOTHING`; chỉ khi chèn được mới upsert `alertcase.alerts` và tăng `hit_count`; commit offset sau giao dịch (06-7 mục 3)
- [x] KT-09: cùng `alert_id` với 3 `signal_id` khác nhau → 1 dòng, `hit_count = 3`; cùng `signal_id` 3 lần → `hit_count = 1`
- [x] Mọi truy vấn có `tenant_id = $1`; role `svc_alertcase`
- [x] `GET /v1/alerts`: token tĩnh gắn một tenant (ghi TD-04 vào sổ nợ), trang theo con trỏ, mới nhất trước, JSON `snake_case`, thời gian RFC 3339 UTC; token sai → 401, không lộ cảnh báo tenant khác
- [x] Test `integration`: produce `Alert` → đọc qua API

## Comments

- 22/12/2026: chi tiết còn thiếu của LLD 06-7 (mục 3.1, 3.2, 3.3, 8, 8.1) viết trước mã ở `528dcfb`; mã làm theo bản đó. **Phần thêm chờ ddevtk duyệt.** Trong lúc viết mã sửa thêm vào LLD: header `nosniff`, mã 499 trong log và metric khi client bỏ đi, bộ ký tự của token, REST và consumer tắt song song, giao dịch quá 10 s tính là `Transient`.
- Cổng REST: **8086** (`SIEM_ALERTCASE_LISTEN_ADDR`, mặc định `127.0.0.1:8086`), đã thêm vào `docs/plan.md` mục 7. Biến bắt buộc: `SIEM_ALERTCASE_API_TOKEN` (≥ 32 ký tự), `SIEM_ALERTCASE_API_TENANT`, `SIEM_ALERTCASE_POSTGRES_DSN` (role `svc_alertcase`; trống thì dùng `SIEM_POSTGRES_DSN`), `SIEM_KAFKA_BROKERS`. Cần `make migrate` trước (migration `alertcase/00002_canh_bao.sql`).
- Cho ticket 08: bản ghi `alert` có khoá Kafka là đúng slug tenant, và phải đủ `tenant_id` bằng khoá, `alert_id`, `signal_id` 16 byte, `rule_id`, `entity_key`, `severity`, `origin`, `window_start`, `first_event_time`, `last_event_time`, `detected_at`. Thiếu một trường thì bản ghi bị bỏ, `siem_alert_invalid_total` tăng và có dòng ERROR nêu mọi trường sai.
- Cho ticket 10, 12: "đúng 1 cảnh báo" đọc ở `alerts` của `GET /v1/alerts`; bản phát lại không đổi `hit_count`, thấy ở `siem_alert_deduplicated_total`.
- Cho ticket 11: metric ở LLD 06-7 mục 8.1. Lag là `siem_kafka_consumer_lag_records{group,topic,partition}`; target khác thêm bằng một lời gọi `kafkax.RegisterLag`.
- Bằng chứng (lab `mini-siem-p1`, database, topic và group tên ngẫu nhiên, tự xoá):
  - Giao dịch, KT-09, commit sau ghi: `TestRecord_HitCount_KT09`, `TestRecord_ConcurrentSameSignal` (8 phiên cùng `signal_id`: 1 tạo, 7 trùng), `TestService_AlertToAPI_KT09` (produce → API, rồi đọc lại cả topic bằng group mới: `hit_count` không đổi, 7 bản trùng, 0 tạo mới).
  - `tenant_id = $1`, role: `TestQueriesBindTenant_F03` quét mọi chuỗi SQL trong `store`; mọi test integration kết nối bằng `svc_alertcase`; `TestList_OtherTenantInvisible_F03`.
  - API: `TestUnauthenticated_F03` (11 ca, kho không bị chạm), `TestRejectsRequest`, `TestCursor_WalksAllPages`, `TestCursor_Rejected`, `TestList_Pagination` (trùng `created_at`), `TestListAlerts_JSON`, `TestStoreErrors`, `TestRequestLog_T17`.
  - Các test sự cố và KT-09 của target chạy lặp 6 lần liên tiếp đều xanh; test lag chạy lặp 5 lần đều xanh.
- Điểm hỏng đã thử:
  - PostgreSQL bị cắt giữa chừng qua proxy TCP (`TestService_PostgresOutage`): `/readyz` 503, API 503, offset không tiến; nối lại thì cảnh báo vào đủ. Tắt giữa sự cố (`TestService_StopDuringOutage`): thoát sạch, không commit.
  - Xoá bảng `alert_signals` khi đang chạy (`TestService_BugStopsWithoutSkipping`): target dừng với 42P01, offset dừng ngay trước cảnh báo chưa ghi. Database chưa migrate: không khởi động.
  - Bản ghi hỏng, thân khác tenant với khoá, NUL trong `rule_name` (PostgreSQL trả 22021): bỏ riêng từng bản, các bản sau vẫn vào.
  - Bỏ `tenant_id` khỏi câu đọc thì `TestQueriesBindTenant_F03` đỏ.
  - Test bắt được khi viết: slice nil thành NULL (23502); con trỏ sửa ký tự cuối vẫn được nhận vì base64 bỏ qua 2 bit thừa (nay dùng `Strict`); hai group đăng ký lag trong một tiến trình bị báo trùng metric.
  - **Chưa làm:** thử đột biến có hệ thống trên vòng đọc Kafka (commit cả lô khi lỗi, bỏ qua lỗi `Transient`…).
- Sáu điểm khi chạm biên tin cậy (plan.md mục 6), biên B2:
  1. Kiểm đầu vào ở chỗ nhận: `limit`, `cursor`, `tenant`, chuỗi truy vấn hỏng, đường dẫn, phương thức; phía Kafka là `consume.Decode`.
  2. Tenant từ danh tính: `tenant.FromAPIToken` (API), `tenant.FromRecordKey` (Kafka). Tham số `tenant` chỉ để đối chiếu, khác thì 403.
  3. Giới hạn: trang ≤ 500, truy vấn ≤ 5 s, header ≤ 16 KiB, hạn đọc 10 s, ghi 30 s, nhàn rỗi 60 s. Chưa có hạn mức theo token và giới hạn số kết nối (Phase 4, API Gateway).
  4. Kiểm toán: mỗi yêu cầu một dòng log có `request_id`, mã, địa chỉ gọi, tenant. Chưa phải kiểm toán thật: chưa có `audit.audit_log`, và token dùng chung nên không biết người nào (TD-04).
  5. Không log bí mật: token kiểu `Secret`, lỗi giải mã chỉ nêu tên trường (`TestRequestLog_T17`, `TestDecode_ErrorHidesContent_T17`).
  6. Test ca bị từ chối: 401, 403, 400, 404, 405, đều kiểm kho không bị gọi.
- Mô hình đe doạ: `docs/05-mo-hinh-de-doa.md` mục 4 (STRIDE phần Phase 1 của B2), T-25, T-26, nơi kiểm của T-02.
- Nợ: TD-04; TD-12 (`store.Classify` thay bằng `errclass` khi ticket 07 vào `main`). Mã TD-12 lấy số kế tiếp; ticket chạy song song cũng lấy số này thì đánh lại khi rebase.
- Test `-target=all` với target thật (`TestRun_RealTargetsStartAndStop`) chuyển sang tag `integration` vì `alert-case` kiểm PostgreSQL lúc khởi động; `make test` không còn chạy nó, `make test-integration` và CI vẫn chạy.
- `make check`: mọi bước mã 0. Riêng `gitleaks git` không đọc được lịch sử trong worktree ("0 commits scanned"), mã 0 của nó **không tính là xanh**; cần chạy lại ở checkout gốc. `make test-integration`: xanh mọi gói.
- Câu hỏi cho ddevtk:
  1. Duyệt phần thêm của LLD 06-7 (mục 3.1–3.3, 8, 8.1), gồm hình dạng JSON của `GET /v1/alerts`? Điểm cuối và quy ước đã có ở 06-3 nên tôi coi đây là chi tiết hoá, không phải đổi hợp đồng cần RFC. Đồng ý không?
  2. HLD mục 14 ghi lag lấy từ exporter; tôi để target tự xuất (06-12 mục 3, 6), khỏi thêm một dịch vụ vào lab. Giữ thì sửa câu đó ở HLD.
  3. Duyệt `tenant.FromAPIToken` (06-12 mục 2.3, quy-tac-code mục 8), T-25, T-26 và mục 4 của mô hình đe doạ?
