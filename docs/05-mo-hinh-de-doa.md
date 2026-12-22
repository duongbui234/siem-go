# 05. Mô hình mối đe doạ mini-siem

**Trạng thái:** Phần 1, Chấp nhận (ddevtk, 12/12/2026). Đây là D5 ở [plan.md mục 3](plan.md#3-tài-liệu-bắt-buộc) và là **nguồn sự thật duy nhất** cho mã T-xx. Phần 1 gồm danh sách T-01..T-24 cùng nơi kiểm, và phân tích STRIDE cho biên **Internet → Ingest Gateway**. Các biên khác được phân tích khi viết LLD chạm tới chúng (phần 2 trở đi). LLD hay commit nào chạm biên tin cậy thì cập nhật tài liệu này (`CLAUDE.md`, "Việc xong khi").

**Thay đổi 22/12/2026:** biên B2 có mặt từ Phase 1 qua `GET /v1/alerts`: thêm mục 4 (STRIDE phần Phase 1 của B2), T-25 (token API tĩnh) và T-26 (giá trị log làm hỏng việc lưu cảnh báo); T-02 có kiểm ở API cảnh báo. Phần thêm này chờ ddevtk duyệt. Sửa theo: LLD 06-7 mục 3, ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`.

**Thay đổi 13/12/2026 (2):** T-15 có kiểm từ Phase 1: cấu hình `deploy/clickhouse/config.d/siem.xml` nạp vào lab, test tài khoản chưa có policy thấy 0 dòng. Mật khẩu tài khoản ClickHouse gửi dạng `sha256_hash` (T-11). Sửa theo: LLD 06-13, ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 13/12/2026 (1):** T-01, T-23 (phần framing), T-24 có kiểm tự động ở Ingest Gateway; T-22 có hạn chót bắt tay TLS 10 s, phần còn lại vẫn ở Phase 2. Cột "Nơi kiểm" ghi tên test. Sửa theo: ticket `.scratch/phase-1/issues/04-ingest-gateway.md`.

**Thay đổi 12/12/2026:** bản đầu. Nhận T-01..T-20 từ [HLD](03-kien-truc-backend.md) mục 16, giữ mã và biện pháp; thêm loại STRIDE, biên, nơi kiểm, phase có kiểm. Phân tích STRIDE biên B1 thêm T-21..T-24. Sửa theo: HLD mục 16 chỉ còn trỏ về đây; 06-4 việc mở 7 và 8 (giới hạn trước xác thực, nén HTTP). Ticket: `.scratch/phase-0/issues/04-mo-hinh-tenant-va-stride.md`.

## 1. Biên tin cậy

| Mã | Biên | Bên ngoài biên | Phân tích ở |
|---|---|---|---|
| B1 | Internet hoặc mạng khách → Ingest Gateway | Nguồn, collector, ext_edr | Phần 1 (mục 3) |
| B2 | Trình duyệt, client API → API Gateway | Người dùng, token API | Mục 4 (phần Phase 1: `GET /v1/alerts`); phần còn lại khi duyệt 06-8 (Phase 4) |
| B3 | Dịch vụ → kho (Kafka, ClickHouse, PostgreSQL) | Mạng nội bộ của cụm | Phần 2, khi duyệt 06-5 |
| B4 | Gói nội dung bên ngoài → Content Service | Kênh nội dung, tệp nhập | Phần 2, khi duyệt 06-9 (Phase 3) |
| B5 | Collector ↔ Fleet Manager | Collector ở mạng khách | Sau 1.0 (06-11) |
| B6 | mini-siem → bên ngoài | Email, webhook, object storage | Phần 2, Phase 6–7 |

## 2. Danh sách mối đe doạ

STRIDE: **S** giả danh, **T** sửa đổi, **R** chối bỏ, **I** lộ thông tin, **D** từ chối dịch vụ, **E** leo quyền. "Có kiểm từ" là phase đầu tiên có kiểm tự động hoặc diễn tập theo [07-ke-hoach-trien-khai.md](07-ke-hoach-trien-khai.md).

| Mã | STRIDE | Biên | Mối đe doạ | Biện pháp | Nơi kiểm | Có kiểm từ |
|---|---|---|---|---|---|---|
| T-01 | S | B1 | Giả tenant bằng nội dung log | Tenant chỉ từ danh tính kết nối (ADR-0003, HLD mục 12) | Test 06-4 mục 8: chứng chỉ `acme` gửi `tenant="globex"` → sự kiện thuộc `acme`, `tenant_mismatch` tăng (`TestGateway_SyslogTLSToIngestRaw_T01`, `TestFromPeerCertificate_T01`, `TestFromTLS_T01`, `TestBuild_TenantFromConnection_T01`) | Phase 1 |
| T-02 | I | B2, B3 | Đọc chéo tenant qua tra cứu hoặc API | Bộ dựng truy vấn bắt buộc tenant, row policy, kiểm hai lớp ([D4](04-mo-hinh-tenant.md) mục 2) | F-02, F-03; API cảnh báo: `TestQueriesBindTenant_F03` (quét SQL), `TestList_OtherTenantInvisible_F03`, `TestUnauthenticated_F03`, `TestQueriesStoreWithTokenTenant_F03`, `TestService_AlertToAPI_KT09` | Phase 1 (F-02, API cảnh báo), Phase 3–4 (F-03) |
| T-03 | D | B1 | Nguồn bị chiếm gửi lũ log | Hạn mức theo tenant và nguồn, backpressure, cảnh báo tăng đột biến | Test noisy neighbour (NFR-08) | Phase 2 |
| T-04 | T, E | B1 → B2 | Chèn mã độc qua log hiển thị trên console | Console mã hoá đầu ra; ký tự điều khiển và ANSI được escape khi hiển thị, giữ nguyên trong kho | Test console với bộ chuỗi độc | Phase 4 |
| T-05 | S | B1 | Lộ token ingest | Token có phạm vi một nguồn, hạn dùng, lưu băm, chỉ hiện một lần; thu hồi đẩy qua `WatchSources`, hiệu lực đo được qua `applied_revision` của từng gateway (NFR-18) | Test thu hồi 06-4 mục 8 (có gateway treo) | Phase 2 |
| T-06 | I | B2 | Analyst xuất dữ liệu trái phép | Hạn mức xuất, kiểm toán mọi lần xuất, cảnh báo xuất lớn | Test tích hợp NFR-12 | Phase 4 |
| T-07 | T, R | B3 | Sửa hoặc xoá kiểm toán | Bảng chỉ thêm (không cấp UPDATE, DELETE), chuỗi băm theo ngày, bản niêm phong gửi ra object storage | Test quyền tài khoản DB; test kiểm chuỗi băm (06-8 mục 4) | Phase 2 (thư viện kiểm toán), Phase 4 |
| T-08 | D | B2 | Luật độc làm cạn tài nguyên | Luật chạy với giới hạn như truy vấn nền; luật mới phải qua Chạy thử | Test giới hạn truy vấn của luật (06-6) | Phase 5 |
| T-09 | D | B1 | Bản ghi độc làm treo parser | RE2, giới hạn kích thước và độ sâu, timeout mỗi bản ghi | Fuzz test parser; F-05 | Phase 1 (sshd), Phase 3 |
| T-10 | T | Build | Chuỗi cung ứng | Khoá phiên bản phụ thuộc, `govulncheck`, Trivy (F-09), SBOM, ký image; action CI ghim SHA (zizmor) | `make check`: govulncheck, zizmor; Trivy và SBOM thêm ở Phase 1 | Phase 0 |
| T-11 | I | Vận hành | Lộ bí mật vận hành | Bí mật ngoài image, nạp từ Kubernetes Secret hoặc Vault, xoay vòng; không tài khoản mặc định; từ chối khởi động với bí mật mẫu công khai (`config/known-public-secrets.txt`) | gitleaks trong `make check`; test khởi động (quy-tac-code mục 13 việc 7) | Phase 0 (gitleaks), Phase 1 |
| T-12 | I, E | B3 | Truy cập trực tiếp kho | ClickHouse, PostgreSQL, Kafka không mở ra ngoài mạng nội bộ; mỗi dịch vụ một tài khoản tối thiểu quyền | Lab: cổng chỉ trên 127.0.0.1 (`deploy/lab/compose.yaml`); Helm: NetworkPolicy (07 việc 7.1) | Phase 0 (lab), Phase 7 |
| T-13 | T, E | B4 | Gói nội dung giả mạo hoặc bị sửa (parser, luật độc) | Gói ký Ed25519 có tách miền, khoá công khai ghim trong cấu hình; định danh bằng băm nội dung; `sequence` chặn quay lui; giải nén chỉ nhận tệp thường; kích hoạt có kiểm toán; test đi kèm phải qua (06-9) | Test chữ ký và nhập gói (06-9) | Phase 3 |
| T-14 | S, E | B5 | Collector bị chiếm nhận cấu hình độc, hoặc giả máy chủ OpAMP | mTLS hai chiều; cấu hình ký bởi Fleet Manager; Supervisor chỉ nhận receiver trong danh sách cho phép (06-11) | Test Fleet Manager | Phase 9 (sau 1.0) |
| T-15 | I | B3 | Tài khoản ClickHouse mới tạo thiếu row policy đọc được mọi tenant | `users_without_row_policies_can_read_rows = 0` hoặc `throw_on_unmatched_row_policies = 1` (HLD mục 12) | F-03, ca tài khoản chưa có policy đọc được 0 dòng (`TestNoPolicyUserSeesNothing_T15`); `scripts/lab-check.sh` kiểm cấu hình máy chủ đã nạp | Phase 1 |
| T-16 | D | Nội bộ | Luật độc hoặc lỗi làm dừng ghi kho của mọi tenant | Luật không nằm trên đường ghi (ADR-0006); giới hạn thời gian mỗi luật mỗi sự kiện; tự tạm tắt luật vượt giới hạn | Test tiêm luật hỏng (NFR-17) | Phase 5 |
| T-17 | I | Vận hành | Rò nội dung log của tenant qua log, metric hoặc trace của mini-siem | Giá trị nhạy cảm qua kiểu có `LogValuer` tự che; log mức INFO không chứa payload (quy-tac-code mục 4) | F-11 | Phase 1 |
| T-18 | I | B6 | Dữ liệu tenant lưu hoặc sao lưu ngoài vùng cho phép | `data_region` theo tenant, kiểm khi tạo tenant và khi cấu hình bucket (CMP-01) | Test cấu hình Registry | Phase 2 |
| T-19 | S, T | B1 | Giả trường hệ thống qua nội dung log hoặc parser (`metadata.tenant_uid`, khoá `siem.*`, định dạng tự khai để chọn parser khác) | Danh tính nguồn quyết định parser (`allowed_parsers`); cột hệ thống nằm trên envelope; Normalizer xoá `siem.*` từ log và ghi đè `metadata.tenant_uid`; kiểm gói từ chối parser ánh xạ vào `siem.*` (06-4 mục 5.3, 06-5 mục 2.3) | Test 06-4 mục 8 (`allowed_parsers`); test Normalizer | Phase 1 |
| T-20 | T, E | Nội bộ | Luật ghi đè tenant hoặc nguồn trong dòng kết quả để cảnh báo rơi sang tenant khác | Tenant lấy từ việc phát hiện (`tenant.FromJob`); trình biên dịch từ chối alias trùng trường hệ thống; dòng lệch tenant bị bỏ và đếm (06-6 mục 3.5) | Test 06-6 mục 3.5 | Phase 1 |
| T-21 | T, I | B1 | Nghe lén hoặc sửa log trên đường truyền | Qua Internet chỉ TLS 1.2/1.3 (syslog TLS, RELP-TLS, HTTPS); syslog UDP/TCP rõ chỉ ở listener mạng riêng (ADR-0003, cờ `private_network`) | Test cấu hình: listener UDP/TCP thiếu cờ hoặc nghe IP công cộng thì gateway không khởi động | Phase 2 |
| T-22 | D | B1 | Cạn tài nguyên **trước khi xác thực**: nhiều kết nối treo ở bắt tay TLS, kết nối mở rồi không gửi (slowloris) | Hạn chót bắt tay TLS 10 s (có từ Phase 1); **(đề xuất)** giới hạn số kết nối chưa xác thực theo IP nguồn và toàn gateway; hạn chót đọc khung đầu; đóng kết nối nhàn rỗi | Test tải: 10.000 kết nối không bắt tay không làm nguồn hợp lệ bị từ chối | Phase 2 |
| T-23 | D | B1 | Thân HTTP quá lớn hoặc bom giải nén | Giới hạn kích thước khung và bản ghi (`max_record_bytes`, octet-counting > 1 MiB thì đóng); **(đề xuất)** giới hạn thân request và giới hạn sau giải nén nếu bật nén HTTP | Fuzz test `framing` (`FuzzReader`); test thân quá lớn | Phase 1 (framing), Phase 2 (HTTP) |
| T-24 | R | B1 | Nguồn chối đã gửi một bản ghi, hoặc không truy được bản ghi về kết nối | Mỗi `RawRecord` mang `source_id`, `peer_addr`, `received_at`, `event_id` tất định; bộ đếm Ack theo (tenant, giờ) (06-1, 06-4 mục 8) | F-04 đối soát đếm; test envelope (`TestBuild_TenantFromConnection_T01`), bộ đếm chỉ tăng sau Ack (`TestPublish_CountsOnlyAcked_F04`) | Phase 1 |
| T-25 | S, I | B2 | Lấy được token API tĩnh của Phase 1 (từ tệp cấu hình, từ đường truyền HTTP, hoặc dò) rồi đọc mọi cảnh báo của tenant đó; token không hết hạn, không thu hồi được khi đang chạy | Token ≥ 32 ký tự, so băm trong thời gian không đổi, kiểu `Secret` không vào log; một token chỉ đọc một tenant; cổng mặc định chỉ nghe loopback; bỏ hẳn ở 4.4 (TD-04) | `TestUnauthenticated_F03`, `TestRequestLog_T17`, `TestNew_RejectsConfig`, `TestFromAPIToken` | Phase 1 |
| T-26 | T, D | B1 → nội bộ | Kẻ tấn công đưa vào log giá trị mà kho từ chối (NUL trong tên đăng nhập) để cảnh báo về chính mình không lưu được, hoặc để một cảnh báo hỏng chặn cảnh báo của mọi tenant | NUL đổi thành U+FFFD trước khi ghi (06-7 mục 3.1); bản ghi vẫn hỏng thì bỏ riêng nó, log ERROR và đếm `siem_alert_invalid_total` | `TestDecode_ReplacesNUL`, `TestDecode_Invalid`, `TestService_AlertToAPI_KT09` | Phase 1 |

## 3. Phần 1: STRIDE biên B1 (Internet → Ingest Gateway)

```mermaid
flowchart LR
    N["Nguồn, collector, ext_edr<br/>(không tin cậy)"] -- "syslog TLS, RELP-TLS, HTTPS<br/>UDP/TCP chỉ ở mạng riêng" --> G["Ingest Gateway"]
    G -- "tra danh tính" --> R["Registry (cache)"]
    G -- "RawRecord có tenant, nguồn" --> K["Kafka ingest.raw"]
```

Mọi thứ đi qua B1 là dữ liệu không tin cậy: nội dung, độ dài khai báo, định dạng tự khai, header HTTP. Thứ duy nhất được tin là **danh tính nguồn** đã xác minh (chứng chỉ do CA ingest ký, token đã băm khớp, hoặc dải IP trên listener mạng riêng). Danh tính đó quyết định tenant, nguồn, kênh và parser được phép.

| STRIDE | Câu hỏi ở biên B1 | Mối đe doạ |
|---|---|---|
| S | Ai đó gửi log đội tên tenant hay nguồn khác được không? | T-01, T-05, T-19; UDP giả IP chặn bằng ADR-0003 (T-21) |
| T | Log bị sửa trên đường, hoặc trường hệ thống bị ghi đè từ nội dung? | T-19, T-21 |
| R | Có truy được bản ghi về đúng kết nối và nguồn không? | T-24 |
| I | Gateway có làm lộ thông tin cho bên gửi (tenant khác, cấu hình Registry)? | T-21; lỗi trả về cho nguồn chỉ có mã lý do chung, không nêu tenant hay nguồn khác **(đề xuất, 06-4 việc mở 7)** |
| D | Một nguồn hay kẻ ngoài làm nghẽn gateway hay tenant khác? | T-03, T-09, T-22, T-23 |
| E | Một nguồn đạt được quyền ngoài phạm vi của nó (parser khác, kênh khác)? | T-19; `allowed_channels` của nguồn (06-4 mục 3) |

## 4. Phần 2: STRIDE biên B2, phần có ở Phase 1

Phase 1 chưa có API Gateway và Identity & Access. Client gọi thẳng cổng REST của `alert-case`, và chỉ có một điểm cuối đọc: `GET /v1/alerts` (06-7 mục 3.2).

| STRIDE | Câu hỏi ở biên B2 | Trả lời ở Phase 1 |
|---|---|---|
| S | Ai đó đọc được cảnh báo mà không có token, hay tự khai tenant? | T-02, T-25. Tenant chỉ từ token (`tenant.FromAPIToken`); tham số `tenant` khác tenant của token thì `403` |
| T | Client dựng được vị trí phân trang tuỳ ý hay mang con trỏ sang tenant khác? | Con trỏ ký HMAC-SHA256 cùng tenant, hạn 1 giờ (`TestCursor_Rejected`) |
| R | Có truy được ai đã đọc gì không? | Mỗi yêu cầu một dòng log có `request_id` do server sinh, địa chỉ gọi, tenant. Chưa phải kiểm toán: một token dùng chung nên không biết người nào (TD-04) |
| I | Lỗi có lộ cấu trúc bên trong, hay lộ đường dẫn nào tồn tại cho người chưa xác thực? | Chưa xác thực thì mọi yêu cầu ra cùng một `401`; lỗi 5xx chỉ mang `request_id` (`TestStoreErrors`) |
| D | Một client làm cạn kết nối hay PostgreSQL? | `limit` ≤ 500, truy vấn ≤ 5 s, hạn đọc header và ghi phản hồi, header ≤ 16 KiB. **Chưa có** hạn mức theo token và giới hạn số kết nối: ở API Gateway, Phase 4 |
| E | Đọc được thứ ngoài cảnh báo, hay ghi được? | Chỉ `GET`; role `svc_alertcase` không đọc được schema khác (ADR-0010) |

## 5. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | Phần 2: STRIDE cho phần còn lại của B2, và B3, B4 khi duyệt LLD tương ứng | Theo phase của LLD |
| 2 | T-22, T-23: chốt con số giới hạn trước xác thực và giới hạn sau giải nén trong 06-4 | Phase 2 |
| 3 | T-11: viết mã kiểm bí mật mẫu công khai khi khởi động | Phase 1 |
