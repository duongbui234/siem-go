# 01. Tầm nhìn và PRD mini-siem

**Trạng thái:** Bản 1.0, chờ ddevtk duyệt. Trang này trả lời "xây gì, cho ai" (D1 ở [plan.md mục 3](plan.md#3-tài-liệu-bắt-buộc)). Nó chỉ tổng hợp những gì đã có trong các tài liệu nguồn, không thêm tính năng mới. Con số chất lượng nằm ở [D2](02-yeu-cau-phi-chuc-nang.md). Thuật ngữ theo [`GLOSSARY.md`](../GLOSSARY.md).

**Thay đổi 12/12/2026:** bản đầu, tổng hợp từ [tong-quan.md](tong-quan.md) mục 1, [kiến trúc tổng thể](kien-truc-tong-the.md) mục 1 và 8, [HLD](03-kien-truc-backend.md) mục 1–3, cùng các quyết định ở grill Phase 0 vòng 3 (12/12/2026). Khi nguồn khác nhau, trang này theo HLD 0.2 (bản mới hơn): Kafka Bridge và tương quan luồng có trạng thái nằm ngoài 1.0. Sửa theo: tong-quan mục 1 và 2 trỏ về đây và về D2. Ticket: `.scratch/phase-0/issues/02-prd-va-nfr.md`.

## Vấn đề

Đơn vị cung cấp dịch vụ SOC phải giám sát nhiều khách hàng trên cùng một hệ thống. Log của khách có định dạng lỏng lẻo và đến từ nhiều loại thiết bị. Mỗi khách phải được cách ly tuyệt đối, và dữ liệu phải được lưu lâu theo pháp lý với chi phí chấp nhận được. Các lựa chọn tự vận hành phổ biến không có tenant là mô hình gốc, có chỗ đệm trong RAM làm mất sự kiện, và tốn công nuôi một agent riêng (kiến trúc tổng thể mục 1).

## Cho ai

| Ai | Cần gì |
|---|---|
| **Đơn vị vận hành** (MSSP, SOCaaS, MDR, hoặc SOC nội bộ của doanh nghiệp) | Một cụm phục vụ mọi tenant của mình, cách ly chặt, dùng chung nội dung phát hiện nhưng tuỳ chỉnh được theo tenant. Mỗi cụm có đúng một đơn vị vận hành. |
| Analyst và trưởng ca của đơn vị vận hành | Tra cứu, xử lý cảnh báo và vụ việc trên tập tenant được cấp |
| Người viết luật | Viết, chạy thử, phát hành luật và parser dưới dạng gói nội dung |
| Quản trị nền tảng | Đưa tenant và nguồn vào hệ thống, cấp người dùng, đọc kiểm toán |
| **Người dùng của tenant** | Xem cảnh báo, vụ việc, báo cáo của đúng tenant mình và bình luận trên vụ việc. Ở 1.0 họ không cấu hình nguồn, luật hay người dùng. |
| Khách của ext_edr | Gom cảnh báo EDR cùng log mạng và máy chủ về một hàng đợi; ext_edr là một nguồn |

## Dạng triển khai

Cùng một binary, cùng mô hình đa tenant (ADR-0005):

- **SaaS đa tenant:** cụm Kubernetes của đơn vị vận hành, có HA.
- **Tại chỗ một tenant:** doanh nghiệp tự vận hành, chạy được cả khi không có Internet (gói nội dung và bản cập nhật nhận qua tệp có chữ ký). Chạy trên một máy thì là profile Lab và không được cam kết NFR-05 (ADR-0004).

## Bản 1.0 làm gì

1. **Nhận** log qua syslog UDP/TCP (chỉ ở mạng riêng), syslog TLS có mTLS, RELP, HTTP NDJSON, OTLP/HTTP, và cảnh báo ext_edr dạng CEF. Tenant luôn lấy từ danh tính nguồn, không bao giờ lấy từ nội dung log (ADR-0003).
2. **Chuẩn hoá** sang OCSF 1.10.0 bằng parser trong gói nội dung có chữ ký; làm giàu bằng GeoIP, tài sản và IoC; che trường theo cấu hình tenant.
3. **Lưu** dữ liệu nóng trong ClickHouse, lưu dài hạn dạng Parquet trên object storage. Bản ghi parse lỗi vẫn tra cứu được.
4. **Phát hiện** bằng luật theo lịch (SQL, Sigma kèm correlation đếm) và luật tức thời; có tầng tín hiệu, điểm rủi ro theo thực thể, đối chiếu lùi IoC.
5. **Xử lý** cảnh báo và vụ việc: SLA, suppression có hạn, thông báo email và webhook.
6. **Tra cứu** có giới hạn tài nguyên; mọi lần tra cứu đều được kiểm toán.
7. **Truy cập**: phiên phía server, MFA, vai trò theo từng tenant, kiểm toán chỉ thêm.
8. **Tự giám sát**: đối soát đếm đầu-cuối, canary, tenant nền tảng chứa log của chính hệ thống.

**Vòng đời tenant:** đang hoạt động → **tenant tạm ngừng** (không nhận log mới, không chạy luật, dữ liệu cũ vẫn tra được) → **tenant đã xoá** (dữ liệu bị huỷ, không khôi phục, mã không cấp lại).

## Không làm ở 1.0

Agent riêng (endpoint dùng ext_edr, máy chủ dùng collector mở), collector có quản lý qua OpAMP (Phase 9), Correlation Engine có trạng thái, Kafka Bridge đọc topic của khách, cổng khách hàng tự phục vụ, SOAR, UEBA dùng học máy, SSO OIDC/SAML, tra cứu trực tiếp trên Parquet, marketplace luật. Mỗi mục đã có chỗ trong kiến trúc để thêm sau.

## Thành công nghĩa là

- Đạt các NFR ở [D2](02-yeu-cau-phi-chuc-nang.md) trên cụm chuẩn, với giả định 50.000 EPS và 200 tenant. Giả định này sẽ được ước lại sau đo tải Phase 2.
- Không có lần đọc chéo tenant nào thành công (NFR-09), không mất bản ghi nào sau Ack (NFR-05), không bỏ lỡ kịch bản tấn công nào trong bộ hồi quy (NFR-13).
- 1–2 tenant beta chạy thật ở Phase 7. GA khi mọi NFR có bằng chứng đo ([plan.md mục 4](plan.md#4-kế-hoạch-phase)).

## Ràng buộc

- Pháp lý Việt Nam và quốc tế: vùng dữ liệu theo tenant, lưu ≥ 12 tháng, xoá bằng huỷ khoá theo tenant (CMP-01..11, kiến trúc tổng thể mục 11.2).
- Chỉ dùng thành phần bên thứ ba có giấy phép cho tự vận hành: Kafka, ClickHouse, PostgreSQL, Envoy, OpenTelemetry Collector.
- Hợp đồng (API, lược đồ OCSF, topic, envelope, hợp đồng ext_edr) chỉ đổi qua RFC và ADR.

## Việc còn mở

| # | Việc | Ở đâu | Hạn |
|---|---|---|---|
| 1 | 06-8 mục 2.1 còn ghi "Người xem của khách" là sau 1.0 và không có quyền bình luận; sửa theo quyết định vòng 3 (người dùng của tenant có ở 1.0, chỉ đọc và bình luận) | ticket 04 (mô hình tenant), ticket 14 | Phase 0 |
| 2 | Cổng khách hàng tự phục vụ cho người dùng của tenant (ĐH#11) | kiến trúc tổng thể mục 14.2 việc 8 | Sau 1.0 |
| 3 | Đơn vị vận hành thật đầu tiên và tenant beta | Phase 7 | Phase 7 |
