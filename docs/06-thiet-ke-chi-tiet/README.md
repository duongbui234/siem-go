# 06. Thiết kế chi tiết (LLD)

**Thay đổi 22/12/2026 (2):** 06-5 mục 3, 06-1 mục 4, 06-12, 06-13 bổ sung cho Event Sink; phần bổ sung chờ ddevtk xem lại. Sửa theo: ticket `.scratch/phase-1/issues/07-event-sink-va-watermark.md`.

**Thay đổi 22/12/2026:** 06-13 đã duyệt. Sửa theo: ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 13/12/2026:** thêm 06-13 (migration kho và `chquery`) vào nhóm Nền tảng. Sửa theo: ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 12/12/2026 (4):** thêm 06-12 (nền tảng ứng dụng) vào nhóm Nền tảng. Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026 (3):** quy ước duyệt từng phần; phần Phase 1 của 06-1, 06-4, 06-5, 06-6, 06-7 đã duyệt sau khi áp HLD 0.2. Sửa theo: ticket `.scratch/phase-0/issues/05-duyet-hld-va-lld-phase-1.md`, ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 12/12/2026 (2):** mục Khuôn trỏ tới `docs/mau/lld.md`. Sửa theo: ticket `.scratch/phase-0/issues/13-khuon-lld-rfc-va-security.md`.

**Thay đổi 12/12/2026:** thêm 06-9, 06-10, 06-11 theo HLD 0.2; 06-2 viết lại thành hợp đồng 0.2 (CEF qua syslog TLS); các LLD 06-1, 06-3 đến 06-8 có dòng "Thay đổi 12/12/2026" liệt kê phần của HLD 0.2 chưa áp vào. Khuôn LLD thêm mục "Sẵn sàng vận hành" và danh sách 11 tiêu chí theo [quy-trinh-ky-thuat.md mục 2](../quy-trinh-ky-thuat.md#2-thiết-kế-trước-mã).

LLD là tầng nằm giữa [HLD 03](../03-kien-truc-backend.md) và mã. Theo [CLAUDE.md](../../CLAUDE.md), mỗi phần phải có LLD được duyệt trước khi viết mã; đổi hợp đồng (protobuf, OpenAPI, DDL, mapping OCSF, hợp đồng ext_edr) cần RFC và ADR.

## Nền tảng

Các tài liệu này định nghĩa thứ mà nhiều thành phần dùng chung. Đổi chúng ảnh hưởng nhiều dịch vụ.

| LLD | Nội dung | Phase cần bản duyệt |
|---|---|---|
| [06-1 Lược đồ sự kiện và kho](06-1-luoc-do-su-kien.md) | Envelope, `event_id`, protobuf trên bus, mapping OCSF, DDL ClickHouse, quy ước PostgreSQL, hợp đồng đọc | 1 (phần sshd), 3 (đầy đủ) |
| [06-2 Hợp đồng ext_edr](06-2-hop-dong-ext-edr.md) | CEF qua syslog TLS, khoá CEF, ánh xạ OCSF, mức độ, đối soát phía mini-siem | 6 (bản 0.2 từ Phase 0) |
| [06-3 Giao diện API](06-3-giao-dien-api.md) | gRPC nội bộ, REST công khai, lỗi, phân trang, idempotency | 1 (Registry, alert đọc), 4 (đầy đủ) |
| [06-12 Nền tảng ứng dụng](06-12-nen-tang-ung-dung.md) | Bảng target và vòng đời, cấu hình, log có che, cổng quản trị, `tenant.ID`, định danh tất định, `kafkax`, `pgdb`, `testkit` | 1 |
| [06-13 Migration kho và `chquery`](06-13-migration-va-chquery.md) | `siemctl migrate`, tệp migration ClickHouse và PostgreSQL, tài khoản và row policy, client `chquery` bắt buộc tenant | 1 |

## Tính năng

| LLD | Thành phần | Phase |
|---|---|---|
| [06-4 Nhận log](06-4-nhan-log.md) | Ingest Gateway, Tenant & Source Registry | 1, 2 |
| [06-5 Chuẩn hoá và ghi kho](06-5-chuan-hoa-va-ghi-kho.md) | Normalizer, Event Sink, Archiver | 1, 3, 7 |
| [06-6 Phát hiện](06-6-phat-hien.md) | Detection Scheduler, Detection Matcher, biên dịch Sigma, IoC | 1, 5 |
| [06-7 Cảnh báo và vụ việc](06-7-canh-bao-vu-viec.md) | Alert & Case Service, Integration Service | 1, 6 |
| [06-8 Truy cập, tra cứu, kiểm toán](06-8-truy-cap-tra-cuu-kiem-toan.md) | API Gateway, Identity & Access, Event Search, thư viện kiểm toán | 4 |
| [06-9 Quản lý nội dung](06-9-quan-ly-noi-dung.md) | Content Service, định dạng `.siempack`, chữ ký, lớp và ghi đè, CI nội dung | 3 (parser khai báo), 5 (luật) |
| [06-10 Tín hiệu, thực thể và rủi ro](06-10-tin-hieu-thuc-the-rui-ro.md) | Tầng tín hiệu, luật rủi ro, suppression, giới hạn cảnh báo, sức khoẻ luật | 5 |
| [06-11 Quản lý collector](06-11-quan-ly-collector.md) | Cấu hình mẫu OTel Collector (Phase 2); Fleet Manager qua OpAMP | 2 (phần A), 9 (phần B) |

## Khuôn của một LLD

LLD mới chép từ [khuôn LLD](../mau/lld.md); khuôn mở đầu bằng 11 tiêu chí đủ thiết kế dạng ô tích. Mỗi LLD có các dòng đầu **HLD cha**, **Trạng thái**, **Thay đổi dd/mm/yyyy**, rồi các mục:

1. Mục tiêu và ranh giới (làm gì, không làm gì)
2. Trình tự (sơ đồ và bảng bước)
3. Module Go (gói, interface chính)
4. Dữ liệu (DDL, protobuf, cấu hình)
5. Hành vi khi lỗi (bảng tình huống → hành vi → metric)
6. Vận hành (metric, cảnh báo, runbook liên quan)
7. Sẵn sàng vận hành (bảng câu hỏi ở [quy-trinh-ky-thuat.md mục 2.4](../quy-trinh-ky-thuat.md#24-sẵn-sàng-vận-hành); người duyệt khác tác giả)
8. Tiêu chí xem xét trước khi viết mã (gồm 11 tiêu chí đủ thiết kế ở [quy-trinh-ky-thuat.md mục 2.5](../quy-trinh-ky-thuat.md#25-tiêu-chí-đủ-thiết-kế))
9. Việc còn mở

Các LLD viết trước 12/12/2026 chưa có mục 7; thêm khi sửa lần tới.

**Trạng thái** chỉ có ba giá trị: Bản nháp, Đã duyệt (ghi người duyệt và ngày), Thay thế bởi (ghi tài liệu mới). LLD dùng qua nhiều phase được duyệt từng phần ở đầu phase dùng tới: trạng thái vẫn là Bản nháp, kèm câu "Phần Phase N (mục …) đã duyệt (người, ngày)".

## Kiểm tra bản nháp trước khi xin duyệt

- Mọi bước trong sơ đồ có dòng tương ứng trong bảng bước, và ngược lại.
- Mọi tình huống lỗi có metric hoặc log để phát hiện nó.
- DDL và protobuf trong tài liệu đã chạy thử được (PostgreSQL bằng `psql`, protobuf bằng `protoc` và sau này `buf lint`; ClickHouse trên bản LTS đã chọn). Ở bản 0.1 (06-1 đến 06-8): PostgreSQL và protobuf đã chạy; ClickHouse chưa, chờ VM-1. Từ 12/12/2026 (06-9 đến 06-11): protobuf qua `buf lint` (STANDARD); DDL và SQL ClickHouse của 06-10 đã chạy trên ClickHouse 26.3 một node, chờ cụm nhiều shard (VM-1).
- Mọi lựa chọn phụ thuộc quyết định còn mở ghi **(tạm)** kèm mã `ĐH#n` hoặc `VM-n`.
- Tiêu chí xem xét đo được, không có chữ "nhanh", "ổn định" không kèm số.
