# 06. Thiết kế chi tiết (LLD)

LLD là tầng nằm giữa [HLD 03](../03-kien-truc-backend.md) và mã. Theo [CLAUDE.md](../../CLAUDE.md), mỗi phần phải có LLD được duyệt trước khi viết mã; đổi hợp đồng (protobuf, OpenAPI, DDL, mapping OCSF, hợp đồng ext_edr) cần RFC và ADR.

## Nền tảng

Các tài liệu này định nghĩa thứ mà nhiều thành phần dùng chung. Đổi chúng ảnh hưởng nhiều dịch vụ.

| LLD | Nội dung | Phase cần bản duyệt |
|---|---|---|
| [06-1 Lược đồ sự kiện và kho](06-1-luoc-do-su-kien.md) | Envelope, `event_id`, protobuf trên bus, mapping OCSF, DDL ClickHouse, quy ước PostgreSQL, hợp đồng đọc | 1 (phần sshd), 3 (đầy đủ) |
| [06-2 Hợp đồng ext_edr](06-2-hop-dong-ext-edr.md) | Kênh, trường, phiên bản hợp đồng, đối soát | 6 (bản 0.1 từ Phase 0) |
| [06-3 Giao diện API](06-3-giao-dien-api.md) | gRPC nội bộ, REST công khai, lỗi, phân trang, idempotency | 1 (Registry, alert đọc), 4 (đầy đủ) |

## Tính năng

| LLD | Thành phần | Phase |
|---|---|---|
| [06-4 Nhận log](06-4-nhan-log.md) | Ingest Gateway, Tenant & Source Registry | 1, 2 |
| [06-5 Chuẩn hoá và ghi kho](06-5-chuan-hoa-va-ghi-kho.md) | Normalizer, Event Sink, Archiver | 1, 3, 7 |
| [06-6 Phát hiện](06-6-phat-hien.md) | Detection Engine, biên dịch Sigma, IoC | 1, 5 |
| [06-7 Cảnh báo và vụ việc](06-7-canh-bao-vu-viec.md) | Alert & Case Service, Integration Service | 1, 6 |
| [06-8 Truy cập, tra cứu, kiểm toán](06-8-truy-cap-tra-cuu-kiem-toan.md) | API Gateway, Identity & Access, Event Search, thư viện kiểm toán | 4 |

## Khuôn của một LLD

Mỗi LLD có các dòng đầu **HLD cha**, **Trạng thái**, **Thay đổi dd/mm/yyyy**, rồi các mục:

1. Mục tiêu và ranh giới (làm gì, không làm gì)
2. Trình tự (sơ đồ và bảng bước)
3. Module Go (gói, interface chính)
4. Dữ liệu (DDL, protobuf, cấu hình)
5. Hành vi khi lỗi (bảng tình huống → hành vi → metric)
6. Vận hành (metric, cảnh báo, runbook liên quan)
7. Tiêu chí xem xét trước khi viết mã
8. Việc còn mở

**Trạng thái** chỉ có ba giá trị: Bản nháp, Đã duyệt (ghi người duyệt và ngày), Thay thế bởi (ghi tài liệu mới).

## Kiểm tra bản nháp trước khi xin duyệt

- Mọi bước trong sơ đồ có dòng tương ứng trong bảng bước, và ngược lại.
- Mọi tình huống lỗi có metric hoặc log để phát hiện nó.
- DDL và protobuf trong tài liệu đã chạy thử được (PostgreSQL bằng `psql`, protobuf bằng `protoc` và sau này `buf lint`; ClickHouse trên bản LTS đã chọn). Ở bản 0.1: PostgreSQL và protobuf đã chạy; ClickHouse chưa, chờ VM-1.
- Mọi lựa chọn phụ thuộc quyết định còn mở ghi **(tạm)** kèm mã `ĐH#n` hoặc `VM-n`.
- Tiêu chí xem xét đo được, không có chữ "nhanh", "ổn định" không kèm số.
