# ADR: bản ghi quyết định kiến trúc

**Thay đổi 12/12/2026 (4):** ADR-0005 đến 0009 chuyển sang Chấp nhận; thêm ADR-0010 (một cụm PostgreSQL, schema theo dịch vụ). Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md`.

**Thay đổi 12/12/2026 (3):** mục Khuôn trỏ tới khuôn LLD và RFC ở `docs/mau/`. Sửa theo: ticket `.scratch/phase-0/issues/13-khuon-lld-rfc-va-security.md`.

**Thay đổi 12/12/2026 (2):** ADR-0001 đến 0004 chuyển sang Chấp nhận (ddevtk). Sửa theo: ticket `.scratch/phase-0/issues/01-chot-bon-adr-nen.md`.

**Thay đổi 12/12/2026:** tạo thư mục, chỉ mục và khuôn; ADR-0001 đến 0009 ở trạng thái Đề xuất. Quy trình viết và duyệt ở [quy-trinh-ky-thuat.md mục 2.3](../quy-trinh-ky-thuat.md#23-adr).

ADR ghi **kết luận** của một quyết định kiến trúc: bối cảnh, phương án, chọn gì, hệ quả, và cách máy kiểm việc tuân thủ. Thảo luận dài nằm ở RFC (`docs/rfc/`) hoặc báo cáo nghiên cứu (`docs/nghien-cuu/`); ADR trỏ tới đó.

## Quy tắc

- Số bốn chữ số tăng dần, không dùng lại, không xoá ADR, kể cả khi bị thay.
- Trạng thái: **Đề xuất**, **Chấp nhận** (ghi người duyệt và ngày), **Từ chối**, **Bỏ**, **Bị thay bởi ADR-xxxx**.
- ADR đã Chấp nhận không sửa nội dung (`CLAUDE.md`). Muốn đổi thì viết ADR mới "Thay thế ADR-xxxx" và chỉ thêm một dòng "Bị thay bởi" vào ADR cũ.
- Mỗi ADR có mục **Xác nhận**: fitness check F-xx, luật `depguard`/`forbidigo`, test kiến trúc hoặc test cụ thể chứng minh quyết định đang được giữ. Không có cách kiểm bằng máy thì ghi rõ vì sao.
- Khi bảng ADR ở HLD mục 19.1 hay ở kiến trúc tổng thể mục 14.1 khác trạng thái ở đây, tệp ADR thắng.

## Chỉ mục

| ADR | Quyết định | Trạng thái | Nguồn |
|---|---|---|---|
| [0001](0001-clickhouse-kho-su-kien.md) | ClickHouse là kho sự kiện duy nhất | Chấp nhận (ddevtk, 12/12/2026) | ĐH#1, NC-3 mục 1 |
| [0002](0002-ocsf-mo-hinh-su-kien.md) | OCSF là mô hình ngữ nghĩa và hợp đồng của sự kiện | Chấp nhận (ddevtk, 12/12/2026) | ĐH#2, NC-3 mục 6 |
| [0003](0003-tenant-tu-danh-tinh-ket-noi.md) | Tenant lấy từ danh tính kết nối, không từ nội dung | Chấp nhận (ddevtk, 12/12/2026) | T-01 |
| [0004](0004-kafka-va-postgresql.md) | Apache Kafka làm bus, PostgreSQL làm kho điều khiển | Chấp nhận (ddevtk, 12/12/2026) | ĐH#9, NC-3 mục 3 |
| [0005](0005-mot-binary-nhieu-target.md) | Một binary, nhiều target | Chấp nhận (ddevtk, 12/12/2026) | NC-4 mục 3 |
| [0006](0006-bo-khop-tuc-thoi-bang-go.md) | Luật tức thời bằng bộ khớp Go đọc Kafka, bỏ MV gom luật | Chấp nhận (ddevtk, 12/12/2026) | NC-3 mục 1.5, 5.2 |
| [0007](0007-tang-tin-hieu-va-rui-ro.md) | Tầng tín hiệu và điểm rủi ro theo thực thể | Chấp nhận (ddevtk, 12/12/2026) | NC-1 mục 7, 10 |
| [0008](0008-goi-noi-dung-co-chu-ky.md) | Nội dung là gói có phiên bản và chữ ký | Chấp nhận (ddevtk, 12/12/2026) | NC-1 mục 7.2, NC-2 |
| [0009](0009-chien-luoc-thu-thap.md) | Không agent riêng ở 1.0; collector OTel quản lý bằng OpAMP sau 1.0 | Chấp nhận (ddevtk, 12/12/2026) | ĐH#5, NC-2, NC-3 mục 4 |
| [0010](0010-mot-cum-postgresql-schema-theo-dich-vu.md) | Một cụm PostgreSQL, mỗi dịch vụ một schema và một role | Chấp nhận (ddevtk, 12/12/2026) | HLD mục 5, 19.1 |

## Khuôn

ADR là kết luận; thiết kế chi tiết dùng [khuôn LLD](../mau/lld.md), đề xuất chạm hợp đồng dùng [khuôn RFC](../mau/rfc.md).

Theo MADR 4.0, đổi tên mục sang tiếng Việt. Mục có dấu (tuỳ chọn) được bỏ khi không có gì để ghi.

```markdown
# ADR-NNNN. <Quyết định, viết như một câu khẳng định>

- **Trạng thái:** Đề xuất
- **Ngày:** dd/mm/yyyy
- **Người quyết định:** <ai ký>
- **Hỏi ý kiến:** <ai đã góp ý> (tuỳ chọn)
- **Thông báo:** <ai cần biết> (tuỳ chọn)
- **Thay thế:** ADR-xxxx (tuỳ chọn)

## Bối cảnh và vấn đề

<Hai ba đoạn: tình huống, ràng buộc, câu hỏi cần trả lời.>

## Yếu tố quyết định

- <NFR-xx, ràng buộc CMP-xx, T-xx, chi phí vận hành…>

## Phương án đã cân nhắc

1. <Phương án A>
2. <Phương án B>

## Quyết định

Chọn <phương án>, vì <lý do gắn với yếu tố quyết định>.

### Hệ quả

- Tốt: <…>
- Xấu: <…, kể cả cái giá phải trả>

### Xác nhận

<F-xx, luật lint, test nào chứng minh quyết định được giữ; chạy ở đâu.>

## Ưu nhược của từng phương án

### <Phương án A>

- Ưu: <…>
- Nhược: <…>

## Thông tin thêm

<RFC, LLD, báo cáo nghiên cứu; điều kiện để xét lại quyết định.> (tuỳ chọn)
```
