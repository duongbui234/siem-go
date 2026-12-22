# ADR: bản ghi quyết định kiến trúc

**Thay đổi 22/12/2026:** thêm ADR-0011 đến 0019 (Đề xuất) theo hướng dựng lại nano để học Go. Sáu ADR cũ sẽ bị thay khi ADR mới tương ứng được Chấp nhận; bảng việc cần làm ở mục [Khi duyệt](#khi-duyệt-loạt-0011-đến-0019).

**Thay đổi 12/12/2026 (4):** ADR-0005 đến 0009 chuyển sang Chấp nhận; thêm ADR-0010 (một cụm PostgreSQL, schema theo dịch vụ). Sửa theo: ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md`.

**Thay đổi 12/12/2026 (3):** mục Khuôn trỏ tới khuôn LLD và RFC ở `docs/mau/`. Sửa theo: ticket `.scratch/phase-0/issues/13-khuon-lld-rfc-va-security.md`.

**Thay đổi 12/12/2026 (2):** ADR-0001 đến 0004 chuyển sang Chấp nhận (ddevtk). Sửa theo: ticket `.scratch/phase-0/issues/01-chot-bon-adr-nen.md`.

**Thay đổi 12/12/2026:** tạo thư mục, chỉ mục và khuôn; ADR-0001 đến 0009 ở trạng thái Đề xuất. Quy trình viết và duyệt ở [quy-trinh-ky-thuat.md mục 2.3](../quy-trinh-ky-thuat.md#23-adr).

ADR ghi **kết luận** của một quyết định kiến trúc: bối cảnh, phương án, chọn gì, hệ quả, và cách máy kiểm việc tuân thủ. Thảo luận dài nằm ở báo cáo nghiên cứu (`docs/nghien-cuu/`); ADR trỏ tới đó.

## Quy tắc

- Số bốn chữ số tăng dần, không dùng lại, không xoá ADR, kể cả khi bị thay.
- Trạng thái: **Đề xuất**, **Chấp nhận** (ghi người duyệt và ngày), **Từ chối**, **Bỏ**, **Bị thay bởi ADR-xxxx**.
- ADR đã Chấp nhận không sửa nội dung (`CLAUDE.md`). Muốn đổi thì viết ADR mới "Thay thế ADR-xxxx" và chỉ thêm một dòng "Bị thay bởi" vào ADR cũ.
- Mỗi ADR có mục **Xác nhận**: fitness check F-xx, luật `depguard`/`forbidigo`, test kiến trúc hoặc test cụ thể chứng minh quyết định đang được giữ. Không có cách kiểm bằng máy thì ghi rõ vì sao.
- Khi [kien-truc.md](../kien-truc.md) hoặc một LLD khác với ADR, ADR thắng.
- ADR-0001 đến 0010 trích dẫn HLD, LLD 06-x, NFR và các tài liệu khác đã gỡ khỏi cây. Đọc chúng qua lịch sử git theo cách ở [kien-truc.md mục 8](../kien-truc.md#8-tài-liệu-và-comment-cũ).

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
| [0011](0011-dung-lai-nano-de-hoc-go.md) | siem-go là bản dựng lại nano bằng Go để học Go, cho một tổ chức | Đề xuất | Báo cáo nano mục 4 |
| [0012](0012-nguon-tu-danh-tinh-ket-noi.md) | Nguồn lấy từ danh tính kết nối, không từ nội dung | Đề xuất | T-01, INV-03 |
| [0013](0013-bo-kafka-ghi-ben-roi-moi-200.md) | Bỏ Kafka: ghi bền vào kho rồi mới trả 200; PostgreSQL giữ trạng thái | Đề xuất | INV-01 |
| [0014](0014-kho-sau-interface-hep.md) | Kho sự kiện nằm sau interface hẹp: ClickHouse trước, spool sau | Đề xuất | INV-08 |
| [0015](0015-luat-tuc-thoi-tren-duong-nhan.md) | Luật tức thời khớp trên đường nhận, phát kết quả sau khi sự kiện đã bền | Đề xuất | INV-02 |
| [0016](0016-mot-schema-postgresql.md) | Một schema và một role ứng dụng trong PostgreSQL | Đề xuất | T-12 |
| [0017](0017-ngon-ngu-truy-van-mot-ngu-nghia.md) | Ngôn ngữ truy vấn riêng, một định nghĩa ngữ nghĩa | Đề xuất | INV-08 |
| [0018](0018-tinh-lai-cua-so-bi-cham.md) | Luật theo lịch tính lại các cửa sổ có dữ liệu mới; cảnh báo ghi lặp được | Đề xuất | INV-05, 06, 07 |
| [0019](0019-web-html-template.md) | Web bằng `html/template` và `embed`, không có bước build JavaScript | Đề xuất | T-04 |

ADR-0001, 0002, 0005, 0008 giữ hiệu lực. ADR-0002 và 0005 có nhắc tenant và Kafka; phần đó hết nghĩa theo ADR-0011 và 0013, còn quyết định chính thì không đổi.

## Khi duyệt loạt 0011 đến 0019

Hôm nay **chưa** ADR cũ nào bị sửa. Khi ddevtk duyệt một ADR mới, commit duyệt đó làm ba việc: đổi trạng thái của ADR mới thành "Chấp nhận (ddevtk, ngày)", thêm đúng một dòng vào ADR cũ theo bảng dưới, và sửa bảng Chỉ mục.

| Duyệt | Thì ADR cũ | Đổi dòng trạng thái thành |
|---|---|---|
| ADR-0011 | ADR-0007, ADR-0009 | Bị thay bởi ADR-0011 |
| ADR-0012 | ADR-0003 | Bị thay bởi ADR-0012 |
| ADR-0013 | ADR-0004 | Bị thay bởi ADR-0013 |
| ADR-0015 | ADR-0006 | Bị thay bởi ADR-0015 |
| ADR-0016 | ADR-0010 | Bị thay bởi ADR-0016 |

ADR-0014, 0017, 0018, 0019 không thay ADR nào.

## Khuôn

ADR là kết luận; thiết kế chi tiết dùng [khuôn LLD](../mau/lld.md).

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

- <INV-xx, NFR-xx, T-xx, điều muốn học, chi phí vận hành…>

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

<LLD, báo cáo nghiên cứu; điều kiện để xét lại quyết định.> (tuỳ chọn)
```
