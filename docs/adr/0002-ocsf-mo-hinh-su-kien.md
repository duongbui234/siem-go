# ADR-0002. OCSF là mô hình ngữ nghĩa và hợp đồng của sự kiện

- **Trạng thái:** Đề xuất. Hướng đã chốt (ddevtk, 11/12/2026); chờ duyệt văn bản này.
- **Ngày:** 12/12/2026
- **Người quyết định:** ddevtk

**Thay đổi 12/12/2026 (2):** ghim OCSF 1.10.0 ngay, đóng VM-13; ADR không còn quyết cách lưu trong kho (06-1, RFC-0001). Sửa theo: grill Phase 0 vòng 2 (12/12/2026) Q4.

## Bối cảnh và vấn đề

Mọi luật, tra cứu, ánh xạ Sigma và tích hợp đều phụ thuộc vào cách đặt tên trường của sự kiện đã chuẩn hoá. Đổi lược đồ về sau rất đắt: phải viết lại parser, luật và dữ liệu đã lưu. Cần chọn một lược đồ chuẩn, và chọn cách áp nó: lưu đúng cấu trúc lồng của chuẩn, hay dùng chuẩn làm hợp đồng ngữ nghĩa rồi chiếu phẳng vào kho.

## Yếu tố quyết định

- Luật viết theo lớp sự kiện (đăng nhập, tiến trình, mạng) thay vì theo từng sản phẩm.
- Ánh xạ Sigma sang cột có sẵn.
- Trao đổi với hệ khác (Amazon Security Lake, công cụ dùng OCSF) và với ext_edr.
- Chuẩn mở, có quản trị, có lịch phát hành.

## Phương án đã cân nhắc

1. OCSF làm mô hình ngữ nghĩa và hợp đồng của `events.norm`; bảng ClickHouse là phép chiếu phẳng.
2. Elastic Common Schema (ECS).
3. Lược đồ riêng của mini-siem.
4. Lưu OCSF đúng cấu trúc lồng trong cột JSON.

## Quyết định

Chọn **OCSF làm mô hình ngữ nghĩa và hợp đồng**:

- Ghim **OCSF 1.10.0** (bản hiện hành, 20/11/2026). Chưa có parser nào viết theo bản khác nên ghim ngay không tốn gì. Mỗi sự kiện ghi `metadata.version`.
- Protobuf `siem.event.v1` trên `events.norm` mang các trường OCSF đã chọn; cách lưu sự kiện trong ClickHouse (cột trích có kiểu, phần còn lại dạng chuỗi JSON hay cột `JSON` gốc) ở 06-1 và đang xét lại ở [RFC-0001](../rfc/0001-kho-su-kien-cot-json.md). ADR này chỉ quyết mô hình ngữ nghĩa và hợp đồng, không quyết cách lưu.
- Trường riêng của mini-siem nằm dưới `siem.*`; trường đã tách mà chưa ánh xạ vào `unmapped`; bản ghi gốc giữ ở `raw_data`.
- ECS chỉ dùng làm ánh xạ khi xuất.
- Nâng phiên bản OCSF là một RFC, kèm migration và cập nhật ánh xạ trong gói nội dung (ADR-0008).

### Hệ quả

- Tốt: luật theo `class_uid`; ánh xạ Sigma về một lược đồ; gói nội dung khai báo phiên bản OCSF mà nó viết theo.
- Tốt: hợp đồng tách khỏi cách lưu; đổi cách lưu trong kho (RFC-0001) không đổi protobuf hay ánh xạ OCSF.
- Xấu: OCSF phát hành khoảng ba bản mỗi năm; phải theo dõi và quyết khi nào nâng.
- Xấu: cách lưu trong kho là một lớp ánh xạ từ OCSF phải giữ đồng bộ với hợp đồng; sai lệch phát hiện bằng golden file.

### Xác nhận

- Golden file OCSF cho mỗi parser: dòng log mẫu → sự kiện mong đợi, kiểm trong CI (F-08).
- Test kiểm mọi sự kiện mẫu hợp lệ với tệp lược đồ OCSF của phiên bản đã ghim (lưu trong `testdata/`).
- `buf breaking` trên `siem.event.v1` (F-08).

## Ưu nhược của từng phương án

### OCSF làm hợp đồng, kho chiếu phẳng

- Ưu: chuẩn mở, có `class_uid` rõ; được nhiều hãng và Amazon Security Lake dùng; giữ được hiệu năng kho.
- Nhược: phải duy trì phép chiếu.

### ECS

- Ưu: phổ biến trong hệ Elastic, nhiều tài liệu.
- Nhược: không có khái niệm lớp sự kiện rõ như `class_uid`; gắn với hệ Elastic; không có bảng ánh xạ ECS ↔ OCSF chính thức (NC-3 mục 6).

### Lược đồ riêng

- Ưu: tự do.
- Nhược: không trao đổi được; mỗi tích hợp phải tự ánh xạ; dễ trôi.

### OCSF lồng trong JSON

- Ưu: đúng chuẩn từng chữ.
- Nhược: truy vấn và nén kém; sản phẩm thật thường không lưu như vậy (NC-3 mục 6).

## Thông tin thêm

- [NC-3 mục 6](../nghien-cuu/2026-12-11-nen-tang-du-lieu-va-phat-hien.md), [06-1](../06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md), HLD VM-13.
