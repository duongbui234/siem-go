# ADR-0059. `jobs` ghi những trường đã thấy, cho trang độ phủ ATT&CK

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0032

## Bối cảnh và vấn đề

ADR-0032 đòi: một kỹ thuật chỉ được tô màu khi luật đang bật **và** nguồn log nó cần đang gửi. "Đang gửi" phải tính tới trường: luật đòi `unmapped.OriginalFileName` không bao giờ kêu nếu chỉ có 4688. Danh sách khoá của `unmapped` nằm trong một chuỗi JSON ở kho, không có cột.

Đo trên ClickHouse 26.8.62.8, 4 luồng, dữ liệu sinh 24 khoá mỗi sự kiện: gom khoá của 10 triệu sự kiện mất **22 giây**; lát 35.000 sự kiện mất 0,14 giây.

## Yếu tố quyết định

- Trang mở trong vài giây, và đúng theo nguồn người xem được phép.
- Không thêm việc vào đường ghi của `event-sink`.
- Loại sự kiện hiếm không được sót.

## Phương án đã cân nhắc

1. Việc nền của `jobs` đọc lát sự kiện mới, ghi vào một bảng PostgreSQL.
2. Đọc ClickHouse lúc mở trang, có cache.
3. Materialized view trong ClickHouse.
4. Lấy mẫu một phần sự kiện.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| PostgreSQL | Bảng `siem.field_seen (source_id, parser, class_uid, field, last_seen)`; `siem_app` thêm, xoá, sửa `last_seen`; `siem_api` chỉ đọc. Giữ 7 ngày; trần 512 trường một nhóm, 200.000 dòng |
| `jobs` | Việc `field-seen`, 5 phút một lần, đọc theo giờ nhận vào kho |
| REST | `GET /v1/coverage`: mỗi kỹ thuật một trạng thái `covered`, `no_data`, `none`, và giờ của lần đo |
| Tệp trang | Biến thêm `required: true` (cho hồ sơ); `viz: attack` |

"Có phủ" tính trên trường thấy trong 24 giờ, bằng phép ba trị trên bộ lọc của luật (`query.Plan.CanMatch`).

### Hệ quả

- Tốt: trang đọc một bảng nhỏ; nguồn im hay mất một trường thì hết màu trong một ngày.
- Xấu: số đo trễ tới 5 phút; thêm một bảng và một việc nền.
- Xấu: "có phủ" nói trường **từng có**, không nói giá trị luật tìm có thể xuất hiện. Trường sinh từ `lookup` và từ khoá trần coi là có thể.
- Xấu: khoá của người gửi đi vào PostgreSQL; chặn bằng trần số và cỡ (T-86).

### Xác nhận

`TestCoverage_SilentSource`; `TestFieldSeen_Caps_T86`; tính chất: sự kiện nào khớp `MatchRow` thì nhóm của nó cũng qua `CanMatch`.

## Ưu nhược của từng phương án

### Việc nền ghi bảng

- Ưu: việc nhỏ và đều; dùng khung việc nền, quyền và sự cố có sẵn.
- Nhược: thêm trạng thái phải giữ.

### Đọc lúc mở trang

- Ưu: không bảng mới.
- Nhược: 22 giây lần đầu ở cỡ 10 triệu; mỗi phạm vi nguồn một cache.

### Materialized view

- Ưu: không việc nền.
- Nhược: chạy trên mỗi khối ghi của `event-sink`; lỗi ở đó làm hỏng đường ghi.

### Lấy mẫu

- Ưu: rẻ.
- Nhược: sự kiện hiếm (xoá nhật ký bảo mật) bị sót, đúng loại luật hay canh.
