# ADR-0064. Hợp đồng parser của đợt D: thêm dạng giờ, ghép chuỗi, băm tệp

- **Trạng thái:** Chấp nhận (ddevtk, 31/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0057

## Bối cảnh và vấn đề

Sáu parser của đợt D ([LLD 14](../thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md)) và trường băm tệp của [ADR-0061](0061-lan-dau-thay-bang-va-lenh-lookup.md) vướng ba chỗ mà tập phép hiện có không làm được:

- PostgreSQL và IIS ghi giờ dạng `2026-12-30 10:00:00.123 +07`, không phải RFC 3339; IIS ghi UTC mà không ghi múi.
- IIS tách đường dẫn và chuỗi truy vấn thành hai cột. Luật web (và luật Sigma `cs-uri-query`) tìm trong `http_request.url.url_string`, như ở nginx và Apache.
- Sysmon gửi băm trong một chuỗi `SHA1=…,SHA256=…,IMPHASH=…`.

## Yếu tố quyết định

- Tệp parser vẫn là tập phép đóng.
- Một trường phụ đọc hỏng không được làm cả dòng thành Base Event.
- Parser đã có chạy không đổi.

## Phương án đã cân nhắc

1. Thêm bốn thứ nhỏ, đóng.
2. Viết sáu parser bằng Go.
3. Để các giá trị đó ở `unmapped`.

## Quyết định

Đề xuất **phương án 1**.

| Hợp đồng | Đổi (chỉ thêm) |
|---|---|
| `as: time` | Thêm dạng `2006-01-02 15:04:05[.phần lẻ]`, sau đó có thể là ` UTC`, ` GMT`, ` ±hh`, ` ±hhmm`, ` ±hh:mm`, hay một tên viết tắt 2 tới 5 chữ hoa (bỏ qua). Không múi giờ thì dùng múi giờ của nguồn |
| `as: time_utc` | Như `as: time`, nhưng không múi giờ thì là UTC |
| `set.<đích>.append` | `{from, sep}`: nối `sep` và giá trị của `from` vào sau, khi `from` không trống |
| `as: sha256` | Nhận đúng 64 chữ hex, hay chuỗi có `SHA256=` theo sau 64 chữ hex; ra chữ thường. Không có thì **bỏ trường**, không lỗi |
| Đích mới | `file.hashes.sha256`, `process.file.hashes.sha256` |

### Hệ quả

- Tốt: sáu parser và băm của Sysmon đều viết bằng YAML.
- **Cái mất:** tên viết tắt múi giờ (như `CEST`) bị bỏ qua, giờ tính theo múi của nguồn; nguồn đặt sai múi thì lệch.
- **Cái mất:** `as: sha256` im lặng khi Sysmon không cấu hình SHA-256: trường trống, luật theo băm không kêu.

### Xác nhận

Test bảng của `decl` cho từng dạng giờ và `append`; `TestDecl_SHA256_Skips`; tệp golden của parser cũ không đổi byte nào, trừ Sysmon thêm trường băm.

## Ưu nhược của từng phương án

### Thêm bốn thứ

- Ưu: người dùng viết parser của mình cũng dùng được.
- Nhược: hợp đồng dài thêm.

### Parser bằng Go

- Ưu: không đổi hợp đồng.
- Nhược: trái G3B-5 và ADR-0032 (parser khai báo); sửa trường phải ra bản mới.

### Để ở `unmapped`

- Ưu: không việc gì.
- Nhược: sự kiện mang giờ nhận thay vì giờ thật; luật web không chạy với IIS.
