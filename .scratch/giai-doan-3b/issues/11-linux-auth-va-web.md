# 11: Parser `linux-auth`, nginx, Apache

**Status:** done
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/11-include-va-lop-4002.md`, `include` và thêm một lớp OCSF

**What to build:** `linux-auth` gồm ca của `sshd` và `sudo`; `nginx`, `apache` ra lớp HTTP 4002. Mỗi parser khai danh sách trường nó sinh ra.

**Blocked by:** 09, 10

**Kiểm nhanh:** gửi log nginx rồi tìm `http_response.code>=500`

- [x] Mỗi parser có mẫu, nguồn và giấy phép của từng dòng mẫu
- [x] CI so danh sách trường khai với mẫu
- [x] Lớp 4002 vào struct OCSF và các cột đang để trống được điền
- [x] Dòng chưa có ca vẫn vào kho nguyên văn (INV-04)

## Đã làm

- `linux-auth` (lấy các ca của `sshd` bằng `include`), `nginx`, `apache`; lớp 4002 và 1007; trường tìm `http_request.url.url_string`, `http_response.code`.
- `sshd` 1.2.0: tên đăng nhập có dấu cách không còn làm dòng thành Base Event.
- "Danh sách trường khai" suy từ khoá của `set`, không viết tay; CI đòi mỗi trường có mẫu cho ra.
- Chưa thử "Kiểm nhanh" trên bản cài đang chạy: mới thử qua test từ dòng thô tới cột.
- Phương thức, user agent, referrer chưa tìm được bằng tên trường (TD-78).
