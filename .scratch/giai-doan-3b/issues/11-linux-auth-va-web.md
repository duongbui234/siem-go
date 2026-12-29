# 11: Parser `linux-auth`, nginx, Apache

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/11-include-va-lop-4002.md`, `include` và thêm một lớp OCSF

**What to build:** `linux-auth` gồm ca của `sshd` và `sudo`; `nginx`, `apache` ra lớp HTTP 4002. Mỗi parser khai danh sách trường nó sinh ra.

**Blocked by:** 09, 10

**Kiểm nhanh:** gửi log nginx rồi tìm `http_response.code>=500`

- [ ] Mỗi parser có mẫu, nguồn và giấy phép của từng dòng mẫu
- [ ] CI so danh sách trường khai với mẫu
- [ ] Lớp 4002 vào struct OCSF và các cột đang để trống được điền
- [ ] Dòng chưa có ca vẫn vào kho nguyên văn (INV-04)
