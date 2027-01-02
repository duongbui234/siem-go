# 10: Trần kết nối syslog theo nguồn, và đóng ngay kết nối im khi thu hồi

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, platform
**Thiết kế:** mục 3C.2 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); TD-33; INV-09, INV-10
**Bài học:** `docs/bai-hoc/giai-doan-3c/10-danh-sach-ket-noi.md`, giữ sổ các kết nối đang mở và đóng chúng từ goroutine khác

**What to build:** Mỗi nguồn giữ tối đa 256 trên 1.024 kết nối của một cửa syslog. Thu hồi chứng chỉ thì đóng luôn kết nối đang im của nó, không đợi dòng kế tiếp.

**Blocked by:** 04

**Kiểm nhanh:** mở 300 kết nối im bằng một chứng chỉ: 256 còn lại, nguồn khác vẫn nối được

- [ ] Kết nối thứ 257 của một nguồn bị đóng, có đếm theo lý do; nguồn khác không bị ảnh hưởng
- [ ] Thu chứng chỉ của một kết nối đang im: nó đóng trong 10 giây mà không cần dòng log nào
- [ ] Gỡ địa chỉ đã khai của syslog TCP cũng vậy
- [ ] Trần tính trước khi biết nguồn (bắt tay TLS) vẫn là 1.024 chung của cửa
- [ ] Sổ nợ: TD-33 đã trả. Bài học 30 của giai đoạn 1 nói "trần theo nguồn chưa làm" thì sửa theo
