# 27: Tín hiệu tức thời đi chung đường với luật theo lịch

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, alert, app
**Thiết kế:** mục 3B.4; ADR-0036 mục 5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/27-hai-nguon-mot-duong.md`, hai nguồn tín hiệu, một đường xử lý

**What to build:** `jobs` đọc topic `alert`: ngoại lệ, tín hiệu vào kho, nguội, cảnh báo, thông báo.

**Blocked by:** 26

**Kiểm nhanh:** gửi một dòng khớp: `GET /v1/alerts` có cảnh báo trong 30 giây

- [ ] Cảnh báo ra trong 30 giây, 99 trên 100 lần (NFR-04)
- [ ] Giết `jobs` giữa ghi tín hiệu và commit: một tín hiệu, một cảnh báo (INV-05)
- [ ] Thực thể rỗng thì mỗi sự kiện một cảnh báo (ADR-0036 mục 2)
- [ ] Đường tín hiệu cũng dừng ở mức 90% hàng đợi
