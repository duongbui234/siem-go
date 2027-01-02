# 16: LLD 16 và phép thử của đợt 2

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** lease, detect, match, platform, siemctl, ci
**Thiết kế:** mục 3C.4, 3C.5, 8 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0069](../../../docs/adr/0069-hai-phien-ban-chay-lan.md)
**Bài học:** không

**What to build:** LLD cho đợt 2: hai `jobs`, hai `matcher`, lệch giờ, bộ giết cho 13 tiến trình, luật tương thích và bài nâng rồi lùi.

**Blocked by:** 11, 14

**Kiểm nhanh:** `make check` xanh; LLD đủ mười câu đầu của tiêu chí

- [ ] Phép thử 6 (mục 8): lab nhiều bản bản gọn trên máy CI miễn phí, ghi thời gian, RAM, đĩa. Quá 15 phút thì theo G3C-12
- [ ] Liệt kê mọi giao dịch PostgreSQL có thể quá 30 giây (nạp bảng tra, bản dump, migration, dọn kết quả tìm) trước khi đặt trần cho mọi kết nối
- [ ] LLD chốt tiến trình nào kiểm mức lược đồ và kiểm ở đâu: hôm nay không tiến trình nào kiểm, và `event-sink` không nối PostgreSQL
- [ ] LLD chốt chỗ ghi bậc phiên bản để `siemctl upgrade` đọc được bậc của bản **đang chạy**
- [ ] Kế hoạch mục 3C.4, 3C.5 sửa theo điều đợt 1 vừa học
