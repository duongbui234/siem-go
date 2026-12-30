# 56: Parser IIS, PostgreSQL, MySQL

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** content
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.7; mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/56-nhieu-dong-mot-su-kien.md`, định dạng nhiều dòng và giới hạn đã chốt

**What to build:** Ba parser.

**Blocked by:** 39

**Kiểm nhanh:** `siemctl parser list` in ba dòng "6/6 cổng"

- [ ] Sáu cổng cho ba parser
- [ ] Chỗ định dạng viết nhiều dòng được nói rõ là chỉ đọc dòng đầu

## Comments

**30/12/2026.** Xong **MySQL** (đủ sáu cổng, mẫu viết theo tài liệu, chưa thử với MySQL thật). **IIS và PostgreSQL chưa làm:** cần dạng giờ mới và `append` của ADR-0064, đang Đề xuất. Ticket còn mở.

- Bộ đọc `syslog` từng đoán dòng MySQL trần (mở đầu bằng giờ ISO) là rsyslog rồi báo hỏng. Nay dòng không có `<PRI>` mà header không đọc được thì coi là không có header (LLD 11 mục 3.3).
- Tên đăng nhập lấy tham lam, khác bảng ở LLD 14: xem lý do ở mục 3.7.
- Slow query log không đọc (LLD 14 mục 12).
