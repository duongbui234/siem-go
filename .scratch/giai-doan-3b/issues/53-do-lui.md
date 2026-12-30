# 53: Địa chỉ mới thêm vào danh sách được tìm trong 30 ngày đã qua

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** lookup, detect
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.6; mục 3B.6 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/53-viec-nen-co-moc.md`, việc nền chia bước, mốc cùng giao dịch với kết quả

**What to build:** `jobs` tìm mục có ở bản mới, không có ở bản đã dò, mỗi câu một ngày; cảnh báo "phát hiện muộn".

**Blocked by:** 52

**Kiểm nhanh:** thêm một IP đã có trong log ba ngày trước: một cảnh báo muộn

- [ ] `TestRetro_ThreeDaysAgo`
- [ ] `TestRetro_Once_INV05`: giết giữa chừng, không cảnh báo thứ hai
- [ ] `TestRetro_Lane`: luật theo lịch không trễ quá 60 giây
- [ ] Một thực thể một cảnh báo, tối đa 100 sự kiện kèm tổng số
