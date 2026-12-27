# 24: Biết giờ nào trong kho không có bản trùng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** reconcile, storage, app
**Thiết kế:** mục 3A.4 (đếm nhanh) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); INV-11, TD-30, ca nano số 7. Chi tiết nằm ở LLD 08, do ticket 12 viết
**Bài học:** `docs/bai-hoc/giai-doan-3a/24-chung-minh-truoc-khi-nhanh.md`, đánh dấu phiên bản cho một kết quả xét, và biết lúc nào nó đã cũ

**What to build:** Mỗi giờ đã qua được xét một lần: số dòng có bằng số `event_id` khác nhau không. Kết quả lưu lại kèm lúc xét, để câu tìm biết giờ nào đếm dòng là đủ.

**Blocked by:** 12 (LLD 08)

**Kiểm nhanh:** gửi một lô hai lần, chờ việc nền, xem giờ đó bị ghi là có trùng

- [ ] Ca có trùng trong một giờ, trùng vắt hai giờ, dòng trùng tới sau lúc xét, dòng không ghi giờ: không ca nào ra "không trùng" sai
- [ ] Việc nền ghi lần chạy gần nhất, quá hạn thì có báo động như mọi việc nền khác
- [ ] Xét 3,6 triệu dòng mà không làm luật trễ; số đo ghi vào LLD 08
- [ ] Kho chết giữa chừng thì giờ đó ở lại "chưa xét", tức là đếm theo cách chậm mà đúng
