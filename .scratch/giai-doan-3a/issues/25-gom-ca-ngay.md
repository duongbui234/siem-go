# 25: Câu gom cả ngày đạt NFR-21

**Status:** ready-for-human
**Loại:** perf
**Khu vực:** search, storage, ops
**Thiết kế:** mục 3A.4 (đếm nhanh), 7 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); NFR-21, bài thoát 2. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.9, 8
**Bài học:** `docs/bai-hoc/giai-doan-3a/25-do-va-bao-cao-p95.md`, đo phân vị cho đúng: bỏ lần đầu, chạy dưới tải, báo cả câu xấu nhất

**What to build:** Câu `stats` không lọc trên 24 giờ ở 86 triệu sự kiện trả về dưới 3 giây thay vì khoảng 10 giây, và vẫn đúng từng đơn vị.

**Blocked by:** 23 (đẩy gom); 24 (giờ không trùng)

**Kiểm nhanh:** `make bench-search` ở lab

- [x] `TestCount_FastEqualsExact_INV11`: bốn ca trùng của ticket 24, hai cách đếm ra cùng số
- [x] `make bench-search`: 20 câu, mỗi câu 20 lần, bỏ lần đầu, trong lúc nhận 1.000 sự kiện mỗi giây; lab, không phải bản cài hằng ngày
- [ ] 95% dưới 3 giây, 99% dưới 10 giây. Không đạt thì ghi đúng số, nêu câu nào, và hỏi riêng; không bỏ câu khó ra khỏi bộ
- [x] Báo cáo vào `docs/nghien-cuu/`, kèm máy, phiên bản, mã commit
- [x] Dữ liệu đo giữ tới bài thoát hoặc xoá, và ghi rõ đang chiếm bao nhiêu đĩa

## Comments

**28/12/2026 (Claude).** Mã xong (`ba761e9`, sửa sau soát ở `0c92e3b`, `6695d13`, `68c88cb`). Đo trên `68c88cb`: **p95 3,30 s, chưa đạt** (cần dưới 3 s); p99 4,24 s, đạt; không lần lỗi nào. Câu vượt 3 s: `* | top 10 user.name` (p95 4,9 s), `timechart` (3,6 tới 4,2 s), gom theo địa chỉ IP (3,6 s), tìm từ `user1234` (3,05 s). Số đủ và các cách đi tiếp ở [báo cáo](../../../docs/nghien-cuu/2026-12-28-do-tim-kiem.md) mục 6.

**Cần ddevtk:** chọn một trong ba cách ở mục 6 của báo cáo. Ticket này đóng khi p95 đạt hoặc khi bạn chấp nhận số đang có.
