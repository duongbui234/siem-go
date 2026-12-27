# 25: Câu gom cả ngày đạt NFR-21

**Status:** ready-for-agent
**Loại:** perf
**Khu vực:** search, storage, ops
**Thiết kế:** mục 3A.4 (đếm nhanh), 7 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); NFR-21, bài thoát 2. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.9, 8
**Bài học:** `docs/bai-hoc/giai-doan-3a/25-do-va-bao-cao-p95.md`, đo phân vị cho đúng: bỏ lần đầu, chạy dưới tải, báo cả câu xấu nhất

**What to build:** Câu `stats` không lọc trên 24 giờ ở 86 triệu sự kiện trả về dưới 3 giây thay vì khoảng 10 giây, và vẫn đúng từng đơn vị.

**Blocked by:** 23 (đẩy gom); 24 (giờ không trùng)

**Kiểm nhanh:** `make bench-search` ở lab

- [ ] `TestCount_FastEqualsExact_INV11`: bốn ca trùng của ticket 24, hai cách đếm ra cùng số
- [ ] `make bench-search`: 20 câu, mỗi câu 20 lần, bỏ lần đầu, trong lúc nhận 1.000 sự kiện mỗi giây; lab, không phải bản cài hằng ngày
- [ ] 95% dưới 3 giây, 99% dưới 10 giây. Không đạt thì ghi đúng số, nêu câu nào, và hỏi riêng; không bỏ câu khó ra khỏi bộ
- [ ] Báo cáo vào `docs/nghien-cuu/`, kèm máy, phiên bản, mã commit
- [ ] Dữ liệu đo giữ tới bài thoát hoặc xoá, và ghi rõ đang chiếm bao nhiêu đĩa
