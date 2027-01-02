# 18: Hai `jobs` cùng làm việc và chịu được đồng hồ lệch

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** lease, detect, monitor, e2e
**Thiết kế:** mục 3C.4 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); INV-14
**Bài học:** `docs/bai-hoc/giai-doan-3c/18-build-tag.md`, build tag để cộng độ lệch giờ chỉ trong bài thử

**What to build:** Hai bản chia nhau luật và việc nền, không bản nào ngồi không. Giờ của một máy lệch 10 phút thì không ai cướp quyền sớm. Lệch quá 5 giây so với PostgreSQL thì có sự cố.

**Blocked by:** 17

**Kiểm nhanh:** số đo lệch giờ của từng tiến trình hiện ở `/metrics`

- [ ] `TestJobs_BothWork`: 20 luật, hai bản, mỗi bản chạy ít nhất 5
- [ ] `TestJobs_ClockSkew_INV14`: lệch 10 phút, cả hai chiều; không ai cướp quyền sớm, mốc không nhảy
- [ ] Sự cố lệch giờ nêu tên tiến trình và số giây, tự đóng khi hết lệch
- [ ] Có bài thử chứng minh bản phát hành không mang đồng hồ giả
