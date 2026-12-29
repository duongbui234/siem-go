# 09: Parser chỉ được chạy khi qua sáu cổng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, siemctl
**Thiết kế:** mục 3B.1; ADR-0032 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/09-bang-kiem-bang-may.md`, viết sáu cổng thành hàm thuần dùng chung cho CI và `siemctl`

**What to build:** Sáu cổng chạy bằng máy, cùng một mã cho CI, `siemctl parser test`, lúc thêm qua web hay REST. `siemctl parser list|test|add`.

**Blocked by:** 08

**Kiểm nhanh:** `siemctl parser test hang-la.yaml` in đạt hỏng từng cổng

- [ ] Cổng 4 kiểm ba điều: đổi chỗ IP nguồn và đích; giờ và hành động không phải hằng số; 50 dòng rác ra 50 Base Event
- [ ] Cổng 5: ít nhất 80% IP, người dùng, máy trong mẫu nằm ở một trường
- [ ] Cổng 6: mẫu cũ vẫn ra trường cũ
- [ ] `TestContentParsers_F21`: mọi parser đi kèm qua sáu cổng, thiếu mẫu là đỏ
- [ ] Quá 10 giây là hỏng cổng 2
