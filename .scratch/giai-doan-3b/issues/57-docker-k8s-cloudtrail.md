# 57: Parser Docker, Kubernetes audit, CloudTrail

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/57-split-array.md`, một dòng, nhiều sự kiện

**What to build:** Ba parser; CloudTrail dùng `split_array`, ra lớp 6003.

**Blocked by:** 10, 39

**Kiểm nhanh:** gửi một lô CloudTrail 50 bản ghi: 50 sự kiện

- [ ] Sáu cổng cho ba parser; `siemctl parser list` in đủ số parser của ADR-0032
- [ ] Đo trần 1.000 phần tử bằng mẫu CloudTrail
