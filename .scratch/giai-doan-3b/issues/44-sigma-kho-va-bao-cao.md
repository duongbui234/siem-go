# 44: Dịch cả kho SigmaHQ đã ghim và báo tỉ lệ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** sigma, content, ops
**Thiết kế:** mục 3B.7; F-21 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/44-build-khong-can-mang.md`, ghim dữ liệu vào repo, dịch lúc build

**What to build:** Ghim tệp zip SigmaHQ, dịch lúc build; `make content-report` in N trên M và từng lý do; CI chạy bộ mẫu của SigmaHQ (không chép vào repo).

**Blocked by:** 39, 43 (`Program.Schema()`, LLD 13 mục 3.11)

**Kiểm nhanh:** `make content-report`

- [ ] `TestSigma_ReasonForEverySkip`: dịch cộng bỏ bằng tổng
- [ ] Dịch được ít nhất 80% luật thuộc loại log đã có parser; dưới thì build đỏ
- [ ] In tỉ lệ luật kêu đúng trên mẫu thật
