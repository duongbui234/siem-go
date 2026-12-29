# 45: Kho luật nháp trên web, mang tên tác giả; `content import`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** content, web, alert
**Thiết kế:** mục 3B.7; DRL 1.1; T-13 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/45-tac-gia-di-theo.md`, một trường đi suốt từ tệp tới cảnh báo

**What to build:** Luật dịch được vào kho ở trạng thái nháp; cảnh báo của chúng mang tên tác giả và liên kết; `siemctl content import` cho nội dung của mình.

**Blocked by:** 44

**Kiểm nhanh:** bật một luật Sigma, gửi log khớp: cảnh báo có tên tác giả

- [ ] `TestSigma_AuthorOnAlert`
- [ ] Không có nút bật tất cả
- [ ] `content import` cần quyền quản trị và có dòng kiểm toán
