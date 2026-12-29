# 43: Dịch một luật Sigma sang ngôn ngữ của siem-go

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** sigma
**Thiết kế:** mục 3B.7 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/43-kieu-tong-cho-cay.md`, interface đóng và `switch` theo kiểu

**What to build:** `internal/sigma` đọc luật, dịch các phép ở bảng của 3B.7; chỗ không dịch được trả lý do.

**Blocked by:** 38

**Kiểm nhanh:** `go test ./internal/sigma/`

- [ ] `TestSigma_Modifiers`: mỗi phép một ca khớp và một ca không
- [ ] `FuzzSigmaParse`
- [ ] Trường ngoài danh sách của parser thì không dịch, ghi lý do
