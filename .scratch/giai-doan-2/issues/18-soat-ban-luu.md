# 18: Soát bản lưu mỗi ngày

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** archive, siemctl
**Thiết kế:** mục 3.12 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/18-phan-trang-bang-iter.md`, phân trang giấu sau `iter.Seq2`, lỗi giữa chừng

**What to build:** Ai đè, ẩn hay xoá một tệp của bản lưu thì trong một ngày có sự cố, và bản gốc vẫn tải về được. `siemctl archive verify` kiểm một tệp hay tất cả.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá)

**Kiểm nhanh:** `go test -race -tags integration -run 'Archive.*T34' ./internal/archive/...`

- [ ] `TestArchive_FlipOneByte_T34`, `TestArchive_HiddenFileOpensIssue_T34`
- [ ] `TestArchive_OriginalSurvives_T34`: phá bằng khoá của `jobs`: bản gốc tải về được, băm khớp, và có sự cố
- [ ] Phiên bản mồ côi được đếm (chuyển từ ticket 17) và không thành sự cố
- [ ] `archive verify <tên>` và `-all`; thoát khác 0 khi lệch; không cần khoá đọc

## Comments
