# 18: Soát bản lưu mỗi ngày

**Status:** done
**Loại:** feat
**Khu vực:** archive, siemctl
**Thiết kế:** mục 3.12 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/18-phan-trang-bang-iter.md`, phân trang giấu sau `iter.Seq2`, lỗi giữa chừng

**What to build:** Ai đè, ẩn hay xoá một tệp của bản lưu thì trong một ngày có sự cố, và bản gốc vẫn tải về được. `siemctl archive verify` kiểm một tệp hay tất cả.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá)

**Kiểm nhanh:** `go test -race -tags integration -run 'Archive.*T34' ./internal/archive/...`

- [x] `TestArchive_FlipOneByte_T34`, `TestArchive_HiddenFileOpensIssue_T34`
- [x] `TestArchive_OriginalSurvives_T34`: phá bằng khoá của `jobs`: bản gốc tải về được, băm khớp, và có sự cố
- [x] Phiên bản mồ côi được đếm (chuyển từ ticket 17) và không thành sự cố
- [x] `archive verify <tên>` và `-all`; thoát khác 0 khi lệch; không cần khoá đọc

## Comments

**25/12/2026, Claude:** xong, trên SeaweedFS; bài thoát 8 trên Backblaze ở ticket 22. Phá bằng đúng khoá của `jobs`, bốn cách: đè tệp, xoá tệp, đè bản kê, xoá bản kê. Cách nào cũng ra đúng một sự cố gấp nêu đúng tệp, bản gốc tải về khớp băm, và xoá đúng phiên bản gốc bị kho từ chối. Trên lab, `archive verify -all` xanh cho cả 19 tệp.

Thêm so với ticket: bản kê mất hẳn cũng là sự cố; danh sách đứt giữa chừng làm lượt soát lỗi chứ không kết luận; `verify` so cả bản kê với PostgreSQL. Soát chỉ nhìn danh sách, không tải tệp: kho giữ sai byte thì `archive verify` và bài khôi phục hằng tuần mới thấy.
