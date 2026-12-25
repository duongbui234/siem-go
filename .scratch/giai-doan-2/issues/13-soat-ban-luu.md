# 13: Soát bản lưu mỗi ngày; `archive verify`; T-34 trên kho thật

**Status:** needs-triage
**Loại:** feat
**Khu vực:** archive, siemctl
**Thiết kế:** mục 3.12 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/13-phan-trang-bang-iter.md`, phân trang giấu sau `iter.Seq2`, lỗi giữa chừng

**What to build:** Ai đè, ẩn hay xoá một tệp của bản lưu thì ngày hôm sau có sự cố, và bản gốc vẫn tải về được.

**Blocked by:** 12

**Kiểm nhanh:** `go test -race -tags integration -run 'Archive.*T34' ./internal/archive/...`

- [ ] `TestArchive_FlipOneByte_T34`, `TestArchive_HiddenFileOpensIssue_T34`
- [ ] Bản mồ côi của ticket 12 không thành sự cố
- [ ] `archive verify <tên>` và `-all`; thoát khác 0 khi lệch
- [ ] **Cần ddevtk:** tài khoản Backblaze B2 có xác thực hai bước, hai bucket, các khoá; nhập qua ô riêng, không dán vào chat
- [ ] `TestArchive_OriginalSurvives_T34` trên Backblaze (bài thoát 8); trả lời rủi ro 7 của kế hoạch; không đạt thì dừng và đổi nhà theo ADR-0044

## Comments
