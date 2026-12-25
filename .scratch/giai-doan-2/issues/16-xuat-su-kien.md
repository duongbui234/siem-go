# 16: Xuất sự kiện đã kiểm, có mã hoá

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** archive, storage, platform, siemctl
**Thiết kế:** mục 3.11, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/16-noi-ong-io.md`, `io.TeeReader`, `hash.Hash` là `io.Writer`, dữ liệu chảy qua mà không nằm trong bộ nhớ

**What to build:** Sự kiện đã đối soát nằm ở kho đối tượng trong khoảng nửa giờ, đã mã hoá, kèm bản kê có băm. `archive status` nói đã xuất tới đâu, trễ bao lâu.

**Blocked by:** 05 (Đối soát: thiếu bao nhiêu, ở đâu); 14 (Kho đối tượng)

**Kiểm nhanh:** `go test -race -tags integration -run Archive ./internal/...`

- [ ] Migration `00007_ban_luu`; `siem_app` không sửa, không xoá được `archive_files`
- [ ] `TestArchive_RoundTrip`: tải về, giải mã, nạp vào bảng trống: khớp bản kê và khớp kho
- [ ] `TestArchive_ShortRangeNotExported`: thiếu mà không có lý do thì không xuất
- [ ] `TestArchive_QueryKilledMidway`: câu bị giết giữa chừng thì không có tệp nào được ghi nhận
- [ ] `TestArchive_CiphertextOnly_T34`: chuỗi mồi không có ở tệp tạm, kho đối tượng, bản kê
- [ ] Xuất 500.000 dòng: bộ nhớ của `jobs` không tăng theo cỡ tệp
- [ ] `siem_archive_*`; TD-36 vào sổ

## Comments
