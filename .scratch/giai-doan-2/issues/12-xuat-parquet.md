# 12: Xuất một dải: Parquet, `age`, bản kê

**Status:** needs-triage
**Loại:** feat
**Khu vực:** archive, storage, platform, siemctl
**Thiết kế:** mục 3.11, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/12-noi-ong-io.md`, `io.TeeReader`, `hash.Hash` là `io.Writer`, dữ liệu chảy qua mà không nằm trong bộ nhớ

**What to build:** Sự kiện đã kiểm nằm ở kho đối tượng trong khoảng nửa giờ, đã mã hoá, kèm bản kê. Giết ở bước nào rồi chạy lại cũng không thiếu, không chồng.

**Blocked by:** 04, 11

**Kiểm nhanh:** `go test -race -tags integration -run Archive ./internal/...`

- [ ] Migration `00007_ban_luu`; `siem_app` không sửa, không xoá được `archive_files`
- [ ] `TestArchive_KillEveryStep_INV12`, `TestArchive_QueryKilledMidway`
- [ ] `TestArchive_ShortRangeNotExported`: thiếu mà không có lý do thì không xuất
- [ ] `TestArchive_PostgresRestoredToYesterday`, `TestArchive_TopicRecreatedSameDay`
- [ ] `TestArchive_CiphertextOnly_T34`: chuỗi mồi không có ở tệp tạm, kho đối tượng, bản kê
- [ ] Xuất 500.000 dòng: bộ nhớ của `jobs` không tăng theo cỡ tệp
- [ ] `siemctl archive status`; `siem_archive_*`; chưa khai `archive.endpoint` thì nói "chưa bật"
- [ ] TD-36 vào sổ

## Comments
