# 16: Xuất sự kiện đã kiểm, có mã hoá

**Status:** done
**Loại:** feat
**Khu vực:** archive, storage, platform, siemctl
**Thiết kế:** mục 3.11, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/16-noi-ong-io.md`, `io.TeeReader`, `hash.Hash` là `io.Writer`, dữ liệu chảy qua mà không nằm trong bộ nhớ

**What to build:** Sự kiện đã đối soát nằm ở kho đối tượng trong khoảng nửa giờ, đã mã hoá, kèm bản kê có băm. `archive status` nói đã xuất tới đâu, trễ bao lâu.

**Blocked by:** 05 (Đối soát: thiếu bao nhiêu, ở đâu); 14 (Kho đối tượng)

**Kiểm nhanh:** `go test -race -tags integration -run Archive ./internal/...`

- [x] Migration `00007_ban_luu`; `siem_app` không sửa, không xoá được `archive_files`
- [x] `TestArchive_RoundTrip`: tải về, giải mã, nạp vào bảng trống: khớp bản kê và khớp kho
- [x] `TestArchive_ShortRangeNotExported`: thiếu mà không có lý do thì không xuất
- [x] `TestArchive_QueryKilledMidway`: câu bị giết giữa chừng thì không có tệp nào được ghi nhận
- [x] `TestArchive_CiphertextOnly_T34`: chuỗi mồi không có ở tệp tạm, kho đối tượng, bản kê
- [x] Xuất 500.000 dòng: bộ nhớ của `jobs` không tăng theo cỡ tệp
- [x] `siem_archive_*`; TD-36 vào sổ

## Comments

**25/12/2026, Claude:** xong, trên SeaweedFS; chưa thử Backblaze (ticket 15). Trên lab, 8.495 sự kiện của 12 partition thành 19 tệp; một tệp tải về, giải mã bằng lệnh `age` và mở bằng `clickhouse local` ra đúng 427 dòng và đúng băm trong bản kê.

- Xuất 500.000 dòng: tệp 12,1 MB, cả lượt xin 4,2 MB bộ nhớ, 1,7 giây.
- Câu Parquet bị `KILL QUERY` giữa chừng, hay kết nối đứt giữa thân: không tệp nào được ghi nhận, không gì lên kho.
- Thêm so với ticket: bucket không khoá thì không xuất và là sự cố gấp; topic đã bị xoá không làm độ trễ tăng mãi; jobs từ chối khởi động (mã 2) khi khai bản lưu mà thiếu `clickhouse.http_url`, thiếu `state_dir`, hay khoá công khai hỏng.
- Sự cố "bản lưu trễ" khi mọi lượt đều lỗi thì chỉ thấy ở `siemctl archive status` và ở `siem_archive_lag_seconds`: lượt lỗi không ghi được sự cố vào `job_state`. Gửi cho người trực là việc của nửa sau.
- Còn chờ ddevtk: loại khoá `age` cho bản cài thật.
