# 06: Mã sự kiện theo công thức mới

**Status:** done
**Loại:** feat
**Khu vực:** ids
**Thiết kế:** mục 3.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/06-byte-va-bam.md`, `encoding/binary`, `hash.Hash`, golden test, fuzz

**What to build:** Có công thức cho HTTP, syslog, connector, sự kiện tách từ một dòng, và dòng kiểm toán. Gửi lại bao nhiêu lần cũng ra một mã; khác nội dung thì khác mã.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race ./internal/ids/...`

- [x] `TestIDs_Golden_INV11_T27`: mọi hàng về mã sự kiện của bảng giá trị mẫu trong kế hoạch
- [x] `FuzzParts_Unambiguous_T27`: hai dãy phần khác nhau không ra cùng chuỗi byte; chạy ít nhất 30 giây trước khi commit
- [x] `TestHTTPEventID_SameBatchOtherContent_T32` và `TestEventID_RetrySameBatch_INV11`
- [x] Không hàm nào trả lỗi; hàm cũ còn nguyên cho người đang gọi

## Comments

Làm ngày 24/12/2026.

- Công thức mới ở `internal/ids/ids.go`, giá trị mẫu ở `internal/ids/testdata/ids.json`. Sáu hàng mã sự kiện khớp; tính lại độc lập bằng Python cũng khớp.
- `SyslogEventID` mới trùng tên hàm cũ còn đang được gọi, nên hàm cũ đổi thành `LegacySyslogEventID` (và `NewAlertID` thành `LegacyAlertID` cho ticket 07), gom vào `legacy.go`. Hành vi không đổi.
- `FuzzParts_Unambiguous_T27` chạy 40 giây, 8,2 triệu lượt, không lỗi.
- `BenchmarkSyslogEventID`: 122 ns, 0 lần cấp phát (hàm cũ 295 ns, 4 lần).
- Đã thử phá ba chỗ (bỏ độ dài, bỏ băm nội dung, đổi chỗ loại và mã bản cài): test đỏ cả ba.
