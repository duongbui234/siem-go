# 06: Mã sự kiện theo công thức mới

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ids
**Thiết kế:** mục 3.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/06-byte-va-bam.md`, `encoding/binary`, `hash.Hash`, golden test, fuzz

**What to build:** Có công thức cho HTTP, syslog, connector, sự kiện tách từ một dòng, và dòng kiểm toán. Gửi lại bao nhiêu lần cũng ra một mã; khác nội dung thì khác mã.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race ./internal/ids/...`

- [ ] `TestIDs_Golden_INV11_T27`: mọi hàng về mã sự kiện của bảng giá trị mẫu trong kế hoạch
- [ ] `FuzzParts_Unambiguous_T27`: hai dãy phần khác nhau không ra cùng chuỗi byte; chạy ít nhất 30 giây trước khi commit
- [ ] `TestHTTPEventID_SameBatchOtherContent_T32` và `TestEventID_RetrySameBatch_INV11`
- [ ] Không hàm nào trả lỗi; hàm cũ còn nguyên cho người đang gọi

## Comments
