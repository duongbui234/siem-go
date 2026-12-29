# 13: Parser Sysmon: tiến trình, mạng, tệp, DNS

**Status:** done
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/13-mot-bo-doc-nhieu-lop.md`, một bộ đọc, nhiều lớp OCSF

**What to build:** Sysmon 1, 3, 11, 13, 22 ra các lớp 1007, 4001, 1001, 4003; phần còn lại giữ nguyên trong `unmapped`.

**Blocked by:** 12

**Kiểm nhanh:** gửi sự kiện Sysmon 1: tìm được theo `process.cmd_line`

- [x] `TestWinEvent_XML` cho các mã Sysmon
- [x] Tiến trình cha và con không bị đảo (cổng 4)
- [x] Cột `process_cmd_line`, `dst_ip`, `dns_query` được điền

## Đã làm (30/12/2026)

- Parser `sysmon` (1, 3, 11, 13, 22) và `windows` (gộp `windows-security` và `sysmon`); năm lớp, trong đó 13 ra Registry Value Activity 201002 của phần mở rộng Windows (ticket ghi bốn lớp cho năm mã).
- Sửa chỗ thiếu: `columns()` nay điền `dst_ip`, `dst_port` cho sự kiện của parser; `dns_query` và `process_name` của `actor.process` cũng vậy.
- Che mật khẩu tự đăng nhập ở `Details` của Sysmon 13 (`…\Winlogon\DefaultPassword`, `…\AltDefaultPassword`).
- Đảo `Image` với `ParentImage` trong tệp parser: cổng 3 bắt (mẫu khai), cổng 4 không bắt. Cổng 4 chỉ bắt trường không đi theo dòng.
- `fluent-bit-windows.yaml` đọc thêm kênh Sysmon. **Chưa thử trên máy Windows thật** (TD-79).
