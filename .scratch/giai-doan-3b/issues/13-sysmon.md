# 13: Parser Sysmon: tiến trình, mạng, tệp, DNS

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/13-mot-bo-doc-nhieu-lop.md`, một bộ đọc, nhiều lớp OCSF

**What to build:** Sysmon 1, 3, 11, 13, 22 ra các lớp 1007, 4001, 1001, 4003; phần còn lại giữ nguyên trong `unmapped`.

**Blocked by:** 12

**Kiểm nhanh:** gửi sự kiện Sysmon 1: tìm được theo `process.cmd_line`

- [ ] `TestWinEvent_XML` cho các mã Sysmon
- [ ] Tiến trình cha và con không bị đảo (cổng 4)
- [ ] Cột `process_cmd_line`, `dst_ip`, `dns_query` được điền
