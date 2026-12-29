# 34: Chín kịch bản tấn công và báo cáo bắt đúng, bỏ sót, kêu nhầm

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** loggen, content
**Thiết kế:** mục 3B.9; NFR-13, F-07 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/34-dap-an-cua-loggen.md`, sinh ca thử từ dữ liệu bằng `t.Run`

**What to build:** Năm kịch bản mới (IP xấu, tạo quản trị rồi xoá log, đọc `lsass`, dữ liệu qua DNS, leo quyền `sudo`) có đáp án; báo cáo ba số kèm cỡ mẫu.

**Blocked by:** 33

**Kiểm nhanh:** `make rules-check` in ba số cho từng luật

- [ ] `TestScenarios_OneAlertRightIP_NFR13`: mỗi đợt đúng một cảnh báo, đúng thực thể
- [ ] Báo cáo ghi rõ đây là số trên log giả
