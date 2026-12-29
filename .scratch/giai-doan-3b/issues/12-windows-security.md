# 12: Đọc XML của Windows: parser Windows Security

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, content, deploy
**Thiết kế:** mục 3B.2; G3B-4 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/12-xml-theo-luong.md`, `encoding/xml` đọc theo luồng bằng `Decoder.Token`

**What to build:** Bộ đọc `windows_event` và parser Windows Security (4624, 4625, 4688, 4720, 1102); trường `EventData` không có chỗ trong OCSF vào `unmapped.<tên gốc>`. Mẫu Fluent Bit cho Windows ở `deploy/collectors/`.

**Blocked by:** 09, 10

**Kiểm nhanh:** gửi XML của sự kiện 4625: ra lớp 3002, đúng người và IP

- [ ] `TestWinEvent_XML` cho các mã ở trên
- [ ] `FuzzWinEvent_T09`: XML bất kỳ không panic, không quá trần độ sâu và kích cỡ
- [ ] Không dùng `Unmarshal` cho dữ liệu người lạ gửi
- [ ] Thêm trường tiến trình thì cổng 4 thử đổi chỗ tiến trình cha và con, cổng 5 tính cả tiến trình (LLD 11 mục 11)
- [ ] Phép thử 4 (máy Windows thật) chưa làm thì ghi rõ trong tệp mẫu và ticket này
