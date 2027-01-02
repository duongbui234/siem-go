# 09: Hạn mức theo nguồn ở syslog TCP, TLS và UDP

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, monitor
**Thiết kế:** mục 3C.2, câu G3C-7 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0068](../../../docs/adr/0068-han-muc-va-dia-chi-udp.md); INV-10
**Bài học:** `docs/bai-hoc/giai-doan-3c/09-suc-ep-nguoc.md`, không đọc socket là một câu trả lời: sức ép ngược của TCP, và vì sao UDP không có

**What to build:** Syslog được trọn hạn mức ở mỗi `ingest`. TCP và TLS vượt thì ngừng đọc, người gửi tự chậm lại. UDP vượt thì bỏ gói, đếm theo nguồn, và sự cố nói rõ đây là mất log thật.

**Blocked by:** 04, 06, 08

**Kiểm nhanh:** một kết nối syslog gửi 6 MB/giây với hạn mức 3: nhận đúng 3 MB/giây, không mất dòng nào

- [ ] `TestQuota_SyslogGetsWholeQuota`: một kết nối vào một trong ba `ingest` được trọn số đã khai, không phải một phần ba
- [ ] TCP và TLS chạm hạn mức: không mất dòng nào, kết nối của nguồn khác không chậm
- [ ] UDP chạm hạn mức: số gói bỏ khớp số đã gửi trừ số trong kho, đếm theo nguồn
- [ ] Trang nguồn nói rõ: trần thật của nguồn syslog là tới N lần số khai, thêm một lần nếu nó cũng gửi HTTP
- [ ] HTTP và syslog của cùng một nguồn đếm riêng
