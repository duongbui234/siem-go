# 40: Parser FortiGate, pfSense, Suricata

**Status:** done
**Loại:** feat
**Khu vực:** content
**Thiết kế:** mục 3B.2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/40-mau-tu-tai-lieu-hang.md`, viết mẫu theo tài liệu định dạng, không chép

**What to build:** Ba parser thiết bị an ninh.

**Blocked by:** 39

**Kiểm nhanh:** `siemctl parser list` in ba dòng "6/6 cổng"

- [x] Mẫu có nguồn và giấy phép từng dòng; không chép mẫu trong tài liệu hãng

## Comments

30/12/2026 (Claude). Xong: `fortigate` (lưu lượng 4001, quản trị đăng nhập 3002), `pfsense` (`filterlog` 4001), `suricata` (`flow` 4001, DNS hai dạng 4003, cảnh báo IDS lớp 0). Gói `syslog` nhận dòng "giờ `tên[pid]:`" không tên máy (`syslog3164` 1.2.0); `[syslog, kv]` đọc cả dòng khi header hỏng (LLD 13 mục 3.2).

Đã thử: `siemctl parser list` trên lab in 6/6 cho ba parser; `TestShippedNetwork_Broken_T40` (đầu vào hỏng); `TestChain_KVHeaders`; fuzz header syslog 30 giây; ba lần thử phá ở bài 40.

Chưa thử, và giới hạn:

- Chưa thiết bị thật nào gửi vào; mẫu tự viết (TD-105). Tên trường của FortiGate, thứ tự cột của pfSense và JSON của Suricata lấy từ tài liệu định dạng.
- Sự kiện lớp 0 (cảnh báo IDS, log UTM) không có header syslog mang giờ nhận (TD-106).
- Log UTM của FortiGate (IPS, lọc web) và sự kiện `http`, `tls` của Suricata chưa có lớp.
- Chưa luật đi kèm nào đọc lớp 4001, nên quét cổng vẫn chưa ra cảnh báo dù đã đọc được.
