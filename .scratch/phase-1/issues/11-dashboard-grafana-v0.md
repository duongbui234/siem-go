# 11: Dashboard Grafana v0

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops

**What to build:** Người vận hành mở Grafana của lab và thấy đường ống đang sống: EPS, lag theo consumer group, parse lỗi, cảnh báo, độ trễ Ack.

**Blocked by:** 04, 05, 07, 08, 09

- [ ] Dashboard nằm trong repo, lab nạp tự động khi `make lab-up`
- [ ] Panel: EPS theo target, lag theo consumer group, tỉ lệ parse lỗi, cảnh báo sinh ra, độ trễ Ack p50 và p99
- [ ] Metric đặt tên theo quy-tac-code mục 10; không nhãn có số giá trị không giới hạn
- [ ] Kiểm thủ công khi demo, ghi ảnh hoặc mô tả vào Comments
