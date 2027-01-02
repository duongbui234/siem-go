# 06: Địa chỉ ảo riêng cho syslog UDP

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops, ingest, e2e
**Thiết kế:** mục 3C.1 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0068](../../../docs/adr/0068-han-muc-va-dia-chi-udp.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/06-dem-goi-mat.md`, `net.UDPConn`, và đếm gói mất bằng số thứ tự khi không ai trả lời

**What to build:** keepalived chạy cạnh mỗi `ingest`, trong cùng không gian mạng. Địa chỉ nằm ở một `ingest` đang dùng được; `ingest` nào không dùng được thì hạ ưu tiên, không báo hỏng.

**Blocked by:** 02

**Kiểm nhanh:** `make drill-udp-move`

- [ ] Thay `ingest` đang giữ địa chỉ bằng cách tắt có chủ ý: mất 0 gói
- [ ] Giết nó: ghi số gói mất vào báo cáo (đã đo với `ingest` giả: khoảng 2.900 ở 1.000 gói/giây)
- [ ] Cắt riêng Kafka của nó: địa chỉ chuyển đi; ghi bao lâu và mất bao nhiêu
- [ ] Cả ba cùng mất Kafka: vẫn đúng một máy giữ địa chỉ
- [ ] Nguồn UDP vẫn được nhận ra theo địa chỉ thật của gói tin
