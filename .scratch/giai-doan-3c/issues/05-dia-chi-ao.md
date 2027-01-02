# 05: Hai HAProxy chung một địa chỉ ảo, và loại riêng `ingest` đang lỗi

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops, e2e
**Thiết kế:** mục 3C.1, câu G3C-8 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [số đo 02/01/2027](../../../docs/nghien-cuu/2027-01-02-do-truoc-giai-doan-3c.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/05-gui-lai-khi-may-doi.md`, kết nối cũ trong `http.Transport` khi địa chỉ đổi máy; gửi lại thế nào thì an toàn

**What to build:** HAProxy thứ hai và keepalived ở cả hai. HAProxy chết thì nhả địa chỉ nhờ `vrrp_script`, không dùng `track_process` (đã thử, không nhả). Một `ingest` trả 10 lỗi 5xx liên tiếp thì bị loại tạm; còn dưới hai máy thì dùng lại cả ba.

**Blocked by:** 02

**Kiểm nhanh:** `make drill-lb-kill`

- [ ] Giết `lb-1` khi đang gửi: HTTP có gửi lại mất 0; ghi thời gian gián đoạn
- [ ] Chỉ giết HAProxy, keepalived còn sống: địa chỉ vẫn chuyển sang `lb-2`
- [ ] Cắt riêng Kafka của một `ingest`: ghi tỉ lệ yêu cầu nhận 503 (đã đo với `ingest` giả: 1,4%, không có phần loại máy thì 33,9%)
- [ ] Cả ba `ingest` cùng mất Kafka: không bản nào bị loại, người gửi nhận 503 của chính `ingest` kèm `Retry-After`
- [ ] Trang 503 của HAProxy cũng kèm `Retry-After`
- [ ] Cấu hình HAProxy sai thì `make lab-multi-up` hỏng ngay ở bước kiểm, không dựng nửa chừng
