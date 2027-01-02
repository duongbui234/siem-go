# 12: Tắt có thứ tự: báo trước, vẫn nhận 8 giây, rồi mới đóng cổng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** app, ingest, api, config
**Thiết kế:** mục 3C.3 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/12-tat-may-chu-http.md`, `http.Server.Shutdown`, `http.ResponseController`; phần `enableShutdownHooks()` của NestJS giấu đi

**What to build:** SIGTERM: `/readyz` 503 và xoá dòng nhịp sống, nhưng vẫn nhận 8 giây, mỗi trả lời kèm `Connection: close`. Rồi đóng cổng, chờ yêu cầu dở, đẩy hết producer, thoát dưới 30 giây. Chỉ `ingest` và `api`, và chỉ kiểu nhiều bản; `single` chờ 0 giây.

**Blocked by:** 07

**Kiểm nhanh:** `docker stop` một `ingest` khi `loggen` đang gửi: 0 yêu cầu lỗi

- [ ] `TestRun_DrainDelayKeepsAccepting` (`testing/synctest`): giây thứ 5 vẫn 200, giây thứ 9 cổng đã đóng
- [ ] `TestRun_StreamDoesNotHoldShutdown`: một luồng tiến độ đang mở, tiến trình vẫn thoát dưới 30 giây; trình duyệt nối lại vào `api` kia
- [ ] `TestIngest_ShutdownWhileKafkaStalled_INV01`: tắt lúc Kafka nghẽn, không yêu cầu nào nhận 200
- [ ] Người gửi thân nhỏ giọt không giữ được tiến trình quá hạn
- [ ] Quá 30 giây: thoát với mã lỗi và ghi còn bao nhiêu lô chưa xong
- [ ] Compose của lab nhiều bản đặt hạn dừng 35 giây; kiểu `single` tắt nhanh như trước

## Comments

02/01/2027: mã xong, sáu ô đều có bài thử xanh. SIGTERM dưới tải, tám người gửi không ai gửi lại: 2.536 lô nhận 200, trong đó 1.936 lô sau SIGTERM; cả 50.720 dòng đều có trong `ingest.raw`; thoát sau 9,0 giây. Số nêu khi hết hạn là bản ghi, không phải lô. Còn "Kiểm nhanh" bằng `docker stop` trên lab nhiều bản, làm cùng drill của ticket 14.
