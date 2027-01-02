# 02: Ba `ingest` sau một HAProxy, chia từng yêu cầu

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops, ingest, e2e
**Thiết kế:** mục 3C.1, câu G3C-1 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0029](../../../docs/adr/0029-can-bang-tai-va-san-sang.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/02-mot-ket-noi-nhieu-may.md`, `http.Transport` dùng lại kết nối, và vì sao chia ở tầng 7 thì một kết nối vẫn tới ba máy

**What to build:** `make lab-multi-up` dựng 13 tiến trình Go trong container, cạnh Kafka, ClickHouse và PostgreSQL của lab. Một HAProxy giải TLS ở cửa HTTP, chia từng yêu cầu, mã hoá lại tới `ingest`. Chưa có địa chỉ ảo (ticket 05).

**Blocked by:** 01

**Kiểm nhanh:** `make lab-multi-up`, rồi chín lần gửi trên **một** kết nối: số đo của cả ba `ingest` đều tăng

- [ ] `TestE2E_RevokeAcrossThreeIngest_INV09`: thu token, cả ba bản trả 401 trong 10 giây
- [ ] `TestE2E_KafkaStalled60s`: `/readyz` của cả ba là 200; yêu cầu nhận 503 kèm `Retry-After`; không yêu cầu nào treo
- [ ] `docker kill` một `ingest` khi `loggen` đang gửi: lô bỏ 0; đối soát đủ
- [ ] Lab nhiều bản có CA riêng. CA của lab bị giới hạn tên (`localhost`, `ingest.lab`, `127.0.0.1`) và được giữ nguyên khi sinh lại, nên không ký được tên và địa chỉ mới
- [ ] HAProxy kiểm chứng chỉ của `ingest`. Cổng quản trị 9464 chỉ mở trong mạng cầu nối riêng; không cổng nào mở ra ngoài máy
- [ ] Mỗi tiến trình có `state_dir` riêng. Không tiến trình nào đặt khoá `instance`: có tên thì lúc tắt êm nó không báo rời nhóm Kafka, và bản kia phải chờ 45 giây
- [ ] Mô hình đe doạ có dòng cho hai chuyện: chiếm được máy cân bằng tải thì đọc được token và log (G3C-1); cổng quản trị nghe trong mạng cầu nối
- [ ] `make lab-multi-down` dọn sạch. Lab thường và bản cài hằng ngày không bị đụng
