# 08: Hạn mức theo nguồn ở cửa HTTP

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, source, siemctl, api, web, monitor
**Thiết kế:** mục 3C.2, câu G3C-5, G3C-6 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0068](../../../docs/adr/0068-han-muc-va-dia-chi-udp.md); T-03
**Bài học:** `docs/bai-hoc/giai-doan-3c/08-thung-token.md`, thùng token cho phép âm: tính theo thời gian trôi qua chứ không cần goroutine bơm

**What to build:** Mọi nguồn có sẵn 2 MB/giây sau giải nén, kể cả nguồn đang có. Mỗi `ingest` cho `hạn mức / N`. Vượt thì 429 trước khi đọc thân. Đổi bằng `siemctl source limit` hay trang nguồn; trang hiện thêm EPS ước chừng. Lần đầu chạm thì mở sự cố nêu tên nguồn.

**Blocked by:** 07

**Kiểm nhanh:** `loggen` gửi 6 MB/giây với hạn mức 3: tổng nhận 3 MB/giây, sai số 10%, trước và sau khi giết một `ingest` 30 giây

- [ ] `TestQuota_RedistributesWhenInstanceDies` (`testing/synctest`): N từ 3 xuống 2, mỗi máy từ 1 lên 1,5 MB/giây
- [ ] `TestIngest_NoisySourceThreeIngest_T03`: một nguồn gửi gấp 20 lần; nguồn khác không nhận 429 hay 503 nào
- [ ] `TestE2E_RestartIngestPostgresDown_INV15`: PostgreSQL bị cắt, khởi động lại một `ingest`: vẫn nhận log, vẫn có hạn mức. 10 phút ở lượt đêm và lượt thoát, 1 phút ở CI
- [ ] `/ingest`, HEC và OTLP trả 429 kèm `Retry-After` theo đúng dạng của từng giao thức
- [ ] Đổi hạn mức có hiệu lực ở cả ba `ingest` trong 10 giây và để lại một dòng kiểm toán
- [ ] Một đợt chạm hạn mức là một sự cố, không phải mỗi phút một cái; hết đợt thì tự đóng
- [ ] Bài thử cũ nào gửi nhanh hơn 2 MB/giây thì khai hạn mức cho nguồn của nó, không nới số có sẵn

## Comments

02/01/2027: mã xong, mọi ô đã có bài thử xanh. Ba tiến trình `ingest` thật: nguồn gửi gấp 23 lần hạn mức 300.000 chỉ nhận 299.870 byte/giây, trước và sau khi giết một bản; năm nguồn khác không nhận 429 hay 503 nào. Còn lại: "Kiểm nhanh" bằng `loggen` qua HAProxy trên lab nhiều bản, và lượt 10 phút của `TestE2E_RestartIngestPostgresDown_INV15` (bài đang chạy bản 1 phút cả ở lượt đêm).
