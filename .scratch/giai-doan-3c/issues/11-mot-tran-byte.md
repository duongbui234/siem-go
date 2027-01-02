# 11: Một trần byte cho cả tiến trình, so với bộ nhớ thật

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest
**Thiết kế:** mục 3C.2, 6, bài thoát 10 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); T-23, INV-10
**Bài học:** `docs/bai-hoc/giai-doan-3c/11-runtime-metrics.md`, `runtime/metrics` và `GOMEMLIMIT`: byte mình đếm khác bộ nhớ thật ở đâu

**What to build:** Mọi byte `ingest` đang giữ nằm trong một ngân sách, và ngân sách đó đúng với bộ nhớ thật dưới `GOMEMLIMIT` 256 MB. Rồi đo một `ingest` gánh hết tải của ba.

**Blocked by:** 08, 09

**Kiểm nhanh:** `make drill-one-ingest`

- [ ] Soát trước, chỉ viết phần thiếu: hàng đợi của syslog và thân nén đã đi qua ngân sách chung từ trước (`PublishWait`, `TestGzip_ReservesBeforeInflating_INV10`)
- [ ] Bộ đệm đọc của kết nối syslog nằm ngoài ngân sách: 64 KiB mỗi kết nối, tới 256 KiB nữa cho một dòng dài. Hai cửa, mỗi cửa 1.024 kết nối, là 128 tới 640 MiB. Chốt cách giữ trần và đo lại
- [ ] `TestIngest_BombReleasesReservation_T23`: bom nén bị dừng, byte đang giữ về 0. Bài đang có đã phủ thì trỏ tới, không viết trùng
- [ ] Chạm trần: HTTP trả 503 ngay, syslog ngừng đọc, UDP bỏ gói có đếm
- [ ] Còn một `ingest` nhận 3.000 EPS trong 10 phút: không 503; ghi CPU và RAM cao nhất
