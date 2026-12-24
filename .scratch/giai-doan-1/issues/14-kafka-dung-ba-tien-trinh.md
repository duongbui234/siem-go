# 14: Kafka đứng 60 giây, ba tiến trình `ingest`, mốc tốc độ; soát tài liệu

**Status:** done
**Loại:** test
**Khu vực:** ingest, e2e, ops
**Thiết kế:** mục 6, 9 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/14-benchmark-va-do-ram.md`, `testing.B`, đo bộ nhớ thật của tiến trình, test chạy song song dùng thời gian thật

**What to build:** Bằng chứng cho nửa đầu: bài thoát số 6 và số 7 của giai đoạn 1 xanh, và có con số tốc độ đầu tiên của cửa HTTP.

**Blocked by:** 09, 11, 12, 13

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/e2e/... && make bench`

- [x] `TestIngest_KafkaStalled60s_INV10`: không yêu cầu nào treo quá 11 giây, 503 kèm `Retry-After`, `/readyz` 200, bộ nhớ dưới mốc, Kafka tỉnh thì đủ sự kiện
- [x] `TestSnapshot_RevokeWithin10s_INV09`: ba tiến trình, thời gian thật
- [x] `BenchmarkIngest`; ghi con số vào Comments, làm mốc cho F-05
- [x] Đo đỉnh bộ nhớ lúc dựng lô (mục 3.7) và xem lại ba con số đoán: 8 MiB, 64 MiB, 1.024 kết nối
- [x] Bài 60 giây chạy song song với gói khác; CI không dài thêm quá một phút
- [x] LLD 03, `kien-truc.md`, `no-ky-thuat.md`, `mo-hinh-de-doa.md`, `plan.md` khớp mã; README chỉ nói điều đã thử

## Comments

- 24/12/2026: xong. Cả hai bài thoát xanh. Đã phá mã để chắc bài đỏ đúng chỗ: trả chỗ tiến trình khi handler thoát (đang giữ chỉ 26 trên 64 MiB), hạn chờ Kafka 15 giây (yêu cầu chậm nhất 15,04 giây), hỏi bản chụp mỗi 30 giây (quá 10 giây vẫn 200).
- Mốc `BenchmarkIngest` (i7-12700H, một goroutine, không TLS, không Kafka, dòng 310 byte): lô 1 dòng 7,5 µs, 36 lần cấp phát; lô 100 dòng 185 µs (khoảng 540.000 sự kiện mỗi giây); lô 1.000 dòng 2,0 ms (khoảng 490.000 sự kiện mỗi giây).
- Qua Kafka thật trên một máy: lô 100 dòng khoảng 25.000 sự kiện mỗi giây, lô 1.000 dòng khoảng 197.000.
- Bộ nhớ: heap 155 MiB, RSS 186 MiB khi trần 64 MiB đầy; 1.024 kết nối 72 MiB RSS. Ba con số 8 MiB, 64 MiB, 1.024 giữ nguyên.
- Mốc 11 giây giữ nguyên. Bản đầu của bài thử từng ra 12,46 giây vì 12 lô 500 dòng đổ về cùng lúc trong bản `-race`; bài nay gửi ít dòng dài hơn và cho các nguồn bắt đầu lệch nhau. Trên 4 nhân, sáu lượt liền chậm nhất 10,04 tới 10,31 giây.
- Nợ mới TD-31.
