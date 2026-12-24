# 14: Kafka đứng 60 giây, ba tiến trình `ingest`, mốc tốc độ; soát tài liệu

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** ingest, e2e, ops
**Thiết kế:** mục 6, 9 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/14-benchmark-va-do-ram.md`, `testing.B`, đo bộ nhớ thật của tiến trình, test chạy song song dùng thời gian thật

**What to build:** Bằng chứng cho nửa đầu: bài thoát số 6 và số 7 của giai đoạn 1 xanh, và có con số tốc độ đầu tiên của cửa HTTP.

**Blocked by:** 09, 11, 12, 13

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/e2e/... && make bench`

- [ ] `TestIngest_KafkaStalled60s_INV10`: không yêu cầu nào treo quá 11 giây, 503 kèm `Retry-After`, `/readyz` 200, bộ nhớ dưới mốc, Kafka tỉnh thì đủ sự kiện
- [ ] `TestSnapshot_RevokeWithin10s_INV09`: ba tiến trình, thời gian thật
- [ ] `BenchmarkIngest`; ghi con số vào Comments, làm mốc cho F-05
- [ ] Đo đỉnh bộ nhớ lúc dựng lô (mục 3.7) và xem lại ba con số đoán: 8 MiB, 64 MiB, 1.024 kết nối
- [ ] Bài 60 giây chạy song song với gói khác; CI không dài thêm quá một phút
- [ ] LLD 03, `kien-truc.md`, `no-ky-thuat.md`, `mo-hinh-de-doa.md`, `plan.md` khớp mã; README chỉ nói điều đã thử

## Comments
