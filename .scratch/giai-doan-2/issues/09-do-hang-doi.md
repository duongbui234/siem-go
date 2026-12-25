# 09: Đo hàng đợi

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, ingest, normalize, app
**Thiết kế:** mục 3.6 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/09-do-va-uoc-tinh.md`, hook của thư viện chạy trên goroutine của nó, `atomic` hay `Mutex`, vòng mẫu có trần

**What to build:** `/metrics` của `ingest` và `normalizer` cho biết hàng đợi đầy bao nhiêu phần trăm và còn mấy giờ thì đầy, kể cả khi Kafka không trả lời câu hỏi đo. Chưa ai dừng.

**Blocked by:** 01 (Dọn `kafkax`: `Record`, một chỗ hỏi offset)

**Kiểm nhanh:** `go test -race -tags integration -run Fill ./internal/...`

- [ ] `TestFill_NewRecordsTenTimesBigger_INV01`, `TestFill_SegmentDeletedBetweenSamples`
- [ ] `TestFill_FloodOnSmallInstall_INV01`: 16 MB mỗi partition, lũ giữa hai lần đo
- [ ] `TestFill_BlindEstimateStops_INV01`, `TestFill_BlindShortOutage`
- [ ] Byte tự ghi khớp cỡ Kafka báo, sai không quá 1%
- [ ] Chưa có mẫu tới offset đã chốt: ngưỡng là 70%
- [ ] `siem_queue_*`, `siem_disk_usable_bytes` có ở cả hai target; `TestFill_ForecastText`; mỗi mức log một lần
- [ ] PostgreSQL chết thì phép đo vẫn chạy (INV-15)
- [ ] Benchmark lời hỏi ở mỗi yêu cầu: không cấp phát
- [ ] TD-37 vào sổ

## Comments
