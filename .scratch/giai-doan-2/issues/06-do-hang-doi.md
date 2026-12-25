# 06: `Fill`: đo phần chưa đọc bằng byte

**Status:** needs-triage
**Loại:** feat
**Khu vực:** platform
**Thiết kế:** mục 3.1, 3.6 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/06-do-va-uoc-tinh.md`, hook của thư viện chạy trên goroutine của nó, `atomic` hay `Mutex`, vòng mẫu có trần

**What to build:** Hỏi được bất kỳ lúc nào "hàng đợi đầy bao nhiêu phần trăm, còn mấy giờ", kể cả khi Kafka không trả lời câu hỏi đo.

**Blocked by:** 01, 05

**Kiểm nhanh:** `go test -race -run Fill ./internal/platform/kafkax/... && go test -tags integration -run Fill ./internal/platform/kafkax/...`

- [ ] `TestFill_NewRecordsTenTimesBigger_INV01`, `TestFill_SegmentDeletedBetweenSamples`
- [ ] `TestFill_FloodOnSmallInstall_INV01`: 16 MB mỗi partition, lũ giữa hai lần đo
- [ ] `TestFill_BlindEstimateStops_INV01`, `TestFill_BlindShortOutage`
- [ ] Byte tự ghi khớp cỡ `DescribeLogDirs` trả, sai không quá 1%
- [ ] Chưa có mẫu tới offset đã chốt: dừng ở 70%
- [ ] `siem_queue_*`, `siem_disk_usable_bytes`; `TestFill_ForecastText`; mỗi mức log một lần
- [ ] Benchmark `Open`: không cấp phát
- [ ] TD-37 vào sổ

## Comments
