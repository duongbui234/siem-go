# 09: Đo hàng đợi

**Status:** done
**Loại:** feat
**Khu vực:** platform, ingest, normalize, app
**Thiết kế:** mục 3.6 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/09-do-va-uoc-tinh.md`, hook của thư viện chạy trên goroutine của nó, `atomic` hay `Mutex`, vòng mẫu có trần

**What to build:** `/metrics` của `ingest` và `normalizer` cho biết hàng đợi đầy bao nhiêu phần trăm và còn mấy giờ thì đầy, kể cả khi Kafka không trả lời câu hỏi đo. Chưa ai dừng.

**Blocked by:** 01 (Dọn `kafkax`: `Record`, một chỗ hỏi offset)

**Kiểm nhanh:** `go test -race -tags integration -run Fill ./internal/...`

- [x] `TestFill_NewRecordsTenTimesBigger_INV01`, `TestFill_SegmentDeletedBetweenSamples`
- [x] `TestFill_FloodOnSmallInstall_INV01`: 16 MB mỗi partition, lũ giữa hai lần đo
- [x] `TestFill_BlindEstimateStops_INV01`, `TestFill_BlindShortOutage`
- [x] Byte tự ghi khớp cỡ Kafka báo, sai không quá 1%
- [x] Chưa có mẫu tới offset đã chốt: ngưỡng là 70%
- [x] `siem_queue_*`, `siem_disk_usable_bytes` có ở cả hai target; `TestFill_ForecastText`; mỗi mức log một lần
- [x] PostgreSQL chết thì phép đo vẫn chạy (INV-15)
- [x] Benchmark lời hỏi ở mỗi yêu cầu: không cấp phát
- [x] TD-37 vào sổ

## Comments

**25/12/2026, Claude:** xong. Chưa ai dừng: `Open`, `Wait`, `Hook` có đủ và có bài thử, ticket 10 mới dùng. Khác LLD, đã ghi vào LLD: phần tính nằm riêng ở `backlog.go`; `Inspector` thêm `RetentionBytes` và `Oldest`; khi Kafka vừa xoá đoạn thì lấy thêm byte tự ghi làm sàn, và mẫu ngay sau đó cũng không tin hiệu hai cỡ; ngưỡng 70% mở lại dưới 60%; dự báo đòi 5 phút gần nhất cũng đang tăng.

Thử phá cho thấy công thức cũ của LLD chưa đủ: chia đều cộng ngưỡng 70% vẫn để Kafka xoá phần chưa đọc khi khởi động lại giữa lúc đang ứ rồi gặp lũ bản ghi to. Đã thêm phép sửa theo cỡ bản ghi vừa ghi. Vẫn còn một chỗ hở hẹp, ghi ở cuối mục 3.6.

Soát lại cùng ngày, sửa ba chỗ. (1) Mẫu có thể nhẹ hơn thật: cỡ của Kafka gồm lô chưa đủ bản sao mà offset cuối thì chưa, đo trên lab lúc ghi dồn thấy lệch tới 1,0 MB; giờ mẫu không bao giờ nhẹ hơn số byte tự ghi. (2) Một broker từ chối kết nối làm hỏng cả lần đo, vì `Inspector.Bounds` bỏ luôn câu trả lời của các broker kia. (3) Không bài nào thấy target quên nối `Hook` hay canh sai nhóm đọc; `TestFill_PostgresDown_INV15` giờ canh cả hai. Cũng đã chuyển leader thật bốn lần trên một topic riêng của lab (bài tạm, không commit): con số khớp từng byte sau mỗi lần.

Đối chiếu với Kafka của lab: 31.598 và 1.530.145 byte tự đếm, khớp từng byte. Chạy 11 phút trên một partition 16 MB (bài tạm, không commit): Kafka tự xoá đoạn hai lần, không chạm phần chưa đọc; lúc đóng `Fill` nói 90,3%, sự thật là 90,2%. `Open` tốn 83 tới 320 ns tuỳ máy bận, 0 cấp phát.

**Để ticket 10 lo:** phần đã qua `Open` mà chưa vào bộ đệm của producer thì không được tính. Cửa HTTP giữ tới 64 MiB như vậy, chia 12 là 5,6 MB, tức 35% của một partition 16 MB. Chỉ hỏi `Open` trước khi đọc thân thì chưa đủ ở bản cài nhỏ: phải hỏi lại ngay trước khi gửi.
