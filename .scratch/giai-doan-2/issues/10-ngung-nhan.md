# 10: Ngừng nhận khi hàng đợi gần đầy

**Status:** done
**Loại:** feat
**Khu vực:** ingest, normalize, app
**Thiết kế:** mục 3.7 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/10-cho-co-the-huy.md`, chờ một điều kiện mà vẫn nghe `ctx.Done()`: đóng kênh thay cho `sync.Cond`

**What to build:** ClickHouse chết tới khi hàng đợi gần đầy thì người gửi nhận 503 kèm giờ thử lại, không log nào đã nhận 200 bị xoá, và bật lại thì tự chạy tiếp.

**Blocked by:** 08 (Kafka không xoá theo giờ); 09 (Đo hàng đợi)

**Kiểm nhanh:** `go test -race -tags integration -run Queue ./internal/...`

- [x] `TestQueue_StopsBothWriters_INV01`: không đoạn chưa đọc nào bị xoá ở cả hai topic (bài thoát 2)
- [x] `TestQueue_ResumeBelow80`, `TestQueue_StopsOnLowDisk_INV10`
- [x] `TestQueue_WaitingDoesNotBlockRebalance`
- [x] 503 trả trước khi đọc thân; syslog ngừng đọc socket, kết nối cũ không đứt
- [x] `/readyz` đỏ tới lần đo đầu tiên; sau đó hàng đợi đầy không làm nó đỏ, và thân của nó nói lý do
- [x] README: sửa đoạn "chỗ lời đó chưa đủ" theo đúng điều đã thử

## Comments

**25/12/2026, Claude:** xong. Khác LLD, đã ghi vào LLD: mức đầy tính cả chỗ cửa nhận đã giữ cho yêu cầu đang đọc (`Fill.CountHeld`), nên không phải hỏi `Open` lần hai trước khi gửi; `normalizer` đọc tối đa 256 KiB mỗi partition một lần; `/readyz` có mục `paused`; Kafka chết ngay từ lúc khởi động thì `/readyz` của `ingest` là 503, nên bài `TestApp_KafkaDownAtStart_F14` đổi theo.

`TestQueue_StopsOnLowDisk_INV10` canh chỗ ghép: chỉ `ingest` bật `Disk`. Ngưỡng đóng và mở lại nằm ở `TestFill_LowDisk_INV10`, câu trả lời của cửa ở `TestQueue_HTTPAnswersBeforeBody`. Chưa làm đầy ổ đĩa thật.

Bài thoát 2 chạy trên Kafka, ClickHouse, PostgreSQL thật với bản cài 1 EPS: `events.norm` dừng khi phần chưa đọc thật là 88 tới 91% của trần, `ingest.raw` 34 tới 49% (lũ dồn làm mẫu đo to). Chưa chạy trên bản cài hằng ngày; ticket 23 chạy lại.

Chưa làm, chờ ddevtk chốt: giữ mẫu đo qua lần khởi động lại, để bịt chỗ hở ở cuối mục 3.6 của LLD.
