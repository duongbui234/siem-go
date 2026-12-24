# 07: Producer "đầy thì lỗi ngay"; giữ chỗ và gửi cả lô

**Status:** done
**Loại:** feat
**Khu vực:** ingest, platform
**Thiết kế:** mục 3.7 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/07-dem-xac-nhan-bang-kenh.md`, Đếm xác nhận bằng channel, `defer` trả chỗ, vòng đời của bộ nhớ sau khi hàm thoát

**What to build:** Phần dưới của cửa HTTP: xin chỗ trước khi đọc thân, gửi cả lô một lần, biết khi nào bản ghi cuối đã bền. Chưa có HTTP.

**Blocked by:** 01

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/publish/... ./internal/platform/kafkax/...`

- [x] `TestProducer_TryProduceNeverBlocks`
- [x] `TestBatch_ProcessQuotaHeldUntilKafkaAnswers_INV10`: handler thoát rồi thì chỗ của tiến trình vẫn bị giữ, chỗ của nguồn thì trả
- [x] `TestBatch_IdleSourceTakesOneBigBatch`: lô 4 MiB với 10.000 dòng vào được khi nguồn đang rảnh
- [x] Hai lỗi phân biệt được: `ErrSourceBusy`, `ErrProcessFull`
- [x] Kênh kết quả nhận đúng một giá trị; một bản ghi hỏng là cả lô hỏng
- [x] Cửa syslog cũng tính thêm 512 byte mỗi dòng; các test syslog cũ vẫn xanh

## Comments

Xong ngày 24/12/2026. `Batch` ở `internal/ingest/publish/batch.go`. Hai chỗ khác lúc thiết kế, đã ghi vào mục 3.7 của LLD: bộ đệm của producer không đặt dưới 16 MiB, và "Kafka không trả lời" tính theo bản ghi đã giao chứ không theo chỗ đã giữ.
