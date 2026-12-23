# 09: Bản ghi mang mã bản cài, gặp mã lạ thì dừng

**Status:** done
**Loại:** feat
**Khu vực:** api, ingest, normalize, sink, alertcase
**Thiết kế:** mục 3.3, 3.4 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/09-protobuf-va-zero-value.md`, Mã sinh từ protobuf, zero value, `errors.As`

**What to build:** Mọi bản ghi trên Kafka mang mã bản cài và cách xác thực nguồn. Bên đọc gặp mã lạ thì dừng và giữ nguyên bản ghi; người vận hành khai cho qua thì xử lý tiếp đủ.

**Blocked by:** 08

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/... ./internal/sink/... ./internal/alertcase/... ./internal/ingest/...` và `make proto`

- [x] `TestNormalize_InstallMismatchStops_INV01`: dừng, offset đứng yên, topic lỗi trống, lỗi nêu hai mã và vị trí; khai `accept_ids` rồi chạy lại thì kho đủ
- [x] Kiểm cả lô trước khi ghi: khởi động lại năm lần không sinh dòng trùng nào
- [x] `event-sink` và `alertcase` cũng dừng như vậy
- [x] Bản ghi không có mã hoặc mã sai độ dài vào topic lỗi, không chặn đường
- [x] Bản ghi được cho qua có số đếm

## Comments

- Bài thử của `event-sink` và `alert-case` là `TestSink_InstallMismatchStops_INV01` và `TestService_InstallMismatchStops_INV01`; của normalizer nằm ở `internal/e2e/install_test.go` vì cần cả chương trình để thấy tiến trình thoát.
- `normalizer` chép `install_id`, `source_auth` của bản gốc vào sự kiện, nên `accept_ids` phải khai cho cả `event-sink` (đã ghi vào LLD 02 mục 3.3).
- `source_topic_id` có trong `DeadLetter` nhưng chưa ai điền: ticket 16.
