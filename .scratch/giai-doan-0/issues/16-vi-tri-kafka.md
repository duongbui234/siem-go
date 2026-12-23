# 16: Mỗi dòng mang vị trí Kafka của nó

**Status:** done
**Loại:** feat
**Khu vực:** sink, storage, platform, api
**Thiết kế:** mục 3.9, 4.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/16-mang-va-slice.md`, `[16]byte` là giá trị, slice thì không

**What to build:** Mỗi dòng trong kho chỉ ngược về đúng một bản ghi trong Kafka: mã topic, partition, offset. Thư lỗi cũng vậy.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/... ./internal/storage/... ./internal/platform/kafkax/... ./internal/normalize/...`

- [x] `TestSink_RowCarriesKafkaPosition`: ba giá trị khớp bản ghi, và thư lỗi mang mã topic nguồn
- [x] Mã topic lấy từ chính lần đọc trả về bản ghi đó
- [x] Broker trả mã toàn số 0 thì không chạy
- [x] Số byte thật mỗi dòng của ba cột ghi vào LLD
- [x] TD-20 đổi thành đã trả

## Comments

Làm ngày 24/12/2026.

- Ba cột thêm bằng migration `0004_event_position`, không sửa `0001`: `chmigrate` chỉ ghi số phiên bản, sửa tệp cũ thì bản cài đã chạy không bao giờ có cột.
- `Poll` trả `ErrNoTopicID` và `ErrTopicRecreated`; `event-sink`, `normalizer`, `alert-case` thoát. `ErrTopicRecreated` mới chỉ đến từ đường đọc; đường ghi, commit và `Guard` là việc của ticket 19.
- Số đo: 0,58 byte mỗi dòng cho ba cột (LLD 02 mục 4.1).
