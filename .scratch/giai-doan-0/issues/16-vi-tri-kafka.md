# 16: Mỗi dòng mang vị trí Kafka của nó

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** sink, storage, platform, api
**Thiết kế:** mục 3.9, 4.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/16-mang-va-slice.md`, `[16]byte` là giá trị, slice thì không

**What to build:** Mỗi dòng trong kho chỉ ngược về đúng một bản ghi trong Kafka: mã topic, partition, offset. Thư lỗi cũng vậy.

**Blocked by:** 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/... ./internal/storage/... ./internal/platform/kafkax/... ./internal/normalize/...`

- [ ] `TestSink_RowCarriesKafkaPosition`: ba giá trị khớp bản ghi, và thư lỗi mang mã topic nguồn
- [ ] Mã topic lấy từ chính lần đọc trả về bản ghi đó
- [ ] Broker trả mã toàn số 0 thì không chạy
- [ ] Số byte thật mỗi dòng của ba cột ghi vào LLD
- [ ] TD-20 đổi thành đã trả

## Comments
