# 22: Giữ đúng partition; bản ghi quá to không làm kẹt

**Status:** ready-for-agent
**Loại:** fix
**Khu vực:** normalize, platform, sink
**Thiết kế:** mục 3.7, 3.8, 5 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/22-loi-tung-phan-tu.md`, Kết quả theo từng phần tử, closure chọn partition

**What to build:** Một dòng log hỏng hay quá to đi vào topic lỗi, các dòng còn lại đi tiếp. Kafka chậm thì bộ nhớ tiến trình có trần.

**Blocked by:** 14, 20

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/... ./internal/platform/kafkax/... ./internal/sink/...`

- [ ] `TestNormalizer_RecordTooLarge`: chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [ ] `TestNormalizer_KeepsPartition` và `TestNormalizer_BadRecordFromLastPartition`: bài sau cũng phải đỏ trước
- [ ] Bản ghi đã bền không bị gửi lại khi bản khác trong lô lỗi
- [ ] Thư lỗi của bản ghi quá to có lý do và vị trí, không có nội dung
- [ ] `TestProducer_BufferIsBounded_INV10`

## Comments
