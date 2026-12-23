# 22: Giữ đúng partition; bản ghi quá to không làm kẹt

**Status:** done
**Loại:** fix
**Khu vực:** normalize, platform, sink
**Thiết kế:** mục 3.7, 3.8, 5 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/22-loi-tung-phan-tu.md`, Kết quả theo từng phần tử, closure chọn partition

**What to build:** Một dòng log hỏng hay quá to đi vào topic lỗi, các dòng còn lại đi tiếp. Kafka chậm thì bộ nhớ tiến trình có trần.

**Blocked by:** 14, 20

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/... ./internal/platform/kafkax/... ./internal/sink/...`

- [x] `TestNormalizer_RecordTooLarge`: chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [x] `TestNormalizer_KeepsPartition` và `TestNormalizer_BadRecordFromLastPartition`: bài sau cũng phải đỏ trước
- [x] Bản ghi đã bền không bị gửi lại khi bản khác trong lô lỗi
- [x] Thư lỗi của bản ghi quá to có lý do và vị trí, không có nội dung
- [x] `TestProducer_BufferIsBounded_INV10`

## Comments

Làm ngày 24/12/2026.

- Đỏ trên mã cũ, trước khi sửa:

  ```text
  --- FAIL: TestNormalizer_KeepsPartition
      sự kiện 4b2419ba368d1f48aa41a448bbe2a4b6 ở partition 9, muốn 6   (cả 24 sự kiện vào partition 9)
  --- FAIL: TestNormalizer_BadRecordFromLastPartition
      sự kiện ở partition 3, muốn 11
  --- FAIL: TestNormalizer_RecordTooLarge (60s)
      đọc <topic lỗi> sau 0/1 bản ghi: context deadline exceeded
  --- FAIL: TestProducer_BufferIsBounded_INV10
      cả 90 bản được nhận khi Kafka nghẽn, muốn Produce chặn ở khoảng 72 bản
  --- FAIL: TestProducer_ResendSameRecord
      gửi lại đúng bản ghi đó với ctx mới: produce <topic>: context canceled
  ```

- Lỗi tìm thấy ngoài phạm vi ticket, đã sửa: sau một lần `ProduceSync` hỏng, mọi lần gửi lại đúng các bản ghi đó đều hỏng (`franz-go` giữ `ctx` cũ trong `Record`). `normalizer` kẹt tới khi khởi động lại, `event-sink` cũng vậy ở đường thư lỗi.
- Lỗi tìm thấy, chưa sửa, ghi thành TD-27: `ctx` không chặn được việc ghi khi Kafka đã nhận yêu cầu rồi treo.
- `event-sink` trước đây thoát rồi đọc lại mãi khi thư lỗi quá to. Test: `TestWrite_DeadLetterTooLarge`, `TestWrite_ResendsOnlyFailedDeadLetters`.
