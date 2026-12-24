# 11: Trần 256 KiB cho mọi cửa, cờ tới tận kho; sự kiện quá to giữ dòng gốc

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, normalize, sink, storage, contract
**Thiết kế:** mục 3.9, 4.2, 4.3 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/11-them-truong-khong-vo.md`, Thêm trường protobuf và cột mà dữ liệu cũ vẫn đọc được, slice con giữ cả mảng gốc

**What to build:** Nhìn một sự kiện trong kho là biết dòng gốc có bị cắt không và dài bao nhiêu, dù nó vào bằng HTTP hay syslog. Dòng phình quá to khi chuẩn hoá vẫn vào kho với đủ dòng gốc.

**Blocked by:** 08

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/normalize/... ./internal/sink/... ./internal/storage/...`

- [ ] `TestIngest_LongLineFlagReachesStore_INV10`: dòng 400 KB, từ cả hai cửa; chạy phần syslog trên mã cũ trước và ghi lại rằng nó đỏ
- [ ] `TestIngest_LongLinesDifferOnlyInTail_INV11`: hai `event_id`
- [ ] `TestNormalize_OversizedEvent_INV04`: 256 KiB toàn byte 0x01 thành Base Event `too_big`, partition vẫn chạy
- [ ] Migration `0005_event_size`; bản cài đang có dữ liệu lên được, dòng cũ đọc ra 0
- [ ] TD-26 chuyển thành đã trả

## Comments
