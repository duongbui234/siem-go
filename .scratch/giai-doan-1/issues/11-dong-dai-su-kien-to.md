# 11: Trần 256 KiB cho mọi cửa, cờ tới tận kho; sự kiện quá to giữ dòng gốc

**Status:** done
**Loại:** feat
**Khu vực:** ingest, normalize, sink, storage, contract
**Thiết kế:** mục 3.9, 4.2, 4.3 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/11-them-truong-khong-vo.md`, Thêm trường protobuf và cột mà dữ liệu cũ vẫn đọc được, slice con giữ cả mảng gốc

**What to build:** Nhìn một sự kiện trong kho là biết dòng gốc có bị cắt không và dài bao nhiêu, dù nó vào bằng HTTP hay syslog. Dòng phình quá to khi chuẩn hoá vẫn vào kho với đủ dòng gốc.

**Blocked by:** 08

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/normalize/... ./internal/sink/... ./internal/storage/...`

- [x] `TestIngest_LongLineFlagReachesStore_INV10`: dòng 400 KB, từ cả hai cửa; chạy phần syslog trên mã cũ trước và ghi lại rằng nó đỏ
- [x] `TestIngest_LongLinesDifferOnlyInTail_INV11`: hai `event_id`
- [x] `TestNormalize_OversizedEvent_INV04`: 256 KiB toàn byte 0x01 thành Base Event `too_big`, partition vẫn chạy
- [x] Migration `0005_event_size`; bản cài đang có dữ liệu lên được, dòng cũ đọc ra 0
- [x] TD-26 chuyển thành đã trả

## Comments

- 24/12/2026: xong. Phần syslog của `TestIngest_LongLineFlagReachesStore_INV10` chạy trước khi đổi trần: đỏ, `raw_data` 65536 thay vì 262144 (cờ và cỡ gốc đã đúng). Bài nằm ở `internal/e2e` vì cờ đi qua cả ba tiến trình; lệnh kiểm nhanh ở trên cần thêm gói đó.
- `TestNormalize_OversizedEvent_INV04` đỏ trước khi sửa: sự kiện 2.097.181 byte. Dòng **toàn** byte 0x01 không làm sự kiện phình (không parser nào chép nó ra trường); phải là byte 0x01 trong tên đăng nhập hay tên máy.
- Thử phá `LongLinesDifferOnlyInTail` lộ ra bản đầu canh hụt: hai dòng ở hai vị trí trong một lô luôn khác `event_id`. Đã sửa thành hai lần gửi cùng mã lô.
- Nợ mới TD-29 (cửa syslog chưa có trần số kết nối), mối đe doạ mới T-41.
