# 17: Giết `normalizer` giữa chừng, phép đếm vẫn đúng

**Status:** done
**Loại:** test
**Khu vực:** normalize, e2e
**Thiết kế:** mục 4 của [kế hoạch](../../../docs/ke-hoach/giai-doan-0.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/17-giet-tien-trinh-that.md`, `os/exec`, tín hiệu, test tự chạy lại chính nó

**What to build:** `normalizer` bị giết sau khi ghi `events.norm` và trước khi commit. Kho có dòng trùng, nhưng đếm theo mã sự kiện vẫn ra đúng số đã gửi.

**Blocked by:** 16

**Kiểm nhanh:** `go test -race -tags integration -run TestNormalizer_Killed ./internal/e2e/`

- [x] `TestNormalizer_KilledBetweenProduceAndCommit_INV11`: giết tiến trình thật; thấy ít nhất một dòng trùng, số mã khác nhau bằng số đã gửi
- [x] Hai dòng trùng có cùng mã sự kiện và khác offset
- [x] Chạy 10 lần liền đều xanh

## Comments

Làm ngày 24/12/2026.

- Bài test nằm ở `internal/e2e`, không ở `internal/normalize`: phải đếm trong kho, mà gói `normalize` không được import `event-sink` và ClickHouse (F-01).
- Tiến trình con chạy `-target=normalizer` nguyên vẹn; nó bị giết ở kết nối mạng, ngay khi yêu cầu `OffsetCommit` sắp đi ra. Không thêm móc nào vào mã sản phẩm.
- Mỗi lần: 200 bản ghi gửi, kho 400 dòng, 200 `event_id` khác nhau.
