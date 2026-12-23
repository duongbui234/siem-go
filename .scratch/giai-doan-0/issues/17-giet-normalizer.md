# 17: Giết `normalizer` giữa chừng, phép đếm vẫn đúng

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** normalize
**Thiết kế:** mục 4 của [kế hoạch](../../../docs/ke-hoach/giai-doan-0.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/17-giet-tien-trinh-that.md`, `os/exec`, tín hiệu, test tự chạy lại chính nó

**What to build:** `normalizer` bị giết sau khi ghi `events.norm` và trước khi commit. Kho có dòng trùng, nhưng đếm theo mã sự kiện vẫn ra đúng số đã gửi.

**Blocked by:** 16

**Kiểm nhanh:** `go test -race -tags integration ./internal/normalize/...`

- [ ] `TestNormalizer_KilledBetweenProduceAndCommit_INV11`: giết tiến trình thật; thấy ít nhất một dòng trùng, số mã khác nhau bằng số đã gửi
- [ ] Hai dòng trùng có cùng mã sự kiện và khác offset
- [ ] Chạy 10 lần liền đều xanh

## Comments
