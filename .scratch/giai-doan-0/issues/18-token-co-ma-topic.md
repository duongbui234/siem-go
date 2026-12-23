# 18: Token khối ghi có mã topic

**Status:** ready-for-agent
**Loại:** fix
**Khu vực:** sink
**Thiết kế:** mục 3.9 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/18-ghi-lai-khong-nhan-doi.md`, Hàm tất định, idempotent, ranh giới khối

**What to build:** Xoá rồi tạo lại topic thì dữ liệu mới vẫn vào kho đủ. Ghi lại cùng một khối vẫn không nhân đôi.

**Blocked by:** 07, 16

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/...`

- [ ] `TestSink_TopicRecreated_INV11`: đủ 200 dòng. Chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [ ] `TestSink_RefillTokenAccepted`: cùng khối, số lần đọc bù 1, kho nhận
- [ ] Bài giết `event-sink` sau INSERT đang có vẫn xanh
- [ ] TD-17 đổi thành đã trả

## Comments
