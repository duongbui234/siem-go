# 18: Token khối ghi có mã topic

**Status:** done
**Loại:** fix
**Khu vực:** sink
**Thiết kế:** mục 3.9 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/18-ghi-lai-khong-nhan-doi.md`, Hàm tất định, idempotent, ranh giới khối

**What to build:** Xoá rồi tạo lại topic thì dữ liệu mới vẫn vào kho đủ. Ghi lại cùng một khối vẫn không nhân đôi.

**Blocked by:** 07, 16

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/...`

- [x] `TestSink_TopicRecreated_INV11`: đủ 200 dòng. Chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [x] `TestSink_RefillTokenAccepted`: cùng khối, số lần đọc bù 1, kho nhận
- [x] Bài giết `event-sink` sau INSERT đang có vẫn xanh
- [x] TD-17 đổi thành đã trả

## Comments

Làm ngày 24/12/2026.

- `TestSink_TopicRecreated_INV11` chạy trên mã cũ: đỏ, kho có 100 dòng của 1 đời topic thay vì 200 dòng của 2 đời.
- `writer.Config.Topic` và `batch.Range.Token` bị bỏ: chúng chỉ để tính token theo tên.
- Khối đã INSERT mà chưa commit đúng lúc nâng cấp sẽ được ghi lại theo công thức mới, thành dòng trùng một lần; `event_id` không đổi nên phép đếm vẫn đúng.
