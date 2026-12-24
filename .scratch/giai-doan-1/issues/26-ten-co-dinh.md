# 26: Khoá `instance`: tên cố định cho nhóm Kafka và quyền chạy

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** platform, detect, ops
**Thiết kế:** mục 3.10 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/26-thanh-vien-tinh-cua-kafka.md`, static membership của Kafka, fencing

**What to build:** Đặt `instance` thì `normalizer`, `event-sink` bị SIGKILL rồi bật lại đọc tiếp ngay, `jobs` nhận lại ngay quyền của mình. Không đặt thì mọi thứ như cũ.

**Blocked by:** 23

**Kiểm nhanh:** `go test -race -tags integration -run Instance ./internal/e2e/... ./internal/platform/kafkax/...`

- [ ] Thử trước: `franz-go` báo gì khi hai thành viên trùng `group.instance.id`; ghi vào Comments, sửa LLD nếu khác
- [ ] SIGKILL rồi bật lại: đọc tiếp dưới 10 giây (đo)
- [ ] Hai tiến trình trùng tên: một tiến trình thoát, nói tên trùng
- [ ] `jobs` bật lại cùng tên: bỏ hạn quyền của mình đúng một lần lúc khởi động
- [ ] Lab đặt `instance: lab`; README hay mẫu cấu hình nói cái mất khi đặt

## Comments
