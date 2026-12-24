# 26: Khoá `instance`: tên cố định cho nhóm Kafka và quyền chạy

**Status:** done
**Loại:** feature
**Khu vực:** platform, detect, ops
**Thiết kế:** mục 3.10 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/26-thanh-vien-tinh-cua-kafka.md`, static membership của Kafka, fencing

**What to build:** Đặt `instance` thì `normalizer`, `event-sink` bị SIGKILL rồi bật lại đọc tiếp ngay, `jobs` nhận lại ngay quyền của mình. Không đặt thì mọi thứ như cũ.

**Blocked by:** 23

**Kiểm nhanh:** `go test -race -tags integration -run Instance ./internal/e2e/... ./internal/platform/kafkax/...`

- [x] Thử trước: `franz-go` báo gì khi hai thành viên trùng `group.instance.id`; ghi vào Comments, sửa LLD nếu khác
- [x] SIGKILL rồi bật lại: đọc tiếp dưới 10 giây (đo)
- [x] Hai tiến trình trùng tên: một tiến trình thoát, nói tên trùng
- [x] `jobs` bật lại cùng tên: bỏ hạn quyền của mình đúng một lần lúc khởi động
- [x] Lab đặt `instance: lab`; README hay mẫu cấu hình nói cái mất khi đặt

## Comments

Xong ngày 25/12/2026. Thử trước trên Kafka lab: bản vào **trước** nhận `FENCED_INSTANCE_ID` sau khoảng 12 ms (qua `PollFetches` dưới dạng lỗi phiên nhóm, và qua commit), rồi `franz-go` tự vào lại mãi; bản vào sau không thấy gì. LLD 04 mục 3.10 đã sửa. Đo: cùng client, thành viên có tên bật lại đọc tiếp sau 11 ms; cả `normalizer` và `event-sink` bị SIGKILL rồi bật lại, từ lúc bật tới khi kho đủ là 7,3 giây (gồm hai lần khởi động tiến trình và tuổi lô 2 giây của `event-sink`).
