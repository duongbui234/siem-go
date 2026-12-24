# 28: Mười ba điểm giết đặt tên

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e
**Thiết kế:** mục 3.12 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/28-boc-net-conn.md`, bọc `net.Conn`, đọc khung giao thức Kafka, `syscall.Kill`

**What to build:** Với mỗi điểm trong bảng, tiến trình chết đúng lúc đó, bật lại, và mọi dòng đã nhận 200 còn đủ, mỗi đợt đúng một cảnh báo. Không thêm dòng nào vào mã sản phẩm.

**Blocked by:** 25, 27

**Kiểm nhanh:** `go test -race -tags integration -run Kill ./internal/e2e/...`

- [ ] 13 điểm ở mục 3.12, mỗi điểm một ca; mỗi ca kiểm rằng tiến trình chết **vì** điểm đó
- [ ] Kafka khớp theo `api_key` và `correlation_id`; pgx dùng `default_query_exec_mode=exec` trong bài thử
- [ ] `TestRule_KillEveryStep_INV05`: một cảnh báo ở mọi điểm của `jobs`
- [ ] Kiểm ba điều ở mục 3.12 sau mỗi ca
- [ ] Phá một điểm (bỏ khoá cảnh báo tất định) để chắc bài đỏ

## Comments
