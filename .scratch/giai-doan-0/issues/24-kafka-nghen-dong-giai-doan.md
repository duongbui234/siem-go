# 24: Kafka nghẽn 60 giây không mất log; đóng giai đoạn 0

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e, docs
**Thiết kế:** mục 6, 9 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/24-synctest.md`, Đồng hồ giả, `synctest.Wait`

**What to build:** Kafka nghẽn 60 giây trong lúc log vẫn tới: `/readyz` và `/healthz` 200 suốt, sau đó không thiếu sự kiện nào. Cả bảy bài thoát của giai đoạn đều đạt.

**Blocked by:** 03, 15, 17, 22, 23

**Kiểm nhanh:** `go test -race -tags integration ./internal/e2e/... ./internal/platform/...`, rồi đủ bảy bài thoát

- [ ] `TestE2E_KafkaStalled_INV01`: nghẽn thật 60 giây, số mã sự kiện khác nhau bằng số đã gửi. Chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [ ] `TestReadyz_KafkaStalled60s`: cùng ca đó với đồng hồ giả
- [ ] Bảy tiêu chí thoát của spec: mỗi cái có lệnh và kết quả trong Comments, gồm lượt CI chạy 20 lần
- [ ] Kiến trúc, sổ nợ và kế hoạch khớp mã; README chỉ nói điều đã thử

## Comments
