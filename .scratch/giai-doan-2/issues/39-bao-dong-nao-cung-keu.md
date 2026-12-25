# 39: Báo động nào cũng kêu được

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** monitor, ops
**Thiết kế:** mục 9 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/39-doc-ma-cua-minh.md`, `go/ast` để đọc chính mã của mình trong test

**What to build:** Mỗi báo động trong bảng của kế hoạch đã kêu thật một lần trên lab. Bảng Grafana không còn ô nào trỏ vào số đo không tồn tại. Bỏ Jaeger (G2-11).

**Blocked by:** 32 (Telegram, Slack, webhook); 34 (Sự kiện thử mỗi 10 giây); 35 (Chưa vào kho, sắp đầy, chạy trễ); 36 (Nguồn im lặng); 37 (Chuông canh)

**Kiểm nhanh:** `go test -race -run 'EveryOneCanFire|MetricsExist|EveryKeyIsRead' ./...`

- [ ] `TestAlarms_EveryOneCanFire`: thêm báo động mà không có ca làm nó kêu thì đỏ
- [ ] `TestDashboards_MetricsExist`; `TestConfig_EveryKeyIsRead`
- [ ] Dashboard của lab, tệp luật Prometheus mẫu
- [ ] Bài thoát 7 trên lab: mỗi dòng một thư thật

## Comments
