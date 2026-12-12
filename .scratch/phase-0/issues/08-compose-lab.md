# 08: Compose lab

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops

**What to build:** `make lab-up` dựng lab đầy đủ của mini-siem trên một máy trong dưới 5 phút, tự kiểm lab đúng thiết kế, và không đụng các dự án khác đang chạy trên máy. Đạt tiêu chí thoát 4.

**Blocked by:** None (can start immediately)

- [ ] Kafka 3 broker KRaft, ClickHouse 26.3 LTS, PostgreSQL 18, Prometheus, Grafana, Jaeger; mọi image ghim digest; project name `mini-siem-lab`
- [ ] Broker mặc định `min.insync.replicas=2`, `default.replication.factor=3`, `unclean.leader.election.enable=false`, mỗi broker một `broker.rack`
- [ ] Cổng theo bảng cổng lab, với ClickHouse native đổi sang 19001 và Ingest HTTPS đổi sang 8444; mọi chỗ trong tài liệu nhắc hai cổng cũ đều sửa
- [ ] Script kiểm lab độc lập, `make lab-up` gọi ở cuối: mọi dịch vụ healthy, nghe đúng cổng, đúng phiên bản; tạo topic thử rồi đọc cấu hình thật của topic (RF 3, `min.insync.replicas=2`); in tên từng kiểm và kết quả; mã thoát khác 0 khi hỏng
- [ ] `make lab-up` in tổng thời gian; trên máy đã xoá image và volume của lab thì dưới 5 phút
- [ ] `make lab-certs` sinh CA lab và chứng chỉ nguồn mẫu vào thư mục bị gitignore; `make lab-down` dọn container và volume
- [ ] Điểm hỏng: dừng một broker thì script đỏ đúng ở broker đó; đổi một cổng thì script đỏ ở kiểm cổng. Ghi vào phần Comments
