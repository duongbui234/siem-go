# 08: Compose lab

**Status:** done
**Loại:** feat
**Khu vực:** ops

**What to build:** `make lab-up` dựng lab đầy đủ của mini-siem trên một máy trong dưới 5 phút, tự kiểm lab đúng thiết kế, và không đụng các dự án khác đang chạy trên máy. Đạt tiêu chí thoát 4.

**Blocked by:** None (can start immediately)

- [x] Kafka 3 broker KRaft, ClickHouse 26.3 LTS, PostgreSQL 18, Prometheus, Grafana, Jaeger; mọi image ghim digest; project name `mini-siem-lab`
- [x] Broker mặc định `min.insync.replicas=2`, `default.replication.factor=3`, `unclean.leader.election.enable=false`, mỗi broker một `broker.rack`
- [x] Cổng theo bảng cổng lab, với ClickHouse native đổi sang 19001 và Ingest HTTPS đổi sang 8444; mọi chỗ trong tài liệu nhắc hai cổng cũ đều sửa
- [x] Script kiểm lab độc lập, `make lab-up` gọi ở cuối: mọi dịch vụ healthy, nghe đúng cổng, đúng phiên bản; tạo topic thử rồi đọc cấu hình thật của topic (RF 3, `min.insync.replicas=2`); in tên từng kiểm và kết quả; mã thoát khác 0 khi hỏng
- [x] `make lab-up` in tổng thời gian; trên máy đã xoá image và volume của lab thì dưới 5 phút
- [x] `make lab-certs` sinh CA lab và chứng chỉ nguồn mẫu vào thư mục bị gitignore; `make lab-down` dọn container và volume
- [x] Điểm hỏng: dừng một broker thì script đỏ đúng ở broker đó; đổi một cổng thì script đỏ ở kiểm cổng. Ghi vào phần Comments

## Comments

- 12/12/2026: lab gồm Kafka 4.4.0 (3 broker KRaft, rack-1..3), ClickHouse 26.3.77.6 LTS, PostgreSQL 18.7, Prometheus 3.17.0, Grafana 13.4.0 (nhận sẵn Prometheus và Jaeger), Jaeger 2.23.0 (OTLP ở 14317/14318); mọi image ghim digest, mọi cổng chỉ nghe trên 127.0.0.1. Mật khẩu lab là giá trị công khai, liệt kê trong `config/known-public-secrets.txt`.
- Đo thời gian: sau khi xoá image và volume của lab (trừ image ClickHouse, đang được dự án khác dùng chung), `make lab-up` xong và xanh trong 123 giây; dựng lại khi đã có image: 26 giây.
- Lần chạy đầu, script báo `min.insync.replicas` là 1. Kafka thật ra đã đúng (broker có 2); lỗi nằm ở biểu thức của script, lấy giá trị mặc định ở cuối dòng `synonyms`. Đã sửa để chỉ đọc giá trị có hiệu lực ở đầu dòng.
- Điểm hỏng 1: dừng `kafka-2` thì script đỏ đúng ở broker đó: service `exited`, cổng 29092, broker 2 không có trong cụm, chỉ còn 2 rack, 3 partition thiếu ISR.
- Điểm hỏng 2: đổi cổng Grafana trong Compose sang 3002 thì script đỏ ở "cổng 3001 (grafana)" (và kiểm phiên bản Grafana, vì gọi qua cổng 3001). Đã khôi phục, lab xanh lại.
- `make lab-certs` sinh CA ECDSA P-256, chứng chỉ server `ingest.lab` và chứng chỉ client mẫu `acme/web01`; khoá quyền 600, thư mục gitignore; chạy lại thì giữ CA cũ. Nợ TD-07 đã vào sổ.
- gitleaks: allowlist đổi sang mẫu `(^|/)…` vì chế độ `dir` thấy đường dẫn tuyệt đối; script kiểm lab đọc mật khẩu ClickHouse từ biến môi trường trong container thay vì viết thẳng.
- 12/12/2026 (sau khi đóng): lab chuyển sang ClickHouse 26.8.62.8 LTS theo quyết định của ddevtk ở ticket 01; `make lab-up` xanh trong 25 giây khi đã có image.
