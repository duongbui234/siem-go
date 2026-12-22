# 01: Gỡ Kafka và đường ống cũ

**Status:** wontfix
**Loại:** refactor
**Khu vực:** ops, app
**Bài học:** `docs/bai-hoc/lat-cat-1/01-do-thi-import.md`, "Đồ thị import, và cách xoá mã mà không sợ"

**What to build:** Cây mã không còn dòng nào nói chuyện với Kafka. Binary có ba target mới `ingest`, `jobs`, `api`, tạm thời khởi động, báo sẵn sàng và tắt êm mà chưa làm việc gì. Lab dựng lên không có broker.

**Blocked by:** None (can start immediately)

- [ ] Xoá các gói và tệp ở dòng đầu bảng LLD mục 15; trước khi xoá, đối chiếu danh sách ca test ở `docs/plan.md` bước 4 còn đủ
- [ ] `errclass`, `config`, `testkit` bỏ nhánh Kafka; ca test tương ứng bị xoá cùng, các ca khác không đổi
- [ ] Phần của `alertcase` còn lại (`store`, `api`) vẫn biên dịch và test xanh, chưa nối vào target nào
- [ ] Bảng target: `ingest`, `jobs`, `api`; `-list-targets` in đúng ba tên; `-target=all` lên, `/readyz` 200, SIGTERM thì thoát mã 0
- [ ] `go mod tidy`; `go list -deps ./...` không còn `github.com/twmb/franz-go`; `depguard` cấm franz-go, sarama, confluent-kafka-go trong toàn repo (ADR-0013)
- [ ] Luật `depguard` theo container cũ thay bằng luật theo gói ở `docs/kien-truc.md` mục 3.3 cho các gói đang có
- [ ] Compose bỏ ba broker; `scripts/lab-topics.sh` và target `lab-topics` bị xoá; `lab-check.sh` bỏ phần Kafka và thử được ca đỏ; ghi thời gian `make lab-up` trước và sau vào Comments
- [ ] Bảng cổng ở `docs/plan.md` mục 7 bỏ dòng Kafka

## Comments

ddevtk chốt giữ Kafka (22/12/2026, ADR-0021). **Không gỡ Kafka.** Ticket này đóng, không làm.
