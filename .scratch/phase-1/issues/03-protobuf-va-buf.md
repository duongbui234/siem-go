# 03: Protobuf và `buf`

**Status:** done
**Loại:** feat
**Khu vực:** platform

**What to build:** Hợp đồng trên bus Kafka (`ingest`, `event`, `alert`, `signal`, `dlq`) có mã Go sinh sẵn và được CI bảo vệ, để mọi target trao đổi bằng cùng một kiểu và không ai đổi số trường mà không biết (F-08 phần protobuf).

**Blocked by:** None (can start immediately)

- [x] Tệp `.proto` theo 06-1 mục 4 và 06-10 mục 3.1 (gồm `CHANNEL_OTLP_HTTP = 8`, `ORIGIN_RISK_RULE = 6`, `Alert` trường 20–23), `go_package` dưới `gen/siem/...`
- [x] `buf lint` STANDARD xanh; `buf breaking` so với `main` trong CI
- [x] Mã sinh vào `gen/` và được commit; CI sinh lại và đỏ khi có diff
- [x] Điểm hỏng: đổi số một trường trên nhánh thử thì `buf breaking` đỏ; ghi vào Comments
- [x] `make check` gọi các kiểm này để máy và CI giống nhau

## Comments

- 13/12/2026: năm tệp `api/proto/siem/{ingest,event,alert,dlq,signal}/v1/*.proto` lấy nguyên khối từ 06-1 mục 4 và 06-10 mục 3.1 (có `CHANNEL_OTLP_HTTP = 8`, `ORIGIN_RISK_RULE = 6`, `Alert` 20–23), thêm comment đầu tệp. `buf lint` STANDARD xanh không phải sửa gì.
- Công cụ ghim trong `tools/go.mod`: `buf` v1.74.0, `protoc-gen-go` v1.36.12. Không lấy `buf` v1.76.0 (mới nhất) vì nó kéo `google.golang.org/protobuf` v1.37.0-rc.1; v1.75.0 kéo bản pseudo. `scripts/proto-check.sh` đỏ khi bản protobuf của `tools/go.mod` (generator) lệch `go.mod` (runtime).
- `make proto` (`scripts/proto-check.sh`), nằm trong `make check` trước `vet`: `buf lint`; `buf breaking` mức `FILE`; sinh lại vào thư mục tạm rồi `diff -r` với `gen/` của cây làm việc (máy dev đã `make proto-gen` mà chưa commit vẫn xanh; CI có cây làm việc = commit nên bắt được `gen/` cũ). `make proto-gen` sinh lại `gen/`, `clean: true` để tệp của proto đã xoá không sót.
- Lệch spec, đã ghi vào 06-1 (Thay đổi 13/12/2026 (1)) và quy-trinh-ky-thuat mục 3.3: CI chạy sau khi push lên `main`, lúc đó `main` là HEAD nên so với `main` luôn xanh. CI đặt `PROTO_AGAINST_REF = github.event.before`; máy dev không đặt thì so với `main`. Ref toàn số 0 (push tạo nhánh) hay rỗng (`workflow_dispatch`) quay về `main`; ref không tồn tại thì đỏ chứ không bỏ qua. Commit này đưa `api/proto` vào lần đầu nên `buf breaking` báo bỏ qua đúng một lần.
- Điểm hỏng đã thử:
  - Đổi `DeadLetter.error` từ số 7 thành 70 (đã sinh lại `gen/`), `PROTO_AGAINST_REF=HEAD scripts/proto-check.sh`: `dlq.proto:14:1:Previously present field "7" with name "error" on message "DeadLetter" was deleted.`, mã thoát 100. Chạy được cả trong git worktree (`.git` là tệp).
  - Thêm `string extra = 10;` vào `dlq.proto` mà không sinh lại: `diff -r` in khác biệt, `HỎNG gen/ lệch với api/proto`, mã thoát 1.
  - Đổi `SEVERITY_INFO` thành `severity_info`: `buf lint` đỏ (thiếu tiền tố, không UPPER_SNAKE_CASE).
  - `PROTO_AGAINST_REF=deadbeef`: đỏ `không tìm thấy commit`.
- `make check` xanh (gồm `proto`, golangci-lint bỏ qua `^gen/`, actionlint, zizmor cho `env` mới của CI). Không có test integration.
