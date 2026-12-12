# 05: Normalizer và parser `sshd`

**Status:** done
**Loại:** feat
**Khu vực:** normalize

**What to build:** Bản ghi thô trên `ingest.raw` thành sự kiện OCSF trên `events.norm`: dòng `sshd` thành Authentication, bản ghi không parse được thành Base Event, bản ghi làm parser panic vào DLQ; không mất bản ghi khi sập giữa lô.

**Blocked by:** 02, 03

- [x] Parser `syslog3164`, `syslog5424`, `sshd` bằng Go; ghi TD-09 vào sổ nợ
- [x] Map OCSF 1.10.0 Authentication (3002): `user_name`, `src_ip`, `src_port`, `status_id`, `metadata.version = "1.10.0"`, `metadata.tenant_uid` từ khoá Kafka (`tenant.FromRecordKey`)
- [x] Golden test 20 dòng `sshd` mẫu; bản ghi hỏng thành Base Event (`class_uid = 0`, `siem.parse_error`, giữ `raw_data`)
- [x] Parser panic → DLQ `ingest.raw.dlq` với `stage = "normalize-panic"`, tiến trình chạy tiếp
- [x] Tính `storage_class`, `cold_at`, `expires_at` theo tenant; `time_suspect` khi thời gian ngoài khoảng hợp lý
- [x] Commit offset chỉ tới bản ghi cuối đã được xác nhận ở `events.norm`; giữ khoá `tenant_id|source_id`
- [x] Benchmark parser `sshd` làm số nền cho F-05
- [x] Test `integration`: produce vào `ingest.raw` → đọc `events.norm` thấy OCSF đúng

## Comments

**13/12/2026, Claude (tác giả).** Xong cả tám tiêu chí; chờ ddevtk duyệt.

Mã ở `internal/normalize/` (`normalize.go` hàm thuần `Normalizer.Process`, `service.go` target), `catalog/` (đọc tệp Registry YAML), `ocsf/`, `parsers/{syslog,sshd}`, `retention/`; target `normalizer` đăng ký trong `internal/app/targets.go`, cấu hình `normalizer.registry_file` (`SIEM_NORMALIZER_REGISTRY_FILE`). LLD 06-5 sửa cùng commit (Thay đổi 13/12/2026 (1)); TD-09 vào sổ nợ.

Bằng chứng:

- `make check` xanh; `make test-integration` xanh trên lab (`TestService_IngestRawToEventsNorm`: produce 3 dòng `sshd` và 1 envelope hỏng vào `ingest.raw` → 2 sự kiện 3002 và 1 Base Event trên `events.norm` đúng `event_id`, khoá `acme|web01`, `metadata.tenant_uid = acme`; 1 bản DLQ stage `normalize`; offset nhóm commit đúng 4).
- Golden: `internal/normalize/testdata/sshd.in` (20 dòng, RFC 5424 và 3164) → `sshd.golden.json`, đối chiếu tay: `metadata.uid` dòng 1 bằng fixture `675b1b9c…` của 06-1 mục 3.1; dòng 3164 `Dec 31` nhận ngày 25/11/2026 lùi về 2025 và gắn `time_suspect`; dòng NILVALUE lấy `received_at`; bốn dòng hỏng thành Base Event `syntax`. `TestProcess_SSHDFailedPassword` kiểm mapping 06-1 mục 5.2 bằng giá trị viết tay (time tính bằng `date -u`).
- Điểm hỏng đã thử: panic parser → DLQ `normalize-panic`, bản ghi sau vẫn chạy, log không chứa chuỗi đánh dấu (`_T17`); khoá sai, envelope hỏng, tenant envelope lệch khoá (T-01), `event_id` ngắn, nguồn lạ → DLQ; parser ghi `metadata.tenant_uid`, `siem.*` bị ghi đè hoặc xoá (`_T19`); tệp Registry sai → lỗi khởi động liệt kê đủ chỗ sai.
- Test bắt được lỗi thật: (1) giá trị `time` tôi tính tay sai, `date -u` xác nhận mã đúng; (2) cố ý commit thiếu bản ghi cuối lô → test integration đỏ "offset đã commit = 3, muốn 4"; (3) gitleaks bắt nhầm cặp giá trị mong đợi trong test (giao thức xác thực đứng trước tên máy) là khoá API, đổi thứ tự so sánh.
- Benchmark số nền F-05 (`go test -bench . ./internal/normalize/parsers/sshd/`, i7-12700H, go1.27.5): 5424 Failed ≈ 1,9 µs/dòng, 18 alloc; 3164 Accepted ≈ 2,2 µs/dòng, 17 alloc; dòng không phải xác thực ≈ 0,74 µs/dòng.

Đổi test có sẵn: `TestRun_RealTargetsStartAndStop` của `internal/app` không còn chạy `-target=all` vì normalizer cần Kafka và tệp Registry; nay chạy từng target còn rỗng, thêm `TestRun_NormalizerWithoutRegistryFileFails`. Kiểm `-target=all` chuyển sang E2E (ticket 10).

Câu hỏi cho ddevtk (không chặn):

1. Dòng `sshd` hợp lệ nhưng không phải xác thực (mở phiên, ngắt kết nối, khoảng một nửa traffic nền của `loggen`) đang thành Base Event `parse_error = "syntax"`, vì 06-1 mục 5.6 chỉ có `no_parser`, `syntax`, `timeout`, `panic`. Metric `siem_normalize_parse_errors_total` vì vậy cao ở traffic bình thường. Có thêm lý do riêng (ví dụ `unsupported`) không? Đó là đổi giá trị hợp đồng, cần ddevtk chốt.
2. Ticket 04 chạy song song có thể đặt khoá cấu hình khác cho tệp Registry; khi gộp nên dùng chung một khoá (ví dụ `registry.file`) cho gateway và normalizer.
3. Nguồn có trong khoá Kafka mà không có trong tệp Registry của Normalizer đang vào DLQ (không có gói lưu trữ thì không tính được `expires_at`). Nếu muốn mặc định một gói thay vì DLQ thì cần quyết định.
