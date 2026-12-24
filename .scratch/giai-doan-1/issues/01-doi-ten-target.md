# 01: Đổi tên target và khoá cấu hình; khoá lạ thành lỗi

**Status:** done
**Loại:** refactor
**Khu vực:** app, platform, ops
**Thiết kế:** mục 3.1, 4.4 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/01-cau-hinh-nghiem-ngat.md`, Thẻ struct và giải mã nghiêm ngặt, `go list`, refactor theo lỗi biên dịch

**What to build:** `siem-go -list-targets` in `ingest` và `jobs` thay cho `ingest-gateway` và `detection-scheduler`. Gõ sai một khoá trong tệp cấu hình thì chương trình không chạy và nêu đúng khoá đó, thay vì im lặng dùng mặc định.

**Blocked by:** không

**Kiểm nhanh:** `go test -race ./internal/app/... ./internal/platform/config/... && make docs-check`

- [x] `TestLoad_UnknownKeyRejected`: khoá bịa, khoá tên cũ `ingest.listen_addr`, khoá gõ sai `ingest.tls_crt`; chạy trên mã cũ trước và ghi lại rằng nó đỏ
- [x] Biến môi trường `SIEM_*` lạ chỉ cảnh báo trong log, không ghi giá trị; biến riêng của `siemctl` không bị cảnh báo
- [x] `TestConsumerGroups_Frozen`: `normalizer`, `event-sink`, `alert-case` không đổi
- [x] `TestTargets_MatchArchitectureDoc_F10`; bảng target ở `kien-truc.md` khớp mã
- [x] Lab, CI, `deploy/` và tài liệu không còn tên cũ, trừ chỗ kể lịch sử
- [x] `alertcase.*` để nguyên: đổi ở 1.7 cùng lúc target đó bị thay

## Comments

24/12/2026, xong.

**Đỏ trước.** `TestLoad_UnknownKeyRejected` chạy trên mã ở `58eeae3`, trước khi sửa: cả sáu ca đỏ, năm ca vì `Load(...) = nil`, ca "nhiều khoá lạ và một trường sai" vì lỗi chỉ nêu `log.level`.

**Lab.** `make test-integration` chạy trên container của lab đang bật. `make lab-up` trên máy này hỏng ở `migrate` vì volume còn topic 48 partition mà cấu hình cần 12; lỗi có từ trước ticket, chưa đụng vào dữ liệu.
