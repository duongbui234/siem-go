# 14: Kho đối tượng

**Status:** done
**Loại:** feat
**Khu vực:** platform, siemctl, ops
**Thiết kế:** mục 3.10 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/14-io-readseeker.md`, `io.ReadSeeker` để gửi lại được, `x509.CertPool` riêng cho lab

**What to build:** Khai một bucket thì `siemctl archive status` nói nó dùng được hay không; bucket không giữ phiên bản hay không có khoá chống xoá thì bị từ chối kèm lý do. Lab có sẵn một kho đối tượng để thử.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration -run 'T34|ArchiveStatus' ./internal/...`

- [x] Lab có SeaweedFS ở 8334, TLS, ba khoá; `lab-check.sh` kiểm; image ghim phiên bản
- [x] `TestCheck_RefusesUnlockedBucket_T34`: không phiên bản, không khoá, hạn dưới 365 ngày: ba ca
- [x] `TestS3_OriginalSurvives_T34`: ghi đè, xoá không phiên bản, xoá đúng phiên bản, đòi bỏ qua governance, rút hạn; chạy được với một bucket ngoài lab bằng cấu hình
- [x] Mã sản phẩm không có hàm xoá; `depguard`: chỉ `platform/s3x` import `minio-go`
- [x] Khoá không lọt vào log hay câu lỗi (T-11)
- [x] Khai thiếu một khoá `archive.*` thì mã thoát 2, nêu tên khoá; chưa khai gì thì `archive status` nói "chưa bật"

## Comments

**25/12/2026, Claude:** xong, tất cả trên SeaweedFS 4.59; **chưa thử Backblaze** (ticket 15). Khác hoặc rõ hơn LLD, đã ghi vào mục 3.10: `Put` gửi cả tệp trong một yêu cầu, so `size` trước khi gửi, và coi "không có mã phiên bản" là lỗi; `Get` bắt buộc có phiên bản; `Versions` bị huỷ giữa chừng thì kết thúc bằng lỗi; `ErrUnprotected` tách khỏi "không hỏi được kho"; thêm khoá `archive.ca_file`. Khoá của `jobs` cần thêm quyền đọc cấu hình khoá chống xoá.

Khai dở `archive.*` thì chỉ `jobs` và `archive status` thoát mã 2. Lệnh khác không đòi, để `siemctl query` không phải cầm khoá của bản lưu.

Lab có thêm hai bucket (`siem-go-archive`, `siem-go-pg`), dựng bằng `scripts/lab-s3.sh`, và một khoá đọc `age` công khai để ticket 16 dùng. `age` 1.4.0 mặc định sinh khoá hậu lượng tử dài khoảng 2.000 ký tự; lab dùng loại X25519 ngắn như LLD. Ticket 16 và 20 cần chốt loại nào cho bản cài thật.

Bài T-34 cũng đã chạy với một bucket chỉ khai bằng `SIEM_TEST_S3_*`, trên cùng SeaweedFS. Đối chứng là `TestS3_UnlockedOriginalDies_T34`: trên bucket giữ phiên bản mà không khoá, khoá của `jobs` xoá được bản gốc thật.

Soát lại cùng ngày, tìm ra và đã sửa:

- Bài T-34 vẫn xanh khi kẻ tấn công cầm khoá sai, tức là khi chưa lệnh nào được thử. Nay kẻ tấn công phải đọc được bản gốc trước, và "bị từ chối" phải là câu trả lời của kho.
- Kho nói 200 mà thân hỏng thì câu lỗi chép chữ của máy chủ. HTTP 501 và cổng không nói TLS bị xếp là "đợi rồi thử lại".
- Ba chỗ phá mà không bài nào đỏ: hạn khoá tính theo năm, khoá thiếu quyền đọc cấu hình khoá chống xoá, giờ của phiên bản. Nay đều có bài.
- Shell đã chạy `make lab-env` thì các bài e2e dựng tiến trình `jobs` đỏ, vì chỉ còn `SIEM_ARCHIVE_SECRET_KEY` trong môi trường là khai dở.
- LLD nói thư viện tự bỏ cuộc sau 5 giây. Kho im lặng thì không phải: 130 giây mới hỏi 3 lần. Người gọi phải đặt hạn.

`archive status` không thử ghi, vì tệp thử sẽ bị khoá 12 tháng. Khoá thiếu quyền ghi chỉ lộ ra ở lần xuất đầu.

Trong lúc làm, `make -n lab-up` đã dựng lại thật ClickHouse, Prometheus và Grafana của lab: `make` vẫn chạy dòng có `$(MAKE)` dù có `-n`. Dữ liệu còn nguyên. Đã sửa `Makefile` để `-n` chỉ in.
