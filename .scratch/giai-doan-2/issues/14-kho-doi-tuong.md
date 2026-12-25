# 14: Kho đối tượng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, siemctl, ops
**Thiết kế:** mục 3.10 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/14-io-readseeker.md`, `io.ReadSeeker` để gửi lại được, `x509.CertPool` riêng cho lab

**What to build:** Khai một bucket thì `siemctl archive status` nói nó dùng được hay không; bucket không giữ phiên bản hay không có khoá chống xoá thì bị từ chối kèm lý do. Lab có sẵn một kho đối tượng để thử.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration -run 'T34|ArchiveStatus' ./internal/...`

- [ ] Lab có SeaweedFS ở 8334, TLS, ba khoá; `lab-check.sh` kiểm; image ghim phiên bản
- [ ] `TestCheck_RefusesUnlockedBucket_T34`: không phiên bản, không khoá, hạn dưới 365 ngày: ba ca
- [ ] `TestS3_OriginalSurvives_T34`: ghi đè, xoá không phiên bản, xoá đúng phiên bản, đòi bỏ qua governance, rút hạn; chạy được với một bucket ngoài lab bằng cấu hình
- [ ] Mã sản phẩm không có hàm xoá; `depguard`: chỉ `platform/s3x` import `minio-go`
- [ ] Khoá không lọt vào log hay câu lỗi (T-11)
- [ ] Khai thiếu một khoá `archive.*` thì mã thoát 2, nêu tên khoá; chưa khai gì thì `archive status` nói "chưa bật"

## Comments
