# 15: Thử Backblaze thật

**Status:** ready-for-human
**Loại:** test
**Khu vực:** ops
**Thiết kế:** mục 3.10, 11 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Biết sớm Backblaze có giữ được bản gốc trước khoá của `jobs` không, trước khi viết phần xuất dựa vào nó. Trả lời rủi ro 7 của kế hoạch.

**Blocked by:** 14 (Kho đối tượng)

**Kiểm nhanh:** khai `SIEM_TEST_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_ACCESS_KEY`, `_SECRET_KEY`, rồi `go test -tags integration -v -run TestS3_OriginalSurvives_T34 ./internal/platform/s3x`. Bài gọi `Check` trước và in kho làm theo hay từ chối từng lệnh

- [ ] **Cần ddevtk:** tài khoản Backblaze B2 có xác thực hai bước, hai bucket, các khoá; nhập qua ô riêng, không dán vào chat
- [ ] `TestS3_OriginalSurvives_T34` và phép kiểm bucket đạt với khoá không có `deleteFiles`
- [ ] Khoá đó có đọc được cấu hình khoá chống xoá không; không thì ghi cách kiểm khác vào LLD
- [ ] pgBackRest tạo kho, sao lưu và bỏ bản quá hạn được trên bucket thứ hai
- [ ] Kết quả ghi vào `docs/nghien-cuu/`; không đạt thì dừng 16, 19 và đổi nhà theo ADR-0044

## Comments
