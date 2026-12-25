# 15: Thử Backblaze thật

**Status:** done
**Loại:** test
**Khu vực:** ops
**Thiết kế:** mục 3.10, 11 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Biết sớm Backblaze có giữ được bản gốc trước khoá của `jobs` không, trước khi viết phần xuất dựa vào nó. Trả lời rủi ro 7 của kế hoạch.

**Blocked by:** 14 (Kho đối tượng)

**Kiểm nhanh:** khai `SIEM_TEST_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_ACCESS_KEY`, `_SECRET_KEY`, rồi `go test -tags integration -v -run TestS3_OriginalSurvives_T34 ./internal/platform/s3x`. Bài gọi `Check` trước và in kho làm theo hay từ chối từng lệnh

- [x] **Cần ddevtk:** tài khoản Backblaze B2 có xác thực hai bước, hai bucket, các khoá; nhập qua ô riêng, không dán vào chat
- [x] `TestS3_OriginalSurvives_T34` và phép kiểm bucket đạt với khoá không có `deleteFiles`
- [x] Khoá đó có đọc được cấu hình khoá chống xoá không; không thì ghi cách kiểm khác vào LLD
- [x] pgBackRest tạo kho, sao lưu và bỏ bản quá hạn được trên bucket thứ hai
- [x] Kết quả ghi vào `docs/nghien-cuu/`; không đạt thì dừng 16, 19 và đổi nhà theo ADR-0044

## Comments

**26/12/2026, Claude:** đạt, không phải đổi nhà. Số liệu ở [báo cáo](../../../docs/nghien-cuu/2026-12-26-thu-backblaze.md).

- Khoá của `jobs` không có `deleteFiles`: đè và ẩn được, xoá đúng phiên bản hay rút hạn đều bị từ chối, bản gốc luôn tải về được. Nó đọc được cấu hình khoá chống xoá nên `Check` đạt.
- pgBackRest cũng không cần `deleteFiles`. Thiết kế cũ cho khoá đó quyền xoá; nay không cho, nên kẻ lấy được khoá không xoá hẳn được bản cũ trong 30 ngày.
- Trang web của Backblaze không chọn được từng quyền; hai bucket và ba khoá tạo bằng API.
- Chưa thử: quy tắc 30 ngày xoá thật, tệp cỡ thật (ticket 22).
