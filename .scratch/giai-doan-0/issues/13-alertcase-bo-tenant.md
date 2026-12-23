# 13: `alertcase` bỏ tenant

**Status:** ready-for-agent
**Loại:** refactor!
**Khu vực:** alertcase
**Thiết kế:** mục 3.11, 4.2 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/13-giao-dich-pgx.md`, Giao dịch, `ON CONFLICT`, ràng buộc hoãn

**What to build:** Cảnh báo được lưu và đọc theo mã cảnh báo mới, không còn khái niệm tenant ở bảng, API và topic `alert`.

**Blocked by:** 07, 09

**Kiểm nhanh:** `go test -race -tags integration ./internal/alertcase/...`

- [ ] Khoá chính là mã cảnh báo; khoá của bản ghi trong topic `alert` cũng vậy
- [ ] Phát lại cùng một tín hiệu không tăng số đếm (INV-05)
- [ ] API và cấu hình không còn chỗ khai tenant
- [ ] Các test về tách tenant bị bỏ đúng danh sách trong spec; phần còn lại xanh

## Comments
