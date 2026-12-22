# 11: Cảnh báo: kho và API

**Status:** needs-triage
**Loại:** feat
**Khu vực:** alert, api
**Bài học:** `docs/bai-hoc/lat-cat-1/11-servemux-va-upsert.md`, "`ServeMux`, middleware, và upsert đọc bằng con số"

**What to build:** Người dùng liệt kê, xem, nhận và đóng cảnh báo kèm kết luận qua REST. Ghi cùng một cảnh báo nhiều lần chỉ có một dòng và số đếm không lùi.

**Blocked by:** 02, 03

- [ ] `alert.Store.Upsert` theo LLD mục 10.1; chuỗi 12, 31, 31, 20 cho tạo, tăng, không đổi, không đổi (`_INV05`)
- [ ] 20 goroutine cùng upsert một khoá với số đếm khác nhau: một dòng, số đếm lớn nhất
- [ ] `entity_value` có NUL và byte không phải UTF-8 lưu được (`_T26`)
- [ ] API đúng mục 10.3; golden cho một cảnh báo và danh sách (F-08); bảng test mọi cặp (trạng thái, hành động)
- [ ] Xác thực trước định tuyến; hai header 401; tham số lạ 400; con trỏ của bộ lọc khác, hết hạn, sửa một ký tự: 400
- [ ] Địa chỉ không phải loopback: thoát mã 2 (`_T21`)
- [ ] Migration bỏ schema và role `alertcase`; xoá `internal/alertcase`, `internal/tenant`, `ids.SignalID` và phần `depguard` của chúng
- [ ] Target `api` chạy; TD-04 cập nhật mô tả (không còn tenant), trả ở bước 5

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
