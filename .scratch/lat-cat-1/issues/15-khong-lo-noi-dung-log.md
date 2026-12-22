# 15: Không lộ nội dung log

**Status:** needs-triage
**Loại:** test
**Khu vực:** platform
**Bài học:** `docs/bai-hoc/lat-cat-1/15-slog-logvaluer.md`, "`slog.LogValuer`: kiểu dữ liệu tự biết che mình"

**What to build:** Máy chứng minh nội dung log và bí mật không lọt ra log, metric hay thông báo lỗi của chính siem-go (F-11, T-17, T-11).

**Blocked by:** 14

- [ ] Gửi chuỗi đánh dấu ngẫu nhiên ở mọi chỗ của đầu vào (tên đăng nhập, IP, thông điệp, khoá JSON, dòng rác) qua mọi đường lỗi: parser panic, kho từ chối dòng, kho chết, PostgreSQL chết, luật vượt trần
- [ ] Thu log mức DEBUG, `/metrics`, mọi thân phản hồi lỗi: không thấy chuỗi đánh dấu, token nguồn, token API, mật khẩu kho
- [ ] Đột biến có chủ ý: ghi thử một `RawLine` bằng `string(...)` thì test phải đỏ (làm tay một lần, ghi vào Comments)
- [ ] Danh sách chỗ nội dung log được phép đi ra (API cảnh báo, `siemctl query`) ghi vào `docs/mo-hinh-de-doa.md`

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
