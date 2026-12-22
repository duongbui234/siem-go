# 03: Lược đồ mới và migration

**Status:** needs-triage
**Loại:** feat
**Khu vực:** storage, siemctl
**Bài học:** `docs/bai-hoc/lat-cat-1/03-embed-va-migration.md`, "`embed`, `io/fs` và migration"

**What to build:** `siemctl migrate up` tạo bảng `events` với hai tài khoản ClickHouse, và schema `siem` với role `siem_app` trong PostgreSQL. `down` rồi `up` lại cho cùng kết quả.

**Blocked by:** 01

- [ ] DDL đúng LLD mục 7.1, 7.2, 11; lab cũ phải `make lab-down` một lần, ghi trong thân commit
- [ ] Bỏ schema `detection`; giữ `alertcase` cho tới ticket 11
- [ ] Biến môi trường của `migrate`: bốn mật khẩu `SIEM_PASSWORD_SIEM_WRITER`, `_SIEM_READER`, `_SIEM_APP`, `_SVC_ALERTCASE` (dòng cuối biến mất ở ticket 11); `make migrate` đặt sẵn cho lab
- [ ] `chquery.Query` bỏ tenant; lỗi đọc phân loại được bằng `errclass`; mã 158 và 396 thuộc nhóm Data
- [ ] Test quyền (`_T12`): writer không `SELECT` được, reader không `INSERT` được, `siem_app` không `CREATE TABLE` được, reader không đổi được `result_overflow_mode`
- [ ] Test: một INSERT trải 365 ngày thành công; kết quả hơn 1.000.001 dòng báo lỗi, không bị cắt
- [ ] Test: hai INSERT cùng token chỉ ra một bản
- [ ] `make migrate-check` xanh với lược đồ mới

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
