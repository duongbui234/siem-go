# 05: Đọc tệp parser YAML thành chương trình chạy được

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/05-bien-dich-thanh-closure.md`, biên dịch cấu hình thành closure

**What to build:** `decl.Compile(src)` cho ra `*Program` bất biến thoả interface `Parser`: bộ đọc `syslog`, ca, `regex` và các điều kiện, `map`, `as`, `split`, `from`, `const`, `class`, `activity`, `core`. Lỗi chỉ đúng dòng của tệp.

**Blocked by:** 01

**Kiểm nhanh:** `go test ./internal/normalize/decl/`

- [ ] Khoá YAML lạ, trường OCSF lạ, tên nhóm regex không có, alias YAML: lỗi lúc biên dịch kèm số dòng
- [ ] Trần của tệp parser (64 KiB, 200 ca, 3 bộ đọc) có test ở đúng biên
- [ ] `Program` dùng được từ nhiều goroutine, test chạy với `-race`
- [ ] `FuzzDeclCompile`: YAML bất kỳ không panic
