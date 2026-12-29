# 05: Đọc tệp parser YAML thành chương trình chạy được

**Status:** done
**Loại:** feat
**Khu vực:** normalize
**Thiết kế:** [LLD 11](../../../docs/thiet-ke/11-noi-dung-va-cai-dat.md) mục 3.1 tới 3.3
**Bài học:** `docs/bai-hoc/giai-doan-3b/05-bien-dich-thanh-closure.md`, biên dịch cấu hình thành closure

**What to build:** `decl.Compile(src)` cho ra `*Program` bất biến thoả interface `Parser`: bộ đọc `syslog`, ca, `regex` và các điều kiện, `map`, `as`, `split`, `from`, `const`, `class`, `activity`, `core`. Lỗi chỉ đúng dòng của tệp.

**Blocked by:** 01

**Kiểm nhanh:** `go test ./internal/normalize/decl/`

- [x] Khoá YAML lạ, trường OCSF lạ, tên nhóm regex không có, alias YAML: lỗi lúc biên dịch kèm số dòng
- [x] Trần của tệp parser (64 KiB, 200 ca, 3 bộ đọc) có test ở đúng biên
- [x] `Program` dùng được từ nhiều goroutine, test chạy với `-race`
- [x] `FuzzDeclCompile`: YAML bất kỳ không panic
