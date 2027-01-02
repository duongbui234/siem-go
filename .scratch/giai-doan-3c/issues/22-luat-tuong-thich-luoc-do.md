# 22: Lược đồ chỉ được thêm, xoá phải nêu phiên bản, và tiến trình biết lược đồ quá cũ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** migrations, platform, app
**Thiết kế:** mục 3C.5 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0069](../../../docs/adr/0069-hai-phien-ban-chay-lan.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/22-expand-contract.md`, thêm trước, xoá sau: giống đổi cột với TypeORM khi nhiều bản NestJS đang chạy

**What to build:** Luật của ADR-0069 được máy kiểm thay vì nhớ bằng đầu, và viết vào `docs/quy-tac-code.md`. Migration không giữ cả hệ thống chờ: 5 giây không lấy được khoá thì thất bại sạch.

**Blocked by:** 16

**Kiểm nhanh:** viết thử một migration `DROP COLUMN` không ghi phiên bản: `make check` đỏ

- [ ] `TestMigrations_UpOnlyAdds` thêm ba ca: `NOT NULL` không mặc định thì đỏ; xoá có ghi phiên bản đã thôi dùng thì qua; xoá không ghi thì đỏ
- [ ] Migration gặp khoá đang bị giữ: thất bại sau 5 giây, chạy lại được, truy vấn khác không bị giữ lâu hơn
- [ ] Lược đồ cũ hơn mức cần: tiến trình không khởi động và nói phải chạy `siemctl migrate up`. Lược đồ mới hơn: vẫn chạy
- [ ] PostgreSQL chết lúc `ingest` khởi động: không kiểm được thì vẫn nhận log (INV-15)
