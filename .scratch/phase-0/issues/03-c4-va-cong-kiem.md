# 03: C4 dạng mã và cổng kiểm

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** ops

**What to build:** Sơ đồ C4 mức 1 và 2 của mini-siem tồn tại dưới dạng Structurizr DSL, khớp HLD mục 6–7, và `make check` (cùng CI) đỏ khi sơ đồ không hợp lệ (F-10).

**Blocked by:** 01, 07

- [ ] Workspace có mức L1 (ngữ cảnh hệ thống) và L2 (container), tên phần tử khớp tên container ở HLD mục 7
- [ ] `make check` chạy `structurizr validate` bằng công cụ hoặc image đã ghim phiên bản
- [ ] Bằng chứng phá cố ý: một quan hệ trỏ tới phần tử không tồn tại thì `make check` đỏ; ghi vào phần Comments
- [ ] Bảng tài liệu bắt buộc trong `plan.md` cập nhật trạng thái D3
