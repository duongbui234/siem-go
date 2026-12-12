# 03: C4 dạng mã và cổng kiểm

**Status:** done
**Loại:** docs
**Khu vực:** ops

**What to build:** Sơ đồ C4 mức 1 và 2 của mini-siem tồn tại dưới dạng Structurizr DSL, khớp HLD mục 6–7, và `make check` (cùng CI) đỏ khi sơ đồ không hợp lệ (F-10).

**Blocked by:** 01, 07

- [x] Workspace có mức L1 (ngữ cảnh hệ thống) và L2 (container), tên phần tử khớp tên container ở HLD mục 7
- [x] `make check` chạy `structurizr validate` bằng công cụ hoặc image đã ghim phiên bản
- [x] Bằng chứng phá cố ý: một quan hệ trỏ tới phần tử không tồn tại thì `make check` đỏ; ghi vào phần Comments
- [x] Bảng tài liệu bắt buộc trong `plan.md` cập nhật trạng thái D3

## Comments

- 12/12/2026: `docs/kien-truc/workspace.dsl` có L1 (4 người, 7 hệ thống bên ngoài) và L2 (21 container: 18 container của mini-siem đúng tên HLD bảng 7.1, cộng Kafka, ClickHouse, PostgreSQL gắn thẻ "Kho"); mỗi container Go có thuộc tính `target` theo ADR-0005. Quan hệ đều có công nghệ; `structurizr inspect` chỉ còn hai mục "thiếu documentation, decisions" vì ADR nằm ở `docs/adr/` theo khuôn riêng, không nhập vào workspace.
- Công cụ: `structurizr/structurizr:2026.10.26` ghim digest (image `structurizr/cli` đã ngừng cập nhật từ 2025). `scripts/c4-check.sh` chạy `validate` rồi so tên container với HLD bảng 7.1; gắn vào `make docs-check`, nên chạy cả trong `make check` và CI.
- HLD sửa theo: thêm Kafka Bridge vào bảng 7.1 (đã có trên sơ đồ, sau 1.0); nhãn sơ đồ "Identity & Access", "Alert & Case Service" cho khớp tên.
- Phá cố ý 1: thêm quan hệ `archiver -> khongTonTai` thì `make docs-check` đỏ: `The destination element "khongTonTai" does not exist at line 192`.
- Phá cố ý 2: đổi tên container "Event Sink" thành "Event Writer" trong DSL thì đỏ: `< Event Writer`, `> Event Sink`. Khôi phục xong `make check` xanh.
