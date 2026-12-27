# 27: LLD 09 và phép thử của đợt 3

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** docs, detect, alert, web
**Thiết kế:** mục 3A.5, 3A.6 (lát c), 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [ADR-0047](../../../docs/adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** LLD 09 đủ để viết ticket 28 tới 44 mà không phải đoán, và câu SQL của nguội, của tín hiệu đã chạy thật.

**Blocked by:** 17 (trang một sự kiện); 25 (gom cả ngày)

**Kiểm nhanh:** `make docs-check`, rồi đọc mục "đã đo" của LLD 09

- [ ] DDL của luật, phiên bản, ngoại lệ, cột mới của cảnh báo và của kho chạy hai lần liền trên PostgreSQL 18.7 và ClickHouse 26.8, trên bản sao có dữ liệu cũ
- [ ] Câu nguội của ADR-0047 chạy thật với hai bên cùng ghi, đóng và thêm nguồn cùng lúc
- [ ] Đo giá của cửa sổ gối nhau ở 1.000 sự kiện mỗi giây với số luật dự kiến: `do-mat-khau` tính mỗi sự kiện năm lần
- [ ] Chốt chỗ kế hoạch để ngỏ: lệnh nào được dùng trong luật; `tests` trong tệp luật chạy lúc nào; quyền theo cột của `siem_app` ở bảng ngoại lệ; mật khẩu đầu tiên của người tạo trên web; số lần ngoại lệ chặn không đếm lại khi tính lại cửa sổ
- [ ] Nâng rồi quay lui: bản cũ đọc luật từ thư mục phải chạy được sau khi bảng luật đã có
- [ ] Mối đe doạ mới vào `docs/mo-hinh-de-doa.md`; ticket 28 tới 45 sửa cho khớp LLD
