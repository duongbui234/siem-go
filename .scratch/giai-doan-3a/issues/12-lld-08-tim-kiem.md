# 12: LLD 08 và phép thử của đợt 2

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** docs, query, storage, search
**Thiết kế:** mục 3A.1, 3A.4, 6, 8 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0033](../../../docs/adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** LLD 08 đủ để viết ticket 13 tới 25 mà không phải đoán, và mọi con số thiết kế dựa vào đều đã đo trên máy này.

**Blocked by:** 10 (múi giờ)

**Kiểm nhanh:** `make docs-check`, rồi đọc mục "đã đo" của LLD 08

- [ ] Phép thử 3 của mục 8: 1.000 mẫu RE2, 10.000 chuỗi có dấu và byte hỏng, Go so với ClickHouse 26.8. Lệch nhiều thì `=~` tính ở Go
- [ ] Dữ liệu đo: 86 triệu sự kiện ở database riêng của lab. Nạp 5 triệu trước; quá 0,3 GB mỗi triệu thì dừng và hỏi. Còn dùng ở ticket 25, nên ghi rõ lệnh sinh lại và lệnh xoá
- [ ] Phép thử 10: RAM của ClickHouse khi 4 câu nặng chạy cùng lúc ở lab, và 2 câu với ClickHouse 3 GB, trong lúc đang nhận log. Luật trễ thì hạ trần mỗi câu
- [ ] Bộ 20 câu của NFR-21 nằm trong repo, đúng cơ cấu ở mục 7 của kế hoạch, gồm cả câu không lọc trên 24 giờ
- [ ] Giải được hai chỗ dễ sai của đếm nhanh: dòng tới sau lúc xét, và dòng không ghi giờ nằm ở hai giờ khác nhau. Không giải được thì dừng ticket 24, 25 và nói riêng
- [ ] DDL của khoá API, tìm kiếm, kết quả, câu đã lưu chạy hai lần liền trên PostgreSQL 18.7; quyền của từng role thử bằng đăng nhập thật
- [ ] Chốt chỗ kế hoạch để ngỏ: ai dọn kết quả cũ, kết quả mất vì PostgreSQL sập trông thế nào, tra một `event_id` ra sao để không quét cả kho, bản cài cũ còn khai `api.token` lên bản mới thế nào
- [ ] Mối đe doạ mới vào `docs/mo-hinh-de-doa.md`; ticket 13 tới 26 sửa cho khớp LLD, dòng Thiết kế trỏ vào đúng mục của nó
