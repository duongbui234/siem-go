# 22: Kho làm phần lọc, chọn cột và sắp xếp

**Status:** ready-for-agent
**Loại:** perf
**Khu vực:** storage, query, search
**Thiết kế:** mục 3A.4 (bảng ClickHouse làm, bảng chỗ lệch) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.8
**Bài học:** `docs/bai-hoc/giai-doan-3a/22-dich-cay-sang-sql.md`, dịch cây cú pháp sang SQL có tham số; đọc `EXPLAIN` để biết chỉ mục có được dùng

**What to build:** Câu lọc và "100 dòng mới nhất" trên cả ngày trả về trong vài giây, vì ClickHouse chỉ đọc cột cần và tự sắp. Trang nói rõ đường tính nào đã chạy.

**Blocked by:** 18 (phép so); 20 (lệnh trên từng dòng)

**Kiểm nhanh:** chạy cùng một câu có `sort` và `head` trước và sau ticket, so thời gian và số dòng kho đã đọc

- [ ] Tìm chữ trong log gốc dùng chỉ mục chữ đang có; test đọc `EXPLAIN` để khoá điều đó
- [ ] Mẫu regex thêm `(?-s)` khi dịch; dòng có byte không phải UTF-8 thì Go xét lại (theo kết quả phép thử 3)
- [ ] Phép so nào chưa có ca so hai đường xanh thì không được đẩy; danh sách nằm ở một chỗ trong mã
- [ ] `TestTwoPaths_Filter_INV08`: mọi phép so, dữ liệu ngẫu nhiên có trường thiếu, mảng, boolean, chữ có dấu, byte hỏng
- [ ] Giá trị người dùng gõ chỉ đi bằng tham số, không nối vào chuỗi SQL; điều kiện nguồn vẫn có ở mọi câu
