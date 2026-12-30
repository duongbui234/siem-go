# 47: Hồ sơ một máy, một người, một IP

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** dashboard, web
**Thiết kế:** mục 3B.8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/47-mot-gia-tri-mot-trang.md`, trang ghép từ vài câu tìm

**What to build:** Dòng thời gian, cảnh báo, thứ hay đi cùng; bấm vào giá trị ở mọi trang thì tới. "Lần đầu thấy" bổ sung ở ticket 55.

**Blocked by:** 46

**Kiểm nhanh:** từ một cảnh báo bấm vào IP: ra hồ sơ

- [x] Số tính theo quyền người xem
- [x] Giá trị độc trong đường dẫn không đổi câu truy vấn
- [x] Có trong `TestRoutes_EveryRouteDenied`

## Comments

**30/12/2026 (Claude):** đã làm trên nhánh `t3/ho-so`, xếp trên nhánh của ticket 46, nên chỉ vào `main` sau khi ADR-0067 được duyệt. Người cần bấm thử trên trình duyệt: từ một cảnh báo bấm vào địa chỉ. Khác bản mô tả hai điểm: chỗ trước đây bấm để lọc ô tìm vẫn giữ việc lọc (ô bảng thêm "lọc", chi tiết sự kiện thêm "hồ sơ"); chú giải biểu đồ đường chưa là liên kết. Biến bắt buộc được đứng dưới `OR`, coi là một phần của `required: true` ở ADR-0059.
