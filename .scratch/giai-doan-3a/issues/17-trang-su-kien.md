# 17: Từ cảnh báo tới đúng log gốc

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, search, alert
**Thiết kế:** mục 3A.6 (lát b) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); F-07, T-04. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/17-trinh-duyet-that.md`, điều khiển trình duyệt thật trong test Go; một liên kết mang đủ ngữ cảnh để kho không phải quét

**What to build:** Bấm "xem sự kiện" trên một cảnh báo thì ra đúng những log đã làm nó kêu. Bấm một dòng thì thấy trường đã chuẩn hoá cạnh log gốc, và bấm một giá trị để lọc tiếp.

**Blocked by:** 16 (trang tìm kiếm); 18 (`STARTSWITH`, cho thực thể bị cắt)

**Kiểm nhanh:** mở một cảnh báo dò mật khẩu, bấm "xem sự kiện", đếm số dòng, so với số trên cảnh báo

- [ ] Nút trên cảnh báo mở đúng câu truy vấn với đúng khoảng giờ; số sự kiện bằng số trên cảnh báo
- [ ] Sự kiện ngoài phạm vi nguồn là 404; một `event_id` có hai dòng trong kho hiện một lần (INV-11)
- [ ] Liên kết tới một sự kiện mang theo giờ của nó, nên kho không quét cả 90 ngày; có test đọc số dòng kho đã đọc
- [ ] `TestWeb_EvilStrings_T04` với log gốc có `<script>`, U+202E, ESC, byte hỏng, dòng 64 KiB
- [ ] `TestE2E_BrowserPath`: trình duyệt thật đăng nhập, mở cảnh báo, xem sự kiện, đóng kèm kết luận; mỗi thao tác một dòng kiểm toán. Đây là phần tự động của bài thoát 1
