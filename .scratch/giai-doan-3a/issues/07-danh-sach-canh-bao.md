# 07: Danh sách cảnh báo

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, alert, api
**Thiết kế:** mục 3.7, 5 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/07-mau-long-nhau.md`, mẫu lồng nhau và mảnh trang dùng chung, `io.Writer` lọc ký tự trên đường ra, JavaScript nhỏ dưới CSP không nội tuyến

**What to build:** `/alerts` có ba thẻ kèm số đếm, 50 dòng mỗi trang, tự cập nhật mỗi 15 giây. Người chỉ xem vài nguồn thấy đúng phần của họ.

**Blocked by:** 05 (đăng nhập)

**Kiểm nhanh:** `bin/loggen` với kịch bản dò mật khẩu, nhìn cảnh báo tự hiện ra trong 15 giây sau khi luật kêu

- [ ] `TestWeb_EvilStrings_T04` cho trang này: `<script>`, dấu nháy, `javascript:`, U+2028, U+202E, ESC, NUL; đọc lại bằng `x/net/html`
- [ ] `TestSession_PassiveDoesNotExtend`: màn hình bỏ quên hết hạn sau 60 phút
- [ ] `TestAlerts_AllSourcesRequired_Nano16` cho số đếm trên thẻ
- [ ] Số đếm dừng ở 1.000 và hiện `999+`; đo lại trên 200.000 cảnh báo
- [ ] Tắt JavaScript vẫn xem và lật trang được; hết phiên giữa lúc tự cập nhật thì về trang đăng nhập
- [ ] Mở bằng trình duyệt thật, cả màn hẹp
