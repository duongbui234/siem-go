# 08: Xem và đóng một cảnh báo

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, alert
**Thiết kế:** mục 3.7 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/08-post-redirect-get.md`, POST rồi chuyển hướng, một hàm nghiệp vụ cho hai cửa, `http.Client` có `cookiejar` để đi hết luồng trong test

**What to build:** `/alerts/{id}` nói vì sao cảnh báo kêu, có nút nhận và form đóng với ba kết luận cùng ghi chú. REST và web gọi chung một hàm.

**Blocked by:** 07 (danh sách)

**Kiểm nhanh:** đóng một cảnh báo trên web, rồi `siemctl audit list -last 1`

- [ ] `TestWeb_WorksWithoutScript`: đăng nhập, nhận, đóng chỉ bằng `http.Client`
- [ ] Hai người đóng cùng lúc với hai kết luận khác nhau: người sau thấy câu nói ai đã đóng và là gì, không phải trang lỗi trần
- [ ] Người có `viewer` không thấy nút, và gửi thẳng thì 403 kèm dòng `denied`
- [ ] `TestAlerts_AllSourcesRequired_Nano16` cho URL, nhận và đóng trên web
- [ ] `TestWeb_EvilStrings_T04` cho trang này, gồm ghi chú do người trực gõ
- [ ] Câu truy vấn và khoảng giờ hiện dạng chữ để chép; không in lệnh shell dựng sẵn
