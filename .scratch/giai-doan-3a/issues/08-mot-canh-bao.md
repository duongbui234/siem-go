# 08: Xem và đóng một cảnh báo

**Status:** done
**Loại:** feat
**Khu vực:** web, api, alert
**Thiết kế:** mục 3.7 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/08-post-redirect-get.md`, POST rồi chuyển hướng, một hàm nghiệp vụ cho hai cửa, `http.Client` có `cookiejar` để đi hết luồng trong test

**What to build:** `/alerts/{id}` nói vì sao cảnh báo kêu, có nút nhận và form đóng với ba kết luận cùng ghi chú. REST và web gọi chung một hàm.

**Blocked by:** 07 (danh sách)

**Kiểm nhanh:** đóng một cảnh báo trên web, rồi `siemctl audit list -last 1`

- [x] `TestWeb_WorksWithoutScript`: đăng nhập, nhận, đóng chỉ bằng `http.Client`
- [x] Hai người đóng cùng lúc với hai kết luận khác nhau: người sau thấy câu nói ai đã đóng và là gì, không phải trang lỗi trần
- [x] Người có `viewer` không thấy nút, và gửi thẳng thì 403 kèm dòng `denied`
- [x] `TestAlerts_AllSourcesRequired_Nano16` cho URL, nhận và đóng trên web
- [x] `TestWeb_EvilStrings_T04` cho trang này, gồm ghi chú do người trực gõ
- [x] Câu truy vấn và khoảng giờ hiện dạng chữ để chép; không in lệnh shell dựng sẵn

## Comments

**28/12/2026.** Xong, trừ dòng `denied` của một người thiếu quyền: nó được ghi ở chỗ kiểm quyền chung và thuộc ticket 06 đang làm song song, nên phép khẳng định cho nó thêm lúc ghép. Phần còn lại của ô đó đã có test: `TestWeb_ViewerCannotTriage`.

- Test trên trang đặt tên `TestWeb_EvilStrings_Detail_T04`, vì `TestWeb_EvilStrings_T04` đã là của trang danh sách.
- Khác LLD: thân form đóng có trần riêng 13 KiB (8 KiB từ chối một ghi chú tiếng Việt đúng cỡ); `Mount` phải tách hai mux; LLD đã sửa cùng commit.
- Ai đã đóng đọc từ kiểm toán, đọc cả bảng: TD-47.
- Kiểm nhanh đã làm: đóng trên trình duyệt, `siemctl audit list` có dòng `truc-1 alert.close … 127.0.0.1`.

**28/12/2026, lúc ghép.** Phép khẳng định dòng `denied` cho form nhận trên web nằm ở `TestAudit_RefusalsReachTheLog`.
