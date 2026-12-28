# 44: Kênh thông báo, Teams, tin đã gửi

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, notify, siemctl
**Thiết kế:** mục 3A.6 (lát c) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); TD-40, ca nano số 18, G2-7. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/44-them-mot-kenh.md`, thêm một cài đặt của interface có sẵn; dọn theo lô có điều kiện

**What to build:** Thêm, thử, tắt một kênh trên `/admin`; gửi được sang Microsoft Teams; tra được tin nào đã đi, tin nào hỏng và vì sao. Hộp thư chờ không phình mãi.

**Blocked by:** 43 (trang người và kiểm toán)

**Kiểm nhanh:** thêm một kênh, bấm "gửi thử", thấy nó trong danh sách tin đã gửi

- [ ] Đổi địa chỉ của kênh thì phải nhập lại bí mật (ca nano số 18); bí mật không bao giờ hiện lại
- [ ] Teams qua máy chủ giả: nội dung, lỗi, chậm, bị giới hạn. Chưa thử với Teams thật thì tài liệu ghi vậy
- [ ] Quy tắc chặn địa chỉ nội bộ của 2.8 áp cho kênh tạo trên web như cho `siemctl`
- [ ] `TestOutbox_Cleanup_TD40`: `siemctl migrate up` xoá tin quá 90 ngày mà sự cố đã đóng, hay cảnh báo đã qua hạn chạy bù; tin còn cần để chống gửi trùng thì giữ. TD-40 chuyển sang "Đã trả"
- [ ] Nâng bản cài có hộp thư lớn: dọn theo lô, không khoá bảng lâu
- [ ] `TestWeb_EvilStrings_T04` với nội dung tin lấy từ log
- [ ] Kênh `teams`: cả địa chỉ là bí mật, chỉ hiện tên máy
- [ ] Dọn theo lô 5.000 dòng
