# 39: Trang luật

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, detect
**Thiết kế:** mục 3A.6 (lát c) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.9, 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/39-form-va-loi-theo-dong.md`, giữ nguyên thứ người dùng gõ khi lưu hỏng; so hai phiên bản từng dòng

**What to build:** Ở `/rules`: xem luật nào đang làm gì, sửa YAML, bấm thử, xem bảng dự kiến rồi mới bật.

**Blocked by:** 37 (thử trên dữ liệu cũ); 38 (sức khoẻ của luật)

**Kiểm nhanh:** viết một luật mới từ đầu tới lúc bật, chỉ trên trình duyệt

- [ ] Ô YAML cùng khuôn với tệp luật; lưu hỏng thì chữ còn nguyên và chỉ đúng dòng sai
- [ ] Nút "bật cảnh báo" mở bảng số của ticket 37 trước khi đổi chế độ; dưới 7 ngày ghi nhận thì nhắc
- [ ] Trang nói "chắc chắn bắt đợt dài tới w trừ h", và cảnh báo về máy có 0 sự kiện ở luật "ít hơn N"
- [ ] Xem mọi phiên bản, ai sửa, khác gì bản trước; hai người cùng sửa thì người sau thấy bản mới
- [ ] Người thiếu `rules.publish` không thấy nút bật; gửi thẳng thì 403 kèm dòng kiểm toán
- [ ] `TestWeb_EvilStrings_T04`, chạy được khi tắt JavaScript, mở bằng trình duyệt thật
- [ ] Ô YAML điền sẵn `version` đã cộng một
