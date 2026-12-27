# 16: Trang tìm kiếm

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, search
**Thiết kế:** mục 3A.6 (lát b) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.4
**Bài học:** `docs/bai-hoc/giai-doan-3a/16-fetch-va-khong-javascript.md`, nâng dần: trang chạy được khi tắt JavaScript rồi mới thêm `EventSource`; bảng có cột không biết trước trong `html/template`

**What to build:** Gõ câu ở `/search`, chọn khoảng giờ, xem thanh tiến độ, huỷ, đọc bảng kết quả, lật trang, lưu câu.

**Blocked by:** 15 (tiến độ và huỷ)

**Kiểm nhanh:** mở `/search`, chạy một câu, bấm huỷ, chạy lại, sang trang hai

- [ ] Tắt JavaScript vẫn tìm, huỷ và lật trang được; chỉ mất thanh tiến độ
- [ ] Câu sai thì ô câu giữ nguyên chữ và chỉ đúng chỗ sai
- [ ] Trang luôn hiện đường tính và cờ "chưa đủ" kèm tên trần
- [ ] ClickHouse chết: trang này nói kho đang chết, trang cảnh báo vẫn dùng được
- [ ] `TestWeb_EvilStrings_T04` cho trang này, gồm tên cột do người viết đặt và chữ trong câu lỗi; CSP vẫn đúng ở mọi đường
- [ ] Vai trò tự tạo chưa có `events.search` thì không thấy mục tìm kiếm, và gõ thẳng URL là 403
- [ ] Mở bằng trình duyệt thật trước khi báo xong
