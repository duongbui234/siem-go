# 30: Nháp, chỉ ghi nhận, cảnh báo, tạm dừng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, api, siemctl
**Thiết kế:** mục 3A.5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md) mục Bốn chế độ. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.2
**Bài học:** `docs/bai-hoc/giai-doan-3a/30-kieu-enum-va-exhaustive.md`, kiểu riêng cho trạng thái, một bảng chuyển trạng thái, `exhaustive` bắt `switch` thiếu nhánh

**What to build:** Luật mới chạy "chỉ ghi nhận" vài ngày: có tín hiệu, không có cảnh báo, không có tin. Bật lên thì từ lúc đó mới kêu.

**Blocked by:** 29 (tín hiệu)

**Kiểm nhanh:** `POST /v1/rules/{id}/mode` sang `record`, làm luật khớp: có tín hiệu, không có cảnh báo

- [ ] Bảng chuyển trạng thái: mỗi cặp chế độ một ca; chuyển không hợp lệ ra 409
- [ ] Từ "chỉ ghi nhận" sang "cảnh báo": chỉ cửa sổ kết thúc sau `mode_since` mới ra cảnh báo
- [ ] Tạm dừng thì có khoảng hở lý do `paused`; bật lại không chạy bù (INV-06)
- [ ] `rules.publish` chỉ có tác dụng khi vai trò xem được mọi nguồn (G3A-5); người xem vài nguồn vẫn viết nháp được
- [ ] Luật cũ đang `alert`, `paused` giữ nguyên nghĩa sau khi nâng; đổi chế độ có dòng kiểm toán
- [ ] `TestRuleMode_ResumeAfterDowntime_INV06`: tạm dừng rồi bật lại khi `jobs` không chạy vẫn ra khoảng hở `paused`, nhờ `rules.resumed_at`
- [ ] Đổi chế độ là một phiên bản mới, YAML đổi đúng hai dòng `version` và `mode`; đổi sang chế độ đang có không thêm phiên bản
