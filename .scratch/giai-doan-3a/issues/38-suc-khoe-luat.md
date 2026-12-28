# 38: Biết luật nào đang mù

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** detect, monitor, api
**Thiết kế:** mục 3A.5 (sức khoẻ luật) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md) mục Sức khoẻ; T-16. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.8
**Bài học:** `docs/bai-hoc/giai-doan-3a/38-phan-loai-loi.md`, loại lỗi có tên thay cho chuỗi; tỉ lệ luôn đi kèm cỡ mẫu

**What to build:** Mỗi luật nói được: lần chạy và lần khớp cuối, hỏng từ lúc nào và vì sao, có lần chạy một phần không, bao nhiêu phần trăm thực thể rỗng.

**Blocked by:** 30 (bốn chế độ); 36 (luật khớp từng sự kiện)

**Kiểm nhanh:** `GET /v1/rules`, làm hỏng câu của một luật, xem lại

- [ ] "Chưa từng chạy" và "30 ngày không khớp" là hai trạng thái có tên, khác "khoẻ"
- [ ] `TestRules_OnePoisonedRule_T16`: luật panic và luật quá nặng bị ngắt, có báo động; luật khác vẫn đúng hạn (NFR-17)
- [ ] Loại lỗi không kèm nội dung log (F-11)
- [ ] Tỉ lệ thực thể rỗng luôn đi kèm cỡ mẫu
- [ ] Khoảng hở của luật hiện cùng lý do: tạm dừng, hỏng, trễ, bị cắt
- [ ] Trạng thái xét theo thứ tự của LLD; loại lỗi lấy đúng danh sách đóng
