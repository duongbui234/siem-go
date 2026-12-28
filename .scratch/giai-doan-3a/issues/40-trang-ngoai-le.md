# 40: Tạo ngoại lệ ngay từ một cảnh báo

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api
**Thiết kế:** mục 3A.6 (lát c) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md) mục Ngoại lệ. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.5, 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/40-form-dien-san.md`, form điền sẵn từ một đối tượng khác, và vì sao vẫn phải kiểm lại ở máy chủ

**What to build:** Từ một cảnh báo báo nhầm, bấm một nút là có form với điều kiện điền sẵn; chỉ còn gõ lý do và hạn. `/exceptions` cho thấy cái nào sắp hết hạn và đã chặn bao nhiêu lần.

**Blocked by:** 39 (trang luật)

**Kiểm nhanh:** tạo ngoại lệ từ một cảnh báo, phát lại đợt đó, chỉ thấy tín hiệu có cờ

- [ ] Điều kiện điền sẵn đúng với thực thể có dấu nháy, dấu cách, U+202E, và dài 32 KB
- [ ] Trước khi lưu, trang cho biết ngoại lệ này sẽ chặn những cảnh báo nào trong 7 ngày qua
- [ ] Còn dưới 14 ngày là hết hạn thì đứng đầu danh sách; tắt sớm được
- [ ] E2E: đợt vắt ranh giới ra một cảnh báo; tạo ngoại lệ từ nó; phát lại chỉ có tín hiệu. Đây là "Xong khi" của 3A.5
- [ ] `TestWeb_EvilStrings_T04`, chạy được khi tắt JavaScript
- [ ] Xem trước chạy điều kiện trên các **cảnh báo** 7 ngày qua
