# 32: Thời gian nguội: một đợt tấn công, một cảnh báo

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** alert, detect
**Thiết kế:** mục 3A.5 (nguội) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0034](../../../docs/adr/0034-hanh-vi-va-tep-luat.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md) mục 2; TD-30, ca nano số 15. Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.6
**Bài học:** `docs/bai-hoc/giai-doan-3a/32-khoang-thoi-gian-giao-nhau.md`, so hai khoảng nửa mở; chỉ mục trên băm thay vì trên giá trị dài; upsert có điều kiện

**What to build:** Trong 60 phút sau một cảnh báo, cùng luật cùng thực thể thì nhập vào cảnh báo đó thay vì đẻ thêm. Số trên cảnh báo là số sự kiện thật.

**Blocked by:** 29 (tín hiệu); 31 (ngoại lệ)

**Kiểm nhanh:** `loggen` phát một đợt 20 phút: một cảnh báo, số tăng dần

- [ ] `TestCooldown_LateEarlierWindow`: cửa sổ sớm hơn tới sau, vẫn một cảnh báo
- [ ] `TestCooldown_Entity32KB_Nano15`: thực thể dài 32 KB, lần hai bị nguội chặn, không lỗi chỉ mục
- [ ] `TestCooldown_EmptyEntity`: mười máy cùng thiếu trường, không máy nào làm máy khác im
- [ ] `TestRule_ResentUntimedLine_TD30`: dòng không giờ gửi lại ở cửa sổ sau, một cảnh báo
- [ ] Số sự kiện đếm lại theo `event_id` khác nhau từ đầu cảnh báo, không cộng các cửa sổ (INV-11)
- [ ] `quiet_until` chốt lúc tạo và không dài thêm: tấn công kéo dài thì hết nguội lại có cảnh báo mới
- [ ] `cooldown: 0` là tắt; cảnh báo cũ chưa có cột mới không làm lỗi; TD-30 chuyển sang "Đã trả"
- [ ] Hàm quyết định thuần dùng chung với thử trên dữ liệu cũ (`TestDecide_Table`)
- [ ] `merged_windows` chỉ tăng khi có tín hiệu **mới** của cửa sổ khác
- [ ] `TestAlert_NarrowCoversMergedWindows`: cảnh báo đã gộp, câu Xem sự kiện lấy tới `first_event_time`, `last_event_time`
