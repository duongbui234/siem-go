# 28: Một luật hỏng bị ngắt riêng, việc nhận log không chậm

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** match, detect, monitor
**Thiết kế:** mục 3B.4; ADR-0034; NFR-17 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/28-recover-quanh-tung-luat.md`, `defer`/`recover` quanh từng luật; đo 1 trong 64 sự kiện

**What to build:** Luật panic hay quá hạn mức CPU bị ngắt, ghi `rule_health`; `jobs` thêm khoảng hở và báo động; thử lại 5 phút, 30 phút, 6 giờ.

**Blocked by:** 27

**Kiểm nhanh:** chèn luật panic vào lab đang có tải: luật khác vẫn khớp

- [ ] `TestMatch_PanicRule_T16`, `TestMatch_SlowRule_T16`: thông lượng `event-sink` không đổi
- [ ] `TestMatch_FlushLimit_INV10`: dừng ở trần, ghi "bị cắt" kèm số đã bỏ
- [ ] Quá 2.000 luật tức thời thì từ chối bật thêm
- [ ] Phần `alert` bị xoá trước khi đọc thành khoảng hở
