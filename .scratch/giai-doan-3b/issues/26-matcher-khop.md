# 26: `matcher` khớp luật tức thời và ghi tín hiệu vào topic `alert`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** match, app
**Thiết kế:** mục 3B.4; ADR-0022, ADR-0036 mục 5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/26-vong-doc-ghi-commit.md`, đọc, khớp, ghi, chờ xác nhận, rồi mới commit

**What to build:** Target `matcher` đọc `events.norm`, khớp luật lọc, `where`, `eval`, ghi tín hiệu vào `alert`. Luật có `stats`, `sort` bị từ chối.

**Blocked by:** 25

**Kiểm nhanh:** gửi một dòng khớp luật thử: topic `alert` có một bản ghi

- [ ] `TestMatch_NotDurable_INV02`
- [ ] `TestMatch_KillBeforeCommit_INV05`: đọc lại lô, `signal_id` không đổi
- [ ] `TestMatch_SameAsStore_INV08`: `matcher` và kho cùng tập khớp
- [ ] Bỏ qua nguồn `findings`
