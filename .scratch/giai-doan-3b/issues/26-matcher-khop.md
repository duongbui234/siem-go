# 26: `matcher` khớp luật tức thời và ghi tín hiệu vào topic `alert`

**Status:** done
**Loại:** feat
**Khu vực:** match, app
**Thiết kế:** mục 3B.4; ADR-0022, ADR-0036 mục 5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/26-vong-doc-ghi-commit.md`, đọc, khớp, ghi, chờ xác nhận, rồi mới commit

**What to build:** Target `matcher` đọc `events.norm`, khớp luật lọc, `where`, `eval`, ghi tín hiệu vào `alert`. Luật có `stats`, `sort` bị từ chối.

**Blocked by:** 25

**Kiểm nhanh:** gửi một dòng khớp luật thử: topic `alert` có một bản ghi

- [x] `TestMatch_NotDurable_INV02`
- [x] `TestMatch_KillBeforeCommit_INV05`: đọc lại lô, `signal_id` không đổi (cái chết được giả bằng lệnh commit hỏng, không giết tiến trình)
- [x] `TestMatch_SameAsStore_INV08`: `matcher` và kho cùng tập khớp (600 sự kiện sinh ngẫu nhiên có hạt giống, 49 câu, kho thật)
- [x] Bỏ qua nguồn `findings`

**Kiểm nhanh, đã làm:** `TestMatcher_SignalsFromRuleTable` chạy `-target=matcher` trên lab, ghi một sự kiện khớp vào `events.norm` và đọc được một bản ghi ở `alert`. Chưa đi từ một dòng log thô qua `ingest` và `normalizer`; việc đó nằm ở bài NFR-04 của ticket 27.
