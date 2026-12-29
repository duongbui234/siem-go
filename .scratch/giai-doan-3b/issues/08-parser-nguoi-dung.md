# 08: Thêm và đổi parser khi đang chạy, không mất log

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize, siemctl, storage
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/08-atomic-pointer.md`, `atomic.Pointer` đổi cả tập parser; bản chụp trên đĩa

**What to build:** Bảng `parsers`, `parser_versions`; `normalizer` lấy bản chụp và đổi cả tập ở ranh giới lô. PostgreSQL chết thì chạy tiếp bằng bản trên đĩa.

**Blocked by:** 06

**Kiểm nhanh:** đổi parser của một nguồn khi `loggen` đang gửi: không dòng nào mất

- [ ] `TestDecl_SwapUnderLoad_INV11` (ca nano 2): đổi 200 lần khi có tải, số sự kiện bằng số dòng gửi
- [ ] Bản chụp mới có parser không biên dịch được: riêng parser đó giữ bản cũ, có báo động
- [ ] Parser panic: dòng vào `ingest.raw.dlq`, có báo động
- [ ] Sửa một parser đi kèm thì thành bản sao mang tên mới; có dòng kiểm toán (T-13)
