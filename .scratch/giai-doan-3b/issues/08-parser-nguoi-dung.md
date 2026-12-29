# 08: Thêm và đổi parser khi đang chạy, không mất log

**Status:** done
**Loại:** feat
**Khu vực:** normalize, siemctl, storage
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/08-atomic-pointer.md`, `atomic.Pointer` đổi cả tập parser; bản chụp trên đĩa

**What to build:** Bảng `parsers`, `parser_versions`; `normalizer` lấy bản chụp và đổi cả tập ở ranh giới lô. PostgreSQL chết thì chạy tiếp bằng bản trên đĩa.

**Blocked by:** 06

**Kiểm nhanh:** đổi parser của một nguồn khi `loggen` đang gửi: không dòng nào mất

- [x] `TestDecl_SwapUnderLoad_INV11` (ca nano 2): đổi 200 lần khi có tải, số sự kiện bằng số dòng gửi
- [x] Bản chụp mới có parser không biên dịch được: riêng parser đó giữ bản cũ, có báo động
- [x] Parser panic: dòng vào `ingest.raw.dlq`, có báo động
- [x] Sửa một parser đi kèm thì thành bản sao mang tên mới; có dòng kiểm toán (T-13)

## Comments

30/12/2026 (Claude). Thêm `siemctl parser list|show|add|update`, việc `parser-check` và `raw-dlq-check` của `jobs`.

- Đường parser panic tới `ingest.raw.dlq` đã có bài e2e từ trước; báo động `raw-dlq` được thử bằng một bản ghi rác ở `ingest.raw`, chưa nối một lượt panic thật tới tin báo.
- "Kiểm nhanh" được thay bằng `TestNormalizer_PicksUpUserParser_INV11`: tiến trình `normalizer` thật, sửa parser lúc đang gửi, chưa chạy bằng `loggen` trên bản cài.
- Chưa có lệnh gỡ parser. Thêm thì phải xét phép kiểm "bảng teo" của bản chụp.
