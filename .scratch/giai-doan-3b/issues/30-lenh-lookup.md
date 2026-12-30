# 30: Lệnh `lookup` và `inputlookup` trong ngôn ngữ truy vấn

**Status:** done
**Loại:** feat
**Khu vực:** query, lookup
**Thiết kế:** mục 3B.5; ADR-0033 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/30-them-mot-lenh.md`, thêm một lệnh: cú pháp, bộ tính, bộ kiểm

**What to build:** `| lookup <bảng> <trường> as <tên>` thêm `<tên>.<cột>`; không khớp thì thiếu. Bộ tính Go làm trước.

**Blocked by:** 29

**Kiểm nhanh:** `siemctl query 'class_uid=3002 | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=*'`

- [x] Dùng được trong luật tức thời
- [x] Câu ghi lại số bản của bảng đã dùng
- [x] Test cú pháp và fuzz của `query` phủ hai lệnh mới

## Comments

30/12/2026 (Claude). Gồm cả bản chụp bảng tra tới `matcher`, `jobs`, `api`, chuyển từ ticket 29.

30/12/2026 (Claude). Xong. "Câu ghi lại số bản": câu tìm trả `lookups` trong trạng thái; tín hiệu và finding của luật tức thời mang `unmapped.lookups`.

Còn lại, không thuộc ticket này: panel dashboard chưa dùng được `lookup` (TD-95; khoá `tests` của luật thì đã dùng được từ ADR-0060); đẩy `lookup` xuống ClickHouse là ticket 31, nên `lookup` trước `stats` còn đi đường Go với trần 1 triệu dòng. Một câu chờ ddevtk, ghi ở [LLD 12 mục 12](../../../docs/thiet-ke/12-matcher-va-bang-tra.md): khoá của bảng loại `text` đang phân biệt hoa thường, khác phép `=`; đề nghị đổi trước ticket 31.
