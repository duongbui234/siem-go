# 44: Dịch cả kho SigmaHQ đã ghim và báo tỉ lệ

**Status:** done
**Loại:** feat
**Khu vực:** sigma, content, ops
**Thiết kế:** mục 3B.7; F-21 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/44-build-khong-can-mang.md`, ghim dữ liệu vào repo, dịch lúc build

**What to build:** Ghim tệp zip SigmaHQ, dịch lúc build; `make content-report` in N trên M và từng lý do; CI chạy bộ mẫu của SigmaHQ (không chép vào repo).

**Blocked by:** 39, 43 (`Program.Schema()`, LLD 13 mục 3.11)

**Kiểm nhanh:** `make content-report`

- [x] `TestSigma_ReasonForEverySkip`: dịch cộng bỏ bằng tổng
- [x] Dịch được ít nhất 80% luật thuộc loại log đã có parser; dưới thì build đỏ
- [x] In tỉ lệ luật kêu đúng trên mẫu thật
- [x] Mục zip quá 64 KiB bị bỏ riêng kèm lý do, kho vẫn nạp (LLD 13 mục 5); `driver_load_win_vuln_drivers.yml` là mục đó, ghi cái mất vào sổ nợ

## Comments

Làm ngày 30/12/2026. Số đo của bản ghim SigmaHQ r2026-07-01:

- Dịch được **2.832 trên 2.928** luật thuộc loại log đã có parser (96,7%). Cả kho 3.749 tệp, bỏ 917: `unknown_logsource` 820, `unsearchable_field` 50, `unknown_field` 19, `query_too_long` 17, `case_sensitive_negated` 5, `bad_value` 2, `unsupported_modifier` 2, `too_large` 1, `unsearchable_keyword` 1.
- Kêu đúng trên mẫu thật (commit `3b29ab93`, 486 sự kiện): **447 trên 450** luật đã dịch có mẫu (99,3%); 418 trên 421 bộ có ghi `match_count` khớp đúng số. Ba luật không kêu: Dumpert và Rundll32 UNC (SigmaHQ đã sửa luật sau thẻ đã ghim), `ConvertTo-SecureString` (phần che bí mật giấu dòng lệnh, T-84). 3 bộ mẫu không phải EVTX và 24 bộ của luật không dịch được thì bỏ qua.
- 376 luật đã dịch dùng tên trường qua thẳng, máy không kiểm được.

**Giới hạn:**

- Mẫu Fluent Bit đi kèm chỉ thu năm kênh: 133 luật của 33 kênh Windows khác cần người dùng thêm kênh (TD-110).
- `driver_load_win_vuln_drivers.yml` không có trong kho (TD-109).
- `sigma-verify` dựng lại XML từ JSON của bộ mẫu, không phải XML gốc của máy.
- Chưa có `linux/auditd` (ticket 41).

**Cho ticket 45:** `sigma.Load` mất khoảng một giây, gọi một lần qua `sync.OnceValues`; `Catalog.Verified(id)` là cổng theo danh sách; `Entry.Skip` không vào trang thư viện.
