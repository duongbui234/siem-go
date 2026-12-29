# 25: LLD 12 và phép thử của đợt B

**Status:** done
**Loại:** docs
**Khu vực:** match, lookup, query, storage
**Thiết kế:** mục 3B.4, 3B.5, 8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không

**What to build:** LLD cho `matcher`, bảng tra và danh sách tải. Chạy phép thử 2, 3 (dictionary của ClickHouse) trước khi chốt.

**Blocked by:** 13, 18, 20

**Kiểm nhanh:** `make check` xanh

- [x] Phép thử 2: `ip_trie` với cột IPv6 chứa IPv4, một triệu dòng, đo RAM và thời gian nạp: khớp đúng, 63,5 MiB, nạp 3,2 giây ([LLD 12](../../../docs/thiet-ke/12-matcher-va-bang-tra.md) mục 2)
- [x] Phép thử 3: DDL có phải ghi mật khẩu không, tài khoản đọc cần quyền gì: phải ghi; tài khoản đọc cần `dictGet` (LLD 12 mục 2)
- [x] Kết quả đổi thiết kế so với G3B-7 thì hỏi ddevtk: G3B-7 giữ nguyên. Nhưng hai tài khoản ClickHouse mới cần một ADR trước ticket 29 (LLD 12 mục 12), **chưa được ddevtk quyết**
