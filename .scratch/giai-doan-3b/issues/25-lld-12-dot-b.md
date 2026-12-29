# 25: LLD 12 và phép thử của đợt B

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** match, lookup, query, storage
**Thiết kế:** mục 3B.4, 3B.5, 8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không

**What to build:** LLD cho `matcher`, bảng tra và danh sách tải. Chạy phép thử 2, 3 (dictionary của ClickHouse) trước khi chốt.

**Blocked by:** 13, 18, 20

**Kiểm nhanh:** `make check` xanh

- [ ] Phép thử 2: `ip_trie` với cột IPv6 chứa IPv4, một triệu dòng, đo RAM và thời gian nạp
- [ ] Phép thử 3: DDL có phải ghi mật khẩu không, tài khoản đọc cần quyền gì
- [ ] Kết quả đổi thiết kế so với G3B-7 thì hỏi ddevtk
