# 52: LLD 14 và phép thử của đợt D

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** lookup, detect, dashboard
**Thiết kế:** mục 3B.6, 3B.8, 8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không

**What to build:** LLD cho dò lùi, "lần đầu thấy", parser cuối và trang tự tạo. Chạy phép thử 8.

**Blocked by:** 32

**Kiểm nhanh:** `make check` xanh

- [ ] Phép thử 8: gom "lần đầu thấy" với 100 triệu khoá; quá 5 giây thì gom mỗi 5 phút
