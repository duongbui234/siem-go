# 52: LLD 14 và phép thử của đợt D

**Status:** done
**Loại:** docs
**Khu vực:** lookup, detect, dashboard
**Thiết kế:** mục 3B.6, 3B.8, 8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không

**What to build:** LLD cho dò lùi, "lần đầu thấy", parser cuối và trang tự tạo. Chạy phép thử 8.

**Blocked by:** 32

**Kiểm nhanh:** `make check` xanh

**Kết quả:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md). ADR-0061 tới 0064 đang Đề xuất: 53 tới 59 chờ ddevtk duyệt ADR của phần mình.

- [x] Phép thử 8: gom "lần đầu thấy" với 100 triệu khoá; quá 5 giây thì gom mỗi 5 phút ([kết quả](../../../docs/nghien-cuu/2026-12-30-thi-nghiem-8-gom-lan-dau-thay.md): dưới 2 giây, gom mỗi phút)
