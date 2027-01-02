# 23: `siemctl upgrade` từ chối nhảy quá một phiên bản

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, platform
**Thiết kế:** mục 3C.5, câu G3C-11 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0069](../../../docs/adr/0069-hai-phien-ban-chay-lan.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/23-buildinfo.md`, nhúng thông tin vào binary, và vì sao so một số nguyên chắc hơn so tên tag

**What to build:** Mỗi phiên bản mang một bậc là số nguyên trong mã. Bản mới hơn bản đang chạy quá một bậc thì `upgrade` dừng trước khi đụng tới thứ gì, và nói phải qua bản nào.

**Blocked by:** 16

**Kiểm nhanh:** chạy `siemctl upgrade` bằng một bản dựng có bậc cao hơn hai: bị từ chối, `/readyz` không gián đoạn

- [ ] `TestUpgrade_RefusesSkippingVersion`: từ chối trước khi sao lưu, trước khi tạo bảng, trước khi đổi container
- [ ] Bản chưa mang bậc (như bản cài hằng ngày hôm nay) lên được thẳng bậc đầu tiên
- [ ] Câu báo nêu bậc đang chạy, bậc của bản mới và bản phải qua
