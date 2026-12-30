# 55: Luật "chưa từng thấy" và hồ sơ hiện lần đầu

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** query, detect, web
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.4, 3.5; mục 3B.6 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/55-chua-biet-khac-khong.md`, ba trạng thái: đã thấy, chưa thấy, chưa biết

**What to build:** Luật dùng `first_seen`; chưa đủ 14 ngày lịch sử trả "chưa biết"; `last_seen` chỉ ở hồ sơ.

**Blocked by:** 47, 54

**Kiểm nhanh:** trên lab có đồng hồ giả: IP mới sau 14 ngày ra tín hiệu

- [ ] `TestFirstSeen_Unknown14d`
- [ ] Luật tính lại cửa sổ cũ ra cùng kết quả
