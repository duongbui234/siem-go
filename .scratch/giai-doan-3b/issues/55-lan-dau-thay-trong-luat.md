# 55: Luật "chưa từng thấy" và hồ sơ hiện lần đầu

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** query, detect, web
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.4, 3.5; mục 3B.6 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/55-chua-biet-khac-khong.md`, ba trạng thái: đã thấy, chưa thấy, chưa biết

**What to build:** Luật dùng `first_seen`; chưa đủ 14 ngày lịch sử trả "chưa biết"; `last_seen` chỉ ở hồ sơ.

**Blocked by:** 47, 54

**Kiểm nhanh:** trên lab có đồng hồ giả: IP mới sau 14 ngày ra tín hiệu

- [x] `TestFirstSeen_Unknown14d`
- [x] Luật tính lại cửa sổ cũ ra cùng kết quả (`TestFirstSeen_Recompute_INV08_Rule`)

**Ghi chú 31/12/2026:** mã và bài thử xong, chạy trên ClickHouse, PostgreSQL của lab.

- [ ] Kiểm nhanh trên một bản cài đang chạy (TD-138): **chưa làm**. Đặt đồng hồ giả theo [deploy/lab/README.md](../../../deploy/lab/README.md), gửi một kết nối tới địa chỉ công khai mới, thấy tín hiệu của `ip-dich-moi`.

Để người duyệt xem:

- `ip-dich-moi` lọc địa chỉ công khai bằng dải CIDR thay cho `dst_endpoint.location.country=*` của LLD bản đầu (lý do ở LLD 14 mục 3.5).
- Cặp người và địa chỉ tính cả đăng nhập hỏng, nên thử sai trước một ngày là né được `dang-nhap-ip-moi` (T-99). Muốn đổi thì cần ADR mới.
