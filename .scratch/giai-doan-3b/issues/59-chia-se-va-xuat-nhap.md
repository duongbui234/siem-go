# 59: Chia sẻ, xuất và nhập trang

**Status:** done
**Loại:** feat
**Khu vực:** dashboard, web
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.10; mục 3B.8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/59-vong-tron-yaml.md`, xuất rồi nhập lại phải ra đúng trang cũ

**What to build:** Trang chia sẻ cho người đã đăng nhập, số theo quyền người xem; xuất, nhập tệp YAML.

**Blocked by:** 58; phần `content import` chờ 45

**Kiểm nhanh:** xuất một trang, xoá, nhập lại

- [x] Không có liên kết công khai
- [x] Người không có quyền nguồn thấy số của riêng họ
- [x] Xuất rồi nhập ra cùng trang

Đã thử ngày 31/12/2026 trên bản `all` của lab: người bị giới hạn một nguồn đếm 1, chủ trang đếm 4; xuất, xoá, nhập lại ra tệp giống từng byte; `content import` thêm trang không chủ. Chưa xem bằng mắt trên trình duyệt.
