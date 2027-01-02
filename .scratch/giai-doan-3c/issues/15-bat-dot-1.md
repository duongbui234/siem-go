# 15: Nâng bản cài hằng ngày lên đợt 1

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 5, câu G3C-2, G3C-14 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày có hạn mức theo nguồn, trần kết nối theo nguồn và cách tắt mới. Nó vẫn một tiến trình, nên mỗi lần nâng cấp vẫn ngừng nhận vài giây.

**Blocked by:** 03, 08, 09, 10, 11, 13, 14

**Kiểm nhanh:** `siemctl doctor`

- [ ] Bản sao lưu gần nhất đạt trước khi nâng
- [ ] Nguồn nào từng gửi quá 1 MB/giây (ticket 01) thì khai hạn mức **trước** khi nâng: chạm hạn mức ở UDP là mất log thật
- [ ] `siemctl upgrade` và `smoke` xanh
- [ ] Sau một ngày: không sự cố chạm hạn mức ngoài ý muốn; số dòng journald và số dòng trong kho khớp qua ít nhất hai lần đóng êm
- [ ] **Cần ddevtk:** cho phép nâng bản đang giữ log thật, rồi xem trang nguồn. Không chặn đợt 2
