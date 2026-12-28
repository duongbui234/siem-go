# 45: Bật đợt 3 trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 1, 5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 8
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn sửa luật, thêm nguồn và tạo ngoại lệ trên bản cài đang canh máy này.

**Blocked by:** 26 (bật đợt 2); 33 (cảnh báo đã có người xử lý); 35 (luật "ít hơn N"); 40 (trang ngoại lệ); 41 (trang nguồn); 42 (trang sức khoẻ); 44 (kênh và tin đã gửi)

**Kiểm nhanh:** mở `/rules` trên bản cài hằng ngày, thấy đúng những luật đang chạy trước khi nâng

- [ ] `make single-check` và `make recovery-test` xanh, gồm nâng từ bản đợt 2 có luật, cảnh báo và tin cũ
- [ ] `make single-upgrade`: luật vào bảng, mốc không lùi, không cảnh báo cũ nào kêu lại
- [ ] Theo dõi một ngày: thêm tín hiệu thì kho và hàng đợi tăng bao nhiêu, luật có trễ không
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt
- [ ] **Cần ddevtk:** viết một luật của mình, để "chỉ ghi nhận" vài ngày rồi quyết có bật không. Không chặn đợt 4
- [ ] Sau khi nâng: gửi `do-mat-khau` bản 2 bằng `PUT` một lần; `siemctl smoke` xanh
