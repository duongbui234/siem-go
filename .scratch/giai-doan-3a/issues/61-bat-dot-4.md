# 61: Mở bản cài hằng ngày ra mạng nhà

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 1, 5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn mở web từ điện thoại, và một máy khác trong nhà gửi log về đây qua TLS.

**Blocked by:** 45 (bật đợt 3); 47 (mã hai lớp); 48 (tài khoản khẩn cấp); 50 (đổi chứng chỉ khi chạy); 53 (thu quyền theo nhà cung cấp); 59 (bốn collector); 60 (bản sao kiểm toán)

**Kiểm nhanh:** mở `https://<máy này>:8087` từ điện thoại, đóng một cảnh báo, xem dòng kiểm toán có địa chỉ của điện thoại

- [ ] `make single-check` và `make recovery-test` xanh, gồm nâng từ bản đợt 3 và thay CA cũ
- [ ] Mọi quản trị đã có mã hai lớp **trước** khi `api` nghe địa chỉ ngoài loopback
- [ ] `make single-upgrade`; Vector đang chạy không mất dòng nào trong lúc thay CA
- [ ] Bản sao kiểm toán đã rời máy: `siemctl audit verify` khớp với bản ngoài
- [ ] UDP từ một máy khác vào đúng nguồn: địa chỉ gửi không bị NAT của Docker đổi
- [ ] **Cần ddevtk:** đăng ký mã hai lớp, cất mã khôi phục và mật khẩu khẩn cấp, cài CA lên điện thoại, mở tường lửa nếu có
