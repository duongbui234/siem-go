# 25: Sống trong giới hạn lượt gọi của Backblaze

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** archive, recovery, ops
**Thiết kế:** mục 3.11, 3.14, 3.16, 5 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/25-so-khong-la-khong-noi.md`

**What to build:** Tài khoản Backblaze không có thẻ bị giới hạn mỗi ngày 2.500 lượt đọc, 2.500 lượt liệt kê, 1 GB tải về, ngoài 10 GB lưu trữ. Bản cài hằng ngày phải nằm gọn trong đó, kể cả ngày khôi phục thử. ddevtk chọn ngày 26/12/2026: không thêm thẻ, siem-go gọi thưa hơn.

**Blocked by:** 24 (Bản lưu không vượt 10 GB)

**Kiểm nhanh:** trang Caps & Alerts của Backblaze sau một ngày thường và sau một ngày Chủ nhật

- [x] `archive.every`: khoảng cách giữa hai lượt gửi; sự cố "trễ" tính theo nó
- [x] `SINGLE_WAL_SECONDS`: nhịp đẩy WAL
- [x] `recovery.verify_days`, `recovery.verify_files`: khôi phục thử đọc ít bản kê hơn, tải ít tệp hơn, và nói rõ đã bỏ gì
- [x] Bản cài hằng ngày: 2 giờ, 300 giây, 3 ngày, 500 tệp
- [ ] Đếm thật trên trang Backblaze: một ngày thường, và ngày khôi phục thử đầu tiên

## Comments

**26/12/2026, Claude:** phần mã xong, bản cài hằng ngày chạy từ `v0.1.0-49-ge2e3d95`. PostgreSQL đẩy 6 đoạn WAL trong 17 phút, kể cả phần của một lượt sao lưu, thay vì khoảng 17. Số lượt gọi mỗi ngày mới là số tính; ô cuối chờ ảnh trang Caps & Alerts trước 7 giờ sáng Chủ nhật 27/12, giờ Việt Nam, là lúc bộ đếm về 0.
