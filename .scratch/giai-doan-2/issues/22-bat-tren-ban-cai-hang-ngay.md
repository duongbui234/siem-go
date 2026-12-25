# 22: Bật tất cả trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 3.14, 3.15, 3.16 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày tự gửi sự kiện và tự sao lưu vào Backblaze, tự khôi phục thử mỗi Chủ nhật, không ai gõ lệnh. Đồng hồ bốn tuần của bài thoát 3 bắt đầu chạy.

**Blocked by:** 07 (Thiếu có lý do, và mất hẳn); 12 (Bản cài hằng ngày); 15 (Thử Backblaze thật); 17 (Xuất tiếp sau khi chết giữa chừng); 18 (Soát bản lưu mỗi ngày); 20 (Phiếu khôi phục); 21 (Khôi phục thử)

**Kiểm nhanh:** `systemctl list-timers 'siem-go-*'` và `siemctl restore verify --last`

- [ ] **Cần ddevtk:** cài hai timer bằng `sudo`; in phiếu, cất ra ngoài máy, chạy `kit check`
- [ ] Hai timer `Persistent=true`: tắt máy qua giờ hẹn thì bật lên chạy bù
- [ ] `siemctl archive verify -all` xanh cho mọi tệp của một ngày chạy thật
- [ ] Một lượt `restore verify` do timer chạy, ghi "đạt"; thời gian và phần mất ghi vào spec
- [ ] Bài thoát 8 trên Backblaze: phá một tệp bằng khoá của `jobs`, có sự cố, bản gốc tải về được

## Comments
