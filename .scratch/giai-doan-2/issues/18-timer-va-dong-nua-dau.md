# 18: Hai timer trên bản cài hằng ngày; đóng nửa đầu

**Status:** needs-triage
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 3.14, 3.16 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày tự sao lưu mỗi ngày và tự khôi phục thử mỗi Chủ nhật vào Backblaze thật, không ai gõ lệnh. Đồng hồ bốn tuần của bài thoát 3 bắt đầu chạy.

**Blocked by:** 09, 10, 13, 14, 16, 17

**Kiểm nhanh:** `systemctl list-timers 'siem-go-*'` và `siemctl restore verify --last`

- [ ] `siem-go-backup.timer`, `siem-go-restore-verify.timer`, `Persistent=true`; tắt máy qua giờ hẹn thì bật lên chạy bù
- [ ] `siemctl archive verify -all` xanh cho mọi tệp của một ngày chạy thật
- [ ] Một lượt `restore verify` do timer chạy, ghi "đạt"; thời gian và phần mất ghi vào spec
- [ ] Bài thoát 1, 2, 6, 8 ghi kết quả vào spec, kể cả lần hỏng; bài 9 hẹn ngày với ddevtk
- [ ] README chỉ thêm điều đã thử; chưa dùng câu "khôi phục được" của mục 10 kế hoạch trước bốn lượt
- [ ] Kế hoạch, sổ nợ, sơ đồ khớp mã; bắt đầu LLD 06

## Comments
