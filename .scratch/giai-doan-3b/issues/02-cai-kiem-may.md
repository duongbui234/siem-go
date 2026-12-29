# 02: `siemctl install` kiểm máy và không đè lên dữ liệu cũ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10, bước 1, 2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/02-statfs-va-tu-choi-som.md`, `syscall.Statfs`, kiểm trước khi đụng vào máy

**What to build:** `siemctl install` từ chối máy không đủ (dưới 4 luồng, 8 GB RAM, 20 GB đĩa trống, cổng bận, đồng hồ lệch) và nói thiếu gì. Thấy dữ liệu cũ mà mất tệp khoá thì dừng.

**Blocked by:** 01

**Kiểm nhanh:** chạy `siemctl install` trên máy đang có cổng 8086 bận: từ chối, nêu cổng

- [ ] Mỗi điều kiện của bước 1 có test, thông báo nêu số đo được và số cần
- [ ] `TestInstall_RefuseLostKey` (ca nano 21): có volume dữ liệu, thiếu khoá thì dừng, in cách chép khoá về
- [ ] `TestStart_WrongDataVolume` (ca nano 5): `install_id` trong ClickHouse; thư mục dữ liệu trống mà cấu hình có mã cũ thì `event-sink`, `jobs`, `api` từ chối chạy
- [ ] `docs/mo-hinh-de-doa.md` cập nhật nếu `siemctl` chạm Docker
