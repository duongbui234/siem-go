# 02: `siemctl install` kiểm máy và không đè lên dữ liệu cũ

**Status:** done
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10, bước 1, 2 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/02-statfs-va-tu-choi-som.md`, `syscall.Statfs`, kiểm trước khi đụng vào máy

**What to build:** `siemctl install` từ chối máy không đủ (dưới 4 luồng, 8 GB RAM, 20 GB đĩa trống, cổng bận, đồng hồ lệch) và nói thiếu gì. Thấy dữ liệu cũ mà mất tệp khoá thì dừng.

**Blocked by:** 01

**Kiểm nhanh:** chạy `siemctl install` trên máy đang có cổng 8086 bận: từ chối, nêu cổng

- [x] Mỗi điều kiện của bước 1 có test, thông báo nêu số đo được và số cần
- [x] `TestInstall_RefuseLostKey` (ca nano 21): có volume dữ liệu, thiếu khoá thì dừng, in cách chép khoá về
- [ ] `TestStart_WrongDataVolume` (ca nano 5): `install_id` trong ClickHouse; thư mục dữ liệu trống mà cấu hình có mã cũ thì `event-sink`, `jobs`, `api` từ chối chạy
- [x] `docs/mo-hinh-de-doa.md` cập nhật nếu `siemctl` chạm Docker

## Comments

- Ô `TestStart_WrongDataVolume` để trống vì mới đạt một phần. `event-sink`, `jobs`, `api` thoát khi kho mang mã khác, bảng `install` rỗng hay mất bảng. Ổ ClickHouse trống **thật** thì chúng không thoát mà chờ: tài khoản `siem_*` cũng mất theo ổ, nên câu trả lời là "sai mật khẩu" (TD-74, LLD 11b mục 3.12). Muốn đúng chữ thì cần một ADR.
- Đã chạy thật tới bước kiểm máy với cổng 28086 bị giữ (`-port-offset 20000`): từ chối, nêu cổng, không ghi tệp nào. Chưa thử trên máy thiếu RAM, CPU, đĩa hay lệch đồng hồ thật; các ca đó chỉ có máy giả.
- Cổng web mặc định 8086 như mục "Kiểm nhanh". Máy đang có bản cài bằng script sẽ bị báo bận 5434, 8125, 19002: đúng ý, dùng `-port-offset`.
