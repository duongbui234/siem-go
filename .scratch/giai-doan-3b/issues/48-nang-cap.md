# 48: `siemctl upgrade` tự quay lui khi hỏng, và tiếp quản bản cài bằng script

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/48-quay-lui.md`, máy trạng thái nâng cấp: chỉ thêm, hỏng thì về bản cũ

**What to build:** Sao lưu PostgreSQL, nạp bản mới, tạo bảng, thay tiến trình, `smoke`; hỏng thì quay về. `install` giữ nguyên bí mật, mã, CA và dữ liệu của bản cài đang có. Xoá `setup.sh`, `up.sh`, `single-upgrade.sh`.

**Blocked by:** 04, 38

**Kiểm nhanh:** nâng một bản cố ý hỏng: tự về bản cũ

- [x] `TestUpgrade_SmokeFail_Rollback`
- [x] `TestInstall_AdoptsScriptInstall`: số sự kiện, token, kênh gửi còn nguyên
- [x] Thử trên bản khôi phục trước khi đụng bản đang giữ log thật (01/01/2027, xem dưới)
- [ ] Không còn hai đường cài song song; tài liệu vận hành sửa theo

## Comments

**30/12/2026.** Đã làm: `siemctl upgrade`, `siemctl install -adopt`, `siemctl -dir`, unit systemd sinh từ binary, `scripts/single-restore-copy.sh`, [tiep-quan.md](../../../docs/van-hanh/tiep-quan.md).

Đã thử trên Docker thật, toàn bộ trên bản cài vứt đi (không đụng `/etc/siem-go`):

- Nâng cấp đạt; image cố ý hỏng thì tự về bản cũ; `SIGINT` giữa lúc thử thì quay lui; `kill -9` rồi chạy lại thì quay lui rồi làm tiếp (các lần này trên bản mã trước khi thêm `upgrade.log`).
- Bản cài script `d598136` → bản chép volume → tiếp quản image hỏng (bản cũ chạy lại) → tiếp quản đạt → nâng cấp đạt (trên mã của commit này).
- Trên bản đã tiếp quản: `storage.sh`, `backup run`, xuất bản lưu, `restore verify` (15 tệp, 1108 sự kiện), nạp tay bản dump.
- `make single-check` đạt, nên đường cài bằng script vẫn chạy sau khi `storage.sh`, `compose.yaml` và `compose.sh` đổi.

Chưa làm, nên ticket chưa đóng:

- Diễn tập trên bản chép của **bản đang giữ log thật**, rồi tiếp quản nó: việc của chủ máy, theo tiep-quan.md mục 3 và 4.
- Xoá `setup.sh`, `up.sh`, `single-upgrade.sh`: chờ bước trên (LLD 13 mục 3.8, TD-108).
- Unit systemd chưa chạy bằng `sudo`; `-stores` chỉ thử với Docker giả; đường "đòi khôi phục thử 48 giờ" chỉ thử câu SQL trên dữ liệu thật và bằng Docker giả.

**01/01/2027.** ddevtk nhờ Claude diễn tập trên bản chép của `/etc/siem-go`. Bản thật dừng 13 giây để chép volume rồi chạy lại nguyên bản cũ. Bản chép tiếp quản lên `v0.1.0-289-g33238fe` đạt: số sự kiện không giảm, `doctor` 0 đỏ (2 vàng đúng dự kiến: không sao lưu, còn tệp `*.pre-adopt`), 36 luật chạy, 3 luật cảnh báo như trước, lần đầu thấy gom bù xong, GeoIP tải được khi thêm `enrich.geoip.download`.

Sửa một lỗi: `single-restore-copy.sh` từ chối mọi bản cài ở `/etc/siem-go` vì đường dẫn chứng chỉ trong container.

Còn lại, cần chủ máy quyết: tiếp quản bản thật (tiep-quan.md mục 4; chạy `restore verify` trước, lần đạt gần nhất là 26/12/2026), gõ các lệnh `sudo systemctl`, rồi xoá ba script cũ. Chưa ai đăng nhập web của bản chép.

**02/01/2027.** Tiếp quản bản đang giữ log thật, ddevtk bảo làm, Claude chạy. Trước đó `restore verify` đạt (414 tệp, 487.964 sự kiện, 10 phút 8 giây). Từ `v0.1.0-187-gd598136` lên `v0.1.0-289-g33238fe`, đúng image đã diễn tập, mất 46 giây:

- sự kiện thử đi đủ sáu bước; `doctor` 0 đỏ, 1 vàng (còn tệp `*.pre-adopt`); không sự cố nào mở;
- không nguồn nào ít sự kiện đi. Dòng journald (đã trừ các unit Vector bỏ qua) và dòng trong kho khớp từng phút từ 16:34 tới 16:37: 8, 73, 146, 25;
- 36 luật, 3 luật cảnh báo như trước; 33 việc nền không lỗi; lần đầu thấy gom bù xong;
- bốn lệnh `sudo systemctl` đã chạy, unit trỏ vào lệnh mới; `backup run` đạt.

Còn lại: xoá `setup.sh`, `up.sh`, `single-upgrade.sh` (TD-108). Bản cài chưa có tài khoản web nào, ddevtk tự tạo bằng `user first-admin`.

Sau đó, cùng ngày:

- Mười phút sau tiếp quản có ba sự cố nhẹ mà diễn tập không thấy: `gia-lap` im (loggen đã dừng) và hai `geoip-missing`. ddevtk đồng ý: thôi canh `gia-lap`, bật `enrich.geoip.download`. Cả ba đã đóng; GeoIP đã nạp, chưa thấy trên một sự kiện thật có IP công khai.
- `restore verify` chạy hai lần trong ngày (lần đầu Claude đặt giới hạn 10 phút nên bị cắt) làm hết lượt đọc trong ngày của Backblaze. WAL không ra khỏi máy từ 09:39 UTC (sự cố `wal-late`), tới khi bộ đếm về 0 lúc 00:00 UTC ngày 03/01. Hai timer đêm đó vì thế sẽ hỏng, nên **chưa** nói được gì về quyền root: chạy lại tay sau 07:00 giờ Việt Nam. Câu báo của `wal-late` không nêu nguyên nhân 403; phải đọc log của PostgreSQL mới biết.
