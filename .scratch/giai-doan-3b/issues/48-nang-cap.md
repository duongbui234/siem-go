# 48: `siemctl upgrade` tự quay lui khi hỏng, và tiếp quản bản cài bằng script

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/48-quay-lui.md`, máy trạng thái nâng cấp: chỉ thêm, hỏng thì về bản cũ

**What to build:** Sao lưu PostgreSQL, nạp bản mới, tạo bảng, thay tiến trình, `smoke`; hỏng thì quay về. `install` giữ nguyên bí mật, mã, CA và dữ liệu của bản cài đang có. Xoá `setup.sh`, `up.sh`, `single-upgrade.sh`.

**Blocked by:** 04, 38

**Kiểm nhanh:** nâng một bản cố ý hỏng: tự về bản cũ

- [x] `TestUpgrade_SmokeFail_Rollback`
- [x] `TestInstall_AdoptsScriptInstall`: số sự kiện, token, kênh gửi còn nguyên
- [ ] Thử trên bản khôi phục trước khi đụng bản đang giữ log thật (công cụ và bước đã có; **chủ máy phải chạy**, xem dưới)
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
