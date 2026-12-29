# 48: `siemctl upgrade` tự quay lui khi hỏng, và tiếp quản bản cài bằng script

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, ops
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/48-quay-lui.md`, máy trạng thái nâng cấp: chỉ thêm, hỏng thì về bản cũ

**What to build:** Sao lưu PostgreSQL, nạp bản mới, tạo bảng, thay tiến trình, `smoke`; hỏng thì quay về. `install` giữ nguyên bí mật, mã, CA và dữ liệu của bản cài đang có. Xoá `setup.sh`, `up.sh`, `single-upgrade.sh`.

**Blocked by:** 04, 38

**Kiểm nhanh:** nâng một bản cố ý hỏng: tự về bản cũ

- [ ] `TestUpgrade_SmokeFail_Rollback`
- [ ] `TestInstall_AdoptsScriptInstall`: số sự kiện, token, kênh gửi còn nguyên
- [ ] Thử trên bản khôi phục trước khi đụng bản đang giữ log thật
- [ ] Không còn hai đường cài song song; tài liệu vận hành sửa theo
