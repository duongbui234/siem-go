# 12: Bản cài hằng ngày

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops
**Thiết kế:** mục 3.8 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/12-tin-hieu-tu-systemd.md`, đường đi của SIGTERM từ systemd qua Compose tới tiến trình, hạn tắt lồng nhau

**What to build:** Journald của laptop chảy vào siem-go mỗi ngày qua Vector, tự chạy lại sau khi bật máy, và lên bản mới bằng một lệnh.

**Blocked by:** 11 (Kiểu một máy)

**Kiểm nhanh:** `make single-setup && make single-up`, rồi `siemctl query` thấy dòng `sshd` hay `sudo` của chính máy này

- [ ] **Cần ddevtk:** gõ `sudo systemctl enable --now siem-go`
- [ ] Log của siem-go và Docker không quay lại chính nó
- [ ] Dừng `ingest` 2 phút: Vector chờ rồi gửi đủ, đối chiếu với số dòng journald
- [ ] `make single-upgrade`: `migrate` hỏng thì bản cũ vẫn chạy; cây bẩn thì từ chối
- [ ] Khởi động lại máy: tự lên, không mất; ghi kết quả vào đây
- [ ] Ghi rõ trong tài liệu: log thật, kể cả lệnh `sudo`, chưa được che (T-39, tới 3B); trước ticket 10, ClickHouse chết lâu thì bản cài này có thể mất log

## Comments
