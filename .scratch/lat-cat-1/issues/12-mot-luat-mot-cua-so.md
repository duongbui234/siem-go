# 12: Một luật trên một cửa sổ

**Status:** needs-triage
**Loại:** feat
**Khu vực:** detect
**Bài học:** `docs/bai-hoc/lat-cat-1/12-ghep-interface.md`, "Ghép các mảnh bằng interface, và đọc YAML không tha lỗi"

**What to build:** Đưa một tệp luật và một cửa sổ, siem-go đọc sự kiện trong kho và ghi đúng một cảnh báo cho mỗi thực thể vượt ngưỡng. Chạy lại không sinh thêm.

**Blocked by:** 10, 11

- [ ] Đọc tệp luật theo LLD mục 9.1; mỗi điều kiện từ chối ở đó một ca, thông báo có tên tệp
- [ ] `content/rules/ssh-bruteforce.yaml` và test nạp mọi luật trong `content/rules`
- [ ] Ví dụ trong LLD chạy thật trên lab: 31 dòng hỏng của `45.9.1.2`, 2 và 1 dòng của hai IP khác cho một cảnh báo, số đếm 31
- [ ] `TestRun_SameWindowTwice_INV05`; thêm một dòng muộn rồi chạy lại: cùng `alert_id`, số đếm 32
- [ ] Tên đăng nhập và IP chứa `|`, NUL: vẫn ra cảnh báo (`_T26_T27`)
- [ ] Hơn 100 thực thể: ghi 100 cái có số đếm lớn nhất và báo cho nơi gọi biết đã cắt
- [ ] Luật `depguard`: `detect` không import `storage`

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
