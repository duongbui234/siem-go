# 12: Bản cài hằng ngày

**Status:** done
**Loại:** feat
**Khu vực:** ops
**Thiết kế:** mục 3.8 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/12-tin-hieu-tu-systemd.md`, đường đi của SIGTERM từ systemd qua Compose tới tiến trình, hạn tắt lồng nhau

**What to build:** Journald của laptop chảy vào siem-go mỗi ngày qua Vector, tự chạy lại sau khi bật máy, và lên bản mới bằng một lệnh.

**Blocked by:** 11 (Kiểu một máy)

**Kiểm nhanh:** `make single-daily-check`; hay `make single-setup && make single-upgrade`, rồi `siemctl query` thấy dòng `sshd` hay `sudo` của chính máy này

- [x] **Cần ddevtk:** gõ `sudo systemctl enable --now /etc/siem-go/siem-go.service`
- [x] Log của siem-go và Docker không quay lại chính nó
- [x] Dừng `ingest` 2 phút: Vector chờ rồi gửi đủ, đối chiếu với số dòng journald
- [x] `make single-upgrade`: `migrate` hỏng thì bản cũ vẫn chạy; cây bẩn thì từ chối
- [x] **Cần ddevtk:** khởi động lại máy: tự lên, không mất; ghi kết quả vào đây
- [x] Ghi rõ trong tài liệu: log thật, kể cả lệnh `sudo`, chưa được che (T-39, tới 3B). Phần "trước ticket 10 có thể mất log" không còn đúng: ticket 10 đã xong trước ticket này

## Comments

**25/12/2026, Claude:** phần mã xong; còn hai ô cần ddevtk gõ `sudo` và khởi động lại máy.

- `make single-daily-check` chạy trên journald thật của máy này, trong dự án riêng: dừng siem-go 120 giây trong lúc ghi 200 dòng, bật lại thì kho có 250 trên 250 dòng, không trùng. Chạy đúng câu `ExecStop` và `ExecStart` của unit, với môi trường trống như systemd: dòng ghi lúc cả bản cài tắt vẫn tới đủ. `migrate` hỏng thì container cũ vẫn là container cũ, `current` không đổi.
- Khác thiết kế đã duyệt, đều ghi ở LLD 05 mục 3.8: ba nguồn thay vì hai, vì luật dò mật khẩu cần parser `sshd`; bộ đệm của Vector ở RAM thay vì 256 MB trên đĩa, vì bộ đệm đĩa cho con trỏ journald chạy trước câu 200; bản đang chạy nằm trong `releases/`, không chạy từ cây mã.
- Chưa thử: tắt máy thật. Phần ghi sau khi Vector dừng ở lần bật trước được `make vector-test` kiểm bằng journal thật của lần bật trước, nhưng chưa qua một vòng khởi động lại.
- Có thể trùng: lô đã nhận mà câu 200 bị lạc thì Vector gửi lại, và thành hai bản, vì nó không đặt được mã lô.

**25/12/2026, Claude:** xong. ddevtk cài và bật unit lúc 17:57, rồi tắt máy và bật lại lúc 18:16. Unit dừng đủ sáu container trong 3 giây, đúng thứ tự, siem-go thoát 0; bật máy thì cả sáu tự chạy, không cái nào phải bật lại lần hai. Đối chiếu từng dòng từ 17:57:05 tới 18:19:30: journald có 7.929 dòng (đã trừ unit của Docker và siem-go), kho có 7.929, thiếu 0, thừa 0. Trong đó 587 dòng được ghi sau khi Vector đã dừng ở lần bật trước.
