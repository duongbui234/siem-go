# 13: Cắt điện

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** ops, loggen
**Thiết kế:** mục 3.9 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/13-file-sync.md`, `os.File.Sync`, nhóm tiến trình với `os/exec`, hạn cho từng vòng

**What to build:** Một lệnh trả lời "cắt điện giữa chừng có mất log đã nhận 200 không", và chính lệnh đó chứng minh nó bắt được khi cấu hình sai.

**Blocked by:** 11 (Kiểu một máy)

**Kiểm nhanh:** `make powercut ROUNDS=3 SEED=7`

- [ ] `loggen -ledger`: ghi và `Sync` sau 200, trước lô kế; bài thử tính lại từng `event_id`
- [ ] `TestPowerCut_ControlLoses`: bỏ hai cấu hình flush thì mất
- [ ] `TestPowerCut_SingleNode_INV01`: 20 vòng, 0 mất mà không nhờ đọc bù, đúng một cảnh báo mỗi vòng (bài thoát 6)
- [ ] Từ chối dòng lệnh QEMU có `cache=unsafe` hay `-snapshot`; thiếu `/dev/kvm` thì "KHÔNG CHẠY" và thoát lỗi
- [ ] Ảnh Debian ghim SHA-512; dọn đĩa tạm kể cả khi hỏng giữa chừng
- [ ] Đo lại RAM và thời gian một vòng khi đủ bốn container; số ghi vào spec

## Comments
