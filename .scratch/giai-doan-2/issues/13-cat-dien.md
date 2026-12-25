# 13: Cắt điện

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** ops, loggen
**Thiết kế:** mục 3.9 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/13-file-sync.md`, `os.File.Sync`, nhóm tiến trình với `os/exec`, hạn cho từng vòng

**What to build:** Một lệnh trả lời "cắt điện giữa chừng có mất log đã nhận 200 không", và chính lệnh đó chứng minh nó bắt được khi cấu hình sai.

**Blocked by:** 11 (Kiểu một máy)

**Kiểm nhanh:** `make powercut ROUNDS=3 SEED=7`

- [x] `loggen -ledger`: ghi và `Sync` sau 200, trước lô kế; bài thử tính lại từng `event_id`
- [x] `TestPowerCut_ControlLoses`: bỏ hai cấu hình flush thì mất
- [ ] `TestPowerCut_SingleNode_INV01`: 20 vòng, 0 mất mà không nhờ đọc bù, đúng một cảnh báo mỗi vòng (bài thoát 6)
- [x] Từ chối dòng lệnh QEMU có `cache=unsafe` hay `-snapshot`; thiếu `/dev/kvm` thì "KHÔNG CHẠY" và thoát lỗi
- [x] Ảnh Debian ghim SHA-512; dọn đĩa tạm kể cả khi hỏng giữa chừng
- [x] Đo lại RAM và thời gian một vòng khi đủ bốn container; số ghi vào spec

## Comments

**25/12/2026, Claude:** mã xong; ô 20 vòng chờ một lượt chạy dài, đang chạy trên đúng commit này. Lượt đầu, hạt giống 7: phép đối chứng mất 164 trên 3.337 dòng; vòng 0 và 1 mất 0 trên 9.008 dòng, đúng một cảnh báo mỗi vòng, đọc bù 0. Vòng 0 có 378 dòng nằm trong kho hai lần, cùng `event_id`: `normalizer` xử lý lại phần sau mốc Kafka cuối cùng nó đã chốt. Trong máy ảo dùng 1,3–1,5 GB RAM.
