# 13: Cắt điện

**Status:** done
**Loại:** test
**Khu vực:** ops, loggen
**Thiết kế:** mục 3.9 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/13-file-sync.md`, `os.File.Sync`, nhóm tiến trình với `os/exec`, hạn cho từng vòng

**What to build:** Một lệnh trả lời "cắt điện giữa chừng có mất log đã nhận 200 không", và chính lệnh đó chứng minh nó bắt được khi cấu hình sai.

**Blocked by:** 11 (Kiểu một máy)

**Kiểm nhanh:** `make powercut ROUNDS=3 SEED=7`

- [x] `loggen -ledger`: ghi và `Sync` sau 200, trước lô kế; bài thử tính lại từng `event_id`
- [x] `TestPowerCut_ControlLoses`: bỏ hai cấu hình flush thì mất
- [x] `TestPowerCut_SingleNode_INV01`: 20 vòng, 0 mất mà không nhờ đọc bù, đúng một cảnh báo mỗi vòng (bài thoát 6)
- [x] Từ chối dòng lệnh QEMU có `cache=unsafe` hay `-snapshot`; thiếu `/dev/kvm` thì "KHÔNG CHẠY" và thoát lỗi
- [x] Ảnh Debian ghim SHA-512; dọn đĩa tạm kể cả khi hỏng giữa chừng
- [x] Đo lại RAM và thời gian một vòng khi đủ bốn container; số ghi vào spec

## Comments

**25/12/2026, Claude:** mã xong; ô 20 vòng chờ một lượt chạy dài, đang chạy trên đúng commit này. Lượt đầu, hạt giống 7: phép đối chứng mất 164 trên 3.337 dòng; vòng 0 và 1 mất 0 trên 9.008 dòng, đúng một cảnh báo mỗi vòng, đọc bù 0. Vòng 0 có 378 dòng nằm trong kho hai lần, cùng `event_id`: `normalizer` xử lý lại phần sau mốc Kafka cuối cùng nó đã chốt. Trong máy ảo dùng 1,3–1,5 GB RAM.

**25/12/2026, Claude:** xong. Lượt 20 vòng, hạt giống 7, trên `5f3b701`: 20/20 vòng đạt. Tổng 111.049 dòng đã nhận 200, mất 0, đọc bù 0, đúng một cảnh báo mỗi vòng; 211 dòng nằm trong kho hai lần. Lên lại sau khi cắt mất 22 tới 62 giây, cả vòng 141 tới 273 giây.

Phép đối chứng trong đúng lượt đó báo hỏng, vì bài thử chứ không vì sản phẩm: tắt fsync rồi cắt điện thì Kafka mất sạch bản ghi, mốc đã đọc lớn hơn mốc cuối, độ trễ ra số âm, và bài chờ nó về đúng 0 mãi. Sửa ở `dd9dfd0`: âm cũng là đã đọc hết. Chạy lại riêng phép đối chứng trên `6004563`: mất 288 trên 3.367 dòng, đúng như phải thế.
