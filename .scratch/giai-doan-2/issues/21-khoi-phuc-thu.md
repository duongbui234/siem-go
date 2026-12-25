# 21: Khôi phục thử

**Status:** done
**Loại:** feat
**Khu vực:** recovery, ops
**Thiết kế:** mục 3.16 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/21-context-withoutcancel.md`, `context.WithoutCancel` cho việc dọn dẹp, thứ tự `defer`

**What to build:** `siemctl restore verify` dựng lại cả hai kho từ bản lưu ở chỗ tạm, so với bản kê, nói đạt hay không, mất bao nhiêu phút cuối và chạy bao lâu.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá); 19 (Sao lưu PostgreSQL)

**Kiểm nhanh:** `make recovery-test`

- [x] `TestRestoreVerify_OK_F18`
- [x] `TestRestoreVerify_MissingFile_F18`, `_FlippedByte_F18`, `_GapInRange_F18`: mỗi ca đỏ đúng bước, nêu tên tệp
- [x] `TestRestoreVerify_NeverTouchesLive`, `TestRestoreVerify_DoesNotPushWAL`
- [x] Giết giữa chừng: lượt sau dọn được kho tạm cũ; không volume nào sót
- [x] Dưới 8 GB trống: "không chạy", thoát 3, không ghi là đạt
- [x] Quá 3 GB: lấy mẫu và nói rõ đã bỏ gì

## Comments

**25/12/2026, Claude:** xong. Một lượt trên container thật với 4 tệp, 53 sự kiện mất 16 tới 23 giây, gồm một tệp nhận 40 ngày trước, đã quá hạn giữ của kho.

Khác thiết kế, đã sửa LLD 3.16: phần mất của sự kiện lấy từ giờ mọi partition đều đã xuất tới chứ không từ tệp mới nhất; kho tạm phải tắt việc tự xoá dòng quá hạn; thêm khoá để mỗi lúc một lượt.

Hai lỗi của ticket trước, sửa ở đây: phiếu thiếu riêng phần bí mật của khoá tải về vẫn được coi là đủ (ticket 20); hướng dẫn bật `siem-go-backup.timer` thiếu bước `systemctl link`, và timer sẽ không chạy (ticket 19).

Chưa đo: một lượt cỡ thật. Bản cài hằng ngày có thể tới 580 tệp nhỏ mỗi ngày (12 partition, 30 phút một lượt), tức hơn 4.000 tệp trong tám ngày; hạn 2 giờ có đủ không thì ticket 22 sẽ trả lời.
