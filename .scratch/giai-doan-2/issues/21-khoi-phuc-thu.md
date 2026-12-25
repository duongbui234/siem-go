# 21: Khôi phục thử

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** recovery, ops
**Thiết kế:** mục 3.16 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/21-context-withoutcancel.md`, `context.WithoutCancel` cho việc dọn dẹp, thứ tự `defer`

**What to build:** `siemctl restore verify` dựng lại cả hai kho từ bản lưu ở chỗ tạm, so với bản kê, nói đạt hay không, mất bao nhiêu phút cuối và chạy bao lâu.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá); 19 (Sao lưu PostgreSQL)

**Kiểm nhanh:** `make recovery-test`

- [ ] `TestRestoreVerify_OK_F18`
- [ ] `TestRestoreVerify_MissingFile_F18`, `_FlippedByte_F18`, `_GapInRange_F18`: mỗi ca đỏ đúng bước, nêu tên tệp
- [ ] `TestRestoreVerify_NeverTouchesLive`, `TestRestoreVerify_DoesNotPushWAL`
- [ ] Giết giữa chừng: lượt sau dọn được kho tạm cũ; không volume nào sót
- [ ] Dưới 8 GB trống: "không chạy", thoát 3, không ghi là đạt
- [ ] Quá 3 GB: lấy mẫu và nói rõ đã bỏ gì

## Comments
