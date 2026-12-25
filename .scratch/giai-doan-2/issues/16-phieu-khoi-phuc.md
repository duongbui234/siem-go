# 16: `backup kit`, `kit check`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** recovery, siemctl
**Thiết kế:** mục 3.15 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/16-doc-khoa-tu-terminal.md`, đọc mật khẩu không hiện chữ, kiểu `logging.Secret`

**What to build:** Có một tờ giấy đủ để dựng lại bản cài, và một lệnh chứng minh tờ giấy đó đúng.

**Blocked by:** 12, 15

**Kiểm nhanh:** `make recovery-test`

- [ ] `TestKit_WrongKeyFails`: sai từng khoá một, câu lỗi nói mục nào sai và không in lại khoá
- [ ] `TestKit_NeverLogged_T11`; đầu ra không phải terminal thì từ chối nếu không có `-force`
- [ ] `TestBackup_KitIsEnough`: khôi phục trong môi trường trống chỉ với nội dung phiếu
- [ ] Chưa kiểm lần nào thì `backup status` nói ở dòng đầu; 90 ngày hết hạn
- [ ] T-45 có biện pháp và tên bài thử thật
- [ ] **Cần ddevtk:** in phiếu của bản cài hằng ngày, cất ra ngoài máy, chạy `kit check`

## Comments
