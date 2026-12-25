# 20: Phiếu khôi phục

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** recovery, siemctl
**Thiết kế:** mục 3.15 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/20-doc-khoa-tu-terminal.md`, đọc mật khẩu không hiện chữ, kiểu `logging.Secret`

**What to build:** Có một tờ giấy đủ để dựng lại bản cài, và `siemctl backup kit check` chứng minh tờ giấy đó đúng bằng cách giải mã thật.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá); 19 (Sao lưu PostgreSQL)

**Kiểm nhanh:** `make recovery-test`

- [ ] `TestKit_WrongKeyFails`: sai từng khoá một, câu lỗi nói mục nào sai và không in lại khoá
- [ ] `TestKit_NeverLogged_T11`; đầu ra không phải terminal thì từ chối nếu không có `-force`
- [ ] `TestBackup_KitIsEnough`: khôi phục trong môi trường trống chỉ với nội dung phiếu
- [ ] Chưa kiểm lần nào, hay quá 90 ngày, thì `backup status` nói ở dòng đầu
- [ ] T-45 có biện pháp và tên bài thử thật

## Comments
