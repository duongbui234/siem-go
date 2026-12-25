# 20: Phiếu khôi phục

**Status:** done
**Loại:** feat
**Khu vực:** recovery, siemctl
**Thiết kế:** mục 3.15 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/20-doc-khoa-tu-terminal.md`, đọc mật khẩu không hiện chữ, kiểu `logging.Secret`

**What to build:** Có một tờ giấy đủ để dựng lại bản cài, và `siemctl backup kit check` chứng minh tờ giấy đó đúng bằng cách giải mã thật.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá); 19 (Sao lưu PostgreSQL)

**Kiểm nhanh:** `make recovery-test`

- [x] `TestKit_WrongKeyFails`: sai từng khoá một, câu lỗi nói mục nào sai và không in lại khoá
- [x] `TestKit_NeverLogged_T11`; đầu ra không phải terminal thì từ chối nếu không có `-force`
- [x] `TestBackup_KitIsEnough`: khôi phục trong môi trường trống chỉ với nội dung phiếu
- [x] Chưa kiểm lần nào, hay quá 90 ngày, thì `backup status` nói ở dòng đầu
- [x] T-45 có biện pháp và tên bài thử thật

## Comments

**25/12/2026, Claude:** xong, trên container thật với SeaweedFS.

- Chỉ từ chữ in trên phiếu, bài thử dựng lại PostgreSQL và mở được tệp sự kiện; khoá trên phiếu không ghi được gì vào bucket.
- Sai từng khoá một, năm ca: câu lỗi nêu đúng mục 3, 4 hay 5 và không chép lại thứ đã gõ. Khoá PostgreSQL sai làm pgBackRest in byte ngẫu nhiên vào câu lỗi; byte đó không ra terminal.
- Chữ gõ không hiện ra, thử trên một terminal giả thật của Linux; Ctrl-C giữa chừng thì terminal trở lại như cũ.
- Thêm `deploy/single/storage.sh`: hỏi chỗ lưu, sinh khoá, ghi bốn tệp cấu hình. Mặc định sinh khoá `age` hậu lượng tử, `--khoa-x25519` cho loại cũ. Loại nào thì ddevtk chưa chốt, và chỉ cần chốt trước khi chạy lệnh này ở ticket 22.
- `kit check` chạy qua lệnh `siemctl` thật mới được thử phần hỏi và phần từ chối; phần giải mã thì thử qua hàm bên dưới nó, vì trong bài thử kho đối tượng có hai tên khác nhau nhìn từ máy và từ container.
