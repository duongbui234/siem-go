# 10: Một bảng `siem.events`, hai tài khoản, Keeper nhúng

**Status:** done
**Loại:** feat!
**Khu vực:** storage, sink, lab
**Thiết kế:** mục 3.9, 4.1 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/10-refactor-theo-trinh-bien-dich.md`, Đổi chữ ký ở gói dưới cùng rồi đi theo lỗi biên dịch

**What to build:** Log nằm trong một bảng duy nhất, theo khoá sắp xếp đã chốt, có fsync cả lúc ghi lẫn lúc gộp. Chỉ còn tài khoản ghi và tài khoản đọc.

**Blocked by:** 05, 09

**Kiểm nhanh:** `go test -race -tags integration ./internal/storage/... ./internal/sink/... ./internal/siemctl/... ./internal/e2e/...`

- [x] Bảng và cấu hình đúng DDL ở mục 4.1, trừ ba cột vị trí; chạy migration hai lần không lỗi, xuống rồi lên lại được
- [x] Mọi bảng của siem-go trong ClickHouse đều nhân bản và có fsync, kể cả bảng phiên bản
- [x] `TestEvents_RetryAcrossMidnight_INV11`: khối vắt hai ngày nhận, gửi lại cùng token, không trùng không thiếu
- [x] `TestStoreAccounts_T12`: hai bảng quyền ở mục 4.1, gồm trần thời gian của tài khoản đọc
- [x] Đọc kho không còn tham số tenant; `TestE2E_SyslogToStore` vẫn xanh

## Comments

- Lab cũ phải xoá volume ClickHouse (`make lab-down && make lab-up`): bảng cũ còn đó thì `CREATE TABLE IF NOT EXISTS` bỏ qua. Kho trống mà PostgreSQL còn mã thì `siemctl` đòi `-new-store`, đúng như LLD 3.3.
- Profile của tài khoản dùng `IF NOT EXISTS` rồi `ALTER`, không `OR REPLACE` (đã ghi vào LLD 4.1).
- `TestStoreAccounts_T12` đòi đúng mã lỗi: bản đầu có dòng `file()` xanh vì đường dẫn sai chứ không vì thiếu quyền.
