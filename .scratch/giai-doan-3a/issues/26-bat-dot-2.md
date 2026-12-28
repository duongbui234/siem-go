# 26: Bật đợt 2 trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 1, 5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 5, 8
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn tìm log thật của máy này trên `http://localhost:8087/search`, và từ một cảnh báo bấm ra đúng log gốc.

**Blocked by:** 11 (bật đợt 1); 17 (trang một sự kiện); 25 (gom cả ngày)

**Kiểm nhanh:** mở `/search` trên bản cài hằng ngày, tìm một lần đăng nhập SSH của chính bạn

- [x] `make single-check` và `make recovery-test` xanh trên lược đồ mới, gồm nâng từ bản đợt 1 có dữ liệu
- [ ] `make single-upgrade`; vai trò tự tạo được thêm quyền tìm kiếm bằng `siemctl role update`
- [ ] Trần kiểu một máy đúng trên máy thật: hai câu nặng cùng lúc, luật và đường ghi không trễ
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt
- [ ] **Cần ddevtk:** tạo khoá API cho script của mình, dùng thử, ghi chỗ vướng. Không chặn đợt 3

## Comments

**28/12/2026, phần máy làm được (Claude).** Trên `68c88cb`: CI xanh, gồm `single-check` và `recovery-test`; `make single-daily-check` đạt ở máy này. Thêm một bài chạy tay trong dự án Compose riêng: cài bản đợt 1 (`a3f03fb`), ghi 50 dòng, tạo người `analyst`, lên bản đợt 2. Dữ liệu cũ còn nguyên, dòng mới vẫn tới kho, người cũ tạo được khoá `events.search` và `siemctl query` đếm đủ cả dòng ghi trước khi nâng, không dòng ERROR nào. Bản cài hằng ngày chưa bị đụng tới.

Còn lại cần ddevtk, sau khi xong phần của [ticket 11](11-bat-dot-1.md):

```sh
make single-upgrade                                                   # đưa /etc/siem-go lên origin/main
/etc/siem-go/siemctl apikey create <tên khoá> -user <tên của bạn> -perm events.search -expires-in 90d
```

Script nào còn dùng `SIEM_API_TOKEN` thì phải đổi sang khoá này: token tĩnh không còn được nhận. Vai trò bạn tự tạo (nếu có) cần thêm quyền tìm kiếm bằng `siemctl role update <vai trò> -like analyst`. Hai mục còn lại (hai câu nặng cùng lúc trên máy thật, lượt khôi phục thử của timer) làm sau khi đã nâng.
