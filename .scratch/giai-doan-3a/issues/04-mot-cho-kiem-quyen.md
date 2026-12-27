# 04: Một chỗ kiểm quyền cho REST

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** api, alert, contract, ingest
**Thiết kế:** mục 3.1, 3.2, 3.3, 3.10 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/04-tham-so-bat-buoc.md`, tham số bắt buộc thay cho guard của NestJS, `go/ast` quét chính mã của mình, refactor theo lỗi biên dịch khi thêm `Scope`

**What to build:** Bốn đường REST đang có đi qua bảng `Route`: mỗi đường ghi rõ cần quyền gì, và đổi trạng thái thì có dòng kiểm toán trong cùng giao dịch. Token tĩnh vẫn dùng được, thành danh tính `token:static`.

**Blocked by:** 03 (người và vai trò)

**Kiểm nhanh:** lệnh `curl … /close` của bài học 21 giai đoạn 1, rồi `siemctl audit list -last 1`

- [ ] `TestRoutes_OnlyMountTouchesMux`: gọi `Handle`, `HandleFunc` ngoài `Mount` là đỏ
- [ ] `TestMount_Refuses`: thiếu `Perm`, thiếu `Action` ở đường khác `GET`, `Perm` lạ, trùng mẫu
- [ ] `TestRoutes_EveryRouteDenied`: từng dòng của bảng, không danh tính thì 401, vai trò rỗng thì 403
- [ ] `TestAlerts_AllSourcesRequired_Nano16` ở tầng `alert` và REST: ngoài phạm vi là 404 ở cả xem, nhận, đóng
- [ ] `TestAudit_EveryMutatingRoute`: đúng một dòng mỗi thao tác, làm lại không đổi gì thì không thêm; không ghi được kiểm toán thì trạng thái không đổi
- [ ] `api.token` để trống được, và khi đó `Bearer` nào cũng 401; Bearer sai thì không thử cookie
- [ ] `title`, `detail` của `api` và cửa nhận thành tiếng Anh; golden cập nhật, `type` không đổi; mã mới `forbidden`, `too-many-requests`
- [ ] Nhãn `route` ở số đo thời gian; giá trị chỉ lấy từ bảng
- [ ] T-25 cập nhật
