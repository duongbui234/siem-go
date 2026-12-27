# Giai đoạn 3A, đợt 1: mở được web

Status: needs-triage
Loại: feature
Khu vực: auth, audit, api, web, alert, siemctl, platform, ops

Kế hoạch gốc: [giai-doan-3a.md](../../docs/ke-hoach/giai-doan-3a.md), grill xong ngày 27/12/2026. Quyết định: [ADR-0019](../../docs/adr/0019-web-html-template.md), [ADR-0046](../../docs/adr/0046-tai-khoan-rieng-cho-api.md), [ADR-0048](../../docs/adr/0048-mot-mui-gio-cho-ban-cai.md). Thiết kế: [LLD 07](../../docs/thiet-ke/07-nguoi-dung-va-web.md), bản nháp.

Spec này mới có đợt 1. Đợt 2 tới 4 thêm vào đây khi có LLD của chúng.

## Tiêu chí thoát

3A có [11 bài thử](../../docs/ke-hoach/giai-doan-3a.md#7-bài-thử-để-thoát-giai-đoạn), chạy khi hết đợt 4. Đợt 1 xong khi năm điều này đúng trên **bản cài hằng ngày**, ở `http://localhost:8087`:

| # | Bài thử | Đạt khi | Ticket |
|---|---|---|---|
| 1 | Đăng nhập, mở một cảnh báo thật, đọc vì sao, đóng kèm kết luận | Có dòng kiểm toán mang đúng tên bạn | 11 |
| 2 | `siemctl user disable` một người đang mở trang | Cú bấm kế tiếp về trang đăng nhập (INV-09) | 11 |
| 3 | Người chỉ xem một nguồn mở URL cảnh báo của nguồn khác | 404, và không thấy nó ở danh sách hay số đếm | 08, 11 |
| 4 | Sửa tay một dòng kiểm toán bằng tài khoản quản trị, **ở lab** | `siemctl audit verify` thoát mã 1, in đúng `seq` | 02 |
| 5 | Dừng PostgreSQL rồi bật lại, **ở lab** | Trang 503, rồi dùng tiếp mà không phải đăng nhập lại | 05 |

Không có tag: `v0.3.0` đặt sau 3C.

## Vấn đề

Hôm nay đọc và đóng cảnh báo bằng `curl` với một token chung. Ai có token cũng đóng được, và không ai biết ai đã đóng (TD-04). Không cho người khác xem một phần được.

## Lời giải

Người dùng thật, mỗi người một vai trò kèm phạm vi nguồn. Một chỗ duy nhất trong mã quyết ai được làm gì. Mỗi thao tác để lại một dòng nối vào chuỗi băm. Trên đó là vài trang web tối thiểu cho cảnh báo.

## User story

1. Là người trực, tôi muốn mở trình duyệt và thấy cảnh báo mới, không phải gõ `curl`.
2. Là người trực, tôi muốn đọc một câu nói vì sao cảnh báo này kêu trước khi quyết.
3. Là người trực, tôi muốn đóng cảnh báo kèm kết luận, và tên tôi nằm ở đó.
4. Là quản trị, tôi muốn cho một người chỉ xem vài nguồn, và họ không biết là còn nguồn khác.
5. Là quản trị, tôi muốn khoá một người và họ mất quyền ngay.
6. Là quản trị, tôi muốn biết ai đã làm gì, kể cả việc làm bằng `siemctl`, và không ai sửa lén được.
7. Là người vận hành, tôi muốn nâng bản cài đang chạy mà không phải tự thêm mật khẩu nào.
8. Là người đọc, tôi muốn thấy giờ Việt Nam chứ không phải tự cộng 7.

## Quyết định

Ở [mục 9 của kế hoạch](../../docs/ke-hoach/giai-doan-3a.md#9-câu-cần-chốt-khi-grill). Chín chỗ mới của LLD, kèm cái mất, ở [mục 12 của LLD 07](../../docs/thiet-ke/07-nguoi-dung-va-web.md#12-cần-ddevtk-xem).

## Cách chia ticket

11 ticket, chờ ddevtk duyệt. Kế hoạch dự kiến 9: thêm múi giờ (10) và lần nâng bản cài hằng ngày (11).

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 01 | 3A.1b | `api` có tài khoản PostgreSQL riêng | |
| 02 | 3A.3a | Mỗi lệnh `siemctl` để lại một dòng không sửa lén được | 01 |
| 03 | 3A.1a | Tạo người và vai trò bằng `siemctl` | 02 |
| 04 | 3A.1b | Một chỗ kiểm quyền cho REST | 03 |
| 05 | 3A.1a, 3A.6a | Đăng nhập trên trình duyệt | 04 |
| 06 | 3A.1a | Đoán mật khẩu thì chậm dần | 05 |
| 07 | 3A.6a | Danh sách cảnh báo | 05 |
| 08 | 3A.6a | Xem và đóng một cảnh báo | 07 |
| 09 | 3A.6a | Đổi mật khẩu, đóng phiên khác | 06 |
| 10 | ADR-0048 | Giờ theo múi giờ của bản cài | 08 |
| 11 | | Bật trên bản cài hằng ngày | 01 tới 10 |

Làm được ngay sau khi duyệt: 01.

## Cần ddevtk làm

- Duyệt LLD 07 và cách chia này.
- Ticket 11: tự gõ mật khẩu của mình, rồi dùng thử một tuần.

## Ngoài phạm vi

Như mục 1 của [LLD 07](../../docs/thiet-ke/07-nguoi-dung-va-web.md#1-phạm-vi): tìm kiếm, khoá API, trang quản trị, TLS, OIDC, mã hai lớp, bản sao kiểm toán ra ngoài.
