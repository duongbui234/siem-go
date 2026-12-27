# Giai đoạn 3A: Màn hình và con người

Status: ready-for-agent
Loại: feature
Khu vực: auth, audit, api, web, search, query, storage, detect, alert, ingest, siemctl, platform, ops

Kế hoạch gốc: [giai-doan-3a.md](../../docs/ke-hoach/giai-doan-3a.md), grill xong ngày 27/12/2026. Quyết định: [ADR-0019](../../docs/adr/0019-web-html-template.md), [ADR-0033](../../docs/adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md), [ADR-0034](../../docs/adr/0034-hanh-vi-va-tep-luat.md), [ADR-0036](../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [ADR-0046](../../docs/adr/0046-tai-khoan-rieng-cho-api.md), [ADR-0047](../../docs/adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md), [ADR-0048](../../docs/adr/0048-mot-mui-gio-cho-ban-cai.md).

Spec và 62 ticket này phủ **cả** 3A, bốn đợt. Mỗi đợt có một LLD viết ngay trước nó: [LLD 07](../../docs/thiet-ke/07-nguoi-dung-va-web.md) cho đợt 1 đã xong; LLD 08, 09, 10 là ticket 12, 27, 46. ddevtk đồng ý sẵn với LLD do Claude viết (27/12/2026), nên chúng không chờ duyệt. Lệnh ghi trong ticket là dự kiến; cú pháp cuối do LLD chốt.

## Tiêu chí thoát

11 bài thử ở [mục 7 của kế hoạch](../../docs/ke-hoach/giai-doan-3a.md#7-bài-thử-để-thoát-giai-đoạn). Cột cuối là ticket làm ra nó; ticket 62 chạy lại tất cả trên mã cuối.

| # | Bài thử | Đạt khi | Ticket |
|---|---|---|---|
| 1 | Trên trình duyệt: thấy cảnh báo, xem sự kiện, đóng kèm kết luận | Mọi thao tác có dòng kiểm toán | 08, 17 |
| 2 | 20 câu tìm trên 86 triệu sự kiện, đang nhận 1.000 mỗi giây | 95% dưới 3 giây, 99% dưới 10 giây (NFR-21) | 25 |
| 3 | So hai đường tính, 16 lệnh, 10.000 câu ngẫu nhiên | 0 lệch (INV-08) | 23 |
| 4 | Chuỗi độc ở mọi trang | Không có gì chạy được (T-04) | mọi ticket có trang |
| 5 | Sửa một dòng kiểm toán bằng superuser | `siemctl audit verify` chỉ đúng dòng đó (T-07) | 02, 60 |
| 6 | Từng đường của `api` với người không có quyền | 0 đường mở nhầm | 04, rồi mọi ticket thêm đường |
| 7 | Đợt tấn công vắt ranh giới; đợt 20 phút; giết `jobs` giữa chừng | Mỗi đợt đúng một cảnh báo (INV-05) | 34 |
| 8 | Bốn collector thật, Kafka dừng 5 phút | 0 mất, trừ UDP có đếm (INV-01) | 59 |
| 9 | Khoá một người đang mở trang | Yêu cầu kế tiếp bị từ chối (INV-09) | 05 |
| 10 | Tắt nhà cung cấp danh tính | Vào được bằng tài khoản khẩn cấp, có thông báo | 48, 52 |
| 11 | Đăng nhập, gán vai trò, khoá người qua Keycloak thật | Kết quả như Dex, hoặc chỗ khác đã ghi vào tài liệu | 62 |

Không có tag: `v0.3.0` đặt sau 3C.

**Đợt 1 xong** khi năm điều này đúng trên bản cài hằng ngày, ở `http://localhost:8087`:

| # | Bài thử | Đạt khi | Ticket |
|---|---|---|---|
| a | Đăng nhập, mở một cảnh báo thật, đọc vì sao, đóng kèm kết luận | Có dòng kiểm toán mang đúng tên bạn | 11 |
| b | `siemctl user disable` một người đang mở trang | Cú bấm kế tiếp về trang đăng nhập (INV-09) | 11 |
| c | Người chỉ xem một nguồn mở URL cảnh báo của nguồn khác | 404, và không thấy nó ở danh sách hay số đếm | 08, 11 |
| d | Sửa tay một dòng kiểm toán bằng tài khoản quản trị, **ở lab** | `siemctl audit verify` thoát mã 1, in đúng `seq` | 02 |
| e | Dừng PostgreSQL rồi bật lại, **ở lab** | Trang 503, rồi dùng tiếp mà không phải đăng nhập lại | 05 |

## Vấn đề

Hôm nay đọc và đóng cảnh báo bằng `curl` với một token chung, nên không ai biết ai đã đóng (TD-04). Tìm log chỉ có `stats count` và `where` ở dòng lệnh. Sửa luật là sửa tệp trên máy chủ. Một đợt tấn công vắt ranh giới cửa sổ có thể lọt (TD-15), còn một máy quét nội bộ thì kêu mãi. Thiết bị nào không gửi được qua HTTP hay syslog TLS thì không vào được.

## Lời giải

Người dùng thật, mỗi người một vai trò kèm phạm vi nguồn, và một chỗ duy nhất trong mã quyết ai được làm gì. Mỗi thao tác để lại một dòng nối vào chuỗi băm. Trên đó là web: cảnh báo, tìm kiếm 16 lệnh, luật có bốn chế độ, ngoại lệ, nguồn, sức khoẻ. Cuối cùng mới mở ra máy khác, qua TLS, với mã hai lớp và đăng nhập công ty.

## User story

**Đợt 1**

1. Là người trực, tôi muốn mở trình duyệt và thấy cảnh báo mới, không phải gõ `curl`.
2. Là người trực, tôi muốn đọc một câu nói vì sao cảnh báo này kêu trước khi quyết.
3. Là người trực, tôi muốn đóng cảnh báo kèm kết luận, và tên tôi nằm ở đó.
4. Là quản trị, tôi muốn cho một người chỉ xem vài nguồn, và họ không biết là còn nguồn khác.
5. Là quản trị, tôi muốn khoá một người và họ mất quyền ngay.
6. Là quản trị, tôi muốn biết ai đã làm gì, kể cả việc làm bằng `siemctl`, và không ai sửa lén được.
7. Là người vận hành, tôi muốn nâng bản cài đang chạy mà không phải tự thêm mật khẩu nào.
8. Là người đọc, tôi muốn thấy giờ Việt Nam chứ không phải tự cộng 7.

**Đợt 2**

9. Là người trực, từ một cảnh báo tôi muốn bấm một cái ra đúng log gốc.
10. Là người trực, tôi muốn thấy câu tìm chạy tới đâu và huỷ được khi gõ nhầm.
11. Là người điều tra, tôi muốn vẽ số lần đăng nhập hỏng theo giờ, theo từng IP, trên cả ngày, trong vài giây.
12. Là người điều tra, tôi muốn biết ngay khi kết quả chưa đủ, thay vì tin một con số thiếu.
13. Là người viết script, tôi muốn một khoá riêng có hạn, và khoá đó mất quyền khi tôi mất quyền.

**Đợt 3**

14. Là người viết luật, tôi muốn thử luật trên log tháng trước trước khi nó làm phiền ai.
15. Là người viết luật, tôi muốn luật mới chạy im vài ngày rồi mới bật.
16. Là người trực, tôi muốn một đợt tấn công 20 phút là một cảnh báo, không phải 20.
17. Là người trực, tôi muốn báo nhầm này thôi kêu, có lý do và có hạn, mà dấu vết vẫn còn.
18. Là quản trị, tôi muốn biết luật nào đang mù và từ lúc nào.
19. Là quản trị, tôi muốn thêm một máy gửi log từ trình duyệt.

**Đợt 4**

20. Là người trực, tôi muốn mở web từ điện thoại hay máy khác mà không sợ bị nghe lén.
21. Là quản trị, tôi muốn lộ mật khẩu vẫn chưa đủ để vào.
22. Là tổ chức, tôi muốn người nghỉ việc bị khoá ở một chỗ là mất quyền ở đây.
23. Là người vận hành, tôi muốn vào được khi nhà cung cấp danh tính chết.
24. Là người vận hành, tôi muốn trỏ công cụ đang gửi Splunk hay OpenTelemetry sang đây mà không viết gì.
25. Là người vận hành, tôi muốn nhận log của thiết bị chỉ biết syslog UDP, và biết đã mất bao nhiêu gói.
26. Là người kiểm tra, tôi muốn chứng minh được kiểm toán chưa bị sửa, kể cả bởi người có quyền cao nhất trên database.

## Quyết định

Ở [mục 9 của kế hoạch](../../docs/ke-hoach/giai-doan-3a.md#9-câu-cần-chốt-khi-grill). Chín chỗ LLD 07 thêm vào, kèm cái mất, ở [mục 12 của nó](../../docs/thiet-ke/07-nguoi-dung-va-web.md#12-chín-chỗ-kế-hoạch-không-nói).

Chia ticket cho cả 3A lộ ra bốn chỗ phải sửa so với kế hoạch cũ:

| Chỗ | Kế hoạch cũ | Sửa thành |
|---|---|---|
| TD-37: `events.norm` có hai bên ghi | Trả ở 3A.3b, đợt 4 | Trả ở ticket 29, đợt 3: `jobs` bắt đầu ghi từ lúc có tín hiệu, sớm hơn một đợt |
| Quyền của `siem_app` trên cảnh báo | 3A.1c thu hết quyền sửa trạng thái | Giữ `status`, `acknowledged_at`: ADR-0047 bắt `jobs` đưa cảnh báo về "mới". Hai `CHECK` đang có chặn nó đóng và mở lại, đã thử. **Cái mất:** chiếm được `jobs` thì vẫn đánh dấu "đã nhận" được một cảnh báo mới |
| Luật không có `stats` | Có trần 2.000 lần khớp, không lát nào làm | Ticket 36 |
| Mã hai lớp | Sau TLS và OIDC | Trước TLS (47 trước 49), để không lúc nào web mở ra mạng mà quản trị chỉ có mật khẩu |

Thứ tự trong đợt 2 cũng đổi: trang tìm kiếm (14 tới 17) làm trước khi thêm lệnh, nên sau bốn ticket là đã tìm được trên web, và mỗi lệnh thêm sau dùng được ngay ở đó. Trong đợt 3, tín hiệu (29) làm trước bốn chế độ (30), vì "chỉ ghi nhận" chưa có tín hiệu thì không ghi gì.

## Cách chia ticket

62 ticket; kế hoạch dự kiến 49. Phần thêm: ba ticket LLD, ba lần bật trên bản cài hằng ngày, múi giờ, luật khớp từng sự kiện, tách nguội khỏi ADR-0047, và trang quản trị chia sáu thay vì ba.

**Đợt 1. Mở được web**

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

**Đợt 2. Tìm được**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 12 |  | LLD 08 và phép thử của đợt 2 | 10 |
| 13 | 3A.1c | Khoá API thay token tĩnh | 12 |
| 14 | 3A.4d | Tìm kiếm chạy nền qua REST | 13 |
| 15 | 3A.4d | Thấy tiến độ, huỷ được, `api` chết thì chạy lại | 14 |
| 16 | 3A.6b | Trang tìm kiếm | 15 |
| 17 | 3A.6b | Từ cảnh báo tới đúng log gốc | 16 |
| 18 | 3A.4a | Đủ các phép so | 14 |
| 19 | 3A.4a, 3A.4b | `eval` và các hàm | 18 |
| 20 | 3A.4b | Tám lệnh trên từng dòng | 19 |
| 21 | 3A.4b | Sáu lệnh gom và mọi phép gộp | 20 |
| 22 | 3A.4c | Kho làm phần lọc, chọn cột và sắp xếp | 18, 20 |
| 23 | 3A.4c | Kho làm phần gom, và 10.000 câu ngẫu nhiên không lệch | 21, 22 |
| 24 | 3A.4e | Biết giờ nào trong kho không có bản trùng | 12 |
| 25 | 3A.4e | Câu gom cả ngày đạt NFR-21 | 23, 24 |
| 26 |  | Bật đợt 2 trên bản cài hằng ngày | 11, 17, 25 |

**Đợt 3. Sửa được luật**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 27 |  | LLD 09 và phép thử của đợt 3 | 17, 25 |
| 28 | 3A.5a | Luật nằm trong PostgreSQL và có phiên bản | 27 |
| 29 | 3A.5b | Mỗi lần khớp để lại một tín hiệu | 28 |
| 30 | 3A.5a | Nháp, chỉ ghi nhận, cảnh báo, tạm dừng | 29 |
| 31 | 3A.5b | Ngoại lệ chặn cảnh báo, không chặn tín hiệu | 30 |
| 32 | 3A.5b | Thời gian nguội: một đợt tấn công, một cảnh báo | 29, 31 |
| 33 | 3A.5b | Chuyện mới trên cảnh báo đã có người xử lý | 32 |
| 34 | 3A.5c | Cửa sổ gối nhau: đợt vắt ranh giới không lọt | 32 |
| 35 | 3A.5c | Luật "ít hơn N" chờ cửa sổ đóng | 34 |
| 36 | 3A.5b | Luật khớp từng sự kiện, có trần | 32 |
| 37 | 3A.5d | Thử luật trên log của những ngày trước | 15, 31, 34, 36 |
| 38 | 3A.5d | Biết luật nào đang mù | 30, 36 |
| 39 | 3A.6c | Trang luật | 37, 38 |
| 40 | 3A.6c | Tạo ngoại lệ ngay từ một cảnh báo | 39 |
| 41 | 3A.6c | Trang nguồn | 27 |
| 42 | 3A.6c | Trang sức khoẻ | 38 |
| 43 | 3A.6c | Người, vai trò, khoá API và kiểm toán trên web | 27 |
| 44 | 3A.6c | Kênh thông báo, Teams, tin đã gửi | 43 |
| 45 |  | Bật đợt 3 trên bản cài hằng ngày | 26, 33, 35, 40, 41, 42, 44 |

**Đợt 4. Mở ra máy khác**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 46 |  | LLD 10 và phép thử của đợt 4 | 44 |
| 47 | 3A.2b | Mã hai lớp cho quản trị | 46 |
| 48 | 3A.2b | Tài khoản khẩn cấp | 47 |
| 49 | 3A.6d | Mở web từ máy khác qua TLS | 46 |
| 50 | 3A.6d | Đổi chứng chỉ mà không khởi động lại | 49 |
| 51 | 3A.2a | Đăng nhập qua nhà cung cấp danh tính | 48, 49 |
| 52 | 3A.2a | Nối người đang có với tài khoản công ty | 51 |
| 53 | 3A.2a | Bị khoá ở công ty thì mất quyền ở đây | 52 |
| 54 | 3A.7a | Cửa HTTP nhận thân nén | 46 |
| 55 | 3A.7a | Nhận từ mọi thứ nói tiếng Splunk HEC | 54 |
| 56 | 3A.7b | Nhận log của OpenTelemetry | 54 |
| 57 | 3A.7c | Syslog TCP thường, theo địa chỉ đã khai | 41, 46 |
| 58 | 3A.7c | Syslog UDP, mất gói thì có đếm | 57 |
| 59 | 3A.7d | Mẫu cấu hình cho bốn collector, chạy thật | 55, 56, 58 |
| 60 | 3A.3b | Bản sao kiểm toán rời khỏi máy | 29, 46 |
| 61 |  | Mở bản cài hằng ngày ra mạng nhà | 45, 47, 48, 50, 53, 59, 60 |
| 62 | Thoát | Bài thoát của giai đoạn 3A | 61 |

Làm được ngay: 01.

## Cần ddevtk làm

Năm ticket cần bạn ngồi máy. Chúng không chặn ticket có mã của đợt sau.

| Ticket | Bạn làm |
|---|---|
| 11 | Tự gõ mật khẩu của mình, dùng thử web |
| 26 | Tạo khoá API cho script của mình, dùng thử tìm kiếm |
| 45 | Viết một luật của mình, để "chỉ ghi nhận" vài ngày |
| 61 | Đăng ký mã hai lớp, cất mã khôi phục, cài CA lên điện thoại |
| 62 | Bài 1, 9, 10, 11: tự đi hết đường trên trình duyệt; Keycloak |

## Ngoài phạm vi

Như [mục 3 của kế hoạch](../../docs/ke-hoach/giai-doan-3a.md#3-làm-và-không-làm): luật tức thời, bảng tra, danh sách IP xấu, dashboard, parser khai báo, tệp luật trong Git (3B); nhiều bản chạy cùng lúc (3C); mTLS giữa các hệ (5.1); vụ việc và bảy lệnh truy vấn còn lại (6). SAML, SCIM không có trong kế hoạch.
