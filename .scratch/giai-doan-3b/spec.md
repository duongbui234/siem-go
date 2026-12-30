# Giai đoạn 3B: Nội dung đi kèm, cài bằng một lệnh

Status: ready-for-agent
Loại: feature
Khu vực: normalize, content, enrich, match, lookup, sigma, dashboard, siemctl, detect, alert, web, ops

Kế hoạch gốc: [giai-doan-3b.md](../../docs/ke-hoach/giai-doan-3b.md), grill xong ngày 30/12/2026. Quyết định: [ADR-0008](../../docs/adr/0008-goi-noi-dung-co-chu-ky.md), [ADR-0022](../../docs/adr/0022-luat-tuc-thoi-doc-kafka.md), [ADR-0032](../../docs/adr/0032-cai-xong-la-dung-duoc.md), [ADR-0036](../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md).

Spec và 61 ticket này phủ **cả** 3B, bốn đợt: 52 ticket của kế hoạch, cộng bốn ticket LLD, bốn lần bật trên bản cài hằng ngày và một ticket thoát. Mỗi đợt có một LLD viết ngay trước nó (ticket 01, 25, 38, 52).

## Tiêu chí thoát

14 bài thử ở [mục 7 của kế hoạch](../../docs/ke-hoach/giai-doan-3b.md#7-bài-thử-để-thoát-giai-đoạn). Cột cuối là ticket làm ra nó; ticket 61 chạy lại tất cả trên mã cuối.

| # | Bài thử | Đạt khi | Ticket |
|---|---|---|---|
| 1 | Cài trên máy trống, nối một nguồn Linux và một nguồn Windows | Trong 30 phút: dashboard có số, có vị trí IP ngoài, có luật đang chạy (NFR-03) | 04, 13, 23 |
| 2 | Bật một danh sách IP xấu | Kết nối mới ra cảnh báo trong 30 giây; IP đã ghé ba ngày trước ra cảnh báo muộn (NFR-04) | 32, 53 |
| 3 | Kho luật | Dịch được ít nhất 80%; mọi luật bật sẵn đạt mẫu | 33, 44 |
| 4 | Mọi nguồn tải trả lỗi, rỗng, hay `0.0.0.0/0` | Log vẫn vào, danh sách cũ được giữ, có báo động (T-36) | 32 |
| 5 | Một luật panic và một luật quá nặng | Bị ngắt, có báo động, nhận log không chậm (NFR-17) | 28 |
| 6 | Parser khai báo so với bản Go | Không chậm quá 10% (F-05) | 06 |
| 7 | Đổi parser 200 lần khi có tải | Đếm đủ, không trùng (INV-11) | 08 |
| 8 | Bảng tra ở ba nơi, một triệu dòng | Cùng tập khớp (INV-08) | 31 |
| 9 | Phá parser trong CI | Bài thử của luật đỏ theo (F-21) | 19 |
| 10 | Bí mật trong dòng log | Không tìm thấy giá trị ở đâu trong kho (T-39) | 10 |
| 11 | Địa chỉ tải trỏ vào trong | Bị từ chối, không gói nào tới đó (T-37) | 16, 32 |
| 12 | Tệp GeoIP cắt đôi | Log vào đủ, vị trí theo tệp cũ, có báo động (INV-15) | 16 |
| 13 | Bộ cài gặp chuyện xấu | Dừng và nói rõ; không báo xong khi chưa thấy sự kiện thử | 02, 04, 48 |
| 14 | Chín kịch bản tấn công của `loggen` | Mỗi đợt đúng một cảnh báo, đúng thực thể (NFR-13) | 34 |

Không có tag: `v0.3.0` đặt sau 3C.

## Vấn đề

Cài xong siem-go hôm nay là một hệ trống: ba parser viết bằng Go, ba luật, không vị trí của IP, không danh sách xấu, không dashboard. Thêm một loại log là phải build lại (TD-09), và cài trên máy trống phải chạy vài script từ bản chép của repo.

## Lời giải

Một lệnh cài. Parser, luật, trang và bảng tra là tệp đi kèm trong binary, mỗi thứ mang bài thử của nó. GeoIP ghi vào sự kiện lúc chuẩn hoá; danh sách xấu tra lúc khớp. `matcher` khớp luật trên dòng log ngay khi nó tới.

## User story

**Đợt A**

1. Là người vận hành, tôi muốn một lệnh đưa máy trống thành bản đang chạy, và lệnh đó không báo xong khi chưa chắc.
2. Là người vận hành, tôi muốn thêm một loại log bằng một tệp YAML, thử được trước khi bật.
3. Là người trực, tôi muốn nhìn một IP là biết nước và nhà mạng.
4. Là người trực, tôi muốn mật khẩu lỡ nằm trong log không vào kho.
5. Là người trực, tôi muốn mở trang là thấy hôm nay có gì lạ.
6. Là người viết luật, tôi muốn giữ luật trong Git và biết ngay khi một luật không còn kiểm được gì.

**Đợt B**

7. Là người trực, tôi muốn một đăng nhập từ IP xấu kêu trong nửa phút.
8. Là quản trị, tôi muốn biết khi một thiết bị đổi định dạng log, trước khi luật im lặng bỏ sót.

**Đợt C**

9. Là người viết luật, tôi muốn dùng kho Sigma mà biết rõ luật nào không dùng được và vì sao.
10. Là quản trị, tôi muốn thấy mình phát hiện được kỹ thuật nào, tính theo log đang thật sự tới.
11. Là người vận hành, tôi muốn nâng cấp hỏng thì tự về bản cũ.

**Đợt D**

12. Là người điều tra, tôi muốn một IP vừa vào danh sách xấu được tìm ngược trong 30 ngày.
13. Là người dùng, tôi muốn tự ghép trang của mình trên web.

## Quyết định

Ở [mục 9 của kế hoạch](../../docs/ke-hoach/giai-doan-3b.md#9-câu-cần-chốt-khi-grill): ddevtk theo cả 12 đề nghị. ddevtk cũng chọn viết 3B trong khi bài thử của 3A để làm sau.

Chỗ còn phải hỏi trước khi viết mã: ADR cho TD-39 (ticket 01, 07).

## Cách chia ticket

**Đợt A. Dùng được**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 01 |  | LLD 11 và phép thử của đợt A |  |
| 02 | A1 | `siemctl install` kiểm máy và không đè lên dữ liệu cũ | 01 |
| 03 | A1 | `siemctl install` sinh bí mật, chứng chỉ, dựng compose, tạo bảng | 02 |
| 04 | A1 | Cài xong có quản trị, phiên bản đúng và một sự kiện tìm thấy | 03 |
| 05 | A2 | Đọc tệp parser YAML thành chương trình chạy được | 01 |
| 06 | A2 | `sshd` chuyển sang tệp YAML và không chậm quá 10% | 05 |
| 07 | A2 | Dòng đọc được mà chưa có lớp OCSF không còn bị gọi là hỏng | 06 |
| 08 | A3 | Thêm và đổi parser khi đang chạy, không mất log | 06 |
| 09 | A3 | Parser chỉ được chạy khi qua sáu cổng | 08 |
| 10 | A3 | Che mật khẩu trước khi vào kho; bỏ, che, tách, lấy mẫu | 08 |
| 11 | A4 | Parser `linux-auth`, nginx, Apache | 09, 10 |
| 12 | A4 | Đọc XML của Windows: parser Windows Security | 09, 10 |
| 13 | A4 | Parser Sysmon: tiến trình, mạng, tệp, DNS | 12 |
| 14 | A5 | Tự đọc tệp MMDB | 01 |
| 15 | A5 | Sự kiện mang nước, thành phố, toạ độ và nhà mạng | 14 |
| 16 | A5 | Thay tệp GeoIP khi đang chạy, tải mỗi tháng, tệp hỏng thì giữ cũ | 15 |
| 17 | A6 | Tệp luật có tác giả, giấy phép, mẫu; `rule validate` và `rule test` | 01 |
| 18 | A6 | Giữ luật trong Git: `rule diff`, `rule sync`, thư mục `content/` | 17 |
| 19 | A7 | Mẫu của luật là dòng log thô, và CI cố ý phá parser | 11, 13, 17 |
| 20 | A7 | 12 luật theo lịch đầu tiên cho Linux, web, Windows | 19 |
| 21 | A8 | Trang dashboard là tệp YAML, mỗi ô một câu tìm | 01 |
| 22 | A8 | Vẽ số, đường, cột, bảng, bản đồ bằng SVG | 21 |
| 23 | A8 | Bốn trang có sẵn: tổng quan, đăng nhập, máy chủ web, nguồn log | 11, 15, 22 |
| 24 |  | Bật đợt A trên bản cài hằng ngày | 04, 07, 16, 18, 20, 23 |

**Đợt B. Bắt ngay**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 25 |  | LLD 12 và phép thử của đợt B | 13, 18, 20 |
| 26 | B1 | `matcher` khớp luật tức thời và ghi tín hiệu vào topic `alert` | 25 |
| 27 | B1 | Tín hiệu tức thời đi chung đường với luật theo lịch | 26 |
| 28 | B1 | Một luật hỏng bị ngắt riêng, việc nhận log không chậm | 27 |
| 29 | B2 | Bảng tra có phiên bản và lệnh `siemctl lookup` | 25 |
| 30 | B2 | Lệnh `lookup` và `inputlookup` trong ngôn ngữ truy vấn | 29 |
| 31 | B2 | `lookup` chạy trong ClickHouse và khớp đúng như bằng Go | 30 |
| 32 | B2 | Bật một danh sách IP xấu và tải nó an toàn | 31 |
| 33 | B3 | Đủ 30 luật bật sẵn, có luật tức thời | 27, 32 |
| 34 | B3 | Chín kịch bản tấn công và báo cáo bắt đúng, bỏ sót, kêu nhầm | 33 |
| 35 | B4 | Thử một parser trên web trước khi bật | 09 |
| 36 | B4 | Báo khi một nguồn đổi định dạng | 07, 09 |
| 37 |  | Bật đợt B và đo kêu nhầm bảy ngày | 28, 34, 35, 36 |

**Đợt C. Đủ kho**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 38 |  | LLD 13 và phép thử của đợt C | 33 |
| 39 | C1 | Bộ đọc `kv`, `cef`, `leef`, `csv`, `json`; parser CEF và LEEF | 38 |
| 40 | C1 | Parser FortiGate, pfSense, Suricata | 39 |
| 41 | C1 | Parser BIND, dnsmasq, DHCP, auditd | 39, 43 |
| 42 | C1 | Hai kênh Windows thêm: PowerShell và System | 13, 38 |
| 43 | C2 | Dịch một luật Sigma sang ngôn ngữ của siem-go | 38 |
| 44 | C2 | Dịch cả kho SigmaHQ đã ghim và báo tỉ lệ | 39, 43 |
| 45 | C2 | Kho luật nháp trên web, mang tên tác giả; `content import` | 44 |
| 46 | C3 | Trang mạng, trang Windows và độ phủ ATT&CK | 23, 40, 44 |
| 47 | C3 | Hồ sơ một máy, một người, một IP | 46 |
| 48 | C4 | `siemctl upgrade` tự quay lui khi hỏng, và tiếp quản bản cài bằng script | 04, 38 |
| 49 | C4 | `siemctl doctor` nói cái gì đang hỏng | 48 |
| 50 | C4 | Bản cài thử và trang việc cần làm | 48 |
| 51 |  | Bật đợt C trên bản cài hằng ngày | 41, 42, 45, 47, 49, 50 |

**Đợt D. Lùi được**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 52 |  | LLD 14 và phép thử của đợt D | 32 |
| 53 | D1 | Địa chỉ mới thêm vào danh sách được tìm trong 30 ngày đã qua | 52 |
| 54 | D1 | Ghi lại lần đầu thấy tên miền, IP đích, băm tệp, cặp người và IP | 52 |
| 55 | D1 | Luật "chưa từng thấy" và hồ sơ hiện lần đầu | 47, 54 |
| 56 | D2 | Parser IIS, PostgreSQL, MySQL | 39 |
| 57 | D2 | Parser Docker, Kubernetes audit, CloudTrail | 10, 39, 43, 44 |
| 58 | D3 | Tự tạo và sửa trang trên web, có biến | 46, 52 |
| 59 | D3 | Chia sẻ, xuất và nhập trang | 58, 45 |
| 60 |  | Bật đợt D trên bản cài hằng ngày | 53, 55, 56, 57, 59 |
| 61 |  | Bài thoát của giai đoạn 3B | 24, 37, 51, 60 |

## Kết quả thoát

Chưa có.
