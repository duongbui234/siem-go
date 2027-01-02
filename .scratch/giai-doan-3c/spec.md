# Giai đoạn 3C: Nhân bản phần Go

Status: ready-for-agent
Loại: feature
Khu vực: ops, ingest, platform, source, app, api, auth, web, siemctl, lease, detect, match, monitor, ci

Kế hoạch gốc: [giai-doan-3c.md](../../docs/ke-hoach/giai-doan-3c.md), grill xong ngày 02/01/2027. Quyết định: [ADR-0022](../../docs/adr/0022-luat-tuc-thoi-doc-kafka.md), [ADR-0023](../../docs/adr/0023-ban-chup-nguon-va-token.md), [ADR-0027](../../docs/adr/0027-luat-theo-lich-nhieu-ban.md), [ADR-0029](../../docs/adr/0029-can-bang-tai-va-san-sang.md), [ADR-0068](../../docs/adr/0068-han-muc-va-dia-chi-udp.md), [ADR-0069](../../docs/adr/0069-hai-phien-ban-chay-lan.md).

Spec và 27 ticket này phủ **cả** 3C, hai đợt (G3C-14). Mỗi đợt có một LLD viết ngay trước nó (ticket 01, 16) và một lần nâng bản cài hằng ngày ở cuối (ticket 15, 26). Tên lệnh `make` trong ticket là dự kiến; LLD chốt tên cuối.

## Tiêu chí thoát

11 bài thử ở [mục 7 của kế hoạch](../../docs/ke-hoach/giai-doan-3c.md#7-bài-thử-để-thoát-giai-đoạn), trên lab nhiều bản, 1.000 EPS. Cột cuối là ticket làm ra nó; ticket 27 chạy lại tất cả trên mã cuối.

| # | Bài thử | Đạt khi | Ticket |
|---|---|---|---|
| 1 | Giết từng tiến trình Go khi đang có tải | 0 mất, 0 cảnh báo trùng, yêu cầu HTTP có gửi lại đều thành công (INV-01, INV-05, F-15) | 21 |
| 2 | Thay lần lượt mọi tiến trình sang bản mới rồi lùi lại | 0 yêu cầu lỗi, không tính gửi lại; đối soát đủ (NFR-26, F-17) | 24, 25 |
| 3 | Dừng hình một `jobs` 60 giây | Lần ghi muộn bị từ chối, đúng một cảnh báo (INV-14) | 17 |
| 4 | Dừng hình một `matcher` 60 giây | Số cảnh báo như khi chạy một bản (INV-05) | 19 |
| 5 | Kafka nghẽn 60 giây | `/readyz` cả ba 200; yêu cầu nhận 503; không yêu cầu nào treo | 02 |
| 6 | Giết một máy cân bằng tải | HTTP có gửi lại 0 mất | 05 |
| 7 | PROXY header và `X-Forwarded-For` từ nơi lạ | Bị đóng; bị bỏ qua (T-30) | 03, 04 |
| 8 | Thu token | Cả ba trả 401 trong 10 giây (INV-09) | 02 |
| 9 | PostgreSQL dừng 10 phút, khởi động lại một `ingest` | Vẫn nhận log (INV-15) | 08 |
| 10 | Chỉ còn một `ingest` nhận 3.000 EPS trong 10 phút | Không 503; ghi CPU và RAM | 11 |
| 11 | Thay rồi giết `ingest` đang giữ địa chỉ UDP | Thay: mất 0 gói; giết: ghi số gói mất | 06 |

Tag `v0.3.0` chỉ gắn khi bài thoát của 2, 3A và 3B cũng đạt (G3C-13).

## Vấn đề

Hôm nay mỗi loại tiến trình chỉ chạy một bản. Nâng cấp thì cổng nhận đóng vài giây; tiến trình chết thì việc của nó đứng tới khi có bản khác lên. Một nguồn hỏng gửi gấp 50 lần thì không gì chặn nó trước khi hàng đợi chung đầy và mọi nguồn cùng nhận 503. Chạy thêm bản thứ hai cũng chưa an toàn: chưa ai thử hai bản thật cạnh nhau, và sau một cân bằng tải thì mọi người chung một địa chỉ.

## Lời giải

Trên một máy, trong lab: ba `ingest`, hai bản của mỗi loại còn lại, hai HAProxy chung một địa chỉ. Chết một tiến trình bất kỳ thì bản kia làm tiếp. Thay từng tiến trình sang bản mới rồi lùi lại mà người gửi HTTP không thấy lỗi. Mỗi nguồn có hạn mức, và chạm hạn mức thì có người biết.

Bản cài một máy dùng hằng ngày được hưởng hạn mức, trần kết nối và cách tắt mới, nhưng mỗi lần nâng cấp vẫn ngừng nhận vài giây (G3C-2).

## User story

**Đợt 1**

1. Là người vận hành, tôi muốn một tiến trình nhận log chết mà log vẫn vào, để không phải dậy giữa đêm.
2. Là người vận hành, tôi muốn máy cân bằng tải cũng không phải chỗ chết duy nhất.
3. Là người vận hành, tôi muốn một bản nhận log mất riêng Kafka thì bị loại, để một phần ba yêu cầu không nhận lỗi.
4. Là người vận hành, tôi muốn cả ba bản cùng lỗi thì không bản nào bị loại, để người gửi nhận câu "thử lại sau" thay vì lỗi kết nối.
5. Là người gửi log qua HTTP, tôi muốn yêu cầu đang dở vẫn xong khi máy chủ đang được thay.
6. Là người quản lý thiết bị mạng, tôi muốn một địa chỉ syslog UDP không đổi, dù bản nào phía sau đang nhận.
7. Là người điều tra, tôi muốn kiểm toán ghi địa chỉ thật của người đăng nhập, không phải của cân bằng tải.
8. Là người dùng, tôi muốn người khác gõ sai mật khẩu không làm tôi phải chờ.
9. Là người dùng web, tôi muốn chuyển trang bình thường dù mỗi yêu cầu rơi vào một bản khác.
10. Là quản trị, tôi muốn một tường lửa bật nhầm mức debug không làm nguồn khác nghẽn.
11. Là quản trị, tôi muốn được báo tên nguồn ngay lần đầu nó chạm hạn mức, và biết khi nào đó là mất log thật.
12. Là quản trị, tôi muốn đổi hạn mức của một nguồn trên web hay bằng lệnh, có hiệu lực trong vài giây.
13. Là quản trị, tôi muốn thiết bị chỉ mở một kết nối syslog vẫn được đúng số tôi đã khai.
14. Là quản trị, tôi muốn một nguồn có chứng chỉ hợp lệ không chiếm được hết chỗ kết nối.
15. Là quản trị, tôi muốn thu chứng chỉ thì kết nối đang im cũng đứt ngay.
16. Là người vận hành, tôi muốn kết nối syslog dài tự chia lại sau khi thêm một bản, và tắt được việc đó cho thiết bị xử lý kém.
17. Là người vận hành, tôi muốn PostgreSQL chết thì vẫn nhận log và hạn mức không nhảy lung tung.

**Đợt 2**

18. Là người trực, tôi muốn hai bản chạy luật cạnh nhau mà mỗi đợt tấn công vẫn đúng một cảnh báo.
19. Là người trực, tôi muốn một tiến trình đứng hình rồi tỉnh dậy không ghi đè kết quả của bản đã làm thay nó.
20. Là người vận hành, tôi muốn biết khi đồng hồ một máy lệch, trước khi nó làm hỏng việc gì.
21. Là người vận hành, tôi muốn nâng cấp từng tiến trình khi đang có tải, và lùi lại được nếu hỏng.
22. Là người vận hành, tôi muốn lệnh nâng cấp từ chối khi tôi bỏ cách phiên bản, trước khi nó đụng tới thứ gì.
23. Là người vận hành, tôi muốn migration gặp khoá thì thất bại sạch, không làm cả hệ thống chờ.
24. Là người viết mã, tôi muốn CI đỏ khi một thay đổi làm bản cũ không chạy được cạnh bản mới.

## Quyết định

Các câu đã chốt ở [mục 9 của kế hoạch](../../docs/ke-hoach/giai-doan-3c.md#9-câu-cần-chốt-khi-grill): ddevtk theo cả 14 đề nghị, và duyệt ADR-0068, ADR-0069 ngày 02/01/2027. Tóm tắt phần quyết hình dạng của mã:

- **HTTP chia ở tầng 7**, từng yêu cầu. HAProxy giải TLS rồi mã hoá lại. Syslog TLS và TCP chuyển thẳng, mang PROXY protocol v2. Syslog UDP không qua HAProxy mà có địa chỉ ảo riêng.
- **Địa chỉ người gửi** chỉ được nhận hộ từ địa chỉ đã khai. Nguồn của sự kiện vẫn chỉ lấy từ danh tính kết nối.
- **Hạn mức** tính bằng byte mỗi giây sau giải nén, có sẵn 2 MB/giây cho mọi nguồn. HTTP chia đều cho số bản đang sống; syslog được trọn số ở mỗi bản.
- **Số bản đang sống** đọc từ nhịp sống trong PostgreSQL. Gói nhận log không biết PostgreSQL: nó chỉ nhận một con số.
- **Tắt** theo năm bước. 8 giây vẫn nhận chỉ áp cho kiểu nhiều bản.
- **Tương thích** giữa hai phiên bản liền nhau. Bậc phiên bản là số nguyên trong mã.

Không thêm thư viện Go nào. PROXY protocol và thùng token tự viết (`docs/plan.md` mục 8). HAProxy và keepalived đã có trong ADR-0029.

### Chỗ phải sửa so với kế hoạch

Soát mã khi chia ticket lộ ra bảy chỗ. Dòng đầu **yếu hơn** điều đã nói lúc grill.

| Chỗ | Kế hoạch nói | Thật ra, và cách làm |
|---|---|---|
| **HTTP có mTLS** | G3C-1: nguồn cần chặt hơn L7 thì dùng HTTP có mTLS, đi thẳng ở L4 | `ingest` chưa có cửa đó: HTTP chỉ nhận token, chứng chỉ client chỉ có ở syslog TLS. 3C **không làm** (TD-142). **Cái mất:** nguồn HTTP không có cách nào tránh được máy cân bằng tải; muốn vậy phải chuyển sang syslog TLS. ddevtk đồng ý ngày 02/01/2027 |
| Dòng nhịp sống | Một dòng mỗi tiến trình, khoá là mã tiến trình | Một tiến trình `-target=all` là nhiều target, nên cần một dòng mỗi target. LLD 15 chốt khoá |
| Ai ghi nhịp sống | Mỗi tiến trình | Chỉ `ingest`, `normalizer`, `jobs`: ba nơi có dùng con số. `event-sink` không nối PostgreSQL, và không bắt nó nối |
| `matcher` tắt êm thì bản kia nhận ngay | Luôn đúng | Chỉ đúng khi không đặt khoá `instance`. Lab nhiều bản không đặt. **Cái mất:** bản bị giết rồi bật lại ngay thì chờ tới 45 giây mới có lại phần việc |
| Trần byte chung | Mới có cho HTTP | Hàng đợi syslog và thân nén đã đi qua ngân sách chung. Phần còn hở là bộ đệm đọc của kết nối syslog, tới 640 MiB khi hai cửa đều đủ 1.024 kết nối |
| CA của lab | Thêm địa chỉ ảo vào chứng chỉ | CA của lab bị giới hạn tên và được giữ nguyên khi sinh lại, nên lab nhiều bản có CA riêng |
| Đọc bản ghi của phiên bản sau | Ở 3C.5, sau khi đặt tag | Làm trước tag `v0.3.0-rc.1`, vì bản cũ của bài nâng rồi lùi chính là bản đó |

## Chỗ thử

Hai chỗ (ddevtk đồng ý ngày 02/01/2027), đều ở ngoài cùng, nhìn hệ thống như người dùng: gửi vào cửa nhận, đọc ra bằng REST và số đo.

1. **Bộ `e2e` đang có.** Tiến trình con thật trên Kafka, ClickHouse và PostgreSQL của lab. Nó đã biết giết ở từng gói mạng, cắt riêng từng kho, chạy năm tiến trình tách rời. Thêm bản thứ hai và `SIGSTOP` là đủ cho hai `jobs`, hai `matcher`, lệch giờ, thu token.
2. **Địa chỉ ảo của lab nhiều bản.** Chỗ mới duy nhất. Cần nó vì HAProxy, keepalived, khoảng chờ lúc tắt và hai phiên bản chạy cạnh nhau chỉ có thật ở đó. Mọi `drill-*` và `make chaos LAB=multi` đi qua đây.

Dưới hai chỗ đó chỉ thử riêng thứ không thể thử từ ngoài:

- Thứ phụ thuộc thời gian dài: thùng token, số bản sống, tuổi kết nối, khoảng chờ lúc tắt. Dùng `testing/synctest`.
- Byte do người lạ gửi: header PROXY. Dùng fuzz.
- Chốt từ chối ghi muộn của `jobs`: phải tắt chốt thứ nhất mới ép được nó chạy.

Bài thử tốt ở đây chứng minh điều người dùng thấy: lô nào nhận 200 thì có trong kho, một đợt tấn công là một cảnh báo. Nó không kiểm số lần gọi hàm hay thứ tự bên trong. Hai bài phải được thấy **đỏ** ít nhất một lần: thay lần lượt khi không có khoảng chờ (ticket 14) và migration cài lỗi (ticket 24).

Bài mẫu đã có để theo: giết ở điểm ngẫu nhiên (F-15), Kafka nghẽn 60 giây, thu token trong 10 giây với ba `ingest`, hai `event-sink` chia lại phần việc, `jobs` đứng hình.

Bài giết tiến trình dùng chung lab với bản cài hằng ngày trên một máy, nên chỉ đụng container của chính lab nhiều bản.

## Cách chia ticket

27 ticket; kế hoạch dự kiến 18. Phần thêm: hai LLD, hai lần nâng bản cài hằng ngày, tách syslog khỏi HTTP ở hạn mức, tách UDP khỏi hai HAProxy, thay lần lượt `ingest` thành ticket riêng, và chia 3C.4, 3C.5 thêm mỗi khối một ticket.

**Đợt 1. Nhận log bằng nhiều bản**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 01 |  | LLD 15 và phép thử của đợt 1 |  |
| 02 | 3C.1 | Ba `ingest` sau một HAProxy, chia từng yêu cầu | 01 |
| 03 | 3C.1 | Địa chỉ người gửi thật ở cửa HTTP, API và web | 02 |
| 04 | 3C.1 | Syslog TLS và TCP qua HAProxy, địa chỉ lấy từ PROXY protocol | 02 |
| 05 | 3C.1 | Hai HAProxy chung một địa chỉ ảo, và loại riêng `ingest` đang lỗi | 02 |
| 06 | 3C.1 | Địa chỉ ảo riêng cho syslog UDP | 02 |
| 07 | 3C.2 | Biết có bao nhiêu bản đang sống | 02 |
| 08 | 3C.2 | Hạn mức theo nguồn ở cửa HTTP | 07 |
| 09 | 3C.2 | Hạn mức theo nguồn ở syslog TCP, TLS và UDP | 04, 06, 08 |
| 10 | 3C.2 | Trần kết nối syslog theo nguồn, và đóng ngay kết nối im khi thu hồi | 04 |
| 11 | 3C.2 | Một trần byte cho cả tiến trình, so với bộ nhớ thật | 08, 09 |
| 12 | 3C.3 | Tắt có thứ tự: báo trước, vẫn nhận 8 giây, rồi mới đóng cổng | 07 |
| 13 | 3C.3 | Đóng êm kết nối syslog, lúc tắt và sau mỗi giờ | 04, 12 |
| 14 | 3C.3 | Thay lần lượt ba `ingest`, người gửi không thấy lỗi nào | 05, 12 |
| 15 |  | Nâng bản cài hằng ngày lên đợt 1 | 03, 08, 09, 10, 11, 13, 14 |

**Đợt 2. Xử lý bằng nhiều bản, và nâng rồi lùi**

| # | Lát | Ticket | Chờ |
|---|---|---|---|
| 16 |  | LLD 16 và phép thử của đợt 2 | 11, 14 |
| 17 | 3C.4 | Một `jobs` dừng hình thì bản kia làm tiếp, và lần ghi muộn bị từ chối | 16 |
| 18 | 3C.4 | Hai `jobs` cùng làm việc và chịu được đồng hồ lệch | 17 |
| 19 | 3C.4 | Hai `matcher`, hai `normalizer`, hai `event-sink` | 16 |
| 20 | 3C.5 | Đọc được tệp và bản ghi của phiên bản sau | 16 |
| 21 | 3C.4 | Giết từng tiến trình trong 13 khi đang có tải, rồi đặt `v0.3.0-rc.1` | 05, 17, 18, 19, 20 |
| 22 | 3C.5 | Lược đồ chỉ được thêm, xoá phải nêu phiên bản | 16 |
| 23 | 3C.5 | `siemctl upgrade` từ chối nhảy quá một phiên bản | 16 |
| 24 | 3C.5 | Nâng rồi lùi từng tiến trình khi đang có tải | 14, 21, 22 |
| 25 | 3C.5 | F-17 chạy ở mỗi lần push có đổi mã | 24 |
| 26 |  | Nâng bản cài hằng ngày lên đợt 2 | 18, 19, 22, 23 |
| 27 | Thoát | Bài thoát của giai đoạn 3C | 15, 25, 26 |

Làm được ngay: 01.

## Cần ddevtk làm

| Ticket | Bạn làm |
|---|---|
| 15 | Cho phép nâng bản đang giữ log thật; xem trang nguồn sau một ngày |
| 26 | Cho phép nâng lần hai |

Hai việc này không chặn ticket có mã của đợt sau, chỉ chặn ticket 27.

## Ngoài phạm vi

Như [mục 3 của kế hoạch](../../docs/ke-hoach/giai-doan-3c.md#3-làm-và-không-làm), và:

- Cửa HTTP có mTLS (TD-142).
- Kafka ba máy, ClickHouse và PostgreSQL nhiều bản: giai đoạn 4. Giết hai thứ sau thì hệ thống vẫn dừng một phần.
- Lệnh cài và nâng cấp cho kiểu nhiều bản: 5.2. Trước đó không câu nào của 3C được lên README (ADR-0069).
- Chia tải UDP ra nhiều `ingest`; nạp module nhân.
- Cắt máy thật: giai đoạn 7.

## Kết quả thoát

Chưa có.
