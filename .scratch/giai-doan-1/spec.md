# Giai đoạn 1: lát cắt dọc, từ HTTP tới cảnh báo

Status: done
Loại: feature
Khu vực: ingest, source, snapshot, normalize, query, storage, alert, api, detect, siemctl, loggen, app, ops

Kế hoạch gốc: [giai-doan-1.md](../../docs/ke-hoach/giai-doan-1.md), grill xong ngày 24/12/2026. Quyết định: [ADR-0023](../../docs/adr/0023-ban-chup-nguon-va-token.md), [0024](../../docs/adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0027](../../docs/adr/0027-luat-theo-lich-nhieu-ban.md), [0029](../../docs/adr/0029-can-bang-tai-va-san-sang.md), [0033](../../docs/adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md), [0039](../../docs/adr/0039-and-lan-or-phai-co-ngoac.md), [0040](../../docs/adr/0040-mot-dong-log-duoc-giu-the-nao.md). Số đo: [trước khi grill](../../docs/nghien-cuu/2026-12-24-do-truoc-giai-doan-1.md), [khi viết LLD 03](../../docs/nghien-cuu/2026-12-24-do-khi-viet-lld-03.md).

Thiết kế chi tiết: nửa đầu ở [LLD 03](../../docs/thiet-ke/03-nhan-log-qua-http.md), ddevtk duyệt ngày 24/12/2026. Ticket nửa đầu: [issues/](issues/). Nửa sau ở [LLD 04](../../docs/thiet-ke/04-truy-van-canh-bao-luat.md), viết ngày 24/12/2026 sau khi nửa đầu xong, ddevtk duyệt ngày 25/12/2026 cùng [ADR-0041](../../docs/adr/0041-luat-lam-sap-jobs.md) và 17 ticket.

**Mã bắt đầu ngày 24/12/2026:** ddevtk bảo làm ticket 01, rồi các ticket còn lại. Ticket 01 tới 14 xong cùng ngày; nửa đầu đủ. Bài thoát 6 và 7 đạt.

## Tiêu chí thoát

Chín bài ở [mục 7 của kế hoạch](../../docs/ke-hoach/giai-doan-1.md#7-bài-thử-để-thoát-giai-đoạn). Nửa đầu trả bài 6 (Kafka đứng 60 giây) và bài 7 (thu hồi token với ba tiến trình). Tag `v0.1.0` khi cả chín xanh.

## Kết quả thoát

Cả chín đạt ngày 25/12/2026, mã ở commit `c73da5d`. Bài 4 và lượt cắt 10 phút của bài 2, 3 chạy trên runner GitHub ([run 51719164569](https://github.com/duongbui234/siem-go/actions/runs/51719164569)); còn lại chạy trên máy dev, lab có Kafka 3 broker.

| # | Bài thử | Test | Kết quả |
|---|---|---|---|
| 1 | Dò mật khẩu: HTTP vào, API ra | `TestE2E_BruteForce_F07` | Đúng một cảnh báo, đúng IP |
| 2 | Dừng ClickHouse khi đang gửi | `TestE2E_ClickHouseDown_F04` | Mọi lô 200, bật lại thì kho đủ; 1 phút trên máy dev, 10 phút trên runner |
| 3 | Dừng PostgreSQL, khởi động lại `ingest` | `TestE2E_PostgresDown_INV15` | Vẫn 200; 1 phút trên máy dev, 10 phút trên runner |
| 4 | Giết ở 1.000 điểm ngẫu nhiên | `TestChaos_F15` | Không mất sự kiện, không cảnh báo trùng; `CHAOS_SEED` 202612991 tới 202612994: 222 lần chết đúng gói, 778 lần theo đồng hồ; mỗi phần 19 tới 21 phút |
| 5 | Đường tính Go và đường ClickHouse | `TestTwoPaths_INV08` | 10.000 câu trong 45 giây, không câu nào lệch; 8.211 câu có kết quả. Chạy lại: `SIEM_TWOPATHS_SEED=9775585636958300895` |
| 6 | Kafka đứng 60 giây | `TestIngest_KafkaStalled60s_INV10` | 166 câu trả lời, chậm nhất 10,13 giây (mốc 11 giây) |
| 7 | Thu hồi token, ba tiến trình `ingest` | `TestSnapshot_RevokeWithin10s_INV09` | 401 ở cả ba sau 3,2; 3,9; 4,3 giây |
| 8 | Quét đầu ra | `TestOutputs_NoCanary_F11_T17` | Không thấy mồi; ca cố ý ghi ra thì bắt được |
| 9 | Một luật hỏng, một luật tốt | `TestRule_BrokenRuleBesideGood_T16` | Luật tốt vẫn ra cảnh báo |

Năm điều cần biết khi đọc lại:

- **Chỉ tiến trình siem-go bị giết.** Bài 4 và các điểm giết đặt tên không giết Kafka, ClickHouse hay PostgreSQL. "Dừng" một kho ở bài 2 và 3 là cắt đường của từng tiến trình tới kho đó, không dừng container.
- **Ở bài 4, khoảng ba phần tư số điểm chết theo đồng hồ,** không phải đúng gói đã định.
- **CI đỏ hai lần trong lúc đóng giai đoạn, cả hai do bài thử.** Bài 6 ra 11,109 giây khi chạy chung với các bài giết tiến trình; nay chạy một mình trong gói, nhưng lỗi chưa tái hiện được trên máy dev nên bản sửa chưa được chứng minh. Điểm giết `api.during-close` hỏi `api` trước khi nó kiểm xong kho; tái hiện được và đã sửa.
- **Một bài của ticket 30 chập chờn** (`TestSyslog_HalfHandshakeAndStop_T22`, đỏ chừng 3% số lượt) mà CI vẫn xanh; đã sửa, 20.000 lượt xanh.
- **Điểm mù còn lại:** đợt tấn công vắt qua ranh giới cửa sổ có thể thành hai cảnh báo hoặc không có cảnh báo nào (TD-15, giai đoạn 3).

## Vấn đề

Giai đoạn 0 cho một đường ống đáng tin, nhưng chưa ai dùng được nó:

- Chỉ có một cửa vào, syslog TLS với chứng chỉ client. Phần lớn bộ chuyển log ngày nay gửi HTTP.
- Thêm một nguồn là sửa tệp trên từng máy rồi khởi động lại. Lộ chứng chỉ cũng vậy: không thu hồi được khi đang chạy.
- Log vào kho rồi nằm đó: không có cách hỏi, không có luật, không có cảnh báo.
- Dòng bị cắt vì quá dài thì không ai biết.
- Chưa ai thử giết tiến trình ở một chỗ bất kỳ xem có mất gì không.

## Lời giải

Người vận hành gõ hai lệnh để có một nguồn và một token. Máy gửi log qua HTTP và nhận 200 khi log đã bền. Một luật chạy theo lịch thấy đợt dò mật khẩu và sinh đúng một cảnh báo, đọc được qua API. Hỏi kho bằng ngôn ngữ truy vấn của siem-go. PostgreSQL chết thì vẫn nhận log. Giết bất kỳ tiến trình nào thì log đã nhận 200 vẫn đủ.

## User story

**Nguồn và token (nửa đầu)**

1. Là người vận hành, tôi muốn tạo nguồn và token bằng hai lệnh, để thêm một máy mà không khởi động lại gì.
2. Là người vận hành, tôi muốn token chỉ hiện một lần và kho chỉ giữ mã băm, để lộ database không phải là lộ token.
3. Là người vận hành, tôi muốn thu hồi token hay chứng chỉ có hiệu lực trong 10 giây ở mọi máy.
4. Là người vận hành, tôi muốn chặn được token lộ cả khi PostgreSQL đang chết.
5. Là người vận hành, tôi muốn `ingest` khởi động lại được khi PostgreSQL chết, để bảo trì database không làm mất log.
6. Là người vận hành, tôi muốn một bảng nguồn bị xoá nhầm không làm mọi máy bị từ chối.
7. Là người vận hành, tôi muốn gõ sai tên khoá cấu hình thì được báo ngay.

**Gửi log (nửa đầu)**

8. Là người gửi, tôi muốn 200 nghĩa là log đã bền, để xoá bản của mình mà không lo.
9. Là người gửi, tôi muốn gửi lại cùng mã lô không làm số sự kiện tăng lên.
10. Là người gửi, tôi muốn 503 khi lỗi ở phía nhận và 4xx khi lỗi ở phía tôi, để biết nên gửi lại hay nên sửa.
11. Là người dùng Vector hay Fluent Bit, tôi muốn cấu hình mặc định của chúng chạy được ngay.
12. Là người gửi, tôi muốn một nguồn ồn không chặn nguồn của tôi.
13. Là người phân tích, tôi muốn biết dòng nào đã bị cắt và nó dài bao nhiêu.
14. Là người phân tích, tôi muốn đọc lại được đúng dòng đã gửi, kể cả phần vỏ mà bộ chuyển log bọc thêm.
15. Là người phân tích, tôi muốn log của máy sai đồng hồ vẫn rơi vào cửa sổ hiện tại, kèm cờ và giờ gốc.
16. Là người phát triển, tôi muốn `loggen` gửi HTTP và tự gửi lại, để thử được mọi điều trên bằng một lệnh.

**Truy vấn, cảnh báo, luật (nửa sau)**

17. Là người phân tích, tôi muốn hỏi kho bằng một câu ngắn, và câu dễ hiểu nhầm thì bị từ chối kèm cách viết đúng.
18. Là người phân tích, tôi muốn kết quả bị cắt thì được báo, không phải tự đoán.
19. Là người phân tích, tôi muốn một đợt dò mật khẩu ra đúng một cảnh báo, dù log tới hai lần hay luật chạy lại.
20. Là người phân tích, tôi muốn cảnh báo nói vì sao nó kêu: con số, nguồn, và câu truy vấn lúc đó.
21. Là người viết luật, tôi muốn một luật hỏng không làm luật khác dừng.
22. Là người vận hành, tôi muốn biết khoảng thời gian nào luật chưa xét được.
23. Là người vận hành, tôi muốn có bằng chứng rằng giết tiến trình ở chỗ nào cũng không mất log đã nhận 200.
24. Là người vận hành, tôi muốn chắc rằng nội dung log và bí mật không lọt vào log của siem-go.

## Quyết định

Ở bảng câu đã chốt, [mục 9 của kế hoạch](../../docs/ke-hoach/giai-doan-1.md#9-câu-cần-chốt-khi-grill), và các chỗ yếu đã chấp nhận cùng mục. Bảy chỗ mới, ddevtk chấp nhận ngày 24/12/2026, ở [mục 12 của LLD 03](../../docs/thiet-ke/03-nhan-log-qua-http.md#12-cần-ddevtk-xem).

## Cách chia ticket

Nửa đầu, số 01 tới 14, ddevtk duyệt ngày 24/12/2026: bảng ở [mục 8 của LLD 03](../../docs/thiet-ke/03-nhan-log-qua-http.md#8-chuyển-đổi-từ-mã-hiện-có).

Nửa sau, số 15 tới 31, ddevtk duyệt ngày 25/12/2026 cùng [LLD 04](../../docs/thiet-ke/04-truy-van-canh-bao-luat.md):

| # | Khối | Ticket |
|---|---|---|
| 15–16 | 1.5 | Bộ phân tích câu truy vấn; bộ tính bằng Go |
| 17–19 | 1.6 | Lọc và quét trong ClickHouse; gom `stats` và bài so hai đường; `siemctl query` |
| 20–21 | 1.7, 1.9b | Target `api` thay `alert-case`; chi tiết, nhận, đóng cảnh báo |
| 22–25 | 1.8 | Tệp luật; quyền chạy và mốc; tính cửa sổ và ghi cảnh báo; chạy bù, khoảng hở, luật hỏng |
| 26 | 1.10 | Khoá `instance` |
| 27–29 | 1.10 | `make e2e`; điểm giết đặt tên; 1.000 điểm mỗi đêm |
| 30 | nợ TD-29 | Trần kết nối syslog |
| 31 | 1.11 | Quét đầu ra; đóng giai đoạn |

Thứ tự làm theo dòng `Blocked by` của từng ticket; 15, 20, 30 làm được ngay.

## Quyết định về test

- Test mới ở mục 9 của LLD 03. Mã có thời gian chạy bằng `testing/synctest`; ba bài dùng thời gian thật: Kafka đứng 60 giây, thu hồi với ba tiến trình, và lượt đêm.
- Test cũ đổi: mọi bài đang ghi tệp `registry.yaml` chuyển sang tạo nguồn qua `source.Store`. `internal/app/registry_test.go` bị xoá cùng hai bộ đọc YAML.

## Ngoài phạm vi

Như [mục 3 của kế hoạch](../../docs/ke-hoach/giai-doan-1.md#3-làm-và-không-làm).
