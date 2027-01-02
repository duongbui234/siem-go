# Đo lab nhiều bản với siem-go thật

- **Ngày:** 02/01/2027
- **Người đo:** Claude, khi viết [LLD 15](../thiet-ke/15-nhieu-ban-va-can-bang-tai.md)
- **Máy:** laptop i7-12700H, 20 luồng, 38 GB RAM, Docker 29.10.2. Việc khác vẫn chạy trên cùng máy trong lúc đo
- **Chạy gì:** image siem-go ở commit `33238fe`, 13 tiến trình, hai HAProxy 3.4.11, năm keepalived 2.4.3, đúng cấu hình in trong LLD 15. Kafka, ClickHouse, PostgreSQL là của lab đang chạy; topic và database riêng, đã xoá sau khi đo

Khác [báo cáo đo trước đó](2027-01-02-do-truoc-giai-doan-3c.md): ở đó `ingest` là chương trình giả. Bản siem-go này **chưa có** khoảng chờ lúc tắt (ticket 12) và chưa hiểu PROXY protocol (ticket 04).

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| 13 tiến trình và ba kho ở 1.000 EPS tốn bao nhiêu RAM? | Cao nhất cùng lúc **4,0 GiB**; xa mức 17 GB |
| Giết một `ingest` thì người gửi HTTP thấy gì? | 0 yêu cầu lỗi, đối soát đủ |
| Một `ingest` mất Kafka? | 0,5% yêu cầu nhận 503 |
| Giết máy cân bằng tải? | Gián đoạn 3,0 và 3,1 giây, không mất dòng nào |
| `ingest` giữ địa chỉ UDP mất Kafka? | Địa chỉ chuyển sau 33,8 và 35,7 giây; mất 22.448 và 24.185 gói |
| Cả ba mất Kafka, địa chỉ UDP ở đâu? | Luôn ở đúng một máy |
| Thay lần lượt ba `ingest`, chưa có khoảng chờ? | 0 lỗi: HAProxy che. Tắt phần thử lại của nó thì 24 lỗi |

## 2. RAM và CPU

`loggen` gửi 1.000 EPS qua địa chỉ ảo trong 30 phút, kèm một người dùng giả xem cảnh báo và tìm kiếm mỗi 10 giây. `docker stats` lấy mẫu 250 lần.

| Loại | Số bản | Tổng cao nhất, MiB | CPU trung bình mỗi bản, % của một nhân |
|---|---|---|---|
| `ingest` | 3 | 59 | 0,6 |
| `normalizer` | 2 | 59 | 2,0 |
| `event-sink` | 2 | 66 | 0,9 |
| `matcher` | 2 | 25 | 1,0 |
| `jobs` | 2 | 604 (một bản 404) | 0,4 và 2,5 |
| `api` | 2 | 97 | 0,1 |
| HAProxy | 2 | 61 | 0,2 và 0,6 |
| keepalived | 5 | 9 | 0,2 |
| Kafka | 3 | 1.861 | 10 tới 13 |
| ClickHouse | 1 | 1.355 | 22 |
| PostgreSQL | 1 | 331 | 1,7 |

| Cộng | Cao nhất cùng lúc, MiB |
|---|---|
| 13 tiến trình Go | 810 |
| HAProxy và keepalived | 69 |
| Kafka, ClickHouse, PostgreSQL | 3.337 |
| **Tất cả** | **4.033** |

RAM còn trống của máy thấp nhất 18.965 MiB. Kết quả gửi: 1.800.196 dòng, 18.002 lô, 0 lô gửi lại; kho có đúng 1.800.196 dòng của nguồn, không dòng nào trùng. Mọi lần hỏi web và tìm kiếm (176 lần mỗi loại) đều đạt.

## 3. HTTP

`loggen` 1.000 EPS, lô 100 dòng. Sau mỗi lượt so sổ của `loggen` (lô đã nhận 200) với số `event_id` khác nhau trong kho.

| Chuyện | Yêu cầu | Lỗi người gửi thấy | Sổ và kho |
|---|---|---|---|
| Cắt Kafka của `ingest-2` 45 giây | 754 | 4 lần 503 (0,5%) | 74.990 và 74.990 |
| `docker kill ingest-2`, bật lại sau 20 giây | 500 | 0; HAProxy tự chuyển máy 10 lần | 50.000 và 50.000 |
| Chỉ giết HAProxy đang giữ địa chỉ | 408 | 8 lần đứt kết nối; trả lời lại sau 1,97 giây | 39.994 và 39.994 |
| Giết cả máy cân bằng tải, lượt 1 | 399 | 1 lần đứt; 3,02 giây | 39.720 và 39.720 |
| Như trên, lượt 2 | 400 | 0; 3,12 giây | 39.970 và 39.970 |
| Cắt Kafka của cả ba khoảng 50 giây | 155 | 38 lần 503 | 11.680 và 11.682 (hai dòng thêm là hai yêu cầu gửi tay) |

- **Cả ba mất Kafka:** HAProxy đếm 40 lần 503, cả 40 do `ingest` trả, không lần nào của chính nó. Hai yêu cầu gửi tay nhận 503 sau 10,004 giây, kèm `Retry-After`. `/readyz` của cả ba là 200 suốt.
- **Máy cân bằng tải trở lại:** địa chỉ ở nguyên máy đang giữ.
- Lô đã ghi Kafka mà người gửi chưa nhận 200 thì được gửi lại, nên số dòng thô có lúc nhiều hơn (nhiều nhất 3.800); `event_id` không trùng.
- Chín yêu cầu trên một kết nối, HTTP/1.1 rồi HTTP/2: mỗi `ingest` ba yêu cầu.

## 4. Thay lần lượt ba `ingest`

Bản này chưa có khoảng chờ: nhận SIGTERM là đóng cổng ngay.

| HAProxy | Yêu cầu mỗi giây | Yêu cầu | Lỗi |
|---|---|---|---|
| Thử lại khi chưa nối được (`retries 2`) | 10 | 700 | 0 |
| | 200 | 11.998 | 0 |
| | 580; 640 | 34.774; 38.526 | 0; 0 |
| Không thử lại (`retries 0`) | 10 | 601 | 1 |
| | 200, hai lượt | 11.556; 11.386 | 24; 24 |

Vậy bài "khoảng chờ 0 giây thì phải đỏ" của ticket 14 **không đỏ** nếu để HAProxy thử lại hộ.

## 5. UDP

1.000 gói/giây, mỗi gói có số thứ tự, gửi từ máy chủ tới địa chỉ ảo. Cắt Kafka bằng một dòng ARP sai trong container: kết nối đứng, không bị từ chối; PostgreSQL vẫn thông.

| Chuyện | Địa chỉ chuyển sau | Mất |
|---|---|---|
| Cắt Kafka của máy đang giữ, 60 giây, lượt 1 | 33,8 giây | 22.448 gói |
| Như trên, lượt 2 | 35,7 giây | 24.185 gói |
| Thay êm `ingest` đang giữ, chưa có khoảng chờ | Không chuyển, bản mới lên kịp | 646 |
| `docker kill ingest`, hai lượt | 3,8 giây | 3.127; 3.518 |
| Giết cả máy | dưới 4,4 giây | 2.879 |

Trong lúc đường Kafka đứt: khoảng 11 giây gói đầu nằm trong hàng đợi của `ingest` và vẫn vào kho khi đường thông lại; sau đó hàng đợi đầy và gói bị bỏ; ở giây thứ 30 `/readyz` nói "down"; vài giây nữa địa chỉ chuyển.

Cắt cả ba:

| | Ai giữ địa chỉ | Mất |
|---|---|---|
| Không có HTTP, cắt 115 giây | máy 1, sau 35 giây máy 2, sau 34 giây nữa máy 3, sau 34 giây nữa máy 1. Mỗi lúc đúng một máy | 82.149 trên 130.000 gói |
| Có HTTP 1.000 EPS, cắt 60 giây | máy 1 suốt: cả ba cùng báo "down" trong một giây | 49.316 trên 80.000 gói |

Địa chỉ đi vòng vì `ingest` chỉ biết Kafka hỏng khi có bản ghi chờ 30 giây; máy rảnh vẫn nói "up".

Máy khoẻ lại giành địa chỉ về sau 4 tới 6 giây, không mất gói nào. Một lần hỏi thấy "không ai giữ" lúc đang đổi máy: script hỏi năm container lần lượt, và số thứ tự không hở ở chỗ đó.

## 6. Điều tìm ra khi dựng

- Mạng có `ip_range` mà không ghi `gateway` thì phía máy chủ lấy địa chỉ 172.31.86.128. Mọi gói UDP của máy chủ khi đó bị bỏ vì địa chỉ chưa khai. Lượt đo UDP đầu hỏng vì chuyện này và đã bỏ.
- HAProxy 3.4 lấy SNI từ `Host` và kiểm chứng chỉ theo đó, đè `verifyhost`. Phải ghi `sni str(…)`.
- siem-go từ chối khoá TLS mà tài khoản khác đọc được.
- `ingest` và `normalizer` không sẵn sàng khi chưa khai nguồn nào.
- keepalived cần thêm `SETGID`, `SETUID` mới chạy được kịch bản kiểm.
- Cấu hình HAProxy sai một từ: `haproxy -c` thoát 1 và chỉ đúng dòng.
- `timeout tunnel` thắng `timeout client`, `timeout server`: đặt 12 giây và 3 giây, kết nối im đứt ở 12,004 giây.
- `ip_vs` không có trong nhân sau mọi lượt.

## 7. Tốc độ byte của bản cài hằng ngày

Đọc cổng số đo của nó, không đụng vào gì khác. Từ lúc khởi động 1 giờ 50 phút trước, **mọi nguồn cộng lại** nhận 1.846.324 byte, trung bình 280 byte/giây. Cả lượng đó chưa bằng một giây của hạn mức 2 MB/giây, nên không nguồn nào có thể đã chạm hạn mức trong khoảng này.

Số này chỉ nói về 1 giờ 50 phút. Số theo nguồn của 30 ngày trước đó nằm trong PostgreSQL của bản cài và chưa đọc. Ticket 15 đọc lại trước khi nâng cấp.

## 8. Điều số đo không nói

- **RAM thấp hơn bản cài thật.** Không có tệp GeoIP, kho luật đi kèm hay lịch sử nhiều ngày; chỉ một nguồn HTTP gửi đều, và chỉ một người dùng. Chưa biết RAM sau nhiều ngày.
- Mỗi chuyện một hay hai lượt. Một lượt UDP và một lượt HTTP đầu bị hai script chạy chồng nhau; đã bỏ cả hai và chạy lại từ đầu.
- Lượt khoảng 600 yêu cầu/giây không đạt 1.000 EPS đã đặt (lô một dòng).
- Chưa thử với siem-go thật: syslog qua HAProxy, khoảng chờ 8 giây, thu token qua HAProxy, giết `api`, rsyslog.
- Một máy, một cầu nối: không có switch thật, không có hai máy cân bằng tải mất liên lạc nhau, không có mất điện.
