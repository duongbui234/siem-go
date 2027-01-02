# Số đo trước giai đoạn 3C

- **Ngày:** 02/01/2027
- **Người đo:** Claude, khi soát lại [kế hoạch 3C](../ke-hoach/giai-doan-3c.md)
- **Máy:** laptop i7-12700H, 20 luồng, 38 GB RAM. HAProxy 3.4.11, keepalived 2.4.3, rsyslog 8.2610, trong container Alpine ở mạng cầu nối tạm của Docker, tách khỏi lab và bản cài hằng ngày. Đầu nhận là chương trình Go nhỏ giả làm `ingest`, **không phải** siem-go

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Địa chỉ ảo đổi máy được trong mạng cầu nối không, máy chủ gọi tới được không? | Được cả hai, với `unicast_peer`, `NET_ADMIN`, `NET_RAW` |
| Giết máy cân bằng tải chính thì gián đoạn bao lâu? | 3,68; 2,98; 3,01 giây. Máy đó trở lại: 0 yêu cầu lỗi |
| `track_process` có làm keepalived nhả địa chỉ khi HAProxy chết không? | **Không**, trong container. `vrrp_script` chạy `pgrep` mỗi giây thì có: 1,06 và 1,00 giây |
| HAProxy có chuyển nốt dữ liệu sau khi đầu nhận đóng chiều gửi không? | Có: người gửi không để ý vẫn gửi thêm 3.998 dòng, tới đủ |
| rsyslog mất bao nhiêu dòng khi bị đóng giữa lúc gửi đều 1.000 dòng/giây? | Đóng êm: 0 trên 25.000. Đóng thẳng: 3 trên 25.000 |
| Địa chỉ ảo riêng cho UDP, đặt cạnh `ingest`: mất bao nhiêu gói ở 1.000 gói/giây? | Tắt có chủ ý: 0. Bị giết: khoảng 2.900 |
| Một trong ba `ingest` mất Kafka: bao nhiêu yêu cầu nhận 503? | Chỉ nhìn `/readyz`: 33,9%. HAProxy đếm lỗi: 1,4% |

## 2. Địa chỉ ảo

Hỏi HTTP mỗi khoảng 30 ms từ máy chủ, hạn 0,3 giây, giết ở giây thứ nhất. Gián đoạn tính từ yêu cầu hỏng đầu tới yêu cầu hỏng cuối.

| Chuyện | Gián đoạn |
|---|---|
| `docker kill` máy chính, ba lượt | 3,68; 2,98; 3,01 giây |
| Máy chính trở lại, ba lượt | 0 |
| Tắt êm keepalived | 0,30 giây (1 yêu cầu) |
| HAProxy chết, `track_process` | Hỏng tới hết bài; địa chỉ vẫn ở máy chết |
| HAProxy chết, `vrrp_script` cách 1 giây, `fall 1` | 1,06; 1,00 giây |

## 3. Đóng kết nối syslog

rsyslog thật nhận 1.000 dòng/giây đều trong 25 giây rồi chuyển tiếp qua HAProxy chế độ `tcp`. Đầu nhận đóng mỗi kết nối sau 1,3 giây, nên có khoảng 20 kết nối.

| Cách đóng | Gửi | Nhận, số thứ tự khác nhau | Trùng |
|---|---|---|---|
| Đóng chiều gửi, đọc tiếp tối đa 5 giây | 25.000 | 25.000 | 0 |
| Đóng thẳng | 25.000 | 24.997 | 0 |

## 4. UDP bằng địa chỉ ảo thứ hai

Ba "máy", keepalived chạy trong cùng không gian mạng với `ingest` giả và hỏi `/readyz` mỗi giây. 15.000 gói, 1.000 gói/giây. Khi tắt có chủ ý, `/readyz` thành 503 mà cổng UDP vẫn đọc, như 8 giây chờ của ADR-0029. Địa chỉ nguồn của gói còn nguyên.

| Chuyện | keepalived làm gì khi `/readyz` hỏng | Mất |
|---|---|---|
| Tắt có chủ ý rồi trở lại | Báo hỏng, nhả địa chỉ ngay | 388 |
| Tắt có chủ ý rồi trở lại, hai lượt | Hạ ưu tiên (`weight -120`), giữ địa chỉ tới khi máy khác nhận | 0; 0 |
| `docker kill`, hai lượt | | khoảng 2.917; 2.916 |

Vậy phải dùng cách hạ ưu tiên. Cách đó còn một cái lợi: cả ba cùng chưa sẵn sàng thì vẫn có một máy giữ địa chỉ.

## 5. Một `ingest` mất Kafka

Ba máy giả; `i1` trả 503 cho yêu cầu nhận log mà `/readyz` vẫn 200. Nhóm một có `observe layer7 error-limit 10 on-error mark-down`; khi nhóm một còn dưới hai máy thì dùng nhóm hai, chỉ nhìn `/readyz`.

| Tình huống | Yêu cầu | Không phải 200 |
|---|---|---|
| Cả ba khoẻ | 541 | 0 |
| `i1` hỏng, chỉ nhìn `/readyz` | 1.090 | 369 (33,9%) |
| `i1` hỏng, có đếm lỗi | 2.905 | 41 (1,4%) |
| Cả ba hỏng, có đếm lỗi | 2.165 | 2.165, **đều** do `ingest` trả, kèm `Retry-After` của nó |
| Ngay sau khi cả ba khoẻ lại | 1.447 | 0 |

## 6. CI

Hai lượt đủ gần nhất (31/12/2026): `integration` 1.240 và 1.241 giây, `collectors` 576 và 580, các việc khác dưới 320. Các việc chạy song song, nên một việc 10–15 phút nữa không làm cả lượt dài thêm khi `integration` còn là việc lâu nhất.

## 7. Điều số đo không nói

- Mỗi phép chỉ một tới ba lượt, trên một máy, một người gửi. Chưa có switch, bảng ARP hay mạng thật.
- Chưa thử thiết bị nào ngoài rsyslog.
- Chưa thử IPVS: ddevtk chọn không nạp module nhân.
- RAM của lab nhiều bản và thời gian của F-17 trên CI chưa đo được, vì chưa có mã.
