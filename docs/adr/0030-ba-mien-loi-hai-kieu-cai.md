# ADR-0030. HA cần ba miền lỗi; có hai kiểu cài và mỗi giai đoạn chỉ được hứa điều đã thử

- **Trạng thái:** Đề xuất. Việc thuê ba máy theo ngày ddevtk chốt ngày 22/12/2026, việc làm trên một máy chốt ngày 23/12/2026; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không

**Đã chốt:** làm và thử trên một máy hiện có; ba máy thật chỉ thuê khi cần chữ "HA", và mốc đó dời ra **sau 1.0** (giai đoạn 7); trước đó không nói là "có HA". **Người viết chọn, cần xem:** có kiểu cài một máy; quy mô công bố đầu tiên 1.000 EPS.

## Bối cảnh và vấn đề

Ba tiến trình trên một laptop chịu được một tiến trình chết. Chúng không chịu được laptop chết. Hai chuyện này hay bị gọi chung là "HA", và đó là cách một sản phẩm hứa điều nó chưa từng làm.

**Miền lỗi** là nhóm thứ chết cùng nhau. Ở đây một miền lỗi là một máy có nguồn điện, đĩa và đường mạng riêng.

## Yếu tố quyết định

- Kafka, Keeper, etcd đều cần đa số còn sống. Hai miền thì mất một là mất đa số. Ba là số nhỏ nhất.
- Nhiều nơi nhỏ chỉ có một máy. Không cho cài thì họ vẫn cài, và hiểu sai lời hứa.
- Lab là một máy với khoảng 24 GB RAM và 37 GB đĩa còn trống.

## Phương án đã cân nhắc

1. Hai kiểu cài, một máy và ba máy, lời hứa ghi khác nhau.
2. Chỉ có kiểu ba máy.
3. Hai máy cộng một máy làm chứng nhỏ.

## Quyết định

Chọn **phương án 1**.

### Hai kiểu cài

| | Một máy | Ba máy |
|---|---|---|
| Kafka | 1 broker, 1 bản, `flush.messages=1` | 3 broker, 3 controller, 3 bản |
| ClickHouse | 1 bản | 2 bản, 3 Keeper |
| PostgreSQL | 1 bản | 1 chính, 2 dự phòng |
| 200 nghĩa là | Đã fsync trên đĩa của máy này | Đã ở ít nhất hai máy |
| Chịu được | Tiến trình chết, mất điện | Mất hẳn một máy |
| Không chịu được | **Hỏng đĩa, mất máy** | Mất hai máy, mất địa điểm |

- Cùng một binary, cùng mã; khác cấu hình `install.profile`. Có kiểu thứ ba tên `lab`: ba bản trên một máy, chỉ để thử logic.
- Kiểu cài hiện ở dòng log khởi động, ở `/readyz` và ở trang sức khoẻ của web. Kiểu `một máy` có dòng "bản cài này không chịu được mất máy".

### Ba máy chứa gì

```text
máy A                    máy B                    máy C
cân bằng tải (chính)     cân bằng tải (dự phòng)
ingest, normalizer       ingest, normalizer       ingest
event-sink, matcher      event-sink, matcher
jobs, api                jobs, api
Kafka broker+controller  Kafka broker+controller  Kafka broker+controller
ClickHouse, Keeper       ClickHouse, Keeper       Keeper
PostgreSQL               PostgreSQL               PostgreSQL
```

Mỗi hệ ở đĩa riêng nếu được; ít nhất Kafka và ClickHouse không chung đĩa. Nếu PostgreSQL dùng Patroni thì mỗi máy thêm một etcd.

### Được phép nói gì

| Sau giai đoạn | Câu được dùng |
|---|---|
| 1 | "Log đã nhận không mất khi một tiến trình bị giết." |
| 2 | Thêm: "Khôi phục được từ bản lưu ngoài cụm; thử lại hằng tuần." |
| 4 | Thêm: "Chạy tiếp khi một tiến trình của bất kỳ hệ nào chết. Chưa thử với ba máy thật." |
| 6 (bản 1.0) | "SIEM đủ dùng hằng ngày cho một tổ chức, chạy trên một máy. Hỏng máy là mất phần log chưa sao lưu." |
| 7 | "Chịu được mất một máy, đo ngày D, bản C, ở X EPS." Đây là lần đầu được dùng chữ **HA**. Thêm "Sẵn sàng 99,9%" chỉ sau ba tháng đo thật |

### Quy mô công bố đầu tiên

Kiểu ba máy: 1.000 EPS đều, đỉnh 3.000 trong 1 giờ, giữ 12 tháng, chạy được khi đã mất một máy. Đo ở giai đoạn 7, kèm một giờ ở 10.000 EPS để biết giới hạn. Kiểu một máy: công bố đúng con số đo được ở giai đoạn 5, kèm cấu hình máy. Con số lớn hơn chỉ công bố sau khi đo.

### Ba cỡ lab

| Cỡ | Khi nào | RAM ước tính |
|---|---|---|
| Một node | Hằng ngày, CI | 4–6 GB |
| Đủ bản sao | Trước khi đóng giai đoạn 3, 4 | 17–24 GB |
| Phá hoại | Ban đêm, từ giai đoạn 4 | Như trên, thêm bộ gây lỗi |

Đĩa lab có trần cứng: 2 GB mỗi broker, 5 GB mỗi ClickHouse. Phải dọn đĩa trước khi dựng cỡ thứ hai. Riêng bài thử tìm trên 86 triệu sự kiện (NFR-21) cần 12–36 GB cho một bản ClickHouse, nên chạy ở cỡ một node với trần nới riêng.

Máy hiện có (đo 23/12/2026): 20 luồng, 38 GB RAM trong đó khoảng 19 GB trống, 35 GB đĩa trống. Cỡ "đủ bản sao" vừa sát, nên giai đoạn 4 nhân bản **từng hệ một**, các hệ khác giữ một bản; chỉ bài phá đêm mới bật tất cả.

### Nền triển khai

Kubernetes với operator, hay máy ảo với Patroni và keepalived: chọn ở giai đoạn 4 bằng một ADR riêng, sau khi đã tự dựng từng hệ bằng tay. Mã Go không được biết đang chạy trên nền nào.

### Hệ quả

- Tốt: mỗi câu quảng bá đều trỏ được tới một biên bản đo.
- Tốt: người cài một máy biết mình đang có gì.
- Xấu: hai kiểu cài phải cùng được test.
- Xấu: bản 1.0 chưa có bằng chứng về mất máy. Lỗi chỉ lộ khi ba máy riêng, như mạng chập chờn giữa các máy hay mất điện một máy, sẽ được tìm ra muộn.
- Xấu: tốn tiền thuê máy ở giai đoạn 7. Bài cắt máy thì thuê theo giờ; đo 99,9% thì phải chạy ba tháng liền.
- Xấu: ba máy ở cùng một phòng vẫn chung nhiều thứ. Muốn mạnh hơn thì đặt ở ba khu vực có độ trễ dưới vài ms.

### Xác nhận

- F-14 dùng `install.profile` để biết phải đòi mấy bản sao.
- Test: cùng bộ E2E chạy trên kiểu một máy và kiểu `lab`.
- Biên bản diễn tập giai đoạn 5 và 7 nằm trong repo, có ngày, mã commit, cấu hình máy và số đo.

## Ưu nhược của từng phương án

### Hai kiểu cài

- Ưu: nói thật với cả hai loại người dùng.
- Nhược: gấp đôi ma trận test.

### Chỉ ba máy

- Ưu: một lời hứa.
- Nhược: không chạy được trên laptop, kể cả để phát triển.

### Hai máy và một máy làm chứng

- Ưu: rẻ hơn.
- Nhược: Kafka với hai broker và `min.insync.replicas=2` thì chết một là ngừng nhận.
