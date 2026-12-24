# Đo khi viết LLD 03 (24/12/2026)

Báo cáo tại một thời điểm, không sửa lại cho khớp hiện tại. Trả lời ba dòng đầu của [mục 8, kế hoạch giai đoạn 1](../ke-hoach/giai-doan-1.md#8-rủi-ro-và-việc-phải-thử-trước-khi-viết-lld), và vài câu nhỏ mà [LLD 03](../thiet-ke/03-nhan-log-qua-http.md) cần.

**Máy đo:** máy của ddevtk, Go 1.26.0, `franz-go` 1.22.4. Kafka 4.3.2 một broker trong Docker, heap 512 MB, 12 partition, `flush.messages=1`. PostgreSQL 18.7, ClickHouse 26.8.62.8. Mọi container là bản dùng một lần, đã xoá. Mỗi phép đo chạy một lượt, nên con số chỉ dùng để chọn thiết kế, không phải để công bố.

## 1. Kafka đứng thì chuyện gì xảy ra

`docker pause` broker 65 giây trong lúc vẫn gửi. Bộ thử giữ tối đa 64 MiB, mỗi bản ghi tính là cỡ dòng cộng 512 byte.

| Cỡ một dòng | Bản ghi giữ được | Byte thật đã mã hoá | Heap tăng | RSS |
|---|---|---|---|---|
| 1 byte (lô 10.000 dòng) | 130.000 | 16 MiB | 51 MiB | 81 MiB |
| 310 byte | 81.500 | 34 MiB | 61 MiB | 98 MiB |
| 256 KiB (lô 16 dòng) | 240 | 60 MiB | 66 MiB | 114 MiB |

- Không bản ghi nào bị báo lỗi, không bản ghi nào được xác nhận trong lúc broker đứng. Broker chạy lại thì mọi bản ghi được xác nhận trong 0,44 đến 0,70 giây.
- **Kết luận:** thư viện giữ bản ghi im lặng ít nhất 65 giây, nên handler phải tự đếm 10 giây. Cách tính "cộng 512 byte mỗi dòng" sát với RAM thật ở cả ba cỡ (không quá 1,05 lần). Không phải đổi thiết kế.
- Kế hoạch ghi 5 phút; chỉ thử 65 giây. Bài thoát số 6 đứng 60 giây.

## 2. Một broker chịu bao nhiêu lô mỗi giây

Lô 100 dòng, mỗi dòng 310 byte, client gửi lô sau khi lô trước được xác nhận, 8 giây mỗi phép đo.

| Client cùng lúc | Gom 20 ms: lô/giây | p50 | p99 | Gom 0 ms: lô/giây | p50 |
|---|---|---|---|---|---|
| 1 | 37 | 26 ms | 31 ms | 125 | 7 ms |
| 8 | 208 | 38 ms | 46 ms | 284 | 28 ms |
| 32 | 528 | 56 ms | 88 ms | 576 | 56 ms |

- Ngưỡng của kế hoạch là 50 lô mỗi giây. Một client gửi nối đuôi không đạt với 20 ms (37 lô, tức 3.700 dòng mỗi giây); từ 8 client trở lên thì đạt xa.
- Giữ 20 ms của giai đoạn 0. Cửa syslog gửi từng bản ghi một, và chưa đo nó ở 0 ms.

## 3. Tách mảng JSON

`encoding/json`, `Decoder` và `RawMessage`: 10.000 phần tử, 2 MB, hết 12,1 mili giây (172 MB mỗi giây, 20.008 lần cấp phát). Tách theo dòng cùng cỡ: 0,1 mili giây. Mảng đứt giữa chừng thì báo lỗi sau phần tử cuối còn nguyên, nên phải tách hết rồi mới được gửi.

Cấu hình mặc định của bộ chuyển log, đọc từ tài liệu công khai:

| Bộ chuyển | Định dạng | `Content-Type` | siem-go |
|---|---|---|---|
| [Vector](https://vector.dev/docs/reference/configuration/sinks/http/), codec `json` | Một mảng | `application/json` | Nhận |
| [Fluent Bit](https://docs.fluentbit.io/manual/data-pipeline/outputs/http), `json` (mặc định) | Một mảng | `application/json` | Nhận |
| Fluent Bit, `json_lines` | Mỗi dòng một đối tượng | `application/x-ndjson` | Nhận |
| Fluent Bit, `json_stream` | Các đối tượng dính liền, không xuống dòng | `application/json` | **Không tách được**: thành một dòng |

## 4. `net/http`

| Câu hỏi | Kết quả |
|---|---|
| Trả 413 ngay, không đọc thân: client có thấy mã không? | Thấy, 50 trên 50 lần, ở thân 300 KiB, 5 MiB và 50 MiB. Client Go, qua loopback |
| Đang đọc dở thân thì tắt | Đặt hạn đọc về quá khứ: đọc trả lỗi ngay, client nhận 503, `Shutdown` xong sau 1 mili giây. Chạy với `-race`, sạch |
| Hai header `Authorization` | `Header.Values` thấy đủ hai |
| Header 24 KiB, trần 16 KiB | 431 của thư viện |

## 5. Tra token và đọc bảng

| Việc | Thời gian |
|---|---|
| Tra một danh tính trong bảng 50.000 dòng | 12 ns, không cấp phát |
| Băm SHA-256 token 47 ký tự rồi tra | 91 ns, không cấp phát |
| PostgreSQL đọc 10.000 nguồn | 3 ms |
| PostgreSQL đọc 50.000 danh tính | 13 ms |

## 6. Lược đồ

DDL ở mục 4 của LLD 03 chạy được trên PostgreSQL 18.7, và chạy lại lần hai không lỗi ở ClickHouse. Mỗi ràng buộc được thử bằng một dòng sai: tên nguồn dành riêng, tên viết hoa, lớp chưa khai, nguồn không có, băm sai độ dài, giữ dưới 7 ngày. Tài khoản `siem_app` đọc được và không ghi được.
