# Đo tìm kiếm trên 86,4 triệu sự kiện (NFR-21)

- **Ngày:** 28/12/2026
- **Người đo:** Claude, ticket 25 của giai đoạn 3A
- **Máy:** laptop i7-12700H, 20 luồng, 38 GB RAM, NVMe. Cùng máy đang chạy lab (Kafka 3 broker, ClickHouse, PostgreSQL, SeaweedFS), bản cài hằng ngày, và đôi lúc test của một dự án khác
- **Mã:** `68c88cb`. ClickHouse 26.8.62.8, Go 1.27.5
- **Cách đo:** `make bench-search`. Dựng `siem-go -target=all` và 4 `loggen` thật; 86.400.000 sự kiện của một ngày đã có sẵn trong `siem_bench`; hỏi 20 câu (`test/benchsearch/queries.tsv`) qua `POST /v1/searches`, mỗi câu 20 lần, bỏ lần đầu, trong lúc kho nhận 1.000 sự kiện mỗi giây; trần của `siem_search` như kiểu một máy (800 MB, tràn đĩa từ 400 MB, 4 luồng)

## 1. Kết quả

| | p50 | p95 | p99 | Cao nhất | Lỗi |
|---|---|---|---|---|---|
| 380 lần hỏi | 1,64 s | **3,30 s** | 4,24 s | 4,92 s | 0 |
| NFR-21 cần | | dưới 3 s | dưới 10 s | | |

**p95 chưa đạt, p99 đạt.** Câu danh sách và câu lọc theo giá trị xa trần; phần vượt 3 giây nằm ở câu gom cả ngày.

## 2. Từng câu

Thời gian tính từ lúc gửi câu tới lúc đọc xong trang kết quả đầu. Mỗi câu 19 mẫu nên p95 của một câu chính là lần chậm nhất của nó.

| # | Câu | Đường | p50 (s) | p95 (s) |
|---|---|---|---|---|
| 1 | `*` | go | 0,30 | 0,46 |
| 2 | `status_id=2` | go | 0,30 | 0,47 |
| 3 | `source_id=bastion status_id=2` | go | 0,21 | 0,28 |
| 4 | `src_endpoint.ip=11.5.0.6` | go | 1,61 | 2,71 |
| 5 | `src_endpoint.ip=12.0.0.0/8 status_id=2` | go | 1,59 | 2,22 |
| 6 | `class_uid=4001 dst_endpoint.port=3389` | go | 0,21 | 0,30 |
| 7 | `failed password` | go | 0,21 | 0,27 |
| 8 | `user1234` | go | 1,97 | **3,05** |
| 9 | `rundll32.exe` | go | 0,27 | 0,37 |
| 10 | `* \| stats count() by source_id` | clickhouse | 1,81 | 2,26 |
| 11 | `status_id=2 \| stats count() by src_endpoint.ip` | clickhouse | 2,60 | **3,59** |
| 12 | `* \| top 10 user.name` | clickhouse | **3,83** | **4,92** |
| 13 | `source_id=bastion status_id=2 \| stats count() as lan by user.name \| where lan > 100` | clickhouse | 1,18 | 2,08 |
| 14 | `class_uid=4001 \| stats count() by dst_endpoint.port` | clickhouse | 0,42 | 0,71 |
| 15 | `src_endpoint.ip=11.5.0.6 \| stats count() by source_id, status_id` | clickhouse | 1,89 | 2,39 |
| 16 | `status_id=2 \| timechart span=1h count by source_id` | clickhouse | 2,31 | **3,57** |
| 17 | `* \| timechart span=1h count by class_uid` | clickhouse | 2,22 | **4,16** |
| 18 | `src_endpoint.ip=12.0.0.0/8 \| timechart span=15m count` | clickhouse | 2,41 | **3,66** |
| 19 | `source_id=fw-01 src_endpoint.ip=11.5.0.6 \| rex … \| sort -bytes \| head 10` | go | 1,39 | 2,15 |
| 20 | `source_id=web-01 status_id=2 \| rex … \| stats count() by item` | go | 1,90 | 2,73 |

## 3. Các lượt trong ngày

Số dao động theo việc máy đang làm gì khác, nên ghi cả.

| Mã | p95 | p99 | Máy lúc đo | Ghi chú |
|---|---|---|---|---|
| Lượt thử đầu (2 lượt hỏi), trước ticket 25 | 3,86 s | | | **4 lần lỗi hết bộ nhớ** ở câu lọc, kể cả `*`; đã sửa trong `ba761e9` |
| `ba761e9` | 3,40 s | 4,76 s | có test dự án khác | |
| `0c92e3b` | 4,26 s | 4,44 s | không có test khác | khoá phụ trong `argMax` làm câu 12 và 17 tràn đĩa; bỏ ở `6695d13` (TD-55) |
| `6695d13` | 3,20 s | 3,76 s | 11 trên 21 mẫu có test khác | |
| `68c88cb` | 3,30 s | 4,24 s | 8 trên 22 mẫu có test khác | lượt ở mục 1 và 2 |

Ba lượt của mã dùng được cho 3,20 tới 3,40 s. Chưa có lượt nào trên máy hoàn toàn yên.

## 4. Vì sao câu gom cả ngày chậm

Câu gom đếm thẳng 23 giờ sạch và bỏ trùng 1 giờ bẩn (3,6 triệu dòng) trong cùng một câu SQL. Hai phần chạy chung một trần 800 MB. Ở `top 10 user.name`, bộ nhớ đỉnh khoảng 450 MiB, quá ngưỡng 400 MB, nên ClickHouse ghi một phần ra đĩa.

**Đã thử nâng ngưỡng ghi ra đĩa** (`max_bytes_before_external_group_by`) từ 400 lên 600 MB, giữ trần 800 MB. Chạy thẳng trên ClickHouse, không qua `api`:

| Câu | 400 MB | 600 MB |
|---|---|---|
| Câu 12 (`top 10 user.name`) | 2,7 tới 3,1 s | 1,8 s |
| Gom phải bỏ trùng 2 giờ dữ liệu | 1,5 s | 0,34 s |
| Gom phải bỏ trùng 3 giờ | 2,1 s | **lỗi hết bộ nhớ** |
| Gom phải bỏ trùng 4 giờ | 2,7 s | **lỗi** một trong hai lần |

Nhanh hơn nhưng làm hỏng câu đang chạy được, nên **không đổi**. 400 MB là nửa trần, đúng mức ClickHouse khuyên.

## 6. Còn thiếu 0,3 giây: ba cách

| Cách | Được | Mất |
|---|---|---|
| Gom phần sạch và phần bẩn thành hai lượt rồi nhập kết quả | Bộ nhớ đỉnh thấp hơn, không đổi trần | Mã đường kho phức tạp hơn; chưa chắc đủ: một lượt thử trước đó cho câu 12 còn khoảng 3,2 s |
| Nâng trần bộ nhớ của ClickHouse ở kiểu một máy (container 3 GB) và của câu tìm | Hết ghi ra đĩa | Lấy RAM của máy người dùng; đường ghi và luật chia cùng container |
| Giữ nguyên, ghi NFR-21 là chưa đạt trên máy này | Không thêm mã | Mục tiêu đã chốt còn thiếu khoảng 10% ở câu gom cả ngày |

Chọn cách nào là việc của ddevtk.

## 5. Đĩa

`siem_bench` chiếm 10,24 GiB sau lượt đo. Giữ tới bài thoát của 3A, rồi xoá bằng `scripts/bench-search-data.sh drop`. Máy còn khoảng 28 GB trống.
