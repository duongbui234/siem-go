# Phép thử 8: gom "lần đầu thấy" với 100 triệu khoá

Ngày 30/12/2026, cho [ticket 52](../../.scratch/giai-doan-3b/issues/52-lld-14-dot-d.md) và [LLD 14](../thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md). Đây là số đo tại một thời điểm, không sửa lại cho khớp mã về sau.

## Câu hỏi

[Kế hoạch 3B mục 8](../ke-hoach/giai-doan-3b.md), việc 8: gom "lần đầu thấy" mỗi phút tốn bao nhiêu khi bảng có 100 triệu khoá? Quá 5 giây thì gom mỗi 5 phút.

## Kết quả ngắn

- **Gom mỗi phút được.** Lát ba phút ở 3.000 EPS (540.000 sự kiện) mất 0,8 tới 1,8 giây, đỉnh khoảng 190 MiB.
- 101,7 triệu khoá chiếm khoảng 3,2 GiB đĩa; khoá chính trong bộ nhớ khoảng 400 KiB.
- Luật tra khoảng 1.000 khoá mất 0,4 tới 0,75 giây.

## Máy và tải lúc đo

| Thứ | Giá trị |
|---|---|
| Máy | 20 lõi, 38 GB RAM, **đang chạy việc nặng khác** |
| Tải trung bình 1 phút | 49 lúc bắt đầu sinh khoá; **15 tới 21 trong lúc đo**; tải 15 phút 27 tới 31 |
| Đĩa còn trống | 45 GB trước khi chạy; thấp nhất 30 GB (lúc `OPTIMIZE`); 43 GB sau khi dọn |
| ClickHouse | 26.8.62.8, container dùng một lần, trần 3 GiB RAM, 4 CPU, cấu hình `deploy/clickhouse/config.d/siem.xml` của repo; container và volume đã xoá sau khi đo |

Vì máy bận, số giây là **cận trên lỏng**, không phải số của một máy rảnh. Mỗi phép chạy một tới ba lần.

## Cách đo

Bảng đúng dạng của LLD 14 (`ReplicatedAggregatingMergeTree`, `PARTITION BY toYear(last_seen)`, `ORDER BY (kind, key)`, TTL, `fsync`). Khoá sinh giả, mỗi khoá một dòng, rải trên 600 ngày (hai phần năm 2025, 2026): 60 triệu tên miền, 20 triệu IP đích, 15 triệu băm SHA-256, 5 triệu cặp (người, IP). Sinh mất 1 phút 44 giây.

Bảng sự kiện **rút gọn** (ít cột hơn `siem.events`, cùng `ORDER BY`, chỉ số `minmax` trên `ingest_time`): 20 triệu dòng nền trong 20 ngày, cộng một quãng ba phút 540.000 dòng.

Câu gom: `INSERT … SELECT` với `arrayJoin` bốn cặp (loại, khoá), lọc theo `ingest_time`, bỏ `findings`, `audit`, `LIMIT 200000 BY kind`, 2 luồng, trần 1 GB. Câu tra: `LEFT JOIN` sự kiện của quãng với `min(first_seen)` của những khoá có mặt trong quãng.

## Số đo

| Phép | Sự kiện trong lát | Thời gian | Bộ nhớ đỉnh |
|---|---|---|---|
| Gom, 1.000 EPS × 3 phút | 180.000 | 0,40 tới 0,84 giây | khoảng 70 MiB |
| Gom, 3.000 EPS × 3 phút | 540.000 | 0,81 tới 1,8 giây | khoảng 190 MiB |
| Gom khi bị dội: 540.000 tên miền khác nhau, chạm trần | 540.000 | 1,5 tới 1,9 giây | khoảng 220 MiB |

`read_rows` bằng cỡ quãng đang gom (làm tròn theo hạt chỉ số): 20 triệu dòng nền được bỏ qua.

| Số khoá tra | Thời gian |
|---|---|
| 10 tới 70 | 70 tới 120 ms |
| khoảng 1.000 | 0,4 tới 0,75 giây (trước khi gộp phần: 0,6 tới 1,3) |
| 74.000 tới 77.000 | 1,45 tới 2,2 giây |

Gộp phần thường: trung vị 1,8 giây, lớn nhất 10 giây. `OPTIMIZE … FINAL` cả 100 triệu khoá: 40 giây, đỉnh khoảng 45 MiB.

## Điều số đo không nói

- Khoá ngẫu nhiên, mỗi khoá một dòng: khoá thật lặp nhiều và nén khác.
- Bảng sự kiện rút gọn, 20 triệu dòng nền chứ không phải 90 ngày.
- Biểu thức khoá của phép thử gần với thiết kế nhưng không giống hệt (cách viết IPv4, dấu nối người và IP, cắt 512 byte); số đọc và số khoá không đổi vì vậy.
- Câu gom thứ hai của thiết kế (`_since`) không đo; nó đọc đúng những dòng câu đầu đã đọc.
- Không đo gom bù 90 ngày.
