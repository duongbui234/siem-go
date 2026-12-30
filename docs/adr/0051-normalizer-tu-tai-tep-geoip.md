# ADR-0051. Mỗi `normalizer` tự tải tệp GeoIP của mình

- **Trạng thái:** Chấp nhận (ddevtk, 30/12/2026)
- **Ngày:** 30/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0032

## Bối cảnh và vấn đề

Lúc grill giai đoạn 3B (G3B-6) đã chốt: siem-go tự tải tệp GeoIP của DB-IP mỗi tháng, lệnh cài nói rõ và cho tắt. Chốt đó chưa nói **tiến trình nào** tải. Quy tắc 6 của [kiến trúc](../kien-truc.md) lúc đó ghi việc tải tệp nằm ở `lookup` và `jobs`.

Tệp phải nằm trên máy chạy `normalizer`, vì tra GeoIP làm trong bộ nhớ của nó. Bản cài một máy chạy mọi target trong một tiến trình nên chọn cách nào cũng như nhau. Khác nhau khi ba máy: `jobs` chỉ chạy ở một chỗ, còn `normalizer` chạy ở cả ba.

`normalizer` cũng là tiến trình đọc byte do người lạ gửi. Cho nó một đường ra Internet là đổi biên tin cậy, nên cần ADR.

## Yếu tố quyết định

- Máy nào tra cũng có tệp, kể cả sau khi một máy khác chết.
- INV-15: tải hỏng thì vẫn nhận và chuẩn hoá log.
- T-37: lời gọi ra ngoài không chạm được mạng nội bộ.
- Không thêm kênh phát tệp giữa các máy khi chưa cần.

## Phương án đã cân nhắc

1. Mỗi `normalizer` tự tải.
2. `jobs` tải rồi cất vào kho đối tượng; mỗi `normalizer` lấy từ đó.
3. Không tải tự động; người vận hành đặt lịch chạy `siemctl content update geoip` trên từng máy.

## Quyết định

Chọn **phương án 1**. Mã đã ghép vào `main` theo phương án này (ticket 16). Tải **mặc định tắt** trong mã; bộ cài ghi bật vào cấu hình của bản cài mới.

- Chỉ xin tệp theo tên tháng, qua `platform/egress`: không chuyển hướng, không proxy, không nối vào địa chỉ nội bộ. Không địa chỉ nào trong log rời máy.
- Tệp mới phải giải nén được dưới trần, đúng loại và không co quá nửa rồi mới đổi tên đè lên tệp cũ.
- Bản cài đã có từ trước không tự gọi ra ngoài sau khi nâng cấp; muốn tải thì thêm `enrich.geoip.download: true`.
- **Cái mất:**
  - Tiến trình đọc dữ liệu của người lạ có đường ra Internet. Một lỗ trong bộ đọc log vì vậy không còn bị chặn bởi việc "tiến trình này không bao giờ gọi ra ngoài".
  - Mọi máy chạy `normalizer` cần đường ra tới máy chủ DB-IP.
  - Các máy có thể lệch nhau một bản trong vài giờ. Mỗi sự kiện ghi `geo_version` nên lệch thì thấy được.

## Ưu nhược của từng phương án

### Mỗi `normalizer` tự tải

- Ưu: không thêm kênh phát tệp; một máy chết không làm máy khác mất tệp.
- Nhược: đường ra Internet ở tiến trình nhạy cảm; tải lặp ở mỗi máy (khoảng 65 MB mỗi tháng).

### `jobs` tải rồi phát qua kho đối tượng

- Ưu: một chỗ duy nhất gọi ra ngoài; mọi máy cùng bản; giữ nguyên quy tắc 6 cũ.
- Nhược: thêm quyền đọc kho đối tượng cho `normalizer`, thêm đường hỏng, thêm mã cho một việc mỗi tháng một lần.

### Không tải tự động

- Ưu: tiến trình chạy không gọi ra ngoài.
- Nhược: trái G3B-6; quên đặt lịch thì tệp cũ dần mà chỉ có chuông nhắc sau 60 ngày.

## Thông tin thêm

[LLD 11d](../thiet-ke/11d-geoip.md) mục 6. Mô hình đe doạ T-71, T-72.
