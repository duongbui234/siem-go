# Tệp thử MMDB

Chép nguyên từ [maxmind/MaxMind-DB](https://github.com/maxmind/MaxMind-DB), commit
`198652905dcb054dc5f61814f9c150fa0a1460db` (28/12/2026). Kho đó cấp phép Apache-2.0 hoặc MIT, người dùng chọn một;
hai tệp giấy phép nằm cạnh đây.

- `*.mmdb`: tệp trong `test-data/` của kho gốc. Địa chỉ và tên nhà mạng trong đó là dữ liệu thử.
- `bad-data/`: tệp hỏng cố ý, gộp từ `bad-data/libmaxminddb`, `bad-data/maxminddb-golang` và
  `bad-data/maxminddb-python`. Kết quả mong đợi của từng tệp ghi ở `TestMMDB_BadData`.

Kết quả ghi sẵn ở `../known.json` do thư viện `maxminddb` 3.3.0 của Python sinh ra, để bộ đọc của siem-go được so
với một bộ đọc khác.
