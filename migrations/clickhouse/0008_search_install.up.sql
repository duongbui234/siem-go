-- api đọc mã bản cài trong kho để từ chối chạy trên kho sai hay trống (LLD 11b mục 3.12). Bảng chỉ có mã bản cài, vốn
-- nằm trong tệp cấu hình ai cũng đọc được. siem_reader đã đọc được từ 0002, siem_writer từ 0003.
GRANT SELECT ON ${db}.install TO siem_search;
