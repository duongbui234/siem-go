-- Quyền trên các bảng của database này (LLD 02 mục 4.1). Tài khoản do accounts.sql tạo.
--
-- siem_writer ghi được mà không đọc được sự kiện; đọc install để biết mình đang nối đúng kho.
-- siem_reader đọc mọi bảng của database, không ghi gì. GRANT trên bảng chưa có là lỗi, nên quyền của
-- bảng install nằm ở 0003.
GRANT INSERT ON ${db}.events TO siem_writer;
GRANT SELECT ON ${db}.* TO siem_reader;
