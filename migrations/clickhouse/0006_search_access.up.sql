-- siem_search đọc đúng bảng events, không đọc gì khác (LLD 08 mục 3.2). Tài khoản do accounts.sql tạo.
GRANT SELECT ON ${db}.events TO siem_search;
