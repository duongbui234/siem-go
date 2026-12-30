-- Gỡ 0010: xoá bản sao của bảng tra; bản gốc ở PostgreSQL còn, jobs chép lại sau khi lên. Dictionary còn sót đọc bảng
-- không còn nữa thì câu tìm tính bằng Go. Tài khoản ở lại: nó thuộc cả máy chủ.
REVOKE dictGet ON ${db}.* FROM siem_reader, siem_search;
REVOKE SELECT ON system.dictionaries FROM siem_lookup_writer;
REVOKE CREATE DICTIONARY, DROP DICTIONARY, dictGet ON ${db}.* FROM siem_lookup_writer;
REVOKE SELECT, INSERT ON ${db}.lookup_rows FROM siem_lookup_writer;
REVOKE SELECT ON ${db}.lookup_rows FROM siem_lookup_source;
DROP TABLE IF EXISTS ${db}.lookup_rows SYNC;
