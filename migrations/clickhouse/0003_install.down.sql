-- SYNC: xoá hẳn trước khi trả lời, để up ngay sau đó tạo lại được bảng.
REVOKE SELECT ON ${db}.install FROM siem_writer;
DROP TABLE IF EXISTS ${db}.install SYNC;
