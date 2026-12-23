-- Gỡ 0002. Quyền không tự mất khi xoá bảng, nên gỡ tường minh.
REVOKE SELECT ON ${db}.* FROM siem_reader;
REVOKE INSERT ON ${db}.events FROM siem_writer;
