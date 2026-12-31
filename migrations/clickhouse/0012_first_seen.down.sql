-- Gỡ 0012: mất bảng lần đầu thấy (nâng lại thì việc gom dựng lại từ events) và cột băm tệp. Quyền theo cột phải thu
-- trước khi bỏ cột.
REVOKE SELECT ON ${db}.first_seen FROM siem_search;
REVOKE SELECT, INSERT ON ${db}.first_seen FROM siem_lookup_writer;
REVOKE SELECT(source_id, received_at, ingest_time, user_name, src_ip, dst_ip, dns_query, file_sha256) ON ${db}.events FROM siem_lookup_writer;
DROP TABLE IF EXISTS ${db}.first_seen SYNC;
ALTER TABLE ${db}.events
    DROP COLUMN IF EXISTS `file_sha256`;
