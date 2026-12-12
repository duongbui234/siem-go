-- Gỡ 0002. Row policy và quyền không tự mất khi xoá bảng, nên gỡ tường minh.
DROP ROW POLICY IF EXISTS archive_all ON ${db}.events_local;
DROP ROW POLICY IF EXISTS tenant_scope ON ${db}.events_local;
REVOKE SELECT ON ${db}.events_local FROM siem_search, siem_detect, siem_archive;
REVOKE SELECT ON ${db}.events FROM siem_search, siem_detect, siem_archive;
REVOKE SELECT ON ${db}.events_raw_local FROM siem_sink;
REVOKE INSERT ON ${db}.events_raw_local FROM siem_sink;
