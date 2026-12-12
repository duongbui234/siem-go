-- Quyền và row policy trên bảng của 0001 (LLD 06-1 mục 6.4). Tài khoản do accounts.sql tạo.
-- Chỉ phần của Phase 1: quyền trên events_restored, ioc, pipeline_counts thêm cùng bảng của
-- chúng (Phase 2, 5, 7), vì GRANT trên bảng chưa có là lỗi.

GRANT INSERT ON ${db}.events_raw_local TO siem_sink;
-- MV đòi người INSERT có SELECT trên bảng nguồn (đã thấy trên 26.8); bảng Null nên không đọc được dòng nào.
GRANT SELECT ON ${db}.events_raw_local TO siem_sink;
-- Đọc qua Distributed cần quyền trên cả bảng Distributed lẫn bảng local (máy từ xa kiểm theo người khởi tạo).
GRANT SELECT ON ${db}.events TO siem_search, siem_detect, siem_archive;
GRANT SELECT ON ${db}.events_local TO siem_search, siem_detect, siem_archive;

-- Lớp phòng thủ thứ hai, trên bảng local: quên điều kiện tenant thì vẫn chỉ thấy tenant trong setting của phiên.
CREATE ROW POLICY IF NOT EXISTS tenant_scope ON ${db}.events_local
    USING has(splitByChar(',', getSetting('SQL_siem_tenants')), tenant_id)
    TO siem_search, siem_detect;
-- Archiver xuất mọi tenant theo danh sách từ Registry. Phải có policy tường minh, vì người dùng
-- không có policy nào thì không thấy dòng nào (users_without_row_policies_can_read_rows = false, mục 6.1).
CREATE ROW POLICY IF NOT EXISTS archive_all ON ${db}.events_local USING 1 TO siem_archive;
