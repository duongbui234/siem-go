-- Tài khoản và settings profile của cả máy chủ (LLD 06-1 mục 6.4). Khác các tệp NNNN_*.sql:
-- tài khoản không thuộc database nào, nên tệp này không có phiên bản và chạy lại mỗi lần
-- `siemctl migrate up` (LLD 06-13 mục 4.1). Mỗi đối tượng: CREATE … IF NOT EXISTS rồi ALTER, để
-- chạy lại vừa không lỗi vừa đưa setting và mật khẩu về đúng tệp này (đổi mật khẩu = chạy lại).
-- ${<tài khoản>_sha256} là SHA-256 hex của mật khẩu; mật khẩu rõ không bao giờ nằm trong SQL gửi đi.

-- Đọc theo tenant. readonly = 2 (không phải 1) để dịch vụ đặt được SQL_siem_tenants
-- theo phiên mà vẫn không đổi được chính readonly; các setting làm hỏng row policy bị khoá CONST.
CREATE SETTINGS PROFILE IF NOT EXISTS siem_reader;
ALTER SETTINGS PROFILE siem_reader SETTINGS
    readonly = 2 CONST,
    serialize_query_plan = 0 CONST,     -- 1 thì máy từ xa không áp row policy
    use_query_cache = 0 CONST,          -- cache không biết tới row policy
    SQL_siem_tenants = '',
    max_execution_time = 30,
    max_rows_to_read = 2000000000,
    max_memory_usage = 8000000000,
    max_result_rows = 100000,
    result_overflow_mode = 'break';

-- Ghi: đặt tường minh mọi setting quyết định ngữ nghĩa ghi, để nâng ClickHouse không âm thầm
-- đổi hành vi (HLD mục 8.3).
CREATE SETTINGS PROFILE IF NOT EXISTS siem_sink;
ALTER SETTINGS PROFILE siem_sink SETTINGS
    async_insert = 0 CONST,                                     -- VM-10 quyết bật hay tắt
    insert_quorum = 1 CONST,                                    -- 1 ở lab, 2 ở profile chuẩn
    insert_quorum_timeout = 30000 CONST,                        -- dưới 60 s (HLD mục 8.3)
    deduplicate_insert = 'enable' CONST,                        -- 26.x: đè insert_deduplicate, async_insert_deduplicate
    deduplicate_blocks_in_dependent_materialized_views = 1 CONST,
    max_execution_time = 30 CONST;

CREATE USER IF NOT EXISTS siem_sink IDENTIFIED WITH sha256_hash BY '${siem_sink_sha256}';
ALTER USER siem_sink IDENTIFIED WITH sha256_hash BY '${siem_sink_sha256}' SETTINGS PROFILE siem_sink;
CREATE USER IF NOT EXISTS siem_search IDENTIFIED WITH sha256_hash BY '${siem_search_sha256}';
ALTER USER siem_search IDENTIFIED WITH sha256_hash BY '${siem_search_sha256}' SETTINGS PROFILE siem_reader;
CREATE USER IF NOT EXISTS siem_detect IDENTIFIED WITH sha256_hash BY '${siem_detect_sha256}';
ALTER USER siem_detect IDENTIFIED WITH sha256_hash BY '${siem_detect_sha256}' SETTINGS PROFILE siem_reader;
CREATE USER IF NOT EXISTS siem_archive IDENTIFIED WITH sha256_hash BY '${siem_archive_sha256}';
ALTER USER siem_archive IDENTIFIED WITH sha256_hash BY '${siem_archive_sha256}';
CREATE USER IF NOT EXISTS siem_monitor IDENTIFIED WITH sha256_hash BY '${siem_monitor_sha256}';
ALTER USER siem_monitor IDENTIFIED WITH sha256_hash BY '${siem_monitor_sha256}';
