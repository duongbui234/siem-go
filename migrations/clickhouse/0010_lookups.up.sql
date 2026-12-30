-- Bản sao của bảng tra cho câu tìm và câu đếm (LLD 12 mục 3.10.3, ADR-0052). PostgreSQL giữ bản gốc; jobs chép từng
-- bản vào đây, rồi tạo một dictionary đọc đúng phần của bản đó. vals là mọi ô của một dòng, theo thứ tự cột của bản, nên
-- bảng nào cũng vừa một lược đồ.
--
-- Dòng của bản cũ chưa được xoá (TD-97): tài khoản ghi không có quyền ALTER DELETE. Cùng đĩa và cùng ba cấu hình fsync
-- với bảng sự kiện.
CREATE TABLE IF NOT EXISTS ${db}.lookup_rows
(
    `dictionary` LowCardinality(String),
    `key`        String,
    `vals`       Array(String)
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/${db}/lookup_rows', '{replica}')
ORDER BY (dictionary, key)
SETTINGS storage_policy = 'siem_hot',
         fsync_after_insert = 1,
         fsync_part_directory = 1,
         min_rows_to_fsync_after_merge = 1;

-- Dictionary đọc bảng nguồn bằng tài khoản chỉ đọc được đúng bảng này.
GRANT SELECT ON ${db}.lookup_rows TO siem_lookup_source;
-- jobs: ghi dòng, tạo, xoá và đọc dictionary. Không đọc được sự kiện.
GRANT SELECT, INSERT ON ${db}.lookup_rows TO siem_lookup_writer;
GRANT CREATE DICTIONARY, DROP DICTIONARY, dictGet ON ${db}.* TO siem_lookup_writer;
GRANT SELECT ON system.dictionaries TO siem_lookup_writer;
-- Câu luật (siem_reader) và câu tìm của người dùng (siem_search) tra bằng dictGet.
GRANT dictGet ON ${db}.* TO siem_reader, siem_search;
