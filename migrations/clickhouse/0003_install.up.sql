-- Mã bản cài trong kho (LLD 02 mục 3.3): một dòng, siemctl ghi ở lần cài đầu. Nó để chương trình
-- nhận ra mình đang nối vào kho của bản cài khác (gắn nhầm ổ, chép nhầm cấu hình) trước khi ghi.
--
-- Cùng đĩa và cùng ba cấu hình fsync với bảng sự kiện: mất dòng này sau mất điện thì lần chạy sau
-- tưởng kho trống.
CREATE TABLE IF NOT EXISTS ${db}.install
(
    install_id UUID
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/${db}/install', '{replica}')
ORDER BY install_id
SETTINGS storage_policy = 'siem_hot',
         fsync_after_insert = 1,
         fsync_part_directory = 1,
         min_rows_to_fsync_after_merge = 1;

GRANT SELECT ON ${db}.install TO siem_writer;
