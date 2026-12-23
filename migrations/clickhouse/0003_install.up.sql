-- Mã bản cài trong kho (LLD 02 mục 3.3): một dòng, siemctl ghi ở lần cài đầu. Nó để chương trình
-- nhận ra mình đang nối vào kho của bản cài khác (gắn nhầm ổ, chép nhầm cấu hình) trước khi ghi.
--
-- fsync từng phần: mất dòng này sau mất điện thì lần chạy sau tưởng kho trống. Ticket 10 đổi bảng
-- sang ReplicatedMergeTree trên đĩa siem_hot cùng các bảng khác (LLD 02 mục 4.1).
CREATE TABLE IF NOT EXISTS ${db}.install
(
    install_id UUID
)
ENGINE = MergeTree
ORDER BY install_id
SETTINGS fsync_after_insert = 1,
         fsync_part_directory = 1,
         min_rows_to_fsync_after_merge = 1;
