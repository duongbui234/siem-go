-- Tài khoản và settings profile của cả máy chủ (LLD 02 mục 4.1). Khác các tệp NNNN_*.sql: tài khoản
-- không thuộc database nào, nên tệp này không có phiên bản và chạy lại mỗi lần `siemctl migrate up`.
-- Mỗi đối tượng: CREATE … IF NOT EXISTS rồi ALTER, để chạy lại vừa không lỗi vừa đưa setting và
-- mật khẩu về đúng tệp này (đổi mật khẩu = chạy lại). Không dùng OR REPLACE: nó thay đối tượng, tài
-- khoản đang trỏ tới profile cũ mất profile trong chốc lát.
-- ${<tài khoản>_sha256} là SHA-256 hex của mật khẩu; mật khẩu rõ không bao giờ nằm trong SQL gửi đi.
--
-- Ba tài khoản cho sự kiện: một chỉ ghi, hai chỉ đọc (ADR-0037, LLD 08 mục 3.2). Lộ mật khẩu ghi thì không đọc được
-- log, lộ mật khẩu đọc thì không sửa được gì. Câu người dùng tìm có tài khoản và trần riêng, để nó không
-- ăn mất chỗ của câu luật. Hai tài khoản nữa cho bản sao bảng tra (ADR-0052), cả hai không đọc được sự kiện.

-- Ghi: đặt tường minh mọi setting quyết định ngữ nghĩa ghi, để nâng ClickHouse không âm thầm đổi
-- hành vi. async_insert = 0: trả lời nghĩa là khối đã nằm trên đĩa. deduplicate_insert: khối gửi lại
-- cùng token bị bỏ. max_execution_time bằng hạn một INSERT của event-sink.
CREATE SETTINGS PROFILE IF NOT EXISTS siem_writer;
ALTER SETTINGS PROFILE siem_writer SETTINGS
    async_insert = 0 CONST,
    deduplicate_insert = 'enable' CONST,
    max_execution_time = 30 CONST;

-- Đọc. readonly = 2 cho phép đặt setting của phiên mà không đổi được chính readonly. Người đọc xin
-- được tới 60 giây cho một câu nặng, không bỏ trần được. Bộ nhớ và số dòng đọc chặn một câu ăn hết
-- máy đang phải nhận log; quá 2 GB thì phép gom tràn ra đĩa thay vì chết, mà số đếm vẫn đúng.
-- max_result_rows: kết quả quá trần thì lỗi, không cắt im lặng (ca gom trả tối đa 100.001 nhóm).
-- Câu quét của bộ tính bằng Go tự bỏ trần này, vì Go đếm dòng nó đọc và huỷ câu khi đủ.
CREATE SETTINGS PROFILE IF NOT EXISTS siem_reader;
ALTER SETTINGS PROFILE siem_reader SETTINGS
    readonly = 2 CONST,
    max_execution_time = 30 MIN 1 MAX 60,
    max_rows_to_read = 2000000000,
    max_memory_usage = 4000000000,
    max_bytes_before_external_group_by = 2000000000,
    max_result_rows = 200000,
    result_overflow_mode = 'throw';

CREATE USER IF NOT EXISTS siem_writer IDENTIFIED WITH sha256_hash BY '${siem_writer_sha256}' SETTINGS PROFILE siem_writer;
ALTER USER siem_writer IDENTIFIED WITH sha256_hash BY '${siem_writer_sha256}' SETTINGS PROFILE siem_writer;
CREATE USER IF NOT EXISTS siem_reader IDENTIFIED WITH sha256_hash BY '${siem_reader_sha256}' SETTINGS PROFILE siem_reader;
ALTER USER siem_reader IDENTIFIED WITH sha256_hash BY '${siem_reader_sha256}' SETTINGS PROFILE siem_reader;

-- Câu tìm của người dùng, chỉ api dùng. Trần theo kiểu cài (install.profile), chmigrate điền: kiểu một
-- máy nhỏ hơn hẳn vì ClickHouse chung máy với mọi thứ khác. max_memory_usage_for_user và
-- max_concurrent_queries_for_user là CONST: nhiều câu cùng lúc cũng không lấy hết bộ nhớ của đường ghi và
-- của câu luật (NFR-17). Quá bộ nhớ thì phép gom và xếp tràn ra đĩa trước khi chết. max_result_rows = 0
-- vì Go đếm dòng nó đọc và huỷ câu khi đủ.
CREATE SETTINGS PROFILE IF NOT EXISTS siem_search;
ALTER SETTINGS PROFILE siem_search SETTINGS
    readonly = 2 CONST,
    max_execution_time = 30 MIN 1 MAX 60,
    max_memory_usage = ${search_memory} MAX ${search_memory},
    max_memory_usage_for_user = ${search_memory_all} CONST,
    max_bytes_before_external_group_by = ${search_spill},
    max_bytes_before_external_sort = ${search_spill},
    max_threads = ${search_threads},
    max_concurrent_queries_for_user = ${search_queries} CONST,
    max_result_rows = 0;

CREATE USER IF NOT EXISTS siem_search IDENTIFIED WITH sha256_hash BY '${siem_search_sha256}' SETTINGS PROFILE siem_search;
ALTER USER siem_search IDENTIFIED WITH sha256_hash BY '${siem_search_sha256}' SETTINGS PROFILE siem_search;

-- Dictionary của bảng tra đọc lookup_rows bằng tài khoản này (LLD 12 mục 3.10.3, ADR-0052). Mật khẩu của nó nằm trong
-- DDL của dictionary, nên nó chỉ đăng nhập được từ chính máy ClickHouse và chỉ đọc được lookup_rows.
CREATE SETTINGS PROFILE IF NOT EXISTS siem_lookup_source;
ALTER SETTINGS PROFILE siem_lookup_source SETTINGS
    readonly = 2 CONST;
CREATE USER IF NOT EXISTS siem_lookup_source IDENTIFIED WITH sha256_hash BY '${siem_lookup_source_sha256}' HOST LOCAL SETTINGS PROFILE siem_lookup_source;
ALTER USER siem_lookup_source IDENTIFIED WITH sha256_hash BY '${siem_lookup_source_sha256}' HOST LOCAL SETTINGS PROFILE siem_lookup_source;

-- jobs đưa bảng tra vào kho bằng tài khoản này: ghi lookup_rows, tạo và xoá dictionary. Cùng các setting ghi như
-- siem_writer. Hạn một câu rộng hơn vì nạp một dictionary lớn mất vài giây, lâu hơn khi máy bận.
CREATE SETTINGS PROFILE IF NOT EXISTS siem_lookup_writer;
ALTER SETTINGS PROFILE siem_lookup_writer SETTINGS
    async_insert = 0 CONST,
    deduplicate_insert = 'enable' CONST,
    max_execution_time = 300 CONST;
CREATE USER IF NOT EXISTS siem_lookup_writer IDENTIFIED WITH sha256_hash BY '${siem_lookup_writer_sha256}' SETTINGS PROFILE siem_lookup_writer;
ALTER USER siem_lookup_writer IDENTIFIED WITH sha256_hash BY '${siem_lookup_writer_sha256}' SETTINGS PROFILE siem_lookup_writer;
