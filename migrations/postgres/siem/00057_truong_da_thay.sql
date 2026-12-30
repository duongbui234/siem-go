-- Trường đã thấy cho trang độ phủ ATT&CK (ADR-0059, LLD 13 mục 4.1; cột channel: ADR-0067). Một dòng nói: từ nguồn này,
-- parser này, lớp này, trên kênh Windows này, đã có sự kiện mang trường này, lần cuối vào kho lúc last_seen. Việc
-- field-seen của jobs ghi bảng mỗi năm phút và xoá dòng quá bảy ngày; api chỉ đọc. channel là giá trị của
-- unmapped.Channel, '' với sự kiện không có khoá đó; đó là giá trị duy nhất lấy từ nội dung log mà bảng này giữ.
-- Trần độ dài chặn một tên khoá hay tên kênh do người gửi log đặt làm phình bảng; trần số dòng do việc field-seen giữ.
-- Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.field_seen (
    source_id text        NOT NULL,
    parser    text        NOT NULL,
    class_uid bigint      NOT NULL,
    channel   text        NOT NULL DEFAULT '' CHECK (char_length(channel) <= 160),
    field     text        NOT NULL CHECK (char_length(field) <= 160),
    last_seen timestamptz NOT NULL,
    PRIMARY KEY (source_id, parser, class_uid, channel, field)
);
GRANT SELECT, INSERT, DELETE ON siem.field_seen TO siem_app;
GRANT UPDATE (last_seen) ON siem.field_seen TO siem_app;
GRANT SELECT ON siem.field_seen TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.field_seen;
