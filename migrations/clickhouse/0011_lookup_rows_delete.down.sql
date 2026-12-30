-- Gỡ 0011: jobs thôi xoá được dòng. Bản cũ còn lại trong lookup_rows như trước ADR-0054.
REVOKE ALTER DELETE ON ${db}.lookup_rows FROM siem_lookup_writer;
