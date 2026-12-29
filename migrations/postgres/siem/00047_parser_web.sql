-- Trang "Parser" (LLD 11 mục 3.11, ticket 35): siem_api được thêm parser mới và bản mới của parser đã có. parser_versions
-- chỉ thêm, không sửa; parsers chỉ đổi được cột revision (bản đang chạy). Một api bị chiếm vì vậy đổi được cách đọc log,
-- gồm cả bước drop của parser (mô hình đe doạ T-13). Mọi lệnh chạy lại được.

-- +goose Up
GRANT INSERT ON siem.parsers, siem.parser_versions TO siem_api;
GRANT UPDATE (revision) ON siem.parsers TO siem_api;

-- +goose Down
REVOKE INSERT ON siem.parsers, siem.parser_versions FROM siem_api;
REVOKE UPDATE (revision) ON siem.parsers FROM siem_api;
