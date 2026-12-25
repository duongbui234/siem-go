-- Sự cố của chính siem-go (LLD 06 mục 3.1, 4). Chỉ gói internal/monitor viết SQL lên bảng này. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.health_issues (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    issue_key  text        NOT NULL CHECK (issue_key ~ '^[a-z][a-z0-9:._-]{2,199}$'),
    origin     text        NOT NULL,             -- việc đã thấy; chỉ nó đóng được
    urgent     boolean     NOT NULL,
    summary    text        NOT NULL,             -- không bao giờ có nội dung log (T-17)
    opened_at  timestamptz NOT NULL DEFAULT now(),
    seen_at    timestamptz NOT NULL DEFAULT now(),
    urgent_at  timestamptz,                      -- khác NULL: đã từng gấp
    closed_at  timestamptz
);
-- Mỗi sự cố chỉ mở một lần cùng lúc; đóng rồi thì lần sau là một dòng khác.
CREATE UNIQUE INDEX IF NOT EXISTS health_issues_open_idx ON siem.health_issues (issue_key) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS health_issues_closed_idx ON siem.health_issues (closed_at) WHERE closed_at IS NOT NULL;

-- Chiếm được jobs thì đóng sớm được một sự cố, nhưng dòng đó, giờ mở và tên của nó vẫn còn.
REVOKE UPDATE, DELETE ON siem.health_issues FROM siem_app;
GRANT UPDATE (urgent, summary, seen_at, urgent_at, closed_at) ON siem.health_issues TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.health_issues;
