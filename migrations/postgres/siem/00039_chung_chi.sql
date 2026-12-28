-- Hạn và tình trạng chứng chỉ mà mỗi tiến trình ingest, api đang đưa ra (LLD 10 mục 3.4). Việc certs của jobs đọc bảng
-- này để mở sự cố, và trang sức khoẻ đọc nó. Không có khoá, không có nội dung tệp. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.cert_status (
    instance      text        NOT NULL CHECK (instance <> ''),
    port          text        NOT NULL CHECK (port IN ('web', 'ingest_http', 'syslog_tls')),
    not_after     timestamptz NOT NULL,
    problem       text        NOT NULL DEFAULT '' CHECK (octet_length(problem) <= 512),
    problem_since timestamptz,
    seen_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance, port)
);
-- ingest và jobs là siem_app; api ghi dòng của chính nó bằng siem_api. Chỉ jobs dọn dòng cũ.
GRANT SELECT, INSERT ON siem.cert_status TO siem_app, siem_api;
GRANT DELETE ON siem.cert_status TO siem_app;
GRANT UPDATE (not_after, problem, problem_since, seen_at) ON siem.cert_status TO siem_app, siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.cert_status;
