-- Syslog không mã hoá theo địa chỉ đã khai (LLD 10 mục 3.11 và 4; ticket 57, 58). Ba bảng: địa chỉ đã khai cho nguồn,
-- địa chỉ lạ đang gửi tới, và số gói UDP theo phút (ticket 58 dùng, khai luôn để không cần migration thứ hai).
-- Mọi lệnh chạy lại được.

-- +goose Up
-- Địa chỉ đã khai là một danh tính yếu của nguồn (ADR-0023). Dải rộng nhất là /8 (IPv4) và /32 (IPv6): rộng hơn là mở
-- cửa cho cả mạng. Đổi bảng này thì source.Store tăng phiên bản 'sources', nên bản chụp mang nó đi.
CREATE TABLE IF NOT EXISTS siem.source_addresses (
    channel    text        NOT NULL CHECK (channel IN ('syslog_udp', 'syslog_tcp')),
    cidr       cidr        NOT NULL CHECK (masklen(cidr) >= CASE family(cidr) WHEN 4 THEN 8 ELSE 32 END),
    source_id  text        NOT NULL REFERENCES siem.sources,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (channel, cidr)
);
GRANT SELECT ON siem.source_addresses TO siem_app;
GRANT SELECT, INSERT, DELETE ON siem.source_addresses TO siem_api;

-- Địa chỉ lạ: ingest ghi mỗi phút và giữ nhiều nhất 100 địa chỉ gửi gần đây nhất. dropped là số kết nối TCP bị đóng,
-- hay số gói UDP bị bỏ, cộng dồn.
CREATE TABLE IF NOT EXISTS siem.undeclared_senders (
    channel   text        NOT NULL CHECK (channel IN ('syslog_udp', 'syslog_tcp')),
    address   inet        NOT NULL,
    last_seen timestamptz NOT NULL,
    dropped   bigint      NOT NULL CHECK (dropped >= 0),
    PRIMARY KEY (channel, address)
);
GRANT SELECT, INSERT, DELETE ON siem.undeclared_senders TO siem_app;
GRANT UPDATE (last_seen, dropped) ON siem.undeclared_senders TO siem_app;
GRANT SELECT ON siem.undeclared_senders TO siem_api;

CREATE TABLE IF NOT EXISTS siem.udp_counts (
    instance       text        NOT NULL,
    minute         timestamptz NOT NULL,
    received       bigint      NOT NULL CHECK (received >= 0),
    queue_dropped  bigint      NOT NULL CHECK (queue_dropped >= 0),
    kernel_dropped bigint      NOT NULL CHECK (kernel_dropped >= 0),
    PRIMARY KEY (instance, minute)
);
GRANT SELECT, INSERT, DELETE ON siem.udp_counts TO siem_app;
GRANT UPDATE (received, queue_dropped, kernel_dropped) ON siem.udp_counts TO siem_app;
GRANT SELECT ON siem.udp_counts TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.udp_counts;
DROP TABLE IF EXISTS siem.undeclared_senders;
DROP TABLE IF EXISTS siem.source_addresses;
