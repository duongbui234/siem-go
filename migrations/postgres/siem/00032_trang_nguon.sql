-- Trang nguồn (LLD 09 mục 3.10 và 4, ADR-0046): api ghi bảng nguồn và token, đọc lần gửi cuối và số lô theo ngày; ingest
-- đếm lô theo nguồn. Mọi lệnh chạy lại được.

-- +goose Up
-- Số lô mỗi nguồn gửi qua HTTP theo ngày UTC, và trong đó bao nhiêu lô không có Idempotency-Key. Chỉ để hiển thị.
CREATE TABLE IF NOT EXISTS siem.source_stats (
    source_id text   NOT NULL,
    day       date   NOT NULL,
    batches   bigint NOT NULL DEFAULT 0 CHECK (batches >= 0),
    unnamed   bigint NOT NULL DEFAULT 0 CHECK (unnamed BETWEEN 0 AND batches),
    PRIMARY KEY (source_id, day)
);
GRANT SELECT, INSERT, DELETE ON siem.source_stats TO siem_app;
GRANT UPDATE (batches, unnamed) ON siem.source_stats TO siem_app;
GRANT SELECT ON siem.source_stats TO siem_api;

-- api quản nguồn và token (ADR-0046). Không có DELETE: thu hồi là đặt revoked_at.
GRANT SELECT, INSERT ON siem.sources, siem.source_identities TO siem_api;
GRANT UPDATE (parser, timezone, storage_class, silent_after) ON siem.sources TO siem_api;
GRANT UPDATE (revoked_at) ON siem.source_identities TO siem_api;
GRANT SELECT ON siem.storage_classes, siem.config_versions, siem.source_seen, siem.source_gaps TO siem_api;
GRANT UPDATE (version) ON siem.config_versions TO siem_api;

-- Thu hồi là một chiều: api ghi được cột này, nên database chặn việc khôi phục thay cho quyền theo cột.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION siem.refuse_unrevoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'revoked_at of % cannot change once set', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS source_identities_revoke_once ON siem.source_identities;
CREATE TRIGGER source_identities_revoke_once BEFORE UPDATE OF revoked_at ON siem.source_identities
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
    EXECUTE FUNCTION siem.refuse_unrevoke();

-- +goose Down
DROP TRIGGER IF EXISTS source_identities_revoke_once ON siem.source_identities;
DROP FUNCTION IF EXISTS siem.refuse_unrevoke();
REVOKE UPDATE (version) ON siem.config_versions FROM siem_api;
REVOKE SELECT ON siem.storage_classes, siem.config_versions, siem.source_seen, siem.source_gaps FROM siem_api;
REVOKE UPDATE (revoked_at) ON siem.source_identities FROM siem_api;
REVOKE UPDATE (parser, timezone, storage_class, silent_after) ON siem.sources FROM siem_api;
REVOKE SELECT, INSERT ON siem.sources, siem.source_identities FROM siem_api;
DROP TABLE IF EXISTS siem.source_stats;
