-- Luật tức thời (LLD 12 mục 3.3): matcher cần biết luật nào là của nó mà không biên dịch cả bảng, và biết bảng luật đổi
-- lúc nào. Luật có từ trước đều chạy theo lịch, nên mặc định false là đúng. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.rules ADD COLUMN IF NOT EXISTS realtime boolean NOT NULL DEFAULT false;
GRANT UPDATE (realtime) ON siem.rules TO siem_api;

INSERT INTO siem.config_versions (kind) VALUES ('rules') ON CONFLICT DO NOTHING;

-- Trigger thay vì tăng số trong từng đường ghi: một đường ghi mới không quên được. Hoãn tới lúc commit, để khoá dòng
-- config_versions luôn được lấy sau mọi khoá dòng luật: hai giao dịch ghi nhiều luật không khoá chéo nhau.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION siem.bump_rules_version() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'rules';
    RETURN NULL;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS rules_bump_version ON siem.rules;
CREATE CONSTRAINT TRIGGER rules_bump_version AFTER INSERT OR UPDATE ON siem.rules
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION siem.bump_rules_version();

-- +goose Down
DROP TRIGGER IF EXISTS rules_bump_version ON siem.rules;
DROP FUNCTION IF EXISTS siem.bump_rules_version();
DELETE FROM siem.config_versions WHERE kind = 'rules';
ALTER TABLE siem.rules DROP COLUMN IF EXISTS realtime;
