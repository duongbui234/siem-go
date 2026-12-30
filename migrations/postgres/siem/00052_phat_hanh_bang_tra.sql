-- Phát hành một bản bảng tra (LLD 12 mục 3.10.3, ticket 31). Một bản nạp vào ở trạng thái "loading"; jobs chép nó xuống
-- ClickHouse rồi mới cho nó chạy. jobs đăng nhập bằng siem_app, role chỉ đọc được hai bảng bảng tra, nên bước cuối đi qua
-- đúng một hàm: chỉ tiến được, chỉ từ "loading" sang "ready", không sửa được nội dung nào. Mọi lệnh chạy lại được.

-- +goose Up
-- Lúc một bản bị bản mới hơn thay (hay bị loại). Bản được giữ thêm một giờ từ lúc đó rồi mới bị xoá.
ALTER TABLE siem.lookup_versions ADD COLUMN IF NOT EXISTS superseded_at timestamptz;

UPDATE siem.lookup_versions AS v SET superseded_at = now()
    FROM siem.lookups AS l
    WHERE l.name = v.name AND v.superseded_at IS NULL AND v.state <> 'loading' AND v.version IS DISTINCT FROM l.version;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION siem.lookup_ready(p_name text, p_version bigint) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_current bigint;
BEGIN
    -- Cùng thứ tự khoá với lệnh nạp (config_versions trước), nên hai bên xếp hàng chứ không kẹt nhau.
    PERFORM 1 FROM siem.config_versions WHERE kind = 'lookups' FOR UPDATE;
    SELECT version INTO v_current FROM siem.lookups WHERE name = p_name;
    UPDATE siem.lookup_versions SET state = 'ready'
        WHERE name = p_name AND version = p_version AND state = 'loading' AND p_version > COALESCE(v_current, 0);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    UPDATE siem.lookup_versions SET superseded_at = now()
        WHERE name = p_name AND version < p_version AND superseded_at IS NULL;
    UPDATE siem.lookups SET version = p_version WHERE name = p_name;
    UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'lookups';
    RETURN true;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION siem.lookup_ready(text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION siem.lookup_ready(text, bigint) TO siem_app;

-- +goose Down
DROP FUNCTION IF EXISTS siem.lookup_ready(text, bigint);
-- Bản còn đang chờ không có nơi nào đưa lên sau khi gỡ: coi như bị loại, bản đang chạy giữ nguyên.
UPDATE siem.lookup_versions SET state = 'rejected', reject_reason = 'downgraded before it was published' WHERE state = 'loading';
ALTER TABLE siem.lookup_versions DROP COLUMN IF EXISTS superseded_at;
