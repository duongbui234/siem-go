-- Dò lùi (ADR-0062, LLD 14 mục 3.6, ticket 53): danh sách IP xấu có mục mới thì việc retro-match của jobs chạy lại luật
-- tức thời tra danh sách đó trên sự kiện đã lưu và mở cảnh báo "phát hiện muộn". Ở đây: cột nói cảnh báo đến từ đường
-- nào, trạng thái dò của mỗi bảng danh sách tải, và việc giữ lại đúng những bản bảng tra mà một lượt dò còn đọc.
-- Mọi lệnh chạy lại được.

-- +goose Up
-- 'live' là cảnh báo từ luật đang chạy, 'backmatch' là của dò lùi. Ghi một lần lúc tạo, không role nào sửa. Bản cũ của
-- siem-go không nhắc tới cột này nên dòng nó ghi mang 'live'.
ALTER TABLE siem.alerts ADD COLUMN IF NOT EXISTS run_kind text NOT NULL DEFAULT 'live'
    CHECK (run_kind IN ('live', 'backmatch'));

-- Một dòng cho mỗi bảng danh sách tải. scanned_version là bản đã dò xong (0: chưa dò lần nào, coi như bảng rỗng);
-- target_version là bản đang dò, NULL khi không có lượt nào dở. Một lượt là rule_ids × 30 ngày bước, steps_done là số
-- bước đã commit: chết giữa chừng thì làm lại đúng một bước (INV-05). range_end và rule_ids đặt một lần lúc bắt đầu,
-- nên các bước sau không xê dịch dù luật được bật hay tắt giữa chừng.
CREATE TABLE IF NOT EXISTS siem.retro_state (
    table_name      text        PRIMARY KEY REFERENCES siem.feed_tables (name),
    scanned_version bigint      NOT NULL DEFAULT 0 CHECK (scanned_version >= 0),
    target_version  bigint      CHECK (target_version > scanned_version),
    target_ready_at timestamptz,            -- lúc việc này thấy bản mới; chờ thêm 10 phút rồi mới dò
    target_from     timestamptz,            -- lúc bản đó được tạo: khoá cửa sổ của mọi cảnh báo trong lượt
    range_end       timestamptz,            -- cuối khoảng giờ sự kiện được dò; NULL khi lượt chưa bắt đầu
    rule_ids        text[]      NOT NULL DEFAULT '{}',
    steps_done      integer     NOT NULL DEFAULT 0 CHECK (steps_done >= 0),
    alerts          integer     NOT NULL DEFAULT 0 CHECK (alerts >= 0),  -- cảnh báo mới của lượt hiện tại hay lượt gần nhất
    events          bigint      NOT NULL DEFAULT 0 CHECK (events >= 0),  -- sự kiện thành tín hiệu muộn, như trên
    finished_at     timestamptz,            -- lúc lượt gần nhất xong
    CHECK ((target_version IS NULL) = (target_ready_at IS NULL) AND (target_version IS NULL) = (target_from IS NULL))
);
GRANT SELECT, INSERT, UPDATE ON siem.retro_state TO siem_app;
GRANT SELECT ON siem.retro_state TO siem_api;

-- Như ở 00055, thêm một điều kiện ở câu dọn: không xoá bản mà một lượt dò lùi còn đọc (bản đã dò làm mốc so, bản đang
-- dò làm đích). Cùng điều kiện nằm ở gói lookup, cho đường nạp bằng siemctl.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION siem.lookup_load_feed(p_name text, p_rows integer, p_columns text[], p_sha256 bytea, p_body bytea)
    RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_kind    text;
    v_key     text;
    v_sum     bytea;
    v_version bigint;
BEGIN
    SELECT kind, key INTO v_kind, v_key FROM siem.feed_tables WHERE name = p_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'table % is not fed by a download list', p_name USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_columns[1] IS DISTINCT FROM v_key THEN
        RAISE EXCEPTION 'the first column of table % must be %', p_name, v_key USING ERRCODE = 'check_violation';
    END IF;
    -- Cùng khoá dòng và cùng thứ tự với lệnh nạp và lookup_ready, nên ba bên xếp hàng chứ không kẹt nhau.
    PERFORM 1 FROM siem.config_versions WHERE kind = 'lookups' FOR UPDATE;
    SELECT sha256 INTO v_sum FROM siem.lookup_versions
        WHERE name = p_name AND state <> 'rejected' ORDER BY version DESC LIMIT 1;
    IF v_sum = p_sha256 THEN
        RETURN NULL;
    END IF;
    INSERT INTO siem.lookups (name, kind) VALUES (p_name, v_kind) ON CONFLICT (name) DO NOTHING;
    IF NOT EXISTS (SELECT FROM siem.lookups WHERE name = p_name AND kind = v_kind) THEN
        RAISE EXCEPTION 'table % does not hold % keys', p_name, v_kind USING ERRCODE = 'check_violation';
    END IF;
    SELECT COALESCE(max(version), 0) + 1 INTO v_version FROM siem.lookup_versions WHERE name = p_name;
    INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body)
        VALUES (p_name, v_version, 'loading', p_rows, p_columns, p_sha256, p_body);
    UPDATE siem.lookup_versions
        SET state = 'rejected', reject_reason = 'superseded by a newer version', superseded_at = now()
        WHERE name = p_name AND state = 'loading' AND version < v_version;
    -- Một giờ, như keepVersions của gói lookup. Bản đang chạy và bản dò lùi còn đọc không bao giờ bị xoá.
    DELETE FROM siem.lookup_versions AS v USING siem.lookups AS l
        WHERE v.name = p_name AND l.name = v.name AND v.version IS DISTINCT FROM l.version
            AND v.superseded_at < now() - interval '1 hour'
            AND NOT EXISTS (SELECT 1 FROM siem.retro_state AS r
                WHERE r.table_name = v.name AND v.version IN (r.scanned_version, r.target_version));
    UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'lookups';
    RETURN v_version;
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- Hàm trở về bản của 00055 trước khi bỏ bảng mà nó đang đọc.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION siem.lookup_load_feed(p_name text, p_rows integer, p_columns text[], p_sha256 bytea, p_body bytea)
    RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_kind    text;
    v_key     text;
    v_sum     bytea;
    v_version bigint;
BEGIN
    SELECT kind, key INTO v_kind, v_key FROM siem.feed_tables WHERE name = p_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'table % is not fed by a download list', p_name USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_columns[1] IS DISTINCT FROM v_key THEN
        RAISE EXCEPTION 'the first column of table % must be %', p_name, v_key USING ERRCODE = 'check_violation';
    END IF;
    PERFORM 1 FROM siem.config_versions WHERE kind = 'lookups' FOR UPDATE;
    SELECT sha256 INTO v_sum FROM siem.lookup_versions
        WHERE name = p_name AND state <> 'rejected' ORDER BY version DESC LIMIT 1;
    IF v_sum = p_sha256 THEN
        RETURN NULL;
    END IF;
    INSERT INTO siem.lookups (name, kind) VALUES (p_name, v_kind) ON CONFLICT (name) DO NOTHING;
    IF NOT EXISTS (SELECT FROM siem.lookups WHERE name = p_name AND kind = v_kind) THEN
        RAISE EXCEPTION 'table % does not hold % keys', p_name, v_kind USING ERRCODE = 'check_violation';
    END IF;
    SELECT COALESCE(max(version), 0) + 1 INTO v_version FROM siem.lookup_versions WHERE name = p_name;
    INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body)
        VALUES (p_name, v_version, 'loading', p_rows, p_columns, p_sha256, p_body);
    UPDATE siem.lookup_versions
        SET state = 'rejected', reject_reason = 'superseded by a newer version', superseded_at = now()
        WHERE name = p_name AND state = 'loading' AND version < v_version;
    DELETE FROM siem.lookup_versions AS v USING siem.lookups AS l
        WHERE v.name = p_name AND l.name = v.name AND v.version IS DISTINCT FROM l.version
            AND v.superseded_at < now() - interval '1 hour';
    UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'lookups';
    RETURN v_version;
END;
$$;
-- +goose StatementEnd
DROP TABLE IF EXISTS siem.retro_state;
ALTER TABLE siem.alerts DROP COLUMN IF EXISTS run_kind;
