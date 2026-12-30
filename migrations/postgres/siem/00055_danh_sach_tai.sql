-- Danh sách tải (LLD 12 mục 3.11.2, ADR-0056, ticket 32). Người vận hành bật một danh sách khai sẵn trên trang quản trị
-- hay bằng siemctl; jobs tải nó, ghép mọi danh sách đang bật thành một bảng tra, rồi để đường phát hành của mọi bảng
-- đưa nó vào dùng. jobs không được ghi thẳng bảng tra nào: nó đi qua đúng một hàm, chỉ nhận bảng của danh sách tải, nên
-- chiếm được jobs thì vẫn không sửa được bảng miễn trừ của người vận hành (T-13). Mọi lệnh chạy lại được.

-- +goose Up
-- Bảng tra nào được nạp từ danh sách tải, loại khoá và tên cột khoá của nó. Chỉ migration ghi bảng này: nó là ranh giới
-- mà hàm lookup_load_feed dựa vào.
CREATE TABLE IF NOT EXISTS siem.feed_tables (
    name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    kind text NOT NULL CHECK (kind IN ('ip', 'domain', 'hash', 'text')),
    key  text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]{0,62}$')
);
INSERT INTO siem.feed_tables (name, kind, key) VALUES ('ip_xau', 'ip', 'dia_chi') ON CONFLICT DO NOTHING;

-- Một dòng cho mỗi danh sách đã từng được bật. Người (api, siemctl) ghi phần bật, điều khoản và khoá; jobs ghi phần bản
-- tải và lỗi. Hai bên không ghi được cột của nhau.
CREATE TABLE IF NOT EXISTS siem.feeds (
    name           text        PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    enabled        boolean     NOT NULL DEFAULT false,
    accepted_by    text,        -- ai nhận điều khoản ở lần bật gần nhất
    accepted_at    timestamptz,
    accepted_terms text,        -- băm (hex) của điều khoản đã hiện cho người đó
    key_sealed     bytea        CHECK (octet_length(key_sealed) <= 4096), -- khoá của nguồn, niêm bằng khoá bản cài
    has_key        boolean      GENERATED ALWAYS AS (key_sealed IS NOT NULL) STORED, -- để trang biết có khoá mà không đọc nó
    checked_at     timestamptz,  -- lần hỏi nguồn gần nhất; NULL là chưa hỏi, jobs hỏi ngay
    received_at    timestamptz,  -- lúc nhận bản đang giữ
    stated_at      timestamptz,  -- giờ mà tệp tự ghi (điều khoản đòi nó đi cùng dữ liệu)
    copyright      text         NOT NULL DEFAULT '' CHECK (octet_length(copyright) <= 800),
    ranges         integer      CHECK (ranges BETWEEN 0 AND 1000000),
    body           bytea        CHECK (octet_length(body) <= 68157440), -- bản được nhận gần nhất: gzip, mỗi dòng một dải
    failures       integer      NOT NULL DEFAULT 0 CHECK (failures >= 0), -- số lần liền không tải được
    rejected       text         CHECK (octet_length(rejected) <= 64),     -- vì sao bản mới nhất bị từ chối vì nội dung
    error          text         CHECK (octet_length(error) <= 1024)       -- lỗi gần nhất; không mang URL hay nội dung tệp
);

GRANT SELECT ON siem.feed_tables TO siem_app, siem_api;

-- jobs đọc cả khoá (nó phải dùng) và chỉ ghi được kết quả của việc tải: không bật được danh sách nào.
GRANT SELECT ON siem.feeds TO siem_app;
GRANT UPDATE (checked_at, received_at, stated_at, copyright, ranges, body, failures, rejected, error) ON siem.feeds TO siem_app;

-- api ghi được khoá nhưng KHÔNG đọc lại được: nó cầm khoá của bản cài, nên đọc được cột đó là mở được mọi khoá nguồn.
GRANT SELECT (name, enabled, accepted_by, accepted_at, accepted_terms, has_key, checked_at, received_at, stated_at,
    copyright, ranges, failures, rejected, error) ON siem.feeds TO siem_api;
GRANT INSERT (name, enabled, accepted_by, accepted_at, accepted_terms, key_sealed) ON siem.feeds TO siem_api;
GRANT UPDATE (enabled, accepted_by, accepted_at, accepted_terms, key_sealed, checked_at) ON siem.feeds TO siem_api;

-- Ghi một bản "loading" cho bảng của một danh sách tải, rồi việc lookup-publish đưa nó vào kho sự kiện như mọi bảng
-- (INV-08). Trả số bản mới, hay NULL khi nội dung y bản mới nhất. Chạy bằng quyền của chủ bảng, nên mọi điều nó nhận
-- phải tự kiểm: chỉ bảng có trong siem.feed_tables, đúng loại và cột khoá. Trần của một bản (số dòng, số cột, cỡ thân)
-- là các CHECK của siem.lookup_versions.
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
    -- Một giờ, như keepVersions của gói lookup. Bản đang chạy không bao giờ bị xoá.
    DELETE FROM siem.lookup_versions AS v USING siem.lookups AS l
        WHERE v.name = p_name AND l.name = v.name AND v.version IS DISTINCT FROM l.version
            AND v.superseded_at < now() - interval '1 hour';
    UPDATE siem.config_versions SET version = version + 1 WHERE kind = 'lookups';
    RETURN v_version;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION siem.lookup_load_feed(text, integer, text[], bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION siem.lookup_load_feed(text, integer, text[], bytea, bytea) TO siem_app;

-- +goose Down
DROP FUNCTION IF EXISTS siem.lookup_load_feed(text, integer, text[], bytea, bytea);
DROP TABLE IF EXISTS siem.feeds;
DROP TABLE IF EXISTS siem.feed_tables;
