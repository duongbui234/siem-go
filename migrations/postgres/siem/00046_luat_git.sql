-- Luật giữ trong Git (LLD 11c mục 3.5, ADR-0034). Chỉ tài khoản quản trị (siemctl) đổi hai cột này: siem_api chỉ được
-- UPDATE đúng các cột đã cấp ở 00024, nên một api bị chiếm không tự gỡ được dấu "do Git quản". Mọi lệnh chạy lại được.

-- +goose Up
-- managed: luật do "siemctl rule sync" quản, web và REST chỉ cho xem.
-- removed_at: "rule sync -prune" đã gỡ luật. Dòng được giữ vì rule_versions chỉ thêm và ngoại lệ trỏ vào đây; luật đã gỡ
-- không chạy và không hiện. Bản siem-go cũ hơn không biết cột này nên chạy lại chúng khi quay lui.
ALTER TABLE siem.rules
    ADD COLUMN IF NOT EXISTS managed boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS removed_at timestamptz;

-- +goose Down
ALTER TABLE siem.rules
    DROP COLUMN IF EXISTS managed,
    DROP COLUMN IF EXISTS removed_at;
