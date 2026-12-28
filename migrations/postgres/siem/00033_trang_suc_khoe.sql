-- Trang sức khoẻ (LLD 09 mục 3.10). Trang chỉ đọc PostgreSQL, bằng siem_api. Mọi lệnh chạy lại được.

-- +goose Up
GRANT SELECT ON siem.health_issues, siem.job_state, siem.reconcile_state TO siem_api;

-- +goose Down
REVOKE SELECT ON siem.health_issues, siem.job_state, siem.reconcile_state FROM siem_api;
