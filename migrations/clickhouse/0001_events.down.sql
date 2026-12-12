-- Gỡ 0001: chỉ để kiểm lên, xuống, lên (make migrate-check) và hạ cấp; xoá cả dữ liệu sự kiện.
-- Không DROP DATABASE: bảng ghi phiên bản migration nằm trong đó.
DROP TABLE IF EXISTS ${db}.events SYNC;
DROP VIEW IF EXISTS ${db}.mv_events SYNC;
DROP TABLE IF EXISTS ${db}.events_local SYNC;
DROP TABLE IF EXISTS ${db}.events_raw_local SYNC;
