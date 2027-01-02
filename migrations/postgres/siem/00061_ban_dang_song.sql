-- Bản nào đang sống (ADR-0068, LLD 15b mục 3.1): mỗi tiến trình ingest, normalizer, jobs ghi nhịp vào đây mỗi 5 giây, và
-- đếm những dòng có nhịp trong 15 giây gần nhất. Số đó chia hạn mức của nguồn, và cho biết mấy bên cùng ghi một hàng đợi
-- khi mất số đo của Kafka. Mất cả bảng thì 5 giây sau các bản tự ghi lại, nên không có gì ở đây cần sao lưu.
--
-- Khoá là (instance_id, target) vì -target=all là một tiến trình có ba dòng. instance_id sinh lại mỗi lần chạy. name,
-- started_at để người vận hành đọc ra máy nào; name còn để lần chạy mới xoá dòng của lần chạy trước cùng tên. last_seen
-- là giờ của PostgreSQL. Dòng quá một giờ do nhịp của bất kỳ bản nào xoá.
--
-- siem_app là các target nền: ghi và đếm. siem_api chỉ đếm, cho trang nguồn.
-- Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.instances (
    instance_id uuid        NOT NULL,
    target      text        NOT NULL CHECK (target IN ('ingest', 'normalizer', 'jobs')),
    name        text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 255),
    started_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance_id, target)
);
GRANT SELECT, INSERT, DELETE ON siem.instances TO siem_app;
GRANT UPDATE (last_seen) ON siem.instances TO siem_app;
GRANT SELECT ON siem.instances TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.instances;
