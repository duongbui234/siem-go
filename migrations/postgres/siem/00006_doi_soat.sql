-- Trạng thái đối soát: đã kiểm tới đâu, và phần nào thiếu mà biết vì sao (LLD 05 mục 3.3, 3.4, 4.1).
-- Khoá theo mã topic chứ không theo tên: topic bị xoá rồi tạo lại thì offset đếm lại từ 0, và dòng cũ
-- không được dùng cho topic mới. Mọi lệnh chạy lại được. Chỉ gói internal/reconcile viết SQL lên ba bảng
-- này.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.reconcile_state (
    topic_id      uuid    NOT NULL,
    partition     integer NOT NULL CHECK (partition >= 0),
    first_offset  bigint  NOT NULL CHECK (first_offset >= 0),            -- đối soát bắt đầu từ đây
    verified_to   bigint  NOT NULL CHECK (verified_to >= first_offset),  -- dưới số này đã kiểm; không bao giờ lùi
    verified_time timestamptz,                                           -- lượt cuối kiểm đủ tới offset đã chốt
    sweep_to      bigint,                                                -- phần cũ đang quay vòng tới đây; NULL là từ đầu
    refills       bigint  NOT NULL DEFAULT 0 CHECK (refills BETWEEN 0 AND 4294967295),
    PRIMARY KEY (topic_id, partition)
);
-- Phần thiếu có lý do. Khoá chính là đầu dải và siem_app không sửa được dòng cũ, nên câu ghi trừ phần đã có
-- rồi mới chèn: một bản ghi vào topic lỗi hai lần vẫn là một dòng.
CREATE TABLE IF NOT EXISTS siem.reconcile_excused (
    topic_id    uuid        NOT NULL,
    partition   integer     NOT NULL,
    from_offset bigint      NOT NULL,
    to_offset   bigint      NOT NULL CHECK (to_offset > from_offset),
    reason      text        NOT NULL CHECK (reason IN ('dead_letter', 'expired', 'no_record', 'lost')),
    noted_at    timestamptz NOT NULL DEFAULT now(),
    acked_at    timestamptz,                   -- chỉ cho 'lost': người quản trị đã xem
    PRIMARY KEY (topic_id, partition, from_offset)
);
-- Đã đọc topic lỗi tới đâu.
CREATE TABLE IF NOT EXISTS siem.reconcile_dlq (
    topic_id  uuid    NOT NULL,
    partition integer NOT NULL,
    read_to   bigint  NOT NULL,
    PRIMARY KEY (topic_id, partition)
);
-- jobs thêm được lý do mới nhưng không sửa, không xoá được lý do cũ: chiếm được jobs cũng không xoá được
-- dấu của phần đã mất hẳn (T-46). Đóng một dòng 'lost' là việc của tài khoản quản trị.
REVOKE DELETE ON siem.reconcile_state, siem.reconcile_dlq FROM siem_app;
REVOKE UPDATE, DELETE ON siem.reconcile_excused FROM siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.reconcile_dlq;
DROP TABLE IF EXISTS siem.reconcile_excused;
DROP TABLE IF EXISTS siem.reconcile_state;
