-- Sự kiện thử (LLD 06 mục 3.3): kết quả theo từng 5 phút, và nguồn dành riêng smoke. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.probe_buckets (
    bucket  timestamptz PRIMARY KEY,              -- đầu của 5 phút
    sent    integer NOT NULL DEFAULT 0,
    refused integer NOT NULL DEFAULT 0 CHECK (refused <= sent),
    late    integer NOT NULL DEFAULT 0 CHECK (late <= sent)
);
-- smoke thành tên dùng được, nhưng chỉ bằng `siemctl smoke setup`: gói source vẫn từ chối nó ở `source create`.
ALTER TABLE siem.sources DROP CONSTRAINT IF EXISTS sources_source_id_check;
ALTER TABLE siem.sources ADD CONSTRAINT sources_source_id_check
    CHECK (source_id ~ '^[a-z][a-z0-9-]{1,31}$' AND source_id NOT IN ('audit', 'findings'));

-- +goose Down
-- Không siết lại tên: nguồn smoke có thể đang có mặt, và siết khi đó là lỗi.
DROP TABLE IF EXISTS siem.probe_buckets;
