-- jobs được xoá dòng của bản bảng tra đã bỏ (ADR-0054, TD-97). Chỉ bảng này: danh sách tải tự nạp lại mỗi ngày, nên
-- không xoá thì lookup_rows lớn mãi. Câu xoá là ALTER TABLE ... DELETE chứ không phải DELETE FROM: đo trên 26.8, DELETE
-- FROM chỉ đánh dấu và đĩa giữ nguyên, còn ALTER viết lại phần và trả chỗ (LLD 12 mục 3.10.3).
GRANT ALTER DELETE ON ${db}.lookup_rows TO siem_lookup_writer;
