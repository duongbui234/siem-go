# 14: Áp HLD 0.2 vào LLD Phase 1

**Status:** done
**Loại:** docs
**Khu vực:** ingest, normalize, store, detect, alert

**What to build:** Các LLD dùng ở Phase 1 khớp HLD 0.2 và các ADR đã chốt, để Phase 1 không mở đầu bằng thiết kế còn nợ.

**Blocked by:** 05, 12

- [x] 06-1 mục 3.1, 4, 6; 06-5 mục 3; 06-6 mục 3–4 (gồm mục 5 còn mô tả MV); 06-7 mục 3 được sửa theo dòng "Thay đổi 12/12/2026" của từng LLD
- [x] Thống nhất tên `siem.asset_criticality` (06-5) và `siem.asset.criticality` (06-10)
- [x] Không LLD nào của Phase 1 còn dòng "chưa sửa theo" cho phần Phase 1 dùng
- [x] Mỗi tệp sửa có dòng Thay đổi

## Comments

- 12/12/2026: áp HLD 0.2 và câu trả lời vòng hỏi ticket 05 (Q1, Q2, Q4, Q5) vào 06-1, 06-4, 06-5, 06-6, 06-7; kèm 06-10 (16 byte cho `signal_id`), 06-2 (công thức `event_id`), kế hoạch việc 1.9, README LLD.
- Phát hiện thêm khi sửa: tên `detection.suppressions` trùng giữa 06-6 (nén) và 06-10 (analyst) → 06-6 đổi thành `detection.throttle_state`; profile đọc phải là `readonly = 2` (HLD mục 12 ghi 1, không đặt được `SQL_siem_tenants`); Archiver cần row policy tường minh khi tắt `users_without_row_policies_can_read_rows`; MergeTree ở lab cần `non_replicated_deduplication_window` để token khử trùng có tác dụng; panic của parser theo quy-tac-code (DLQ) thay Base Event.
- Tên trường làm giàu: `siem.asset.criticality`. Dòng "chưa sửa theo" còn lại ở các LLD đều ghi rõ phase dùng (2, 3, 5, 6, 7), không phần nào của Phase 1.
