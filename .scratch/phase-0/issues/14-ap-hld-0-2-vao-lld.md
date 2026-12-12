# 14: Áp HLD 0.2 vào LLD Phase 1

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** ingest, normalize, store, detect, alert

**What to build:** Các LLD dùng ở Phase 1 khớp HLD 0.2 và các ADR đã chốt, để Phase 1 không mở đầu bằng thiết kế còn nợ.

**Blocked by:** 05, 12

- [ ] 06-1 mục 3.1, 4, 6; 06-5 mục 3; 06-6 mục 3–4 (gồm mục 5 còn mô tả MV); 06-7 mục 3 được sửa theo dòng "Thay đổi 12/12/2026" của từng LLD
- [ ] Thống nhất tên `siem.asset_criticality` (06-5) và `siem.asset.criticality` (06-10)
- [ ] Không LLD nào của Phase 1 còn dòng "chưa sửa theo" cho phần Phase 1 dùng
- [ ] Mỗi tệp sửa có dòng Thay đổi
