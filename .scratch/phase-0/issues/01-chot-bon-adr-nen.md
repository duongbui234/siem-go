# 01: Chốt bốn ADR nền

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** store, ingest

**What to build:** Bốn quyết định nền (ClickHouse, OCSF, tenant từ danh tính, Kafka và PostgreSQL) được sửa theo vòng 2 của grill Phase 0 và chuyển sang Chấp nhận, để đạt tiêu chí thoát 1. Các tài liệu đang mâu thuẫn với ADR-0003 được sửa cho khớp. Bước chấp nhận cuối cùng do ddevtk làm.

**Blocked by:** None (can start immediately)

- [ ] ADR-0001 ghim ClickHouse 26.3 LTS làm bản tối thiểu; HLD ghi VM-1 chỉ còn đo hiệu năng
- [ ] ADR-0002 ghim OCSF 1.10.0 và đóng VM-13 trong HLD; câu "phép chiếu phẳng" đổi thành trung lập, trỏ 06-1 và RFC-0001
- [ ] ADR-0003 thêm ngoại lệ: dải IP chỉ là danh tính khi listener UDP/TCP ở mạng riêng; trên Internet chỉ TLS, RELP-TLS, HTTPS hoặc qua collector
- [ ] 06-4 thêm cờ listener chỉ ở mạng riêng và sửa bảng kênh cho khớp ADR-0003; `GLOSSARY.md` khớp (đã có)
- [ ] ADR-0004 ghi: khách tại chỗ một máy chạy profile Lab, không cam kết NFR-05; HLD thêm câu này vào giới hạn công bố
- [ ] Mỗi tệp sửa có dòng Thay đổi
- [ ] ddevtk đọc và ghi "Chấp nhận (ddevtk, ngày)" cho cả bốn ADR; chỉ mục ADR cập nhật trạng thái
