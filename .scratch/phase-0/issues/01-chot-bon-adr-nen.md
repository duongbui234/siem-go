# 01: Chốt bốn ADR nền

**Status:** done
**Loại:** docs
**Khu vực:** store, ingest

**What to build:** Bốn quyết định nền (ClickHouse, OCSF, tenant từ danh tính, Kafka và PostgreSQL) được sửa theo vòng 2 của grill Phase 0 và chuyển sang Chấp nhận, để đạt tiêu chí thoát 1. Các tài liệu đang mâu thuẫn với ADR-0003 được sửa cho khớp. Bước chấp nhận cuối cùng do ddevtk làm.

**Blocked by:** None (can start immediately)

- [x] ADR-0001 ghim ClickHouse 26.8 LTS làm bản tối thiểu (ddevtk đổi từ 26.3 ngày 12/12/2026); HLD ghi VM-1 chỉ còn đo hiệu năng
- [x] ADR-0002 ghim OCSF 1.10.0 và đóng VM-13 trong HLD; câu "phép chiếu phẳng" đổi thành trung lập, trỏ 06-1 và RFC-0001
- [x] ADR-0003 thêm ngoại lệ: dải IP chỉ là danh tính khi listener UDP/TCP ở mạng riêng; trên Internet chỉ TLS, RELP-TLS, HTTPS hoặc qua collector
- [x] 06-4 thêm cờ listener chỉ ở mạng riêng và sửa bảng kênh cho khớp ADR-0003; `GLOSSARY.md` khớp (đã có)
- [x] ADR-0004 ghi: khách tại chỗ một máy chạy profile Lab, không cam kết NFR-05; HLD thêm câu này vào giới hạn công bố
- [x] Mỗi tệp sửa có dòng Thay đổi
- [x] ddevtk đọc và ghi "Chấp nhận (ddevtk, ngày)" cho cả bốn ADR; chỉ mục ADR cập nhật trạng thái

## Comments

- 12/12/2026: phần của Claude đã xong. ADR-0001 ghim 26.8 LTS; lab chạy 26.8.62.8 và DDL cùng 9 phép kiểm của RFC-0001 chạy lại trên bản này cho kết quả giống 26.3. ADR-0002 ghim OCSF 1.10.0 (VM-13 đóng), không còn quyết cách lưu. ADR-0003 thêm điều kiện mạng riêng; 06-4 mục 2 thêm cờ `private_network` và kiểm IP công cộng lúc khởi động. ADR-0004 và HLD mục 2 ghi bản một máy là profile Lab, không cam kết NFR-05. Mỗi tệp có dòng Thay đổi; `make check` xanh.
- Chờ ddevtk: đọc bốn ADR rồi chấp nhận. Claude sẽ ghi trạng thái "Chấp nhận (ddevtk, ngày)" và cập nhật chỉ mục sau khi ddevtk trả lời.
- 12/12/2026: ddevtk chấp nhận cả bốn ADR. Trạng thái, chỉ mục ADR và kiến trúc tổng thể mục 14.1 đã cập nhật. Tiêu chí thoát 1 đạt.
