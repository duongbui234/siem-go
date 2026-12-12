# 02: PRD và NFR

**Status:** done
**Loại:** docs
**Khu vực:** ops

**What to build:** ddevtk có một trang trả lời "xây gì, cho ai" (D1) và một tài liệu NFR có mã, con số, cách đo (D2), là nguồn sự thật duy nhất cho NFR, để đạt tiêu chí thoát 2.

**Blocked by:** None (can start immediately)

- [x] D1 một trang, tổng hợp từ tổng quan, HLD mục 1–2 và các quyết định vòng 3 (một đơn vị vận hành mỗi cụm, người dùng của tenant chỉ đọc và bình luận); không thêm tính năng mới
- [x] D2 nhận NFR-01..18, giữ nguyên mã, mỗi NFR có con số và cách đo
- [x] D2 ghi giả định quy mô: 50k EPS, bản ghi 600 byte, 200 tenant mỗi cụm chuẩn, sẽ ước lại sau đo tải Phase 2
- [x] HLD mục 2 chuyển thành tham chiếu tới D2, không còn hai bản NFR
- [x] Dùng đúng thuật ngữ trong `GLOSSARY.md`
- [x] ddevtk duyệt bản viết

## Comments

- 12/12/2026: D1 ở `docs/01-tam-nhin-prd.md`, D2 ở `docs/02-yeu-cau-phi-chuc-nang.md`. D2 giữ nguyên mã và con số NFR-01..18 của HLD, thêm điều kiện đo, phase có bằng chứng đầu tiên, định nghĩa cụm chuẩn và dữ liệu chuẩn, giả định quy mô. HLD mục 2 và tong-quan mục 2 chỉ còn trỏ về D2 (bảng cũ của tong-quan lệch số với HLD). D1 theo HLD 0.2 ở những chỗ nguồn khác nhau (Kafka Bridge, tương quan có trạng thái nằm ngoài 1.0).
- Phát hiện: 06-8 mục 2.1 còn ghi người xem của khách là sau 1.0 và không có quyền bình luận, trái quyết định vòng 3; ghi ở D1 việc mở 1, sửa ở ticket 04.
- Chờ ddevtk duyệt D1 và D2.
- 12/12/2026: ddevtk duyệt D1 và D2. Tiêu chí thoát 2 đạt.
