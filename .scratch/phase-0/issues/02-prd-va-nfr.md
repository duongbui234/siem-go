# 02: PRD và NFR

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** ops

**What to build:** ddevtk có một trang trả lời "xây gì, cho ai" (D1) và một tài liệu NFR có mã, con số, cách đo (D2), là nguồn sự thật duy nhất cho NFR, để đạt tiêu chí thoát 2.

**Blocked by:** None (can start immediately)

- [ ] D1 một trang, tổng hợp từ tổng quan, HLD mục 1–2 và các quyết định vòng 3 (một đơn vị vận hành mỗi cụm, người dùng của tenant chỉ đọc và bình luận); không thêm tính năng mới
- [ ] D2 nhận NFR-01..18, giữ nguyên mã, mỗi NFR có con số và cách đo
- [ ] D2 ghi giả định quy mô: 50k EPS, bản ghi 600 byte, 200 tenant mỗi cụm chuẩn, sẽ ước lại sau đo tải Phase 2
- [ ] HLD mục 2 chuyển thành tham chiếu tới D2, không còn hai bản NFR
- [ ] Dùng đúng thuật ngữ trong `GLOSSARY.md`
- [ ] ddevtk duyệt bản viết
