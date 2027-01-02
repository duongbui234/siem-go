# 25: F-17 chạy ở mỗi lần push có đổi mã

**Status:** ready-for-agent
**Loại:** ci
**Khu vực:** ci
**Thiết kế:** mục 3C.5, 8, câu G3C-12 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); F-17
**Bài học:** không, ticket này không có mã Go

**What to build:** Việc `rolling` trong CI, bản gọn: không Prometheus, Grafana, Jaeger; 200 EPS. Bản đủ tải nằm trong danh sách việc phải chạy trước khi gắn tag.

**Blocked by:** 24

**Kiểm nhanh:** push một commit có đổi mã: việc `rolling` xanh

- [ ] Dưới 15 phút, chạy song song với các việc khác nên không kéo dài cả lượt CI
- [ ] Đỏ với migration cài lỗi: chạy tay một lần, ghi đường dẫn lượt chạy
- [ ] Chỉ chạy khi `scripts/ci-plan.sh` nói có đổi mã; lấy được tag của bản cũ
- [ ] `docs/quy-trinh-ky-thuat.md` ghi cách đếm lần đỏ chập chờn. Quá hai lần một tuần thì chuyển sang chạy đêm
