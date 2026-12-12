# 04: Mô hình tenant và STRIDE biên ngoài

**Status:** ready-for-agent
**Loại:** docs
**Khu vực:** iam, ingest

**What to build:** Mọi LLD dùng chung một mô hình tenant (D4) và một danh sách mối đe doạ ở biên Internet → Ingest Gateway (D5 phần 1), mỗi mối có biện pháp và nơi kiểm.

**Blocked by:** 01

- [ ] D4 định nghĩa đọc chéo tenant theo tập tenant được cấp; ma trận đọc chéo cho từng loại chủ thể (người dùng của đơn vị vận hành, người dùng của tenant, token API, tài khoản dịch vụ) với từng loại dữ liệu
- [ ] D4 ghi giới hạn: mỗi cụm đúng một đơn vị vận hành, không có cấp trên tenant; muốn nhiều MSSP thì mỗi MSSP một cụm
- [ ] D4 ghi người dùng của tenant có ở 1.0 (xem cảnh báo, vụ việc, báo cáo, bình luận); cổng tự phục vụ ngoài 1.0 (ĐH#11)
- [ ] D4 có sơ đồ trạng thái tenant (Hoạt động, Tạm ngừng, Đã xoá) với hệ quả cho nhận log, luật, tra cứu, cảnh báo và vụ việc; tenant nền tảng được mô tả
- [ ] Việc mở của 06-4 có mục đổi cột `suspended` sang `status`
- [ ] D5 phần 1 nhận T-01..T-20 từ HLD, giữ mã, thêm cột nơi kiểm (test, analyzer, fitness check)
- [ ] Câu "người dùng phụ" trong tổng quan được sửa cho rõ ranh giới
- [ ] Dùng đúng thuật ngữ trong `GLOSSARY.md`; ddevtk duyệt bản viết
