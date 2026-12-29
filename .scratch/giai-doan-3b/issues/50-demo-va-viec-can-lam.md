# 50: Bản cài thử và trang việc cần làm

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl, web
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/50-hai-ban-cai.md`, tách hai bản cài bằng thư mục, cổng và tên dự án

**What to build:** `install --demo` dựng một bản riêng có `loggen` gửi vào; trang việc cần làm nhắc sao lưu ngoài máy, nguồn đầu tiên, danh sách xấu, luật chưa bật.

**Blocked by:** 48

**Kiểm nhanh:** `siemctl install --demo` cạnh bản thật: hai web, hai dữ liệu

- [ ] Không đường nào nạp dữ liệu mẫu vào bản thật
- [ ] Chưa khai nơi chép sao lưu thì sức khoẻ báo vàng, không tắt được
