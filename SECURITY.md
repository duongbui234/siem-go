# Chính sách bảo mật

siem-go là dự án học Go, do một người làm và chưa có bản phát hành. Đừng dùng nó để giữ log thật. Dù vậy, một lỗ hổng tìm thấy ở đây vẫn đáng sửa, nên cảm ơn bạn đã báo riêng trước khi công bố.

## Cách báo lỗ hổng

**Không** mở issue, pull request hay thảo luận công khai cho lỗ hổng.

Hãy báo qua tính năng **báo lỗ hổng riêng tư của GitHub**: vào tab **Security** của repo, chọn **Report a vulnerability**. Chỉ người duy trì thấy được báo cáo, và ta trao đổi rồi sửa ngay trong security advisory đó.

Báo cáo nên có:

- Thành phần bị ảnh hưởng và commit.
- Cách tái hiện, tốt nhất trên lab (`make lab-up`).
- Ảnh hưởng bạn thấy.

Đừng gửi kèm log thật hay dữ liệu cá nhân.

Người duy trì xem báo cáo khi có thời gian, không cam kết thời hạn.

## Phạm vi

Trong phạm vi: mã và cấu hình mẫu trong repo này. Ngoài phạm vi: hạ tầng do người dùng tự dựng; mật khẩu lab công khai trong `deploy/lab/` (chỉ dùng cho lab, đã liệt kê trong `config/known-public-secrets.txt`).
