# Chính sách bảo mật

mini-siem nhận log bảo mật của nhiều khách hàng, nên một lỗ hổng ở đây có thể làm lộ dữ liệu của nhiều tổ chức cùng lúc. Cảm ơn bạn đã báo riêng trước khi công bố.

## Cách báo lỗ hổng

**Không** mở issue, pull request hay thảo luận công khai cho lỗ hổng.

Hãy báo qua tính năng **báo lỗ hổng riêng tư của GitHub**: vào tab **Security** của repo, chọn **Report a vulnerability**. Báo cáo chỉ người duy trì thấy được, và ta trao đổi, sửa, cấp CVE ngay trong security advisory đó.

Repo hiện ở chế độ riêng tư, và GitHub chỉ bật tính năng trên cho repo công khai. Trong thời gian này, chỉ những người đã được mời vào repo mới đọc được mã; hãy báo cho người duy trì qua kênh riêng mà bạn đã dùng để nhận lời mời, không ghi chi tiết lỗ hổng vào issue.

Báo cáo nên có:

- Thành phần bị ảnh hưởng (Ingest Gateway, API, Normalizer…) và phiên bản hoặc commit.
- Cách tái hiện, tốt nhất trên lab (`make lab-up`).
- Ảnh hưởng bạn thấy, đặc biệt nếu chạm cách ly tenant: đọc được dữ liệu của tenant khác, hoặc gửi log thay tenant khác.

Đừng gửi kèm log thật của khách hàng hay dữ liệu cá nhân.

## Cam kết phản hồi

| Bước | Thời hạn |
|---|---|
| Xác nhận đã nhận | 2 ngày làm việc |
| Đánh giá mức độ và hướng xử lý | 7 ngày |
| Lỗ hổng đang bị khai thác: cảnh báo sớm cho người dùng bị ảnh hưởng | 24 giờ |
| Lỗ hổng đang bị khai thác: thông báo đầy đủ | 72 giờ |

Bản vá phát hành trên mọi nhánh còn hỗ trợ. Ghi chú phát hành ghi mã CVE, mức CVSS và cách giảm thiểu khi chưa nâng được.

## Phiên bản được hỗ trợ

mini-siem chưa có bản phát hành. Khi có bản `v1.0.0`, bảng phiên bản được hỗ trợ sẽ nằm ở đây.

## Phạm vi

Trong phạm vi: mã trong repo này, image và Helm chart do repo này phát hành, cấu hình mẫu. Ngoài phạm vi: hạ tầng do đơn vị vận hành tự dựng; mật khẩu lab công khai trong `deploy/lab/` (chỉ dùng cho lab, đã liệt kê trong `config/known-public-secrets.txt`).
