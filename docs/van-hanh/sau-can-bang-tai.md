# Chạy sau máy cân bằng tải

Đặt HAProxy hay proxy khác trước `ingest` và `api` thì siem-go chỉ thấy địa chỉ của proxy, trừ khi bạn khai nó. Chưa khai thì log vẫn vào và web vẫn dùng được, nhưng kiểm toán ghi địa chỉ của proxy, và **một người gõ sai mật khẩu nhiều lần làm mọi người phải chờ**, vì bộ chặn đếm theo địa chỉ.

**Đã thử:** hai `api` sau HAProxy 3.4 ở lab nhiều bản (02/01/2027). Không có proxy (kiểu một máy) thì để trống cả hai khoá.

## Khai

```yaml
ingest:
  trusted_proxies: ["192.168.1.21", "192.168.1.22"]   # từng máy, không khai cả dải
api:
  trusted_proxies: ["192.168.1.21", "192.168.1.22"]
```

Hoặc bằng biến môi trường, cách nhau dấu phẩy: `SIEM_INGEST_TRUSTED_PROXIES`, `SIEM_API_TRUSTED_PROXIES`. Đổi xong phải khởi động lại `ingest` và `api`. Mỗi mục là một địa chỉ IP (viết trần, hay kèm `/32`, `/128`), tối đa 16 mục. Dải rộng hơn, tên máy, `0.0.0.0` thì tiến trình không khởi động và lỗi nêu mục sai.

**Đừng khai gateway của mạng Docker** (thường là địa chỉ tận cùng `.1`). Khai địa chỉ của chính container hay máy chạy proxy. Kết nối từ ngoài vào một cổng đã publish có thể mang địa chỉ gateway, nên khai gateway là cho mọi máy bên ngoài tự đặt địa chỉ của mình. Xem địa chỉ của container:

```bash
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' <container của proxy>
```

Địa chỉ đó phải cố định (`ipv4_address` trong Compose): container dựng lại mà đổi địa chỉ thì siem-go coi proxy là người lạ.

## Proxy phải làm gì

- Ghi địa chỉ người gửi vào `X-Forwarded-For`. HAProxy: `http-request set-header X-Forwarded-For %[src]`. siem-go chỉ đọc **phần tử cuối**, tức phần do proxy viết.
- Giữ nguyên `Host`. Đổi nó thì đăng nhập và mọi form trên web bị từ chối.
- Chỉ một tầng proxy. Hai tầng nối nhau thì siem-go thấy địa chỉ của tầng ngoài, không thấy người gửi.

**Syslog TLS và TCP:** cùng khoá `ingest.trusted_proxies`, nhưng địa chỉ đi bằng header PROXY v2 chứ không phải HTTP. HAProxy: `mode tcp`, thêm `send-proxy-v2` vào mỗi dòng `server`, và kiểm sức khoẻ ở cổng quản trị (`check port 9464`), không kiểm thẳng cổng syslog. Đã khai máy nào thì máy đó **phải** gửi header; quên `send-proxy-v2` thì mọi kết nối syslog qua nó bị đóng. Máy chưa khai mà gửi header cũng bị đóng. Cả hai được đếm ở `siem_ingest_proxy_rejected_total`. Syslog UDP không đi qua máy cân bằng tải.

Ở HTTP và syslog TLS, địa chỉ này không bao giờ là danh tính: nguồn log lấy từ token hay chứng chỉ, người dùng lấy từ phiên hay khoá API. Riêng nguồn syslog TCP khai theo địa chỉ thì nó **là** danh tính, nên ai chiếm được HAProxy là giả được các nguồn đó.

## Kiểm

1. Log lúc khởi động: dòng `http ingest listening` và `api listening` có `proxies` bằng số máy đã khai.
2. Đăng nhập sai một lần qua proxy, rồi mở trang **Kiểm toán**: địa chỉ phải là của máy bạn. Là của proxy thì proxy chưa được khai, hoặc thiếu header.
3. Hai số đo ở `/metrics` phải đứng yên: `siem_ingest_forwarded_invalid_total`, `siem_api_forwarded_invalid_total`. Chúng tăng khi proxy đã khai gửi yêu cầu mà `X-Forwarded-For` thiếu hay không đọc được. Log có dòng WARN `trusted proxy sent no usable X-Forwarded-For`, nhiều nhất mỗi phút một dòng, nêu địa chỉ proxy và `reason` là `missing` hay `unreadable`.
