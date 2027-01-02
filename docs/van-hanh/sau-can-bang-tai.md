# Chạy sau máy cân bằng tải

Đặt HAProxy hay proxy khác trước `ingest` và `api` thì siem-go chỉ thấy địa chỉ của proxy, trừ khi bạn khai nó. Chưa khai thì log vẫn vào và web vẫn dùng được, nhưng kiểm toán ghi địa chỉ của proxy, và **một người gõ sai mật khẩu nhiều lần làm mọi người phải chờ**, vì bộ chặn đếm theo địa chỉ.

**Đã thử:** hai `api` chạy trong bài test, sau một proxy nhỏ viết bằng Go (02/01/2027). **Chưa thử** với HAProxy thật. Không có proxy (kiểu một máy) thì để trống cả hai khoá.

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

Địa chỉ này không bao giờ là danh tính: nguồn log vẫn lấy từ token, người dùng vẫn từ phiên hay khoá API.

## Kiểm

1. Log lúc khởi động: dòng `http ingest listening` và `api listening` có `proxies` bằng số máy đã khai.
2. Đăng nhập sai một lần qua proxy, rồi mở trang **Kiểm toán**: địa chỉ phải là của máy bạn. Là của proxy thì proxy chưa được khai, hoặc thiếu header.
3. Hai số đo ở `/metrics` phải đứng yên: `siem_ingest_forwarded_invalid_total`, `siem_api_forwarded_invalid_total`. Chúng tăng khi proxy đã khai gửi yêu cầu mà `X-Forwarded-For` thiếu hay không đọc được. Log có dòng WARN `trusted proxy sent no usable X-Forwarded-For`, nhiều nhất mỗi phút một dòng, nêu địa chỉ proxy và `reason` là `missing` hay `unreadable`.
