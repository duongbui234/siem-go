# Mở web từ máy khác, và cài CA của bản cài

siem-go tự làm CA riêng cho mỗi bản cài. Máy và điện thoại chỉ mở `https://<máy này>:<cổng>` không báo lỗi sau khi đã tin CA đó. CA bị giới hạn tên: nó chỉ ký được cho đúng các tên và địa chỉ của bản cài, nên cài nó lên điện thoại không cho ai giả được trang ngân hàng hay thư của bạn (T-64).

**Đã thử:** `curl`, Go và `openssl` với CA của bản cài; Chrome 159 và Firefox 162 trên máy bàn tôn trọng giới hạn tên ([đo ngày 27/12/2026](../nghien-cuu/2026-12-27-do-truoc-giai-doan-3.md) mục 5). **Chưa thử** các bước cài ở mục 3 trên thiết bị thật nào, và chưa thử giới hạn tên trên Safari, Edge hay trình duyệt điện thoại.

## 1. Mở web cho máy khác

Bản cài mới:

```bash
deploy/single/setup.sh --name may-siem --ip 192.168.1.10 <thư mục cài>
```

Bản cài đã có (đang chạy), một lệnh, không mất dòng log nào:

```bash
deploy/single/renew-ca.sh <thư mục cài> --name may-siem --ip 192.168.1.10
# bản cài hằng ngày:
/etc/siem-go/current/single/renew-ca.sh /etc/siem-go --name may-siem --ip 192.168.1.10
```

`--name` và `--ip` dùng nhiều lần được. CA luôn có sẵn `localhost`, `127.0.0.1`, `::1` và tên máy (`uname -n`). Có `--name` hoặc `--ip` thì web và REST chạy TLS và nghe **mọi địa chỉ** của máy; tường lửa của máy phải cho cổng đó vào. Không có thì web chỉ nghe `127.0.0.1` như trước.

Địa chỉ gõ trên điện thoại phải là một tên hoặc địa chỉ trong `<thư mục cài>/certs/names`. Gõ tên khác thì trình duyệt báo lỗi chứng chỉ, và dù bỏ qua lỗi siem-go cũng trả 421. Điện thoại thường không tìm ra tên máy trong nhà: khi đó khai `--ip` với một địa chỉ cố định (đặt trên router).

**Thêm tên hay địa chỉ sau này là phải làm CA mới** (giới hạn nằm trong CA, không sửa được): chạy lại `renew-ca.sh` với tên mới, rồi cài CA mới và gỡ CA cũ trên mọi thiết bị. Muốn bỏ một tên thì xoá nó khỏi `certs/names` trước khi chạy.

Lần đầu bật TLS, cookie phiên đổi tên (`__Host-…`) nên mọi người đăng nhập lại một lần.

## 2. Lấy tệp CA

Tệp cần chép là `<thư mục cài>/certs/public/ca.crt`. Nó công khai, chép qua đâu cũng được. **Không bao giờ** chép `ca.key` hay `ingest.key` ra khỏi máy.

Xem vân tay để so với vân tay thiết bị hiện lúc cài:

```bash
openssl x509 -in <thư mục cài>/certs/public/ca.crt -noout -fingerprint -sha256 -subject -enddate
```

## 3. Cài

| Thiết bị | Các bước |
|---|---|
| Android | Cài đặt → Bảo mật → Mã hoá và thông tin xác thực → Cài chứng chỉ → Chứng chỉ CA → chọn tệp. Tên mục khác nhau giữa các hãng. Android cảnh báo rằng chủ CA xem được lưu lượng; giới hạn tên ở trên là thứ thu hẹp điều đó. Nhiều ứng dụng (không phải trình duyệt) không tin CA người dùng cài |
| iPhone, iPad | Gửi tệp tới máy (AirDrop, thư, hay tải bằng Safari) → Cài đặt → Cài đặt chung → Quản lý VPN & thiết bị → cài hồ sơ. **Thêm một bước:** Cài đặt chung → Giới thiệu → Cài đặt tin cậy chứng chỉ → bật cho CA này |
| Windows | Trong cửa sổ quản trị: `certutil -addstore -f Root ca.crt` |
| macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt` |
| Debian, Ubuntu (lệnh dòng lệnh) | `sudo cp ca.crt /usr/local/share/ca-certificates/siem-go.crt && sudo update-ca-certificates` |
| Chrome trên Linux | Cài đặt → Quyền riêng tư và bảo mật → Bảo mật → Quản lý chứng chỉ → nhập vào mục tổ chức phát hành (Authorities), chọn tin để nhận diện trang web |
| Firefox | Cài đặt → Quyền riêng tư & bảo mật → Xem chứng chỉ → Tổ chức phát hành → Nhập → chọn "Tin CA này để nhận diện trang web" |

Kiểm nhanh từ một máy khác:

```bash
curl --cacert ca.crt -I https://may-siem:8086/login   # HTTP/1.1 200 OK
```

(Bản cài kiểu một máy nghe cổng 8087.)

## 4. Gỡ CA

Gỡ CA cũ khỏi thiết bị sau khi thay CA, hay khi thiết bị không còn cần vào. siem-go không thu hồi được CA đã cài trên máy người khác: ai giữ `ca.key` cũ vẫn giả được chính siem-go trên những máy còn tin nó.

## 5. `siemctl query` qua TLS

`siemctl query` tự dùng `https` khi cấu hình có `api.tls_cert`. CA của bản cài không nằm trong kho của hệ điều hành, nên nêu nó bằng `-ca <tệp>` hay biến `SIEM_API_CA_FILE`. Lệnh `siemctl` của bản cài một máy (`<thư mục cài>/siemctl`) đã đặt sẵn.

## 6. Cấp lại chứng chỉ máy chủ

Chứng chỉ máy chủ có hạn 397 ngày. Còn dưới 21 ngày thì siem-go mở sự cố `cert-expiry:`, và trang `/health` có hạn của cả ba cổng. Cấp lại không cần khởi động lại gì, và không phải đụng tới thiết bị nào vì CA không đổi:

```bash
rm <thư mục cài>/certs/ingest.crt          # chỉ xoá liên kết; bản đang dùng còn ở certs/public/
deploy/single/setup.sh <thư mục cài>       # chạy từ cây mã; chỉ sinh cái đang thiếu, không ghi đè gì khác
```

Trong 30 giây `ingest` và `api` dùng chứng chỉ mới. Cần `certs/ca.key`: đã cất đi chỗ khác thì đặt lại trước.

Chứng chỉ mới không bao giờ sống lâu hơn CA (CA có hạn 825 ngày). Cấp xong mà vẫn còn ít ngày, hay `setup.sh` báo CA đã hết hạn, thì làm CA mới bằng `renew-ca.sh` (mục 1) rồi cài lại trên các thiết bị.

Thay tệp bằng chứng chỉ do nơi khác cấp cũng được đọc lại như vậy. Tệp hỏng hay không khớp khoá thì cổng giữ bản cũ, và quá 5 phút có sự cố `cert-file:`. Ở bản cài một máy, đổi **khoá** thì phải tạo lại container, vì khoá vào container bằng Compose secret.
