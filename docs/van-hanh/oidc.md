# Đăng nhập qua nhà cung cấp danh tính (OIDC)

Web của siem-go nhận đăng nhập từ một nhà cung cấp OIDC theo luồng authorization code có PKCE. **Mới thử với Dex v2.45.1** (của lab, và một nhà cung cấp giả trong bài test). Keycloak, Authentik, Entra, Google **chưa thử**.

## 1. Khai với nhà cung cấp

Tạo một client kiểu *confidential* (có client secret), với địa chỉ quay về đúng từng ký tự:

```text
https://<tên máy siem-go>:8086/login/oidc/callback
```

Xin được claim nhóm trong **ID token** (tên claim mặc định `groups`), và cho phép `offline_access` nếu nhà cung cấp có.

## 2. Khai với siem-go

Chỉ khai được bằng tệp cấu hình, không sửa được qua web, không có biến môi trường:

```yaml
oidc:
  issuer: https://id.example.org        # đúng như nhà cung cấp tự xưng; https (http chỉ cho loopback)
  client_id: siem-go
  client_secret_file: /run/secrets/oidc.secret
  redirect_url: https://may-siem:8086/login/oidc/callback
  scopes: [openid, profile, email, offline_access]   # Dex: thêm groups
  groups_claim: groups
  ca_file: ""                           # CA riêng của nhà cung cấp; rỗng là CA của hệ điều hành
  role_map:                             # dòng đầu khớp thắng
    - {group: siem-admins, role: admin}
    - {group: soc, role: analyst}
```

Đặt `client_secret` vào tệp chỉ tài khoản chạy `api` đọc được. Khởi động lại `api`. Trang `/login` có thêm liên kết "Đăng nhập bằng tài khoản công ty". Nhà cung cấp đang chết thì `api` vẫn khởi động; chỉ lượt đăng nhập báo lỗi.

Nhóm quyết vai trò ra sao:

| `role_map` | Người đăng nhập | Kết quả |
|---|---|---|
| khai | có nhóm khớp, chưa từng vào | tạo người mới với vai trò đó, không mật khẩu |
| khai | có nhóm khớp, đã vào | vai trò đổi theo nhóm ở mỗi lần đăng nhập |
| khai | không nhóm nào khớp, hay token không có claim nhóm | từ chối |
| trống | người chưa nối | từ chối |

Người đã có tài khoản siem-go mà trùng tên với tài khoản ở nhà cung cấp **không** được nhận tự động: xem mục 3.

## 3. Trước khi bật, và chuyển người đang có sang

**Tạo tài khoản khẩn cấp trước**, rồi cất bộ được in ra vào một chỗ an toàn: nó chỉ hiện một lần.

```bash
bin/siemctl user create -emergency khan-cap
```

Bật OIDC rồi thì **chỉ tài khoản khẩn cấp còn đăng nhập bằng mật khẩu**. Người khác gõ đúng mật khẩu cũ cũng chỉ nhận câu "sai tên hoặc mật khẩu". Không có tài khoản khẩn cấp thì ngày nhà cung cấp chết không ai vào được web: `api` ghi cảnh báo lúc khởi động và `jobs` mở sự cố gấp `emergency-missing`. `jobs` đọc mục `oidc` trong cấu hình của nó, nên chạy tách máy thì cả hai phải cùng có mục này.

Phiên mật khẩu đang mở lúc bật vẫn sống tới hết hạn, tối đa 12 giờ. Muốn cắt ngay thì khoá rồi mở lại người đó (`siemctl user disable`, `enable`).

**Nối người đang có** để họ giữ tên, vai trò và lịch sử:

1. Người đó bấm "Đăng nhập bằng tài khoản công ty" một lần và bị từ chối.
2. Lấy `subject` ở dòng kiểm toán `auth.oidc` vừa ghi (`name_taken` hay `unknown_identity`): trang `/audit`, hay `bin/siemctl audit list -last 10`.
3. **Kiểm đúng là người đó** (tên, giờ, địa chỉ IP trên dòng), rồi:

```bash
bin/siemctl user link truc-1 -subject <mã> -config <tệp cấu hình của api>
```

Lệnh lấy `issuer` từ tệp cấu hình, đóng mọi phiên của người đó, và bỏ mật khẩu đầu nếu họ chưa đổi. `bin/siemctl user unlink truc-1` gỡ ra. `bin/siemctl user list` ghi `linked` cạnh người đã nối. Tài khoản khẩn cấp không nối được.

Nếu `role_map` khai thì vai trò của người vừa nối đổi theo nhóm ở lần đăng nhập đầu. `role_map` trống thì giữ vai trò đang có.

## 4. Mã hai lớp

siem-go tin nhà cung cấp đã hỏi hai lớp khi ID token có `amr` chứa `mfa`, hay `pwd` cùng một trong `otp`, `hwk`, `swk`, `sms`, `fpt`, `face`, `iris`, `sc`. Dex **không** gửi `amr`; nhà cung cấp khác chưa thử.

Không tin được thì:

- người đã đăng ký mã ở siem-go gõ mã đó sau khi qua nhà cung cấp;
- quản trị chưa đăng ký bị giữ ở trang đăng ký cho tới khi đăng ký. Họ không có mật khẩu siem-go nên trang chỉ hỏi mã, nhưng đòi phiên vừa đăng nhập: quá 10 phút thì đăng nhập lại.

Người mất điện thoại: `bin/siemctl user mfa-remove <tên>`.

Kiểu một máy (`deploy/single`): chưa có bước bật sẵn, vì Compose chưa gắn tệp secret và CA của nhà cung cấp vào container `api`.

## 5. Quyền được thu thế nào

Phiên mở qua nhà cung cấp sống tối đa 12 giờ. Trong lúc đó, **15 phút một lần** (ở yêu cầu đầu tiên sau mốc đó) `api` dùng refresh token hỏi lại nhà cung cấp về người ấy:

| Nhà cung cấp trả lời | siem-go làm gì |
|---|---|
| Từ chối (người bị khoá, token bị thu hồi) | đóng mọi phiên của người đó, ghi kiểm toán `refresh_rejected` |
| Nhóm đã đổi | đổi vai trò ngay trên phiên đang mở; không nhóm nào khớp `role_map` thì đóng |
| Không trả lời, lỗi 5xx, sai `client_secret` | giữ phiên, hỏi lại sau một phút |

Không được cấp refresh token (không xin `offline_access`, hay nhà cung cấp không cho) thì phiên chỉ sống **1 giờ**.

Chỗ quyền **không** được thu trong 15 phút, và cách làm ngay là `bin/siemctl user disable <tên>`:

- nhà cung cấp đang chết;
- **Dex** đã gỡ hay đổi email người đó: Dex trả 500, giống lúc nó hỏng, nên phiên chạy tới hết 12 giờ;
- câu trả lời lúc hỏi lại không có claim nhóm: vai trò cũ được giữ.

**Khoá API** không đăng nhập, nên có quy tắc riêng: khoá của người đã nối ngừng khi người đó **30 ngày** chưa đăng nhập hay được hỏi lại. Còn 7 ngày thì có sự cố `apikey-idle:<tên>` đi ra kênh thông báo. Họ đăng nhập web một lần là khoá chạy tiếp. Người **chưa nối** không theo quy tắc này: trang `/health` kể tên khoá của họ cho người quản người; nối họ hay thu hồi khoá.

Đăng nhập lại ở nhà cung cấp không mở gì thêm cho phiên đã bị đóng; người đó đăng nhập lại ở siem-go như thường. Số đo `siem_oidc_refresh_total{result="unavailable"}` tăng liên tục nghĩa là `api` không hỏi được: xem log.

## 6. Khi không vào được

Trang chỉ nói chung chung. Lý do nằm ở kiểm toán, ở trang `/audit` hay:

```bash
bin/siemctl audit list -last 10     # các dòng auth.oidc có "reason" ở cột DETAIL
```

| `reason` | Nghĩa | Làm gì |
|---|---|---|
| `no_role_for_groups` | Không nhóm nào của người đó có trong `role_map` | Thêm vào nhóm, hay thêm dòng `role_map` |
| `groups_claim_missing` | Token không mang claim nhóm | Kiểm `scopes`, `groups_claim` và cấu hình claim ở nhà cung cấp |
| `name_taken` | Tên đề nghị đã có người khác dùng | Đổi tên ở nhà cung cấp, hay nối tay |
| `name_not_usable` | `preferred_username` (hay email) không hợp mẫu tên đăng nhập | Đổi tên ở nhà cung cấp |
| `unknown_identity` | `role_map` trống và người này chưa nối | Nối tay |
| `disabled` | Người bị khoá trong siem-go | `siemctl user enable` nếu đúng là muốn mở |
| `unknown_role_in_role_map` | `role_map` viết sai tên vai trò | Sửa tệp cấu hình |
| `token_time` | Giờ máy siem-go và nhà cung cấp lệch quá 30 giây | Chỉnh NTP |
| `token_refused`, `provider_error: …`, `provider_unreachable` | Nhà cung cấp từ chối hay không tới được | Xem log của `api` |

## 7. Thử bằng Dex của lab

`make lab-up` dựng Dex ở `https://127.0.0.1:5558/dex` (cấu hình: `deploy/lab/dex/config.yaml`). Ba người, chung mật khẩu công khai `lab-only-oidc-user`:

| Email | Tên | Nhóm |
|---|---|---|
| `admin@lab.example` | `quan-dex` | `siem-admins` |
| `lan@lab.example` | `lan` | `soc` |
| `khach@lab.example` | `khach` | `ke-toan` |

Chép mục dưới đây vào cuối một bản sao của `deploy/lab/siem.yaml` rồi chạy `api` với `-config=<bản sao>`:

```yaml
oidc:
  issuer: https://127.0.0.1:5558/dex
  client_id: siem-go
  client_secret_file: deploy/lab/dex/client-secret
  redirect_url: http://127.0.0.1:8086/login/oidc/callback
  scopes: [openid, profile, email, offline_access, groups]
  ca_file: deploy/lab/certs/ca.crt
  role_map:
    - {group: siem-admins, role: admin}
    - {group: soc, role: analyst}
```

Mở `http://127.0.0.1:8086/login` (đúng `127.0.0.1`, không phải `localhost`, vì địa chỉ quay về đã khai như thế). Trình duyệt sẽ cảnh báo chứng chỉ của Dex vì CA lab chưa được cài.
