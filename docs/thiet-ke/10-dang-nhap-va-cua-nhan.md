# LLD 10. Đăng nhập, TLS, cửa nhận và bản sao kiểm toán (đợt 4)

**Trạng thái:** Đã duyệt theo uỷ quyền ddevtk ngày 27/12/2026 ([quy trình](../quy-trinh-ky-thuat.md) mục 2.4). [ADR-0049](../adr/0049-ma-su-kien-kiem-toan-gom-bam-cua-dong.md), điều kiện của mục 3.13, duyệt ngày 29/12/2026. Mục 12 ghi những chỗ người viết tự chọn.

**Thuộc giai đoạn:** [giai đoạn 3A](../ke-hoach/giai-doan-3a.md), đợt 4: 3A.2, 3A.3 (phần ra ngoài), 3A.6 (TLS), 3A.7. **Spec:** [.scratch/giai-doan-3a/spec.md](../../.scratch/giai-doan-3a/spec.md). **Ticket:** 46 tới 60 trong [.scratch/giai-doan-3a/issues/](../../.scratch/giai-doan-3a/issues/).

**Thay đổi 29/12/2026 (ticket 60), khi viết mã:** mục 3.13 viết lại. Khác bản đầu: lời khai khôi phục mang băm của từng nhánh đã mất chứ không chỉ một số thứ tự; tin "đã khôi phục" do việc chép gửi, không do `siemctl`; luật chỉ đọc nguồn `audit` khi nêu đích danh (T-68); Kafka từ chối vẫn là một lượt tốt của việc nền; `verify` có thêm ba phép kiểm và cờ `-chain-only`; luật đi kèm có bước 3 phút.

**Thay đổi 29/12/2026 (ticket 59), khi viết mã:** mục 3.12 viết lại theo mẫu đã chạy thật. Khác bản đầu: rsyslog đọc token từ biến môi trường (tệp `rsyslog.env`), đặt `maxSubmitAtOnce="1"` và không `fsync` từng dòng, Fluent Bit có bộ lọc đổi byte không phải UTF-8, lô của OTel là 40 bản ghi, "loại nguồn" được hiểu là loại danh tính; mục 9 thêm ba dòng.

**Thay đổi 29/12/2026 (ticket 48):** mục 3.2 thêm đoạn "Khi viết mã".

**Thay đổi 29/12/2026 (ticket 47):** mục 3.1 thêm đoạn "Khi viết mã".

**Thay đổi 29/12/2026:** bản đầu.

**Thay đổi 29/12/2026 (ticket 49), khi viết mã:** mục 3.3 ghi thêm những gì mã làm mà bản đầu chưa nói: hai liên kết tương đối `certs/ca.crt`, `certs/ingest.crt`; `missing-secrets.sh` chuyển bản cài cũ sang `certs/public`; `renew-ca.sh` cần bản cài đang chạy và viết `client-ca.crt` ở bước 3; `api` nghe mọi địa chỉ khi mở. Cổng web có trần 1.024 kết nối như mỗi cửa nhận (mục 5), và cửa nhận cũng từ chối tệp khoá mà tài khoản khác đọc được.

Đọc [kế hoạch 3A](../ke-hoach/giai-doan-3a.md) mục 3A.2, 3A.3, 3A.6, 3A.7, [ADR-0023](../adr/0023-ban-chup-nguon-va-token.md), [ADR-0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md) và [ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md) trước. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**, và ghi số đã đo.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 10)
- [x] 3. Hợp đồng đã chạy thử (mục 3.0)
- [x] 4. Trình tự có nhánh lỗi; phụ thuộc chết hoặc chậm thì sao (mục 3, 6)
- [x] 5. Danh tính lấy từ đâu; `T-xx` mới đã vào mô hình đe doạ (mục 3; T-61 tới T-66)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test (mục 9)
- [x] 9. Chuyển từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. Không còn chỗ nào phải hỏi riêng ddevtk (ADR-0049 duyệt ngày 29/12/2026)

## 1. Phạm vi

**Mục tiêu:**

- Quản trị có mã hai lớp; tổ chức đăng nhập bằng nhà cung cấp danh tính của mình; có đường vào khi nhà cung cấp chết.
- Web mở được từ máy khác qua TLS; đổi chứng chỉ không phải khởi động lại.
- Gửi log vào được bằng Splunk HEC, OTLP/HTTP, syslog TCP và UDP, thân nén gzip; bốn collector có mẫu cấu hình chạy thật.
- Dấu vết kiểm toán rời khỏi PostgreSQL.

**Không phải mục tiêu:** mTLS cho web hay cho HEC; SAML, LDAP; syslog qua DTLS hay RELP; OTLP traces và metrics; OTLP qua gRPC; HEC `ack`; nhiều nhà cung cấp danh tính cùng lúc; mã hai lớp bằng khoá bảo mật (WebAuthn, TD-61).

**Bất biến và yêu cầu:** INV-01 (200 là đã bền), INV-03 (nguồn từ danh tính), INV-04 (không bỏ bản ghi hỏng), INV-09 (mất quyền có hiệu lực), INV-10 (trần phải báo), INV-11, INV-15 (PostgreSQL chết vẫn nhận); NFR-17.

## 2. Chạy thử khi xong

```bash
# Mã hai lớp: trang /me, quét mã QR, đăng xuất, đăng nhập lại.
siemctl user create -emergency khan-cap                 # in mật khẩu, khoá TOTP, 10 mã khôi phục một lần
curl --cacert ca.crt https://may-siem:8087/login        # từ máy khác
curl -X POST -H "Authorization: Splunk $TOKEN" https://may-siem:8445/services/collector/event -d '{"event":"xin chao"}'
gzip -c lo.log | curl --data-binary @- -H "Content-Encoding: gzip" -H "Authorization: Bearer $TOKEN" https://may-siem:8445/ingest
siemctl source address add fw -channel udp -cidr 192.168.1.1/32   # rồi logger -d -n may-siem -P 5514 thu
siemctl audit verify
```

## 3. Thiết kế

### 3.0 Đã thử ngày 29/12/2026

- **DDL của mục 4** chạy hai lần liền trên PostgreSQL 18.7, sau toàn bộ migration 00001 tới 00035, trong một database tạm: cả hai lượt xanh. `siem_app` bị từ chối đọc `siem.users`, `siem.sessions`, `siem.recovery_codes`, `siem.login_steps`, `siem.oidc_flows`. Dải `/7` và `0.0.0.0/0` bị ràng buộc chặn; dải có bit ngoài mặt nạ (`10.1.2.3/16`) PostgreSQL từ chối ngay ở kiểu `cidr`, nên trang phải nói rõ.
- **`ingest.proto`** thêm `CHANNEL_SPLUNK_HEC = 9`, `attributes = 22`, `envelope_time = 23`, `envelope_error = 24`; `buf breaking` với `main` xanh. Kênh là enum mở của proto3, nên `normalizer` bản cũ đọc được, chỉ ghi `log_name` là `9`.
- **Dex** (phép thử 5), chạy thật trên `ghcr.io/dexidp/dex:v2.45.1`:
  - ID token **không có `amr` hay `acr`**, kể cả khi đã bật TOTP của Dex. Với Dex, quản trị luôn gõ mã của siem-go (G3A-12).
  - `groups` chỉ có khi xin scope `groups` và người đó có nhóm; `sub` không đổi qua đăng nhập lại, khởi động lại hay đổi email.
  - Refresh xoay vòng. **Đăng nhập lần hai của cùng một người làm hỏng refresh token của lần đầu.** Token cũ, lạ hay hết hạn: 400 `invalid_request` (v2.46.1: `invalid_grant`). Sai `client_secret`: 401 `invalid_client`.
  - **Người bị gỡ (hay đổi email) rồi Dex khởi động lại: 500 `{"error":"invalid_request"}`, giống hệt lúc database của Dex chết.**
  - Dex v2.46.1 treo cả nhà cung cấp ở lần refresh đầu (bộ nhớ, sqlite) hay khi 12 người refresh cùng lúc (postgres) mà `/healthz` vẫn 200. Lab và CI ghim v2.45.1 theo digest; v2.45.1 không bắt PKCE, nên bài PKCE dùng nhà cung cấp giả.
  - Keycloak chưa thử (ticket 62).
- **Bốn collector** (phép thử 6), bản thật gửi vào máy chủ giả trên máy này, đệm đĩa bật, gửi lại không giới hạn, cả bốn nén gzip: rsyslog 8.2610.0 và Vector 0.64.0 gửi `/ingest` (`text/plain`); Fluent Bit 5.2.2 và OpenTelemetry Collector contrib 0.167.0 gửi `/v1/logs` (protobuf). "Đủ" là mọi dòng tới máy chủ.

  | Tình huống | rsyslog | Vector | Fluent Bit | OTel |
  |---|---|---|---|---|
  | Gửi đều; 100.000 dòng tồn sẵn; dòng 4 KiB | đủ | đủ | đủ | đủ |
  | 503 + `Retry-After` suốt 75 tới 90 giây | đủ | đủ | đủ | đủ |
  | Máy chủ không nghe khoảng một phút | chưa thử | đủ | đủ | đủ |
  | Làm theo `Retry-After` | không, 5 giây cố định | không, tự lùi | không, tự lùi | có |
  | Khởi động lại khi đang bị 503 | 27 và 101 dòng (hai lượt) sang `errorfile`, không tự gửi lại | đủ | đủ | đủ |
  | `kill -9` khi đang bị 503 | mất hẳn 927 dòng (một lượt) | đủ | đủ | đủ |
  | 413 cho một lô | chưa thử | mất cả lô | mất cả lô | mất cả lô |
  | 401 hay 403 trong 30 giây | chưa thử | đủ, nhờ `retry_strategy` tự khai | mất lô | mất lô |
  | Một dòng 1,5 MB | chưa thử | bỏ dòng đó | bỏ dòng đó | cắt thành nhiều dòng |
  | Một dòng 5 MB | chưa thử | bỏ dòng đó | bỏ dòng đó | mất 20 trong 30 dòng (lô quá 4 MiB) |

  - Đầu ra `http` của Fluent Bit không có trần số bản ghi: 100.000 dòng tồn trên đĩa thành ba lô 30 tới 40 nghìn, bị 413, mất cả 100.000.
  - Vector gửi HEC (`splunk_hec_logs`) nhận 200 không có `ackId` bình thường, qua cả đợt 503: đủ 3.000 dòng. Bên gửi HEC khác chưa thử.
  - Chưa thử: TLS, mạng thật, chạy lâu, syslog đi qua collector.
- **Mất gói UDP** (phép thử 8), đo trên máy này (20 nhân), bên gửi và bên nhận cùng máy, mỗi ô một lượt 5 giây:
  - Bộ đệm nhận mặc định (212.992 byte) không mất gói nào khi gửi đều tới 10.000 gói mỗi giây. Gửi dồn lượng của một giây thành một loạt, gói 2 KiB, thì mất tới 19%, lặp lại có lượt 57%. Xin 8 MiB thì 12 lượt lặp không mất gói nào.
  - Tiến trình khựng 0,5 giây ở 1.000 gói mỗi giây: mất 281 gói với mặc định, 0 với 8 MiB.
  - Đóng cổng rồi mở lại ngay: mất khoảng 200 gói ở 1.000 gói mỗi giây.
  - Qua cổng ánh xạ của Docker (`-p …/udp`): địa chỉ gửi bị đổi thành `172.17.0.1` khi gửi từ chính máy hay từ container khác; gửi dồn qua `docker-proxy` mất 43–65% mà bộ đếm của chương trình vẫn bằng 0.
  - Chưa đo: card mạng thật, bên gửi ở máy khác, chạy lâu.
  - **Đo lại trên mã thật** (ticket 58, 29/12/2026): `ingest`, `normalizer`, `event-sink` là ba tiến trình chạy mã của ticket, dựng không có `-race`, trên Kafka, ClickHouse, PostgreSQL của lab; một bên gửi cùng máy qua loopback, gói khoảng 310 byte, mỗi 5 ms một nhúm; bộ đệm nhận đủ 8 MiB (`rmem_max` 4194304). Mỗi mức 10 phút: 1.000 gói mỗi giây tới socket 599.995 gói, 3.000 gói mỗi giây tới socket 1.799.985 gói, **mất 0 ở cả hai** (`queue_full`, `kernel`, `failed` đều 0); kho có đủ 2.399.980 dòng, 2.399.980 `event_id`. Tải máy 1 phút lúc đo: trung bình 17,8 và 14,0, cao nhất 43,3 và 39,1 (máy đang chạy chung nhiều bài test). Đọc là "tỉ lệ mất trong số gói đã tới socket" trên loopback, không hơn.

### 3.1 Mã hai lớp (ticket 47)

**TOTP** theo RFC 6238 viết trên `crypto/hmac`: SHA-1, 6 số, bước 30 giây (bộ mà mọi ứng dụng điện thoại hiểu). Bí mật 20 byte ngẫu nhiên, niêm bằng khoá bản cài (`secretbox`, ngữ cảnh gắn mã người, nên chép ô của người này sang người khác không mở được).

**Nhận mã:** mã của bước `T-1`, `T`, `T+1`, và bước đó phải lớn hơn `totp_last_step`. Ghi bước bằng một câu có điều kiện, nên hai yêu cầu cùng mã tới cùng lúc thì một cái thua:

```sql
UPDATE siem.users SET totp_last_step = $step
WHERE user_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $step)   -- 0 dòng: mã đã dùng
```

**Lệch giờ:** mã không khớp cửa sổ trên mà khớp một bước trong `T-10` tới `T-2` thì trang nói "giờ của điện thoại và máy chủ lệch nhau". **Không** nói gì khi mã khớp một bước tương lai: nói ra là báo cho người đoán một mã sẽ dùng được sau vài phút. Mọi lần sai đều in giờ máy chủ.

**Đăng nhập:**

```text
POST /login (mật khẩu đúng)
  người không có TOTP, không phải quản trị → phiên như cũ
  người không có TOTP, là quản trị         → phiên, nhưng chỉ mở được trang đăng ký (MustEnroll)
  người có TOTP  → một dòng login_steps sống 5 phút, cookie riêng, chuyển tới /login/code.
                   KHÔNG đặt lại failed_logins: nếu đặt, kẻ biết mật khẩu cứ xen một lần mật khẩu
                   giữa hai lần đoán mã là đoán không giới hạn.
POST /login/code
  lấy login_steps theo cookie → tính một lần thử vào tài khoản và địa chỉ (cùng bộ đếm của mật khẩu, T-50)
  mã đúng (TOTP hay mã khôi phục) → xoá bước chờ, đặt lại bộ đếm, tạo phiên có mfa_at
  mã sai → dòng kiểm toán bị từ chối `auth.code` (gộp như đăng nhập sai)
```

Một người có tối đa 3 bước chờ; bước mới đẩy bước cũ nhất. Bước chờ nằm ở bảng riêng, không phải phiên có cờ: câu tra phiên nào quên xét cờ cũng không biến nó thành phiên được, và nó không đẩy được phiên thật ra khỏi trần 20 phiên.

**Ai bắt buộc:** vai trò có `users.write` (hôm nay chỉ `admin`). Phiên hợp lệ khi người đó không có TOTP hoặc phiên có `mfa_at`. `MustEnroll` = bắt buộc **và** không có TOTP **và** phiên không có `mfa_at` (phiên OIDC đã qua hai lớp ở nhà cung cấp thì có, mục 3.6). `Principal` mang `MustEnroll`; như `MustChangePassword`, nó làm mọi quyền rỗng, và `Route.Setup` (đổi tên từ `FirstPassword`) đánh dấu các đường vẫn đi được: `/me`, đổi mật khẩu, đăng ký mã, đăng xuất. Đổi mật khẩu đầu tiên đứng trước đăng ký mã.

**Khoá API** của quản trị không có TOTP và không nối OIDC thì bị từ chối như khoá lạ.

**Đăng ký** (`/me`): máy chủ sinh bí mật, hiện mã QR dạng SVG trong trang (thư viện `rsc.io/qr`, BSD-3, viết QR không dạy gì của dự án) và chuỗi base32 để gõ tay. Bí mật đi theo form trong một ô niêm (gắn mã người, hạn 10 phút), không lưu trước. Gửi lại form cần **mật khẩu hiện tại** (người có mật khẩu) và mã đúng: phiên bị lấy cắp không cài được mã của kẻ cắp. Xong thì xoá mọi phiên, cấp phiên mới có `mfa_at`, hiện mười mã khôi phục một lần (mỗi mã 10 ký tự base32, chỉ giữ SHA-256, mỗi mã dùng một lần).

**Gỡ:** `/me` cho gỡ bằng mật khẩu và một mã (cách đổi điện thoại; quản trị sẽ phải đăng ký lại ngay). Mất điện thoại: `siemctl user mfa-remove <tên>`, xoá bí mật, mã khôi phục, phiên, bước chờ; một dòng kiểm toán.

**Chỗ yếu đã chốt (G3A-2):** trang đăng nhập giả chuyển tiếp được cả mật khẩu lẫn mã trong 30 giây. Chống hẳn cần WebAuthn (mục 11). Trang đăng ký mã nói điều này với người dùng.

**Khi viết mã (ticket 47)**, những chỗ tài liệu trên chưa nói:

- **Đường:** `GET`, `POST /login/code` (công khai); `GET`, `POST /me/totp`; `POST /me/totp/remove`. Cookie bước chờ tên `siem_step_<8 hex của mã bản cài>`, cùng thuộc tính với cookie phiên; cổng chạy TLS thì cũng mang tiền tố `__Host-` và cờ `Secure` (cùng `cookieName` và `writeCookie`).
- **Kiểm toán:** `user.mfa_enrol`, `user.mfa_remove` (cả `siemctl user mfa-remove` cũng ghi tên này), `auth.login` mang `second_factor=totp|recovery`, lần mã sai là `auth.code` bị từ chối.
- **Mật khẩu đúng cũng là một lần giữ chỗ** trong bộ đếm. Người đã sai từ năm lần trở lên thì giữa mật khẩu và mã còn một quãng chờ nữa (tối đa 60 giây, ngắn hơn hạn của bước chờ). Trang hỏi mã vì vậy nói "hoặc tài khoản đang phải chờ".
- **Bước chờ không còn** (hết hạn, bị đẩy ra, tài khoản đổi): không tính lần sai cho ai, về ô mật khẩu với câu giải thích. Đổi hay đặt lại mật khẩu, khoá người và gỡ mã đều xoá bước chờ.
- **Việc chạy nền** (`Current`, tìm kiếm) không có phiên, nên chỉ mã đã đăng ký mới tính là lớp thứ hai. Ticket 52 phải tính thêm người qua hai lớp ở nhà cung cấp.
- **Đường quay lại** dài quá 2.048 byte, không phải UTF-8 hay có byte NUL thì không được giữ; người vẫn vào, tới trang mặc định. Đường lấy ra khỏi bảng qua `safeNext` lần nữa.
- **Mã khôi phục** viết `ABCDE-FGHIJ`; gõ chữ thường, bỏ gạch hay thêm khoảng trắng đều được.

### 3.2 Tài khoản khẩn cấp (ticket 48)

`siemctl user create -emergency <tên>`: vai trò `admin`, mật khẩu ngẫu nhiên 24 ký tự, TOTP **đăng ký sẵn** (in khoá base32 và địa chỉ `otpauth://`), mười mã khôi phục. Tất cả in đúng một lần, để cất vào một chỗ. Đăng ký sẵn vì nếu để tới lần vào đầu, ai cầm mật khẩu trước thì gắn mã của mình.

- Ràng buộc ở database: `emergency` thì `role_id = 'admin'`. Không đổi vai trò, không nối OIDC, **không tạo khoá API** (khoá là đường vào không ai được báo).
- Không tính vào "quản trị viên cuối": phải còn một quản trị thường đang bật.
- **Mỗi lần vào** (sau mã hai lớp): trong cùng giao dịch tạo phiên, ghi dòng kiểm toán `auth.login` và xếp một tin vào `siem.outbox` cho mọi kênh, mức gấp. Xếp tin nằm trong một savepoint: nó hỏng thì ghi log lỗi, người vẫn vào được.
- Một việc nền trong `jobs` mở sự cố (không gấp) khi tài khoản khẩn cấp đang bật mà 90 ngày chưa ai vào. Bật OIDC mà không có tài khoản khẩn cấp đang bật thì sự cố gấp.

**Khi viết mã (ticket 48):**

- **Hai ràng buộc, không phải một:** ngoài `role_id = 'admin'`, database còn đòi tài khoản khẩn cấp phải có khoá TOTP. Không có nó thì gỡ mã rồi đăng nhập là ai cầm mật khẩu gắn được mã của mình. Muốn đổi khoá thì tạo tài khoản khẩn cấp khác rồi khoá cái cũ.
- **`jobs` đọc qua khung nhìn** `siem.emergency_accounts` (tên, đang khoá, lần vào gần nhất): `siem_app` không đọc được bảng người, và không được (T-05). Việc nền tên `emergency-check`, chạy mỗi giờ; chưa vào lần nào thì tính từ lúc tạo.
- **Tin** dùng loại `issue` với `why = "event"` (mới): thân nói đó là chuyện một lần và chỉ sang `siemctl audit list`, không bảo mở danh sách sự cố. Khoá `emergency-login:<tên>`, mỗi lần vào một mã mới.
- **Tin hỏng** thì dòng kiểm toán `auth.login` mang thêm `"alarm": "failed"` bên cạnh `"emergency": true`.
- `auth` khai kiểu hàm `Alarm`, `app` nối vào trang đăng nhập; target `api` chỉ đọc khoá và phiên truyền `nil`.
- `last_login_at` được ghi ở **mọi** lần đăng nhập, không chỉ tài khoản khẩn cấp.
- Khoá sự cố `emergency-untried:<tên>` có dòng trong `docs/van-hanh/bao-dong.md` và kịch bản diễn tập `khan-cap-chua-thu`; sự cố gấp của ticket 52 cũng cần hai thứ đó (`TestAlarms_EveryOneCanFire`).
- `siemctl` nhận cả `user create -emergency <tên>` lẫn `user create <tên> -emergency`; cần `SIEM_INSTALL_KEY` đúng của bản cài.
- **Để lại cho ticket 52:** chặn nối OIDC (thêm vào `00040` ràng buộc `NOT emergency OR oidc_subject IS NULL`), và sự cố gấp khi bật OIDC mà không có tài khoản khẩn cấp đang bật.

### 3.3 TLS cho web và CA giới hạn tên (ticket 49)

**Cấu hình:** `api.tls_cert`, `api.tls_key`, cùng nghĩa với `ingest.*`. Trống cả hai thì `api` chỉ nghe loopback (T-21). Có thì TLS 1.2 trở lên, cùng bộ mật mã với `ingest`. Tệp khoá mà tài khoản khác trên máy đọc được (quyền có bit nào cho nhóm hay người khác) thì tiến trình không khởi động, lỗi nói `chmod 600`; cửa nhận từ nay cũng vậy, vì hai bên đọc cặp chứng chỉ bằng cùng một hàm. Cổng mở được ra mạng nên số kết nối có trần như mỗi cửa nhận (`platform/connlimit`, nằm dưới TLS).

**`Host`:** có TLS thì hợp lệ là tên loopback **hoặc** một tên trong chứng chỉ (`leaf.VerifyHostname`, đúng cả IP). Không TLS thì như cũ.

**Cookie:** có TLS thì tên `__Host-siem_session_<8 hex>`, `Secure`, `Path=/`, `HttpOnly`, `SameSite=Lax`; cookie bước chờ và cookie OIDC cũng vậy. Bật TLS lần đầu làm mọi phiên cũ hết dùng được (tên cookie đổi): đăng nhập lại một lần. **Không** đặt HSTS: nó áp cho cả tên máy, mọi cổng, nên ép HTTPS lên dịch vụ khác trên cùng máy.

**CA:** `certs_ca <thư mục> <tổ chức> <tên…>` thêm `nameConstraints=critical` với **cả** DNS và IP (chỉ có DNS thì IP không bị giới hạn). CA cấp thêm chứng chỉ client cho syslog TLS; chúng chỉ có CN, mà Go không xét giới hạn tên trên CN.

`setup.sh --name may-siem --ip 192.168.1.10` ghi các tên vào `certs/names` (luôn có `localhost`, `127.0.0.1`, `::1`, tên máy) và, khi có `--name` hoặc `--ip`, đặt `api.tls_cert`, `api.tls_key` và `api.listen_addr: ":8087"` (mọi địa chỉ). Một chứng chỉ lá dùng cho cả ba cổng. Trên một bản cài đã có CA mà tên mới không nằm trong `certs/names`, `setup.sh` dừng và chỉ sang `renew-ca.sh`, vì tệp đã có không bao giờ bị ghi đè.

Cổng web chỉ chào HTTP/1.1, cùng lý do với cửa nhận: hạn ghi đặt theo từng luồng. `api` bọc listener bằng `tls.NewListener` thay vì gọi `ServeTLS`, vì `ServeTLS` tự bật HTTP/2.

**Thay CA ở bản cài cũ** (`renew-ca.sh`, một lệnh, không mất dòng; `siem-go` và PostgreSQL phải đang chạy):

```text
1. CA mới (khoá mới) và lá mới trong thư mục tạm; CA cũ để lại cạnh đó.
2. ca.crt = CA mới + CA cũ; khởi động lại Vector (tin cả hai). Lúc này siem-go vẫn đưa lá cũ.
3. Thay ingest.crt và khoá; tạo lại container siem-go. Vector gửi lại cho tới khi được 200:
   sink bật acknowledgements nên con trỏ journald chỉ tiến sau 200.
4. ca.crt = chỉ CA mới; khởi động lại Vector. Xoá khoá CA cũ.
```

CA mới và lá mới nằm ở `certs/renew/` tới khi xong, cùng bản chụp CA cũ: hỏng ở bước nào thì chạy lại đúng lệnh đó, và không có tên mới nào được thêm giữa chừng. Còn chứng chỉ client chưa thu hồi thì bước 3 viết `certs/public/client-ca.crt` gồm CA mới và CA cũ, trỏ `ingest.client_ca` vào đó trước khi tạo lại `siem-go`, và in cảnh báo.

`compose.yaml` hôm nay gắn **từng tệp** `ca.crt`, `ingest.crt` vào container. Đổi tệp bằng đổi tên thì container vẫn thấy tệp cũ (inode cũ), nên mục 3.4 không chạy được. Đổi sang gắn một thư mục `certs/public/` chỉ có chứng chỉ, không có khoá nào (`create_host_path: false`, để thiếu thư mục là lỗi chứ Docker không tạo thư mục rỗng của root). `certs/ca.crt` và `certs/ingest.crt` còn lại dưới dạng liên kết tương đối trỏ vào `public/`, nên lệnh cũ và bản triển khai cũ vẫn đọc được. Bản cài có sẵn được `missing-secrets.sh` chuyển khi lên bản mới, CA giữ nguyên.

`siemctl query` gọi REST: thêm `SIEM_API_CA_FILE` và `-ca`; tự dùng `https` khi cấu hình có `api.tls_cert`, và đổi "mọi địa chỉ" thành `localhost` hay `127.0.0.1`; `compose.yaml` đặt sẵn biến cho `siemctl` của bản cài. CA chỉ tin được khi nêu: không nêu thì dùng kho của hệ điều hành, và không có cách tắt kiểm.

### 3.4 Đổi chứng chỉ không khởi động lại (ticket 50, trả TD-28)

`internal/platform/tlsconf` có thêm `Watcher`:

```go
type Files struct{ Cert, Key, ClientCA string }
func Load(Files) (*Watcher, error)          // lúc khởi động: tệp hỏng, khoá không khớp hay tài khoản khác đọc được là không chạy
func (w *Watcher) HTTP() *tls.Config        // 8086, 8444: GetConfigForClient trả bản đang dùng lúc bắt tay
func (w *Watcher) Server() *tls.Config      // 6514: như trên, đòi chứng chỉ client khi có ClientCA
func (w *Watcher) Run(ctx, log)             // mỗi 30 giây đọc lại; đổi và dùng được thì thay
func (w *Watcher) Status() Status           // hạn của lá, chỗ hỏng và từ lúc nào
```

- Đọc cả tệp và so nội dung, không so giờ sửa.
- **Giữ bản đang dùng** và ghi chỗ hỏng khi: cặp không khớp; tệp ghi dở (khối PEM cuối chưa đóng, vì bộ đọc PEM lặng lẽ bỏ phần dở); `client_ca` rỗng hay không đọc được; khoá bị mở quyền; bản mới ngoài hạn dùng trong khi bản đang dùng còn hạn. Lúc khởi động thì chứng chỉ đã hết hạn vẫn nạp: không chạy chẳng giúp gì, sự cố sẽ nói ra.
- Chứng chỉ máy chủ và `client_ca` là một thế hệ: một trong hai hỏng thì cả hai đứng ở bản cũ.
- `GetConfigForClient` chỉ chạy lúc bắt tay, nên kết nối đang mở không bị cắt. Khoá vé phiên là của cấu hình ngoài nên phiên cũ nối tiếp được qua một lần đổi, nhưng `crypto/tls` kiểm lại chứng chỉ client của phiên theo `client_ca` mới: CA đã bỏ không vào lại được (`TestWatcher_OpenConnSurvivesReload`).
- Khoá của bản cài một máy đến qua Compose secret (chép lúc tạo container). Gia hạn bằng khoá cũ thì chỉ `.crt` đổi và nạp nóng được; đổi khoá thì phải tạo lại container.
- Gia hạn: xoá `certs/ingest.crt` rồi chạy `setup.sh` ([cài CA](../van-hanh/cai-ca.md) mục 6). `certs.sh` không cấp lá sống lâu hơn CA của nó, và từ chối khi CA còn chưa đầy một ngày: siem-go chỉ canh hạn của lá, nên CA hết trước lá là hỏng mà không gì báo.

**Báo:** mỗi tiến trình `ingest`, `api` ghi `siem.cert_status(instance, port, not_after, problem, problem_since)` lúc khởi động rồi mỗi phút (`api` qua `api.Config.Certs`, `ingest` qua `app`, vì F-20). Việc nền `certs` trong `jobs` đọc mỗi phút các dòng thấy trong 10 phút gần nhất, nên ba máy thì thấy cả ba; cổng không còn ai ghi thì đọc dòng mới nhất của nó, để một tiến trình chết không làm sự cố tự đóng (INV-06). Dòng không được ghi lại quá một ngày thì xoá.

| Điều kiện | Sự cố |
|---|---|
| Tệp hỏng quá 5 phút | `cert-file:<cổng>`, không gấp |
| Còn dưới 21 ngày | `cert-expiry:<cổng>`, không gấp; dưới 3 ngày thì gấp |
| Đã hết hạn | `cert-expiry:<cổng>`, gấp; kể tên các nguồn gửi qua cổng đó (có token cho cửa HTTP, có chứng chỉ cho syslog TLS) |

Trang sức khoẻ có phần "Hạn chứng chỉ", mỗi cổng một dòng.

Chưa canh: hạn của chứng chỉ client của nguồn (nguồn hết chứng chỉ thì sự cố `source-silent:` lo), và hạn của CA khi chứng chỉ máy chủ do nơi khác cấp.

### 3.5 OIDC (ticket 51)

Chỉ cấu hình bằng tệp:

```yaml
oidc:
  issuer: https://id.example.org        # https, trừ loopback
  client_id: siem-go
  client_secret_file: /run/secrets/oidc.secret
  redirect_url: https://may-siem:8086/login/oidc/callback
  scopes: [openid, profile, email, offline_access]
  groups_claim: groups
  ca_file: ""                           # CA riêng của nhà cung cấp (lab Dex)
  role_map:
    - {group: siem-admins, role: admin}
    - {group: soc, role: analyst}
```

`redirect_url` khai tay: suy từ header `Host` là để người gọi chọn chỗ mã trả về. Đường của nó phải đúng `/login/oidc/callback`. `scopes` mặc định là bốn chữ ở trên; riêng Dex chỉ gửi claim nhóm khi được xin thêm `groups`.

Gói mới `internal/auth/oidcclient` bọc `github.com/coreos/go-oidc/v3` (Apache-2.0) và `golang.org/x/oauth2` (BSD): discovery, địa chỉ đăng nhập, đổi mã, kiểm ID token, làm mới; trả một struct claim thuần. `auth` chỉ thấy interface, nên bài thử dùng nhà cung cấp giả. Discovery làm lười và nhớ lại: nhà cung cấp chết lúc khởi động thì `api` vẫn chạy.

`oidcclient` **tự dựng `http.Client`, không đi qua `platform/egress`**: đích do người có quyền sửa tệp cấu hình khai, và thường là địa chỉ nội bộ (cùng lý do với ClickHouse). Bù lại: không theo chuyển hướng, không đọc `HTTP_PROXY`, hạn 5 giây, trần thân 1 MiB đặt ở tầng transport (go-oidc đọc bộ khoá không có trần), endpoint trong discovery phải là `https` (hay `http` loopback khi `issuer` là thế).

go-oidc kiểm chữ ký (chỉ thuật toán bất đối xứng), `iss` và `aud`. Phần nó không làm thì `oidcclient` làm: `nonce`, `azp`, bắt buộc có `sub`, `exp`, `iat`, và hạn có dung sai 30 giây (tắt phép kiểm hạn của nó).

```text
GET /login/oidc?next=…
  sinh state, nonce, verifier PKCE (S256), bí mật trình duyệt; hỏi địa chỉ nhà cung cấp TRƯỚC, rồi ghi
  siem.oidc_flows (sống 10 phút);
  cookie trình duyệt giữ bí mật (SameSite=Lax: lượt quay về là GET cấp cao nhất nên được gửi)
GET /login/oidc/callback?code&state
  DELETE … RETURNING theo băm state      → dùng một lần
  băm cookie trình duyệt phải khớp       → gắn với trình duyệt đã bắt đầu (chống CSRF đăng nhập)
  đổi mã kèm verifier; kiểm iss, aud, chữ ký, exp, nonce. Khoá ký không tải được: từ chối
  → mục 3.6
```

`next` đi qua `safeNext` như đăng nhập mật khẩu. Giờ lệch quá 30 giây làm `exp`/`iat` hỏng thì trang lỗi nói là lệch giờ. Mỗi địa chỉ tối đa 20 lượt bắt đầu trong 10 phút, tính mọi lượt, không trả lại; bảng tối đa 10.000 dòng sống (đếm trong cùng câu ghi, nên vài yêu cầu cùng lúc có thể vượt vài dòng). Hai đường `/login/oidc` luôn được đăng ký, trả 404 khi OIDC tắt.

| Kết quả của lượt quay về | Trang | Dòng kiểm toán `auth.oidc` (bị từ chối, có trần) |
|---|---|---|
| Lượt không còn, đã dùng, hay sai trình duyệt | 400 | `no_such_sign_in` |
| Nhà cung cấp trả `error` | 502 | `provider_error: …` |
| Không tới được | 503 + `Retry-After` | `provider_unreachable` |
| Mã hay token bị từ chối, lệch giờ | 502 | `token_refused`, `token_time` |
| Không được vào | 403, chỉ nói "Bạn không có quyền vào" | `disabled`, `unknown_identity`, `groups_claim_missing`, `no_role_for_groups`, `name_taken`, `name_not_usable`, `unknown_role_in_role_map` |

`client_secret` đọc từ tệp, kiểu `logging.Secret`.

### 3.6 Người cũ, lớp hai và bật OIDC (ticket 52)

**Nhận ra người** theo (`oidc_issuer`, `oidc_subject`), không bao giờ theo tên hay email.

```text
tìm theo (iss, sub)
  có, đang khoá                          → từ chối
  có, role_map khai                      → claim nhóm thiếu: từ chối. Không nhóm nào khớp: từ chối.
                                           Khớp: dòng đầu thắng; đổi vai trò thì ghi kiểm toán (người làm "oidc")
  có, role_map trống                     → giữ vai trò đặt tay
  chưa có, role_map khai và khớp         → tên từ preferred_username (không có thì phần trước @ của email),
                                           chuẩn hoá theo mẫu tên; trùng tên đã có → từ chối, kiểm toán có sub
  chưa có, role_map trống                → từ chối, kiểm toán có sub (quản trị tạo người rồi nối)
```

Người mới không có mật khẩu. Tên đề nghị không đúng mẫu thì từ chối, không tự sửa ký tự. Vai trò do nhà cung cấp đổi **không** bị chặn bởi quy tắc "còn một quản trị": nó là nguồn sự thật về nhóm, đường vào khi nó sai là tài khoản khẩn cấp và `siemctl`.

Trang chỉ nói "Bạn không có quyền vào"; lý do và `subject` nằm ở dòng kiểm toán `auth.oidc` bị từ chối, để chép vào `siemctl user link <tên> -subject <mã>` (nhà cung cấp lấy từ cấu hình). Nối thì xoá phiên của người đó; có lệnh `user unlink`.

**Lớp hai** (G3A-12; Dex không gửi `amr`, mục 3.0): chỉ xét với người bắt buộc hoặc đã đăng ký TOTP. `amr` được tin khi có `mfa`, hoặc có `pwd` cùng một trong `otp hwk swk sms fpt face iris sc`. Không thì: có TOTP → trang mã (bước chờ mang theo refresh token đã niêm); chưa có TOTP → phiên `MustEnroll`, đăng ký không hỏi mật khẩu vì không có. Được tin `amr` thì phiên có `mfa_at`.

**Bật OIDC** (`oidc.issuer` có giá trị): đăng nhập mật khẩu chỉ nhận tài khoản khẩn cấp. Người khác gõ đúng mật khẩu vẫn nhận đúng câu "sai tên hoặc mật khẩu", và vẫn tốn một phép băm. Đổi mật khẩu vẫn mở cho tài khoản khẩn cấp. `api` ghi log cảnh báo lúc khởi động và trang sức khoẻ nhắc khi không có tài khoản khẩn cấp đang bật.

**Khi viết mã (ticket 52):**

- **Đăng ký mã không mật khẩu đòi phiên tạo trong 10 phút** (`auth.freshFor`), quá thì trang trả 403 "đăng nhập lại". Thiết kế chỉ nói không hỏi mật khẩu; mà bỏ hẳn phép hỏi thì một phiên bị lấy cắp gắn được điện thoại của kẻ cắp và giữ được tài khoản. Phiên mới sau khi đăng ký hay gỡ mã giữ hạn của phiên cũ, không kéo dài.
- **Gỡ mã không mật khẩu** vẫn đi qua hai bộ đếm lần sai (địa chỉ và tài khoản), vì mã sáu số đoán được nếu không đếm.
- **Đóng đăng nhập mật khẩu** làm ở câu giữ chỗ lần thử (`AND (NOT $2 OR emergency)`): người thường không được đếm lần sai, được so với băm giả nên vẫn tốn một phép băm, và nhận đúng câu của người gõ sai. `ChangePassword` của họ trả `ErrCannotGrant`. Phiên mật khẩu có **từ trước** khi bật OIDC sống tới hết hạn (tối đa 12 giờ); bước chờ mã ghi trước đó thì `CompleteLogin` không nhận (`ErrNoStep`), và chiều ngược lại cũng vậy khi tắt OIDC.
- **Mật khẩu đầu chưa đổi bị bỏ** khi nối, hay khi người đó vào qua nhà cung cấp: nó do người khác đặt, mà cờ phải đổi thì giữ họ ở trang đổi mật khẩu mãi. Mật khẩu họ tự đặt thì giữ, cho lúc tắt OIDC.
- **`siem_api` đọc được `siem.emergency_accounts`** (thêm vào `00040`) để `api` hỏi lúc khởi động. `jobs` mở sự cố gấp `emergency-missing` trong việc `emergency-check`; nó biết OIDC bật từ mục `oidc` trong cấu hình **của chính nó**, nên hai target chạy tách máy phải cùng có mục này. Trang sức khoẻ hiện sự cố đó.
- **Người đã nối được coi là có lớp hai** cho khoá API và việc chạy nền (mục 3.1), kể cả khi bản cài sau đó tắt OIDC mà chưa gỡ nối.
- `siemctl user list` ghi `linked` ở cột trạng thái; `siemctl user unlink` xoá cả refresh token đang giữ.

### 3.7 Hỏi lại nhà cung cấp và khoá API (ticket 53)

Được cấp refresh token thì phiên sống tối đa 12 giờ; không thì **1 giờ**, và không đụng tới token đang giữ.

**Refresh token là của người, không phải của phiên:** `users.oidc_refresh_token` (niêm bằng khoá bản cài) và `users.oidc_refresh_at`. Lần đăng nhập mới nhất, sau khi qua đủ hai lớp, ghi đè token. Giữ mỗi phiên một token thì với Dex, mở web bằng điện thoại là 15 phút sau laptop bị đá ra.

Mọi lần tra phiên (cả đường thụ động, nếu không trang tự làm mới giữ được người đã bị khoá) mà `oidc_refresh_at` đã qua:

```sql
UPDATE siem.users SET oidc_refresh_at = now() + interval '15 minutes'
WHERE user_id = $1 AND oidc_refresh_at <= now() AND oidc_refresh_token IS NOT NULL AND disabled_at IS NULL
RETURNING login, oidc_issuer, oidc_subject, oidc_refresh_token   -- giành lượt: một người thắng, qua mọi phiên và mọi bản api
```

Người thắng gọi nhà cung cấp (hạn 5 giây); người khác đi tiếp. Mọi câu ghi kết quả đều kèm `AND oidc_refresh_token = $token_da_dung`: nếu trong lúc đó người ấy đăng nhập lại, token mới thắng và kết quả cũ bị bỏ, kể cả khi nó là "từ chối".

| Kết quả | Làm gì |
|---|---|
| Thành công | Kiểm ID token mới (cùng `iss`, `sub`); `role_map` khai và có claim nhóm thì đổi vai trò, không khớp nhóm nào thì đóng mọi phiên; lưu token xoay vòng (không có token mới thì giữ token cũ); `last_login_at = now()` |
| Từ chối: HTTP 400 với `invalid_grant` hay `invalid_request` | Xoá token, đóng **mọi phiên** của người đó |
| Lỗi mạng, 5xx, hết hạn chờ, hay lỗi khác (`invalid_client`…) | Giữ phiên, `oidc_refresh_at = now() + 1 phút`, ghi log. Đóng ở đây thì nhà cung cấp chết hay sai `client_secret` đá mọi người ra |

**Chỗ lời hứa 15 phút không đúng (TD-64):** Dex trả 500 cho người đã bị gỡ, không phân biệt được với Dex đang hỏng, nên phiên chạy tới hạn 12 giờ. Kế hoạch đã chừa trường hợp này (mục 8, phép thử 5). Muốn đuổi ngay thì khoá người đó trong siem-go.

**Khoá API** của người nối OIDC chỉ chạy khi `last_login_at` trong 30 ngày. Còn 7 ngày thì việc nền mở sự cố không gấp kể tên (đi ra kênh thông báo).

**Khi viết mã (ticket 53):**

- **Đã thử trên Dex v2.45.1** (`TestE2E_LoginThroughLabProvider`): lượt hỏi lại xoay token; đem lại token đã dùng thì Dex trả `400 invalid_request`, không phải `invalid_grant`, nên cả hai mã đều phải là "bị từ chối".
- **Không có việc nền hỏi lại.** Yêu cầu giành được lượt tự gọi nhà cung cấp, bằng hạn riêng chứ không phải hạn của nó (đóng tab đúng lúc token vừa xoay thì token mới mất theo), rồi đọc lại phiên, cũng bằng hạn riêng. Cái giá: mỗi người đang dùng web có một yêu cầu trong 15 phút chậm thêm một vòng tới nhà cung cấp; nhà cung cấp treo thì một yêu cầu mỗi phút chờ 5 giây. Người không mở trang nào không bị hỏi, nên "15 phút" là: chậm nhất 15 phút sau lần hỏi trước, ở yêu cầu kế.
- **ID token mới mang (`iss`, `sub`) khác thì đóng mọi phiên**, lý do `subject_changed`. ID token không kiểm được thì là "chưa biết", nhưng token đã xoay vẫn được cất. Câu trả lời không kèm ID token (chuẩn cho phép) là thành công, vai trò giữ nguyên.
- **Không có claim nhóm thì giữ vai trò** (TD-68). Khác lúc đăng nhập, nơi thiếu claim là từ chối: nhiều nhà cung cấp không gửi lại claim ở lượt làm mới, và đóng ở đây thì đá mọi người ra mỗi 15 phút.
- **`role_map` viết sai tên vai trò** là `unavailable`: giữ phiên, ghi log, hỏi lại sau một phút.
- **Bước chờ mã hoàn tất muộn** ghi đè token bằng token của lượt đó, kể cả khi giữa chừng người ấy đã đăng nhập lại ở máy khác. Với nhà cung cấp huỷ token cũ (Dex) thì lần hỏi kế bị từ chối và đóng mọi phiên: hỏng theo hướng đóng, người đó đăng nhập lại. Cần hai lượt đăng nhập đan nhau trong năm phút.
- **Quy tắc vắng áp cho hai cửa của khoá:** `Authenticator.Key` (yêu cầu bằng khoá) và `Authenticator.Current` (việc chạy nền thay khoá). Người chưa đăng nhập lần nào tính từ lúc được tạo. Phiên của chính người đó không bị.
- **Việc nhắc** là `apikey-idle-check` của `jobs`, mỗi giờ, sự cố `apikey-idle:<tên>`; nó không cần mục `oidc`, vì người đã nối là đủ.
- **Trang sức khoẻ kể khoá của người chưa nối** (TD-63) chỉ khi `api` bật OIDC, và chỉ với người có `users.write`.
- Số đo `siem_oidc_refresh_total` và log do `app` làm qua `auth.OnRefresh`, vì `auth` không có logger: INFO khi bị từ chối, WARN khi không hỏi được.

### 3.8 Lõi chung của các cửa HTTP và gzip (ticket 54)

`httpDoor` tách thành một lõi và ba "giao thức". Lõi giữ đúng thứ tự cũ; giao thức chỉ quyết: lấy token ở đâu, đọc thân thành bản ghi thế nào, trả lời bằng gì.

```go
// envelope.Item: một bản ghi trong lô
type Item struct {
    Line       uint64             // vị trí trong lô, một phần của event_id
    Payload    []byte             // phần thành payload
    ID         []byte             // phần đem băm ra event_id
    Attributes map[string]string  // vỏ, chỉ vào unmapped["envelope.*"]
    Time       time.Time          // giờ ghi ở vỏ, zero là không có
    Problem    string             // vỏ hỏng → parse_error (INV-04)
}
type protocol interface {
    name() string                 // nhãn protocol của metric và log
    channel() ingestv1.Channel
    token(r *http.Request) ([32]byte, *refusal)
    check(r *http.Request) *refusal                       // đường, phương thức, kiểu nội dung; sau khi xác thực
    split(r *http.Request, body []byte, hold *publish.Batch) (records, *refusal)
    answer(r *http.Request, out outcome) answer           // hàm thuần; lõi ghi ra
}
type records struct { n int; at func(i int) envelope.Item }  // không cấp thêm slice mỗi dòng
```

Lõi quyết `outcome` (được nhận, hay loại từ chối), giao thức đổi nó ra mã HTTP và thân. `answer` không ghi gì, nên `recoverPanic` cũng trả đúng hình dạng của giao thức.

```text
danh tính → đường, phương thức → Content-Encoding → Admit(cỡ thân) → hàng đợi mở? → đọc thân
→ (gzip) Grow(4 MiB) → giải nén, đọc tối đa 4 MiB + 1 → trả phần thừa → tách → Grow(dòng × phụ phí)
→ tra lại danh tính → dựng RawRecord → Send → chờ Kafka tối đa 10 giây
```

**gzip:** nhận `gzip` và `x-gzip`; kiểu khác, hay hai tầng, là 415. Giữ 4 MiB trong ngân sách **trước khi** giải nén; quá 4 MiB là 413; hỏng, cụt, sai CRC là 400 (`unreadable-body` ở `/ingest`) và không bản ghi nào vào Kafka. Thân nén cũng không quá 4 MiB. Thân nén đã đọc vẫn nằm trong bộ nhớ lúc giải nên vẫn được tính: trần 64 MiB của tiến trình cho tối đa **15** lô cùng giải nén, không phải 16; lô thứ 16 trở đi nhận 503 `Retry-After`. Một nguồn còn bị trần 8 MiB của riêng nó (429), như lô không nén. `gzip.Reader` dùng lại qua `sync.Pool`. `publish.Batch` thêm `Shrink(n)` để trả phần thừa ngay.

Bom gzip: DEFLATE nén tối đa khoảng 1.032 lần, nên 4 GB cần vài MB đầu vào, không phải vài KB. Bài thử dùng một thân nén bung ra 4 GB.

### 3.9 Splunk HEC (ticket 55)

Đường: `/services/collector`, `/event`, `/event/1.0`, `/raw`, `/raw/1.0`, `/health`, `/health/1.0` (dưới `/services/collector`). Đường lạ dưới đó, kể cả `/services/collector/1.0`, là 404 theo hình HEC. Token nguồn qua đúng một header `Authorization: Splunk <token>` hoặc Basic với mật khẩu là token; khác `/ingest`, không đòi đầu `sgo_`, để token của hệ khác nhận 403 "token lạ" như Splunk trả. Header kênh `X-Splunk-Request-Channel` và `?channel=` bị bỏ qua; token không bao giờ lấy từ địa chỉ.

- `event` (và `/services/collector`): các đối tượng JSON nối nhau hoặc một mảng, đọc bằng `json.Decoder`, cắt byte gốc của từng đối tượng từ thân. Đọc hết và kiểm phần đuôi trước khi nhận. `event` là chuỗi thì payload là chuỗi đó, là giá trị khác thì là JSON của nó.
- Phần vỏ, theo thứ tự cố định: `host`, `source`, `sourcetype`, `index` (chuỗi giữ nguyên, kiểu khác viết thành JSON gọn, `null` bỏ), rồi `fields.<tên>` theo thứ tự trong thân. `fields` không phải đối tượng thì vào thuộc tính `fields` và `envelope_error`. Khoá khác ở ngoài cùng bị bỏ qua, như Splunk.
- `time` (giây, có phần lẻ, số hay chuỗi) vào `envelope_time`, giữ tới micro giây. `null` hay rỗng là không ghi; không đọc được, không dương hay từ năm 10000 trở đi là `envelope_error`.
- Đối tượng không có `event`, hoặc `event` là `null` hay `""`, được giữ nguyên làm payload, `envelope_error` (INV-04). Lý do đầu tiên được giữ.
- `raw`: tách dòng như `/ingest`, không nhận mảng; `host`, `source`, `sourcetype`, `index` lấy từ tham số địa chỉ, dùng chung cho mọi dòng và chịu trần 32 MiB cả lô. Dòng vượt trần giữ payload, bỏ thuộc tính.
- Băm cho `event_id` (ADR-0036): `event` lấy byte của cả đối tượng; `raw` lấy dòng, nếu có tham số thì thêm một byte 0 và SHA-256 của các tham số viết theo `url.Values.Encode`. Mã lô từ `Idempotency-Key` hoặc cửa tự sinh, số thứ tự trong lô.
- Giữ chỗ: ngoài thân và phụ phí mỗi bản ghi, phần sao ra khỏi thân (chuỗi `event` đã giải, chữ của thuộc tính và 48 byte mỗi mục).

`health` chỉ nhận `GET` và `HEAD`, không cần token, không đọc thân, không giữ chỗ. Khoẻ khi hàng đợi mở, đã có một bảng nguồn (dù cũ, INV-15) và cửa không đang tắt; lõi hỏi qua interface `healthProtocol` trước bước xác thực, và `identity.Directory` có thêm `Loaded`. Dòng log của nó ở DEBUG.

| Tình huống | HTTP | `code` |
|---|---|---|
| Kafka xác nhận cả lô | 200 | 0 |
| Thiếu token | 401 | 2 |
| Header `Authorization` hỏng, sai lược đồ, hai header | 401 | 3 |
| Token lạ hay đã thu hồi, bản chụp nguồn còn mới | 403 | 4 |
| Token lạ mà bản chụp quá 60 giây, Kafka nghẽn, không biết đã ghi chưa, nguồn quá nhanh, cửa đang tắt, thân tới quá chậm, panic | 503 + `Retry-After` | 9 |
| Thân rỗng, mảng rỗng, `raw` toàn dòng trống | 400 | 5 |
| JSON hỏng hay phần tử không phải đối tượng | 400, kèm `invalid-event-number` | 6 |
| gzip hỏng, `Idempotency-Key` sai, không đọc được thân | 400 | 6 |
| `Content-Encoding` khác gzip | 415 | 6 |
| Quá 4 MiB hay 10.000 sự kiện | 413 | 6 |
| Hỏi `/ack` | 400 | 14 |
| Đường lạ | 404 | 404 |
| Sai phương thức | 405 kèm `Allow` | 405 |
| `/health`, khoẻ | 200 | 17 |
| `/health`, không khoẻ | 503 | 18 |

Phía ta lỗi thì luôn là 503: bên gửi giữ lại thay vì bỏ (ca nano số 4). Đó là lý do thân tới quá chậm không trả 408 như `/ingest`. 401 và 403 đóng kết nối như mọi cửa.

**Ở `normalizer`** (dùng chung với OTLP):

- Vỏ JSON của bộ chuyển log (ADR-0040) được bóc cho cả ba kênh đi qua HTTP: HEC sink của Vector và Fluent Bit đặt dòng gốc vào `message` hay `log` của `event`.
- `attributes` vào `unmapped["envelope.<tên>"]` ở mọi nhánh, kể cả nguồn lạ; khoá trùng với vỏ JSON của payload thì thuộc tính thắng.
- `envelope_time` chỉ dùng khi parser không tìm ra giờ trong log, và chịu cùng khoảng tin được (LLD 03 mục 3.11).
- `envelope_error` vào `unmapped["siem.envelope_error"]`. Parser đọc được thì sự kiện giữ phần đã đọc và `parse_error = envelope`; parser hỏng thì lý do của parser đứng trước.
- Sự kiện dựng lại vì `too_big` vẫn giữ cả ba.

### 3.10 OTLP/HTTP (ticket 56)

`POST /v1/logs` trên cổng HTTP của `ingest`, `application/x-protobuf` hoặc `application/json` (khác là 415), token `Bearer` như `/ingest`. Kiểu lấy từ `go.opentelemetry.io/proto/slim/otlp` (bản không kéo gRPC; một bài đọc `go list -deps` giữ điều đó). Thân protobuf rỗng là một lô không bản ghi, trả 200 như đặc tả.

**Đếm trước khi giải** (T-23): một message rỗng tốn 2 byte trên dây mà gần 100 byte trong bộ nhớ, nên trần thân không đủ. Protobuf được đi qua theo lược đồ (`protowire` + `protoreflect`) không cấp phát; JSON đếm đối tượng và độ sâu ngoặc. Quá 1.000.000 giá trị hay 10.000 bản ghi là 413; quá 100 tầng `AnyValue` là 400. Sau đó giữ chỗ 96 byte mỗi giá trị (JSON gấp đôi) trước khi giải, trả lại khi đã dựng xong bản ghi.

**JSON tự giải:** `protojson` đọc `traceId` hex như base64 và không báo lỗi. Bộ giải riêng theo quy ước OTLP/JSON: tên lowerCamelCase, `traceId`/`spanId` hex, số 64 bit dạng số hay chuỗi, enum là số, `bytes` base64, trường lạ bỏ qua, `null` trong mảng và hai giá trị trong một `AnyValue` là 400. Ra cùng struct proto rồi đi một đường với protobuf. Chuỗi protobuf không phải UTF-8 là 400, như đặc tả đòi.

**Một bản ghi:** payload là `body` (chuỗi thì chính nó, khác thì JSON giữ thứ tự khoá); không có `body` hay `body` là chuỗi rỗng thì JSON của bản ghi. `attributes`, theo thứ tự bị cắt: `severity_text`, `severity_number`, `trace_id`, `span_id`, `event_name`, `scope.name`, `scope.version`, `attr.<tên>`, `resource.<tên>`, `scope.attr.<tên>`. `envelope_time` từ `time_unix_nano`, không có thì `observed_time_unix_nano`; quá miền `int64` là `envelope_error`. Mã vết sai độ dài hay không phải hex: giữ bản ghi, giữ chữ đã gửi trong thuộc tính, `envelope_error`; toàn số 0 là không có. Thuộc tính của `resource` và `scope` được viết thành chữ một lần và cắt sẵn tới trần của một bản ghi.

**Băm cho `event_id`:** SHA-256 của `resource` ‖ SHA-256 của `scope` ‖ bản ghi, cả ba viết lại bằng protobuf tất định sau khi bỏ trường lạ, nên hai cách mã hoá ra cùng mã. Băm `resource` riêng để không chép nó 10.000 lần. Mã vết không phải hex được nối thêm vào sau.

**Trả lời:** 200 với `ExportLogsServiceResponse` rỗng (`{}` hay 0 byte), không đặt `partial_success`. Lỗi: `google.rpc.Status` cùng kiểu nội dung với yêu cầu (kiểu lạ thì JSON), viết bằng `protowire` (hai trường, không thêm thư viện). Lỗi phía ta, kể cả nguồn gửi quá nhanh, là 503 + `Retry-After`; thiếu hay sai token là 401; quá trần là 413. Thân tới quá chậm cũng là 503 như cửa HEC: đặc tả OTLP liệt 408 là gửi lại được, nhưng exporter `otlphttp` của Collector chỉ gửi lại 429, 502, 503, 504 và bỏ lô ở 408.

**Cho ticket 59:** mẫu cấu hình Collector phải đặt `send_batch_max_size` sao cho một lô dưới 4 MiB, vì Collector bỏ lô bị 413.

### 3.11 Syslog TCP và UDP theo địa chỉ (ticket 57, 58)

**Cấu hình:** `ingest.syslog_tcp_addr`, `ingest.syslog_udp_addr`, trống là tắt. Bật thì log cảnh báo "không mã hoá, danh tính yếu"; T-21 ghi ngoại lệ có khai.

**Danh tính** là (cổng nghe, dải địa chỉ đã khai), `source_auth = address` (ADR-0023). `siem.source_addresses` đi vào cùng bản chụp nguồn (`Table.Addresses`), nên đổi có hiệu lực không cần khởi động lại và PostgreSQL chết vẫn nhận (INV-15). Đổi bảng này tăng phiên bản `sources`. Bảng địa chỉ **không** vào `Sizes`: bản chụp rỗng phần đó là bình thường. `identity.Directory` thêm `LookupAddr(channel, netip.Addr)`: bỏ dạng IPv4-mapped rồi lấy dải **hẹp nhất** chứa địa chỉ. Địa chỉ đã khai thì nhận kể cả khi bản chụp cũ.

Dải rộng nhất cho khai: `/8` (IPv4), `/32` (IPv6). Khai rộng hơn là mở cửa cho cả mạng. Địa chỉ còn bit ngoài mặt nạ (`10.1.2.3/8`) bị từ chối kèm gợi ý, không tự cắt. Bảng quá 1.024 dải (ghi thẳng bằng SQL) thì bộ nạp lấy 1.024 dòng đầu và ghi ERROR.

**Quản lý:** `siemctl source address add|remove <nguồn> -channel udp|tcp -cidr <địa-chỉ|dải>` và `siemctl source address list`; trên web là phần "Địa chỉ syslog không mã hoá" của trang nguồn (`POST /source-addresses`, `POST /source-addresses/remove`, quyền `sources.write` và phạm vi mọi nguồn). Kiểm toán ghi `address.add`, `address.remove`. `GET /v1/sources` thêm trường `addresses[]` (`channel`, `cidr`, `created_at`, `encrypted: false`) và `weak_identity`; thêm trường JSON nên không phá hợp đồng.

**Địa chỉ lạ:** bỏ, đếm, nhớ tối đa 100 (cũ nhất ra), ghi `siem.undeclared_senders` mỗi phút; bảng cũng giữ 100 địa chỉ gửi gần nhất. Trang nguồn hiện "Đang gửi mà chưa được khai" kèm form khai (T-35): địa chỉ gửi trong **7 ngày** gần nhất và đến giờ vẫn chưa khai (lọc lúc đọc), chỉ cho người có phạm vi mọi nguồn vì địa chỉ lạ không thuộc nguồn nào. Bản chụp cũ quá 60 giây thì địa chỉ không khớp là `Unsure`: đóng kết nối nhưng không nhớ.

**TCP:** dùng lại bộ tách khung của syslog TLS (đếm byte hoặc LF) và vòng đọc của nó (`readStream`): `PublishWait` chặn khi Kafka nghẽn, tức ngừng đọc, TCP tự bóp bên gửi. Tra lại địa chỉ ở mỗi bản ghi; địa chỉ bị bỏ khai hay sang nguồn khác thì đóng kết nối. SIGTERM đóng êm. Trần kết nối 1.024 của cổng này đếm riêng với cổng TLS. Địa chỉ chưa khai bị đóng mà không đọc byte nào; syslog không có Ack, nên phần bên gửi đã ghi trước khi thấy lỗi thì mất (đã thử: `logger` thoát mã 0).

**UDP:** một gói là một bản ghi (RFC 5426); bỏ một `\n` cuối; gói rỗng (hay chỉ có `\n`) không thành bản ghi, đếm là `empty`. Cổng mở bằng `"udp"` nên IPv4 tới dưới dạng `::ffff:a.b.c.d`: tra địa chỉ bằng `src.Addr().Unmap().WithZone("")`.

- Một goroutine đọc cho mỗi cổng, bộ đệm đọc 64 KiB (gói lớn nhất 65.527 byte nên không bao giờ bị cắt), `ReadFromUDPAddrPort` (không cấp phát), chép đúng n byte rồi `Publish` **không chặn**. Đo phép thử: một goroutine theo kịp khoảng 300 nghìn gói mỗi giây; trên mã thật, phần sau lời đọc socket tốn 2,5–4 µs mỗi gói (`BenchmarkUDP`), nên chưa cần nhiều.
- Topic chưa kiểm hay hàng đợi Kafka chưa đo lần đầu thì **chưa đọc**: gói nằm trong bộ đệm của nhân, đầy thì nhân bỏ và đếm. Tắt trong lúc đó thì đọc ra và đếm là bỏ.
- Hàng đợi: trần 8 MiB mỗi nguồn sẵn có của `publish`. Đầy (Kafka nghẽn) hay hàng đợi Kafka đóng thì bỏ và đếm; chặn ở đây thì một nguồn ồn làm mất gói của mọi nguồn. Mỗi bản ghi tính thêm 512 byte, nên ở 1.000 gói mỗi giây hàng này đỡ được khoảng 10 giây với gói 200 byte và khoảng 3 giây với gói 2 KiB.
- Bộ đệm của nhân: `SetReadBuffer(8<<20)`, đọc lại số thật bằng `getsockopt(SO_RCVBUF)`; dưới 8 MiB thì log cảnh báo kèm lệnh `sysctl -w net.core.rmem_max=4194304`. Linux mặc định (`rmem_max` 212992) chỉ cho 425.984 byte. Không dùng `SO_RCVBUFFORCE` vì nó cần `CAP_NET_ADMIN`. Khi có `siemctl doctor` (3B.10) thì nó kiểm mức này.
- Số gói nhân bỏ: `getsockopt(SOL_SOCKET, SO_MEMINFO)`, phần tử thứ 8 (`SK_MEMINFO_DROPS`), đọc mỗi 10 giây và một lần trước khi đóng. Bộ đếm là `uint32` và quay vòng: cộng dồn `uint32(cur-prev)` vào `uint64`. Đặt ở tệp `//go:build linux`.
- Đóng: đọc nốt hàng của nhân (tới khi im 20 ms, tối đa 1 giây), đọc số gói nhân bỏ rồi đóng. Gói tới lúc cổng đóng thì mất và không đếm được.
- Mã bản ghi: `SyslogEventID` với mã kết nối sinh một lần mỗi lần bật cổng và số thứ tự tăng dần.
- Ba số theo phút, mỗi bản ingest (`gateway_id`) một dãy: `received` (mọi gói đã đọc, kể cả gói rỗng và gói từ địa chỉ chưa khai), `queue_dropped` (đọc được mà không vào được `ingest.raw`, gồm cả bản ghi Kafka từ chối hẳn) và `kernel_dropped`. Ghi `siem.udp_counts` mỗi phút, giữ 7 ngày; ghi hỏng thì giữ trong bộ nhớ tối đa một ngày.
- Việc nền `udp-check` (target `jobs`, mỗi phút) xét **5 phút trọn đã chắc được ghi**: bỏ phút đang chạy và phút vừa hết. Số tới socket = `received + kernel_dropped`, số mất = `queue_dropped + kernel_dropped`. Trung bình cả cửa sổ từ 1.000 gói mỗi giây tới socket và mất từ 0,1% thì mở sự cố gấp `udp-loss:<gateway_id>`; hết thì tự đóng. Dưới 1.000 gói mỗi giây không báo dù mất nhiều: số vẫn đọc được ở metric.
- Mỗi loại cảnh báo trong log của cổng này (địa chỉ chưa khai, hàng đợi không nhận, nhân bỏ, Kafka từ chối) tối đa một dòng mỗi 10 giây: địa chỉ gửi giả được (T-22).
- Địa chỉ gói UDP giả được: ghi thẳng ở trang nguồn và tài liệu.
- **Chỉ đúng ở mạng của máy** (`network_mode: host`, như `deploy/single` đang chạy). Qua cổng ánh xạ của Docker thì địa chỉ, tức danh tính, có thể sai, và mất gói trong `docker-proxy` không đếm được. Tài liệu phải nói rõ.
- **Con số được phép nói:** tỉ lệ mất trong số gói đã tới socket, không tính lúc khởi động lại. Mất trên đường truyền, ở card mạng hay do vỡ mảnh IP thì bên nhận không biết. Trước khi nói phải đo trên mã thật ít nhất 10 phút.

**Nhãn "danh tính yếu":** trang nguồn (nguồn có địa chỉ), trang sự kiện (`source_auth = address`), trang cảnh báo (nguồn của cảnh báo có địa chỉ **lúc xem**, không phải lúc sự kiện tới).

**Không có chặn khẩn cho địa chỉ:** token và chứng chỉ có `block --local`; địa chỉ thì không. PostgreSQL chết mà cần ngừng nhận một địa chỉ thì phải bỏ `ingest.syslog_tcp_addr` (hay `udp`) rồi khởi động lại `ingest` (TD-65).

### 3.12 Mẫu cấu hình bốn collector (ticket 59)

Mẫu ở `deploy/collectors/` (`rsyslog.conf`, `vector.yaml`, `fluent-bit.yaml`, `otelcol.yaml`), cùng [hướng dẫn cài](../../deploy/collectors/README.md). Thư mục là một gói Go chỉ chứa dữ liệu (`go:embed`), nên trang nguồn hiện **đúng những byte** mà bài e2e chạy. Người dùng sửa hai chỗ giữ, `MAY-SIEM-GO` và `8444`; bài e2e chỉ đổi hai chỗ đó.

| Bên | Đường gửi | Cấu hình không được thiếu |
|---|---|---|
| rsyslog | `omhttp` tới `/ingest` | `queue.type="Disk"`; `action.resumeRetryCount="-1"`; `httpretrycodes` có 401, 403, 404; `errorfile`; `maxSubmitAtOnce="1"` ở mọi `input()`; `syncQueueFiles="off"` |
| Vector | `http` tới `/ingest` | `buffer.type: disk`, `when_full: block`; `retry_strategy` có 401, 403, 404 |
| Fluent Bit | đầu ra `opentelemetry` tới `/v1/logs`, **không dùng `http`** | `storage.type: filesystem`; `retry_limit: no_limits`; `storage.keep.rejected: on`; bộ lọc `lua` đổi byte không phải UTF-8 |
| OTel | `otlp_http` tới `/v1/logs` | `file_storage` có `fsync`; `max_elapsed_time: 0`; `block_on_overflow: true`; không dùng processor `batch`; 40 bản ghi một lô, 32 KiB một dòng |

Mẫu nào cũng gửi tối đa 1.000 bản ghi một lô và để token ở tệp 0600 riêng.

**Trang nguồn theo loại nguồn.** Nguồn không có cột "loại": bảng `sources` chỉ có parser. Trang chọn theo danh tính nguồn đang dùng được: còn token thì bốn mẫu và `curl`, còn chứng chỉ thì syslog TLS, đã khai địa chỉ thì syslog không mã hoá; chưa có gì thì hiện cả ba. Trang token chỉ hiện phần token.

**Khi viết mã, ba chỗ collector làm khác điều bản thiết kế tưởng:**

- **rsyslog giữ ký tự xuống dòng của tệp token.** `httpheadervalue=`cat …`` làm header HTTP vỡ, siem-go nhận thân rỗng, trả 400, và cả 500 dòng vào `errorfile`. Mẫu đọc biến `SIEM_GO_AUTHORIZATION` (tệp `rsyslog.env`, nạp bằng `EnvironmentFile=`). Biến chưa đặt thì rsyslog không gửi `Authorization`, nhận 401 và thử lại: không mất.
- **Fluent Bit gửi nguyên byte hỏng trong chuỗi protobuf.** Cửa OTLP trả 400 như mục 3.10, và Fluent Bit bỏ cả lô: trong bài thử, 13 dòng có byte hỏng làm mất cả 500 dòng. Mẫu đổi mỗi byte hỏng thành `?` bằng bộ lọc Lua viết ngay trong tệp. Cửa nhận không đổi (đổi là đổi hợp đồng; TD-69).
- **OTel đổi byte hỏng thành ký tự dài 3 byte.** 100 dòng 32.000 byte hỏng thành một lô 9,6 MB, quá trần. Mẫu chặn 40 bản ghi một lô: xấu nhất 40 × 32 KiB × 3 = 3,75 MiB.

**rsyslog: `kill -9` và `fsync`** (đo ngày 29/12/2026 khi viết mã; dòng 150 byte, máy chủ giả trên máy này).

- **Gốc của số dòng mất ở phép thử 6** là imfile gom tới 1.024 dòng trong RAM và ghi chỗ đang đọc trước khi đẩy chúng vào hàng trên đĩa. Giết giữa lúc đọc thì mất khoảng 1.000 dòng, kể cả khi siem-go đang nhận bình thường. `maxSubmitAtOnce="1"` làm số mất thành 0 ở 10 lượt `kill -9` trên máy thử; giá là tốc độ đọc từ khoảng 34.000 xuống 9.000 dòng mỗi giây.
- **Vẫn mất được vài dòng.** Hàng đợi trên đĩa của rsyslog không chịu được bị giết giữa lúc ghi: máy CI ngày 29/12/2026 mất 3 trên 100.500 với mẫu, rsyslog tự báo `lost 1 messages from diskqueue (invalid .qi file)`. Mọi yêu cầu tới cửa nhận đều 200 và 24 giây sau khi chạy lại thì im, nên không phải tới chậm. Chưa thấy khoá cấu hình nào chặn được (TD-70).
- **Mẫu không `fsync` từng dòng**, khác bản nháp của phép thử 6. Bật thì chỉ còn 140 tới 650 dòng mỗi giây (hai lượt, mặc định của `maxSubmitAtOnce`) hay khoảng 280 (với 1): nguồn ghi nhanh hơn sẽ tụt lại mãi rồi mất dòng khi tệp log xoay. **Cái mất, yếu hơn về độ bền:** mất điện hay treo cả máy gửi thì mất được những dòng chưa gửi mà hệ điều hành chưa ghi xuống đĩa. Chưa thử cắt điện, kể cả việc hàng đĩa có nạp lại được không. Ba mẫu kia không đổi.

**Đổi token:** thêm token mới, đợi 10 giây (bản chụp nguồn đọc lại mỗi 5 giây), đổi tệp ở collector, cho collector dùng nó, thấy log vào rồi mới thu hồi token cũ. Đã thử: OTel Collector tự đọc lại tệp; Vector đọc lại khi nhận SIGHUP, không tự đọc; Fluent Bit 5.2.2 không đọc lại dù `env` có `refresh_interval`, phải khởi động lại; rsyslog phải khởi động lại.

Tài liệu của mẫu cũng nói: proxy đứng trước siem-go phải cho thân ít nhất 4 MiB; rsyslog khởi động lại lúc siem-go đang từ chối thì xem `errorfile` (còn vài dòng sang đó), mất điện thì mất được phần chưa ghi xuống đĩa.

**Bài e2e** (`TestE2E_Collectors_INV01`, `make collectors-test`, job CI riêng): bốn collector thật chạy bằng image ghim digest, ở mạng của máy. "Kafka dừng" là cắt đường từ tiến trình siem-go tới broker (`testkit.Dialer`), không dừng container Kafka của lab. Trong lúc cắt: Fluent Bit dồn 100.000 dòng, mỗi bên nhận một dòng 5 MB và 20 dòng mỗi giây, cứ 37 dòng có một dòng byte hỏng. Sau đó đổi token theo thứ tự trên. Đạt khi mọi mã dòng có trong kho, dòng tiếng Việt nguyên vẹn, dòng byte hỏng tới đúng dạng, và cửa nhận không trả 4xx nào ngoài 429. Bài thứ hai cùng target, `TestE2E_Collectors_RsyslogKill_INV01`, ghi 100.000 dòng, giết rsyslog bằng SIGKILL ngay sau lô đầu được nhận, chạy lại và đòi mất không quá 50 dòng (TD-70); bỏ `maxSubmitAtOnce="1"` khỏi mẫu thì mất cả lô và nó đỏ.

Lượt ngày 29/12/2026 trên máy này (20 nhân), mẫu như trong repo, `-race`, Kafka bị cắt 5 phút; mọi dòng tới kho sau 2 phút 7 giây kể từ lúc bật lại:

| Collector | Dòng ghi | Mất | Trùng | Dòng 5 MB để lại trong kho (kể cả bản gửi trùng) |
|---|---|---|---|---|
| rsyslog 8.2610.0 | 6.500 | 0 | 0 | 4 dòng 256 KiB |
| Vector 0.64.0 | 6.500 | 0 | 120 | không (bị bỏ) |
| Fluent Bit 5.2.2 | 106.500 | 0 | 14.069 | không (bị bỏ) |
| OTel Collector contrib 0.167.0 | 6.500 | 0 | 0 | 407 mảnh 32 KiB |

Cùng lượt, rsyslog bị `kill -9` giữa lúc đọc 100.000 dòng rồi chạy lại: ghi 100.500, mất 0, trùng 558.

Số trùng đổi nhiều giữa các lượt: hai lượt 5 phút trước đó trên máy này được 0, 280, 41.900, 261 và 0, 200, 20.840, 0.

Chưa thử: mạng thật và proxy, chạy nhiều giờ, mất điện, đĩa đệm đầy, chứng chỉ do CA công khai ký, `errorfile` của rsyslog khi gặp 413, HEC và syslog đi qua collector.

### 3.13 Bản sao kiểm toán rời PostgreSQL (ticket 60)

Công thức `event_id` theo [ADR-0049](../adr/0049-ma-su-kien-kiem-toan-gom-bam-cua-dong.md). Mã: `internal/audit/{export,copy}.go`, `internal/app/{auditcopy,normwriter}.go`, `internal/normalize/audit.go`, `internal/storage/audit.go`, `internal/siemctl/audit.go`.

**Việc nền `audit-export`** (15 giây, còn dòng thì chạy tiếp ngay). Gói `audit` chỉ làm một bước (`audit.Exporter.Step`); `app` bọc bước đó thành `lease.Job`, đưa `Held.Tx` vào để dời mốc, và giữ số đo `siem_audit_export_lag_rows`, vì `audit` chỉ được biết `platform`:

```text
đọc mốc (seq, hash) ở siem.audit_export
dòng ở mốc không còn, hay mang băm khác → audit-rewritten, gấp, dừng
đọc tối đa 500 dòng hay 4 MiB sau mốc; kiểm chuỗi từ hash của mốc
dựng sự kiện, ProduceSync vào events.norm, chờ Kafka xác nhận (hạn 20 giây) → mới dời mốc
gặp dòng gãy → chép phần liền đứng trước nó, rồi audit-chain-broken, gấp, dừng
```

Chết giữa hai bước cuối thì chép lại cùng dòng, cùng mã (INV-11). Kafka không nhận thì mốc đứng yên, và lượt đó **vẫn là một lượt tốt** với báo cáo "còn bao nhiêu dòng": trả lỗi thì trang sức khoẻ và sự cố đứng ở lượt tốt cuối, tức nói "không trễ" đúng lúc đang trễ (INV-06). Lỗi chỉ dành cho PostgreSQL. Dòng cũ nhất chưa chép quá 5 phút thì `audit-copy-late`, nhẹ; `ingest-failing` hay `queue-unmeasured` đang mở thì nó đợi 6 phút như mọi sự cố đi sau một nguyên nhân.

**Sự kiện:** `source_id = audit`, `source_auth = internal`, lớp lưu 0, `raw_data` là JSON của cả dòng gồm `prev_hash`, `hash`, đủ để tính lại băm mà không cần PostgreSQL. `auth.*` là lớp OCSF 3002 (`auth.logout`, `auth.close_sessions` là đăng xuất, còn lại là đăng nhập; thành công hay thất bại theo `result`), mọi việc khác là 6003 với `api.operation`. `user.name` là người làm, `src_endpoint.ip` là địa chỉ. `unmapped` có `action`, `object`, `result`, `request_id`, `seq`, và `count` ở dòng gộp. `detail` chỉ nằm trong `raw_data`: nó mang được nguyên một câu tìm dài, chép hai lần là gấp đôi cỡ sự kiện.

**Luật đi kèm** `do-mat-khau-siem-go`: `source_id=audit class_uid=3002 status_id=2`, gom theo địa chỉ, ngưỡng 5 trong 15 phút, bước 3 phút. Luật SSH đòi 10 sự kiện, mà kiểm toán chỉ ghi riêng 5 lần sai cho một cặp (tên, địa chỉ) rồi gộp, nên nó không bao giờ kêu cho một tài khoản.

**Luật nào đọc nguồn `audit`:** chỉ luật nêu đích danh `source_id=audit`. Mọi luật khác bỏ nguồn đó ở cả lượt chạy theo lịch, lượt thử và khoá tức thời. Không bỏ thì có một đường giấu (T-68): cảnh báo mang nguồn `audit` chỉ người có `audit.read` thấy, nên kẻ dò SSH chỉ cần gõ sai trang đăng nhập siem-go một lần từ cùng địa chỉ là cảnh báo SSH của họ biến mất khỏi màn hình của người trực ca.

**Ai thấy:** nguồn `audit` chỉ người có `audit.read`: tìm kiếm, cảnh báo có nguồn đó (`contract.Scope` mang cờ `WithoutAudit`), câu mở từ cảnh báo, và ngoại lệ sinh từ cảnh báo.

**`siemctl audit verify`:** kiểm chuỗi trong PostgreSQL như cũ, rồi đọc mọi dòng của nguồn `audit` trong ClickHouse (đọc thẳng, không bỏ trùng) và so theo cặp (số thứ tự, băm). Bản sao được đọc **trước** bảng: đọc ngược lại thì dòng vừa ghi vừa chép trong lúc so bị báo là mất.

```text
1.204 dòng, chuỗi liền; bản sao ngoài khớp tới dòng 1.190, 14 dòng đang chờ xuất
```

Thoát khác 0, kèm số dòng, khi: bản sao giữ dòng mà bảng không còn hay đã đổi; dòng đã chép quá một giờ mà kho không có (trong hạn giữ); một dòng của bản sao không khớp băm của chính nó; mốc trỏ vào dòng không còn. ClickHouse không đọc được cũng thoát khác 0: "chưa so được" không phải là "khớp". `-chain-only` bỏ phần so, và nói rõ là chưa so.

**Khôi phục từ bản sao lưu** làm nhật ký lùi lại một cách ngay thẳng, và `verify` không phân biệt được với cắt đuôi. `siemctl audit restored` ghi một dòng:

```text
audit.restored {"after_seq": 1190, "lost": [{"seq": 1204, "hash": "9f3c…"}]}
```

`lost` là **đầu của từng nhánh đã mất, kèm băm**. Băm của dòng cuối một nhánh gói cả nhánh, nên lời khai chỉ tha đúng những dòng mất lúc khai. Chỉ ghi "sau dòng 1.190" như bản đầu của LLD này thì mọi lần viết lại về sau ở các dòng lớn hơn 1.190 cũng được tha theo. `verify` thấy mọi dòng chỉ còn ở bản sao đều thuộc một nhánh đã khai thì nói "đã khôi phục từ bản sao lưu (khai bởi …)", liệt kê chúng, thoát mã 0. Cùng giao dịch đó, mốc trỏ vào dòng không còn được kéo về chỗ hai bên tách nhau (`audit.Rejoin`), để việc chép đi tiếp.

Lời khai ra các kênh do **việc chép** gửi, trong giao dịch dời mốc, không do `siemctl`: nhờ vậy lời khai ai đó viết thẳng vào bảng cũng được kể, và chép lại dòng đó không thành tin thứ hai (`Restoration.ID`). Đổi lại Kafka chết thì tin đợi tới khi dòng được chép.

Kẻ có quyền quản trị cũng khai được. Họ không sửa được **lén**: lời khai nằm trong nhật ký, trong bản sao, và tới điện thoại của người trực.

**Trang sức khoẻ:** mốc, số dòng đang chờ, và nơi bản sao nằm lại. Kho đối tượng là địa chỉ của chính máy này thì "bản sao đang ở cùng máy"; chưa khai kho thì "chưa có bản sao ngoài máy"; tên không phân giải được thì "chưa biết". Chỉ nhận ra **đúng máy này**: một máy khác cùng phòng, hay ổ của máy khác gắn vào, vẫn được nói là ở nơi khác (TD-71).

Bản cài hằng ngày: tới khi tệp lên kho, khoảng 2 giờ, kẻ có root sửa được cả PostgreSQL lẫn ClickHouse mà `verify` không thấy.

## 4. Dữ liệu

Mỗi ticket thêm migration của mình. Số phải **liên tục theo thứ tự lên `main`**: bộ test `pgmigrate` chặn chỗ trống, và goose từ chối tệp mang số nhỏ hơn bản đã áp. Ticket làm song song mà lên trước thì lấy số nhỏ nhất còn trống, ticket sau đổi số lúc ghép. Đã chạy thử (mục 3.0). Mọi lệnh chạy lại được.

| Migration | Ticket | Nội dung |
|---|---|---|
| `00036_dang_nhap_hai_lop` | 47 | `users.totp_secret`, `users.totp_last_step`, `sessions.mfa_at`, bảng `recovery_codes`, `login_steps` |
| `00037_tai_khoan_khan_cap` | 48 | `users.emergency`, `users.last_login_at`, ràng buộc khẩn cấp là `admin` và có khoá TOTP, khung nhìn `emergency_accounts` cho `siem_app` |
| `00038_dia_chi_syslog` | 57, 58 | bảng `source_addresses`, `undeclared_senders`, `udp_counts` |
| `00039_chung_chi` | 50 | bảng `cert_status` |
| `00040_oidc` | 51–53 | `users.oidc_issuer`, `oidc_subject` (duy nhất theo cặp; tài khoản khẩn cấp không có), `oidc_refresh_token`, `oidc_refresh_at`, `login_steps.oidc`, `login_steps.refresh_token`, bảng `oidc_flows`, khung nhìn `oidc_key_owners` |
| `00041_ban_sao_kiem_toan` | 60 | bảng `audit_export` |

```sql
-- 00036
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS totp_secret    bytea,  -- niêm bằng khoá bản cài; NULL là chưa đăng ký
    ADD COLUMN IF NOT EXISTS totp_last_step bigint; -- bước 30 giây đã dùng gần nhất
ALTER TABLE siem.sessions ADD COLUMN IF NOT EXISTS mfa_at timestamptz;
CREATE TABLE IF NOT EXISTS siem.recovery_codes (
    user_id     uuid        NOT NULL REFERENCES siem.users,
    code_sha256 bytea       NOT NULL CHECK (octet_length(code_sha256) = 32),
    used_at     timestamptz,
    PRIMARY KEY (user_id, code_sha256)
);
CREATE TABLE IF NOT EXISTS siem.login_steps (
    token_sha256 bytea       PRIMARY KEY CHECK (octet_length(token_sha256) = 32),
    user_id      uuid        NOT NULL REFERENCES siem.users,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    next_path    text        NOT NULL DEFAULT '' CHECK (octet_length(next_path) <= 2048)
);
CREATE INDEX IF NOT EXISTS login_steps_user_idx ON siem.login_steps (user_id, created_at);
GRANT UPDATE (totp_secret, totp_last_step) ON siem.users TO siem_api;
GRANT SELECT, INSERT, DELETE ON siem.recovery_codes, siem.login_steps TO siem_api;
GRANT UPDATE (used_at) ON siem.recovery_codes TO siem_api;

-- 00037
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS emergency     boolean     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS last_login_at timestamptz;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_is_admin;
ALTER TABLE siem.users ADD CONSTRAINT users_emergency_is_admin CHECK (NOT emergency OR role_id = 'admin');
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_has_totp;
ALTER TABLE siem.users ADD CONSTRAINT users_emergency_has_totp CHECK (NOT emergency OR totp_secret IS NOT NULL);
GRANT UPDATE (last_login_at) ON siem.users TO siem_api;
CREATE OR REPLACE VIEW siem.emergency_accounts AS
    SELECT login, disabled_at IS NOT NULL AS disabled, coalesce(last_login_at, created_at) AS last_tried
    FROM siem.users WHERE emergency;
GRANT SELECT ON siem.emergency_accounts TO siem_app;

-- 00038
CREATE TABLE IF NOT EXISTS siem.source_addresses (
    channel    text        NOT NULL CHECK (channel IN ('syslog_udp', 'syslog_tcp')),
    cidr       cidr        NOT NULL CHECK (masklen(cidr) >= CASE family(cidr) WHEN 4 THEN 8 ELSE 32 END),
    source_id  text        NOT NULL REFERENCES siem.sources,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (channel, cidr)
);
GRANT SELECT ON siem.source_addresses TO siem_app;
GRANT SELECT, INSERT, DELETE ON siem.source_addresses TO siem_api;
CREATE TABLE IF NOT EXISTS siem.undeclared_senders (
    channel   text        NOT NULL CHECK (channel IN ('syslog_udp', 'syslog_tcp')),
    address   inet        NOT NULL,
    last_seen timestamptz NOT NULL,
    dropped   bigint      NOT NULL CHECK (dropped >= 0),
    PRIMARY KEY (channel, address)
);
GRANT SELECT, INSERT, DELETE ON siem.undeclared_senders TO siem_app;
GRANT UPDATE (last_seen, dropped) ON siem.undeclared_senders TO siem_app;
GRANT SELECT ON siem.undeclared_senders TO siem_api;
CREATE TABLE IF NOT EXISTS siem.udp_counts (
    instance       text        NOT NULL,
    minute         timestamptz NOT NULL,
    received       bigint      NOT NULL CHECK (received >= 0),
    queue_dropped  bigint      NOT NULL CHECK (queue_dropped >= 0),
    kernel_dropped bigint      NOT NULL CHECK (kernel_dropped >= 0),
    PRIMARY KEY (instance, minute)
);
GRANT SELECT, INSERT, DELETE ON siem.udp_counts TO siem_app;
GRANT UPDATE (received, queue_dropped, kernel_dropped) ON siem.udp_counts TO siem_app;
GRANT SELECT ON siem.udp_counts TO siem_api;

-- 00039
CREATE TABLE IF NOT EXISTS siem.cert_status (
    instance      text        NOT NULL CHECK (instance <> ''),
    port          text        NOT NULL CHECK (port IN ('web', 'ingest_http', 'syslog_tls')),
    not_after     timestamptz NOT NULL,
    problem       text        NOT NULL DEFAULT '' CHECK (octet_length(problem) <= 512),
    problem_since timestamptz,
    seen_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance, port)
);
GRANT SELECT, INSERT ON siem.cert_status TO siem_app, siem_api;
GRANT DELETE ON siem.cert_status TO siem_app;              -- chỉ jobs dọn dòng cũ
GRANT UPDATE (not_after, problem, problem_since, seen_at) ON siem.cert_status TO siem_app, siem_api;

-- 00040
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS oidc_issuer  text,
    ADD COLUMN IF NOT EXISTS oidc_subject text;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_oidc_pair;
ALTER TABLE siem.users ADD CONSTRAINT users_oidc_pair CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL));
CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_idx ON siem.users (oidc_issuer, oidc_subject);
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_no_oidc; -- tài khoản khẩn cấp không nối được
ALTER TABLE siem.users ADD CONSTRAINT users_emergency_no_oidc CHECK (NOT emergency OR oidc_subject IS NULL);
GRANT SELECT ON siem.emergency_accounts TO siem_api;       -- api nhắc lúc khởi động (ticket 52)
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS oidc_refresh_token bytea,       -- niêm bằng khoá bản cài
    ADD COLUMN IF NOT EXISTS oidc_refresh_at    timestamptz; -- lúc phải hỏi lại; NULL là không hỏi
GRANT UPDATE (oidc_refresh_token, oidc_refresh_at) ON siem.users TO siem_api;
ALTER TABLE siem.login_steps
    ADD COLUMN IF NOT EXISTS oidc          boolean NOT NULL DEFAULT false, -- bước mã của một lượt OIDC
    ADD COLUMN IF NOT EXISTS refresh_token bytea;                          -- giữ tới khi qua mã hai lớp
CREATE TABLE IF NOT EXISTS siem.oidc_flows (
    state_sha256   bytea       PRIMARY KEY CHECK (octet_length(state_sha256) = 32),
    browser_sha256 bytea       NOT NULL CHECK (octet_length(browser_sha256) = 32),
    nonce          text        NOT NULL,
    verifier       text        NOT NULL,
    next_path      text        NOT NULL DEFAULT '' CHECK (octet_length(next_path) <= 2048),
    expires_at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS oidc_flows_expires_idx ON siem.oidc_flows (expires_at);
GRANT SELECT, INSERT, DELETE ON siem.oidc_flows TO siem_api;
CREATE OR REPLACE VIEW siem.oidc_key_owners AS -- jobs nhắc khoá API sắp ngừng (mục 3.7)
    SELECT u.login, coalesce(u.last_login_at, u.created_at) AS last_seen FROM siem.users u
    WHERE u.oidc_subject IS NOT NULL AND u.disabled_at IS NULL
      AND EXISTS (SELECT 1 FROM siem.api_keys k WHERE k.owner_id = u.user_id AND k.revoked_at IS NULL AND k.expires_at > now());
GRANT SELECT ON siem.oidc_key_owners TO siem_app;

-- 00041
CREATE TABLE IF NOT EXISTS siem.audit_export (
    only_row    boolean     PRIMARY KEY DEFAULT true CHECK (only_row),
    seq         bigint      NOT NULL CHECK (seq >= 0),
    hash        bytea       NOT NULL CHECK (octet_length(hash) = 32),
    exported_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON siem.audit_export TO siem_app;
GRANT UPDATE (seq, hash, exported_at) ON siem.audit_export TO siem_app;
GRANT SELECT ON siem.audit_export TO siem_api;
```

`siem.outbox` không đổi: tin của lần vào khẩn cấp dùng loại `issue`.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Sai mật khẩu hay mã | như cũ: chờ tăng dần từ lần 5, tối đa 60 giây; địa chỉ 20 lần trong 10 phút | phải chờ |
| Bước chờ mã | 5 phút; 3 mỗi người | bước cũ nhất bị bỏ |
| Lệch giờ TOTP nhận | ±1 bước (30 giây) | từ chối |
| Lượt OIDC đang dở | 10 phút; 10.000 dòng; 20 mỗi địa chỉ trong 10 phút | trang "thử lại sau" |
| Phiên không refresh token | 1 giờ | đăng nhập lại |
| Gọi nhà cung cấp | 5 giây | coi như không tới được |
| Hỏi lại một người | 15 phút; không hỏi được thì 1 phút | hỏi ở yêu cầu kế |
| Khoá API của người đã nối mà không đăng nhập | 30 ngày; nhắc từ còn 7 ngày | khoá bị từ chối tới khi họ đăng nhập lại |
| Đọc lại chứng chỉ | 30 giây | — |
| Thân HTTP, thân sau giải nén | 4 MiB mỗi cái, 10.000 bản ghi | 413 |
| Giải nén cùng lúc | 16 (ngân sách 64 MiB) | 503 + `Retry-After` |
| Thuộc tính vỏ của một bản ghi | 256 cái, 64 KiB | cắt, `envelope_error` |
| Thuộc tính vỏ của cả lô | 32 MiB (phần vỏ dùng chung nhân theo số bản ghi) | bản ghi sau không còn thuộc tính, `envelope_error` |
| Giá trị lồng của một thân OTLP | 1.000.000 (message protobuf hay đối tượng JSON); `AnyValue` 100 tầng | 413; 400 |
| Kết nối cùng lúc ở cổng web và API | 1.024, tính cả kết nối đang bắt tay | kết nối sau chờ ở hàng đợi của hệ điều hành (T-22) |
| Dải địa chỉ khai | 1.024; không rộng hơn `/8`, `/32` | từ chối lúc khai |
| Địa chỉ lạ được nhớ | 100 | bỏ địa chỉ cũ nhất |
| Gói UDP | 65.527 byte | — |
| Bộ đệm nhận UDP của nhân | xin 8 MiB | nhân bỏ, có đếm |
| Đọc nốt khi đóng cổng UDP | 1 giây | đóng, phần còn lại mất |
| Một lượt chép kiểm toán | 500 dòng | chạy tiếp ngay |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| Nhà cung cấp danh tính chết | Phiên đang mở chạy tiếp tới hạn; đăng nhập mới báo "không tới được"; tài khoản khẩn cấp vào được | refresh giữ phiên, thử lại mỗi phút |
| Không tải được khoá ký | Từ chối đăng nhập | không bao giờ bỏ qua bước kiểm |
| Sai `client_secret` | Đăng nhập lỗi; phiên cũ còn | log lỗi mỗi lần làm mới |
| Chứng chỉ mới hỏng | Không thấy gì; bản cũ còn dùng | `cert_status.problem`, sự cố sau 5 phút |
| Kênh thông báo hỏng khi vào khẩn cấp | Vẫn vào được | tin nằm ở outbox, gửi lại như mọi tin |
| Kafka nghẽn, HEC/OTLP | 503 + `Retry-After` | không 500, 401, 403 |
| Kafka nghẽn, syslog TCP | TCP chậm lại | không bỏ dòng |
| Kafka nghẽn, syslog UDP | Gói bị bỏ, có đếm | sự cố khi quá ngưỡng |
| PostgreSQL chết, cửa nhận | Nguồn đã khai vẫn gửi được | bản chụp trên đĩa (INV-15) |
| PostgreSQL chết, đăng nhập | "Tạm thời không tới được" | phiên không đọc được nên không ai vào |
| Chuỗi kiểm toán gãy | — | việc chép dừng ở dòng gãy, sự cố gấp |

## 7. Quan sát

| Metric | Nghĩa |
|---|---|
| `siem_login_total{result}` | thêm `result="code"`: sai mã hai lớp |
| `siem_oidc_refresh_total{result}` | `ok`, `rejected`, `unavailable` |
| `siem_tls_cert_not_after_seconds{port}` | hạn của lá đang dùng |
| `siem_ingest_http_requests_total{code,protocol}` | thêm nhãn `protocol`: `lines`, `hec`, `otlp` |
| `siem_ingest_udp_packets_total{result}` | `taken`, `queue_full`, `kernel`, `undeclared`, `empty`; `failed` là gói đã đếm `taken` mà Kafka từ chối hẳn. `siem_ingest_auth_rejected_total{door="syslog_udp"}` đếm theo lý do |
| `siem_syslog_tcp_connections` | kết nối đang mở của cổng syslog TCP thường; `door="syslog_tcp"` ở các số bị từ chối và bị cắt |
| `siem_audit_export_lag_rows` | dòng chưa chép |

Log: token, mật khẩu, mã TOTP, refresh token và `client_secret` không bao giờ vào log; nội dung bản ghi cũng không.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `auth`: đăng nhập, phiên, khoá API | thêm bước mã, `MustEnroll`, khẩn cấp, OIDC, hỏi lại | 47, 48, 51–53 |
| `api.Route.FirstPassword` | đổi tên `Setup` | 47 |
| `ingest/gateway.go` `loadTLS` | chuyển sang `platform/tlsconf`, dùng chung với `api` | 49, 50 |
| `ingest/http.go` | tách lõi và giao thức (`protocol.go`, `linesproto.go`, `gzip.go`); hành vi `/ingest` giữ nguyên trừ việc nhận gzip; bài 08, 11, 14 của giai đoạn 1 thêm một dòng nói mã đã đổi | 54 |
| `scripts/certs.sh`, `deploy/single` | CA giới hạn tên; gắn thư mục `certs/public` | 49 |
| `source.Table` | thêm `Addresses`; bản chụp cũ không có thì rỗng | 57 |
| `contract.Scope` | cờ bỏ nguồn `audit` | 60 |

Mỗi ticket tự xanh. Quay lui: migration có `Down`; TLS tắt bằng cách bỏ `api.tls_cert`; cổng syslog thường tắt khi bỏ địa chỉ.

## 9. Test

Tên test ở ticket là tên sẽ viết. Ngoài chúng:

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| Đoán mã không giới hạn bằng cách xen mật khẩu | `TestTOTP_PasswordDoesNotResetCount_T61` | 47 |
| Không báo lệch giờ cho mã tương lai | `TestTOTP_FutureCodeNotRevealed` | 47 |
| CA không ký được tên lạ | `TestCA_CannotSignOtherNames` chạy `certs.sh` thật rồi kiểm bằng `crypto/x509` | 49 |
| Thay CA không lúc nào làm bên gửi mất tin | `TestRenewCA_SendersKeepTrust_T64` chạy `renew-ca.sh` thật với compose giả, hỏi `openssl verify` sau mỗi bước | 49 |
| Gia hạn lá bằng cách xoá tệp vẫn chạy khi tệp là liên kết | `TestSetup_LeafRenewal` | 49 |
| Cổng web không nhận quá trần kết nối | `TestAPI_ConnectionLimit_T22` | 49 |
| Tệp mới hỏng, khoá không khớp, ghi dở | `TestTLS_BadNewFileKeepsOld` | 50 |
| Đổi chứng chỉ lúc cổng đang chạy không cắt kết nối đang mở | `TestWatcher_OpenConnSurvivesReload`, `TestIngest_ReloadsCertificate_T21` | 50 |
| Cấp lại bằng `setup.sh` trên container thật: cả ba cổng đổi, không container nào khởi động lại, `siem.cert_status` mang hạn mới | `make single-check` | 50 |
| Ngưỡng của sự cố chứng chỉ | `TestCertsJob_Thresholds`, kịch bản `chung-chi` của bài diễn tập | 50 |
| Lá không sống lâu hơn CA | `TestCertsIssue_NeverOutlivesCA` | 50 |
| Hai yêu cầu cùng làm mới | `TestOIDC_ConcurrentRefreshKeepsSession` với nhà cung cấp giả xoay token | 53 |
| Địa chỉ IPv4-mapped khớp dải IPv4, dải hẹp nhất thắng | `TestUDP_NarrowestWins`, `TestAddressIndex_NarrowestWins` | 57 |
| Địa chỉ lạ bị đóng, đếm, nhớ có trần | `TestSyslogTCP_UndeclaredAddress_T35`, `TestUndeclared_Bounded_T35`, `TestStore_Undeclared_T35` | 57 |
| Không khai được dải quá rộng | `TestParseCIDR_T35`, `TestStore_Addresses_T35`, `FuzzParseCIDR` | 57 |
| Nhãn danh tính yếu ở ba trang | `TestSource_WeakIdentityShown` | 57 |
| Bản sao lệch sau khi khai khôi phục | `TestAudit_VerifyAfterRestore` | 60 |
| Mẫu collector có đệm đĩa, thử lại mãi, lô dưới trần, không mang token (không cần Docker) | `TestSamples`, `TestRsyslog_INV01`, `TestVector_INV01`, `TestFluentBit_INV01`, `TestOTel_INV01` | 59 |
| Trang nguồn hiện đúng mẫu theo loại nguồn | `TestWeb_Source_Samples` | 59 |
| Bốn collector thật, Kafka cắt 5 phút, đổi token, 0 dòng mất | `TestE2E_Collectors_INV01` (`make collectors-test`) | 59 |
| rsyslog bị `kill -9` giữa lúc đọc rồi chạy lại, không mất cả lô (trần 50 dòng) | `TestE2E_Collectors_RsyslogKill_INV01` (`make collectors-test`) | 59 |

## 10. Phương án đã loại

| Phương án | Vì sao không |
|---|---|
| Phiên có cờ "chờ mã" thay cho bảng bước chờ | một câu quên xét cờ là vào được bằng mật khẩu không; phiên chờ đẩy phiên thật ra khỏi trần |
| `state`, `nonce`, PKCE trong cookie mã hoá | không dùng một lần được nếu không có chỗ nhớ |
| Mỗi phiên một refresh token | Dex huỷ token của lần đăng nhập trước, nên thiết bị thứ hai đá thiết bị thứ nhất |
| Đóng phiên khi nhà cung cấp trả 500 | database của Dex chết thì mọi người bị đá ra, mà đăng nhập lại cũng cần Dex |
| Chuyển cổng UDP bằng `SO_REUSEPORT` để khởi động lại không mất gói | compose tạo lại container thì dừng bản cũ trước; nó còn cho tiến trình thứ hai cùng UID bám cổng mà không báo gì |
| Hàng đợi UDP 32 MiB | trần 8 MiB đã chốt cho mọi nguồn; tăng khi số đo trên mã thật đòi |
| Đếm gói nhân bỏ bằng `/proc/net/udp`, `RcvbufErrors` hay `SO_RXQ_OVFL` | lần lượt: phải phân tích chữ; tính cả không gian mạng; không thấy gói bỏ ở đuôi hàng |
| Làm mới trong một goroutine nền cho mọi phiên | gọi nhà cung cấp cho cả phiên không ai dùng; nhiều `api` phải giành việc |
| Chỉ nhớ lần làm mới trong bộ nhớ tiến trình | hai `api` làm mới cùng token xoay vòng và đóng phiên của nhau |
| Báo lệch giờ cho cả mã tương lai | lộ mã sẽ dùng được sau vài phút |
| Chứng chỉ đọc lại bằng `inotify` | thư viện ngoài, và đổi tên qua thư mục gắn vào container không phải lúc nào cũng báo |
| `protojson` cho OTLP JSON | đọc `traceId` hex như base64, không lỗi |
| UDP chặn khi Kafka nghẽn | một nguồn ồn làm mất gói của mọi nguồn |
| So bản sao bằng tệp Parquet trên kho đối tượng | cần khoá giải mã, khoá đó không nằm trên máy; đọc được qua khôi phục |
| Lưu `subject` theo email | email đổi và cấp lại được |

## 11. Nợ và việc còn mở

- **TD-61:** mã hai lớp không chống được trang giả chuyển tiếp (G3A-2); trả khi làm WebAuthn.
- **TD-62:** `siemctl audit verify` so với bản trong ClickHouse; bản trên kho đối tượng chỉ so được sau khi khôi phục. Kẻ có root sửa cả PostgreSQL lẫn ClickHouse thì chỉ bài khôi phục mới lộ.
- **TD-71:** trang sức khoẻ chỉ nhận ra kho đối tượng nằm ở đúng máy này (mục 3.13).
- **TD-63:** bật OIDC rồi, người chưa nối vẫn giữ khoá API cũ cho tới khi hết hạn. Trang sức khoẻ kể tên.
- **TD-64:** với Dex, người bị gỡ ở nhà cung cấp giữ phiên tới 12 giờ (mục 3.7).
- Entra, Google, Keycloak chưa thử.

## 12. Cần ddevtk xem

- Với Dex, gỡ một người không đóng phiên của họ trong 15 phút như đã chốt ở G3A-13 (mục 3.7). Cách khác: đóng khi nhà cung cấp trả lỗi quá 1 giờ, đổi lại Dex hỏng lâu thì mọi người bị đá ra.
- Tài khoản khẩn cấp đăng ký TOTP sẵn lúc tạo, và không có khoá API (mục 3.2).
- Luật đi kèm mới `do-mat-khau-siem-go` (mục 3.13).
- Khai khôi phục bằng `siemctl audit restored`; không khai thì `verify` báo đỏ (mục 3.13).
- Hai thư viện mới ngoài thứ đã chốt: `rsc.io/qr` cho mã QR, kiểu OTLP bản `slim`.
- rsyslog vẫn nằm trong bốn mẫu dù mất dòng khi bị `kill -9` lúc siem-go đang từ chối (mục 3.0); ba bên kia không mất. Ticket 59 tìm ra gốc và chặn được bằng `maxSubmitAtOnce="1"` (mục 3.12); thay vào đó mẫu rsyslog không `fsync`, nên nó yếu hơn khi máy gửi mất điện.
