# Giai đoạn 3B: Nội dung đi kèm, cài bằng một lệnh

**Trạng thái:** Nháp để grill. Ngày 30/12/2026 đã soát mục 2 theo mã của 3A và thêm câu G3B-12. Chưa có mã.

**Cần xong trước:** 3A (web, người dùng, tìm kiếm, vòng đời luật). **ADR:** [0008](../adr/0008-goi-noi-dung-co-chu-ky.md), [0019](../adr/0019-web-html-template.md), [0022](../adr/0022-luat-tuc-thoi-doc-kafka.md), [0023](../adr/0023-ban-chup-nguon-va-token.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md), [0032](../adr/0032-cai-xong-la-dung-duoc.md), [0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md), [0034](../adr/0034-hanh-vi-va-tep-luat.md), [0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md). **Tag khi xong:** không có tag riêng; `v0.3.0` gắn sau 3C.

## 1. Xong thì bạn làm được gì

- Gõ một lệnh trên máy trống, 30 phút sau có siem-go chạy, có dashboard hiện số, có luật đang chạy.
- Nhìn một IP là thấy nước, thành phố, nhà mạng. IP nằm trong danh sách xấu thì có cảnh báo trong 30 giây, kể cả khi nó đã ghé qua ba ngày trước.
- Thêm một loại log mới bằng một tệp YAML, không build lại.
- Giữ luật trong Git, kiểm và đẩy lên bằng `siemctl`.

Đây là lúc siem-go ngang nano bản mở khi dùng hằng ngày, trừ một chỗ: 20 parser so với 64. 3C và giai đoạn 4 làm nó khó chết hơn, không thêm tính năng.

Kết quả trong mọi khối lệnh của tệp này là **dự kiến**, chưa chạy.

```sh
./siemctl install
#   máy: 20 luồng, 38 GB RAM, đĩa trống 30 GB     đạt (dưới 100 GB: chỉ giữ được ít ngày)
#   đồng hồ, cổng 8444 8086 6514, Docker          đạt
#   sinh bí mật, chứng chỉ, tạo bảng              xong
#   phiên bản đang chạy                           v0.3.0-dev, đúng bản vừa cài
#   gửi sự kiện thử                               tìm thấy sau 3 giây
#   mở https://127.0.0.1:8086, tài khoản admin, mật khẩu in một lần ở đây

siemctl source create web-01 --parser linux-auth  # rồi: siemctl token create web-01, in token một lần
siemctl lookup enable ip_xau_drop                 # in điều khoản của nguồn, hỏi đồng ý, rồi tải
siemctl rule validate ./luat/                     # 31 tệp, 0 lỗi
siemctl rule test ./luat/dang-nhap-la.yaml        # mẫu phải khớp 2/2, mẫu không khớp 3/3
siemctl rule sync ./luat/                         # thêm 1 (chỉ ghi nhận), sửa 0, bỏ 0
siemctl parser test hang-la.yaml                  # sáu cổng: đạt 5, hỏng 1 (cổng 4: thiếu giờ)
```

## 2. Hôm nay có gì

| Có trong mã | Còn thiếu |
|---|---|
| `internal/normalize/parsers`: interface `Parser`, ba parser viết bằng Go (`syslog5424`, `syslog3164`, `sshd`) | Parser khai báo. Thêm loại log là phải build lại (TD-09) |
| `internal/normalize/normalize.go`: `Process` là hàm thuần, `recover` từng dòng, trường hệ thống ghi sau parser (T-19), parser lỗi thành Base Event | Không che bí mật; không làm giàu. Nguồn chọn parser trong PostgreSQL (từ 1.1), nhưng tên parser chỉ nhận ba cái đã viết |
| `internal/normalize/ocsf`: struct cố định, bốn lớp (0, 3002, 2004 cho tín hiệu của luật, 6003 cho kiểm toán) | Tiến trình, HTTP, DNS, tệp, vị trí, nhà mạng |
| `internal/normalize/testdata/sshd.in` và `sshd.golden.json`: 23 dòng, kết quả đúng | Mẫu cho mọi loại log khác |
| Bảng `siem.events` có sẵn cột `src_country`, `dst_ip`, `process_cmd_line`, `http_url`, `dns_query`… | Chưa parser nào điền các cột đó |
| `api/proto/siem/alert/v1`: `Alert` có `signal_id`, `signal_ids`; topic `alert` đã tạo. Tín hiệu đã được ghi thành sự kiện vào `events.norm` | Chưa ai ghi vào topic `alert` |
| Nhận qua HTTP (`/ingest`, có gzip), HEC, OTLP, syslog TCP (mTLS hay không mã hoá) và UDP; `deploy/collectors/` có mẫu cho rsyslog, Vector, Fluent Bit, OpenTelemetry Collector | Mẫu cho Windows |
| Web: cảnh báo, tìm kiếm, sự kiện, luật, ngoại lệ, nguồn, sức khoẻ, người, kiểm toán, kênh; người và vai trò, mã hai lớp, OIDC (chưa bật được ở kiểu một máy, TD-67), khoá API | Dashboard, độ phủ, hồ sơ, trang việc cần làm |
| Ngôn ngữ truy vấn 16 lệnh, câu tìm chạy nền. 95% số câu của bộ thử xong trong 3,30 giây trên 86 triệu sự kiện, mục tiêu dưới 3 giây ([số đo](../nghien-cuu/2026-12-28-do-tim-kiem.md)) | Bảng tra trong truy vấn |
| Luật nằm trong PostgreSQL, có phiên bản, bốn chế độ, ngoại lệ, sức khoẻ, thử trên dữ liệu cũ | Luật tức thời đọc Kafka; dò lùi theo danh sách mới |
| `internal/loggen`: `sshd`, nginx, Sysmon dạng JSON, tường lửa CEF; bốn kịch bản tấn công có đáp án | Windows Security, DNS; kịch bản khớp với kho luật |
| `Dockerfile` và image `scratch`; `deploy/single/`: `setup.sh` sinh bí mật, CA, chứng chỉ; `up.sh` bật theo thứ tự và chờ khoẻ; `renew-ca.sh` thay CA; unit của systemd cho sao lưu, khôi phục thử, chuông canh | Tất cả là bash, chạy từ bản chép của repo; chưa kiểm máy trước khi cài, chưa có một lệnh cho máy trống |
| `scripts/single-upgrade.sh`: dựng image, chép bản mới, `migrate up`, đổi con trỏ `current`, chờ sẵn sàng; giữ ba bản để quay lui bằng tay | Tự quay lui khi hỏng; sao lưu trước khi nâng |
| `siemctl`: `migrate`, `install timezone`, `source`, `token`, `apikey`, `role`, `user`, `audit`, `retention`, `reconcile`, `archive`, `backup`, `restore`, `query`, `rule validate`, `rule status`, `issues`, `notify`, `smoke` | `install` cho máy trống, `doctor`, `upgrade`, `parser`, `lookup`, `rule test`, `rule diff`, `rule sync` |
| `content/rules/`: ba luật; image mang theo thư mục này | Parser, bảng tra, dashboard, giấy phép và tác giả từng tệp |

Chưa có gói `match`, `lookup`, `enrich`, `content`, `sigma`, `dashboard`.

## 3. Làm và không làm

**Làm:**

- Bộ chạy parser bằng YAML, 20 parser, GeoIP, bảng tra, luật tức thời, dò lùi, kho luật có bộ dịch Sigma.
- Sáu trang có sẵn, trang tự tạo, độ phủ ATT&CK, hồ sơ máy, người và IP.
- Bộ cài, nâng cấp, `doctor` cho kiểu cài `single`, thay các script bash đang có và tiếp quản được bản cài hằng ngày.
- Trả nợ: TD-09, TD-34 và TD-39 (3B.1).

**Không làm:**

- Nâng cấp mà không gián đoạn: 3C. Ở đây `upgrade` dừng `ingest` vài giây; bên gửi phải gửi lại.
- Cài không cần mạng, cài kiểu `cluster`: 5.2. Mật mã giữa siem-go với Kafka, ClickHouse, PostgreSQL: 5.1.
- Sinh nháp parser từ dòng lạ: 6.10. Chuẩn hoá lại log cũ bằng parser mới: 6.4.
- Chuỗi bước, điểm rủi ro: 6.2. Báo cáo gửi theo lịch: 6.5. Connector đám mây: 6.3.
- Gói nội dung ký rời: sau 1.0 ([ADR-0008](../adr/0008-goi-noi-dung-co-chu-ky.md)).
- Đo AI giúp người trực được bao nhiêu: chưa có khối nào, không tính vào tiêu chí thoát.

## 4. Đi theo một ví dụ

Máy `web-01` gửi một dòng lúc 10:05:07 giờ Việt Nam. Danh sách `ip_xau` vừa lên bản 8 lúc 10:00, bản này thêm dải `45.9.1.0/24`.

```text
<86>Dec 23 10:05:07 web-01 sshd[811]: Failed password for invalid user admin from 45.9.1.2 port 51234 ssh2

normalizer
  che bí mật (T-39)        → tìm "password=", "password:"; dòng này có "password for" → không che
  nguồn web-01             → parser linux-auth, bản chụp số 12
  đọc: syslog              → time 10:05:07 +07:00 (múi giờ của nguồn), host web-01, app sshd
  ca "sshd-xac-thuc" khớp  → kq=Failed, user=admin, ip=45.9.1.2, port=51234
                             ca sau không thử nữa
  ghi                      → class_uid 3002, status_id 2, user.name admin, src_endpoint.ip 45.9.1.2
  GeoIP                    → DE, Berlin, 52,52 / 13,405, AS61317, geo_version dbip-2026-12
  trường hệ thống          → event_id, source_id, parser linux-auth, parser_version 1.0.0
                           → ghi events.norm, chờ Kafka xác nhận
event-sink                 → siem.events (như mọi sự kiện)
matcher, 10:05:08
  luật tức thời của lớp 3002 → 4 luật; 3 luật không khớp
  luật "ip-xau-dang-nhap"    → lookup ip_xau: khớp 45.9.1.0/24, bản 8
                             → ghi topic alert một tín hiệu, chép kèm dòng đã khớp
jobs, 10:05:09
                           → ghi tín hiệu vào events.norm, nguồn "findings"
                           → ngoại lệ: không; đang nguội: không → một cảnh báo, một thông báo
dashboard, lần vẽ kế tiếp  → ô "đăng nhập hỏng theo quốc gia": DE +1

dò lùi, bắt đầu 10:00 khi bản 8 sẵn sàng
  mục có ở bản 8, không có ở bản 7  → 45.9.1.0/24
  quét 30 ngày, mỗi lần một ngày     → 20/12: 2 sự kiện
                                    → một cảnh báo "phát hiện muộn", nối tới 2 sự kiện đó
```

Nhánh không chạy: Base Event (có ca khớp), bỏ dòng, trần tín hiệu của luật, báo "định dạng đổi". Vị trí và nhà mạng ở trên là kết quả tra thật trên tệp DB-IP Lite tháng 12/2026.

## 5. Các lát, theo thứ tự làm

Giai đoạn này lớn nhất kế hoạch: 10 khối, dự kiến 51 ticket. Vì vậy chia bốn đợt; hết mỗi đợt là một chỗ dừng được (câu G3B-1).

| Đợt | Hết đợt thì có | Ticket |
|---|---|---|
| A. Dùng được | Cài một lệnh, năm parser gốc, GeoIP, bốn trang, 12 luật theo lịch | 22 |
| B. Bắt ngay | Luật tức thời, danh sách IP xấu, đủ 30 luật, trang thử parser | 11 |
| C. Đủ kho | Thiết bị mạng, kho Sigma, độ phủ ATT&CK, hồ sơ, nâng cấp | 11 |
| D. Lùi được | Dò lùi, "lần đầu thấy", 6 parser cuối, tự tạo trang trên web | 7 |

| Khối | Lát | Cần trước | Số ticket |
|---|---|---|---|
| 3B.10 | A1. Bộ cài tối thiểu: kiểm máy, bí mật, chứng chỉ, bảng, quản trị, sự kiện thử | 2.6, 3A.1, 3A.6 | 3 |
| 3B.1 | A2. Bộ chạy khai báo, `sshd` chuyển sang YAML, F-05, fuzz | 1.5 | 3 |
| 3B.1 | A3. Bản chụp parser, sáu cổng, lệnh `parser`, che bí mật, bốn bước xử lý | A2, 1.2 | 3 |
| 3B.2 | A4. Linux auth và sudo, nginx, Apache, Windows Security, Sysmon | A3 | 3 |
| 3B.3 | A5. Bộ đọc MMDB, cột mới, thay tệp khi đang chạy | A2 | 3 |
| 3B.7 | A6. Tệp luật, `rule validate/test/diff/sync`, thư mục `content/`, F-22 | 3A.5 | 2 |
| 3B.9 | A7. Chạy mẫu thô qua parser thật, phá parser trong CI, 12 luật đầu | A4, A6 | 2 |
| 3B.8 | A8. Ô, SVG, bốn trang có sẵn | 3A.4, 3A.6 | 3 |
| 3B.4 | B1. `matcher`, topic `alert`, `jobs` đọc `alert` | A6 | 3 |
| 3B.5 | B2. Bảng tra, lệnh `lookup`, đưa xuống ClickHouse, tải danh sách | B1 | 4 |
| 3B.9 | B3. Đủ 30 luật, kịch bản mới, đo báo sai | B1, B2 | 2 |
| 3B.1 | B4. Trang thử parser, báo khi định dạng đổi | A3, 3A.6 | 2 |
| 3B.2 | C1. CEF, LEEF, FortiGate, pfSense, Suricata, BIND, dnsmasq, DHCP, auditd | A3 | 3 |
| 3B.7 | C2. Bộ dịch Sigma, báo cáo dịch, kho luật nháp | A4, A6 | 3 |
| 3B.8 | C3. Trang mạng và Windows, độ phủ ATT&CK, hồ sơ (lần đầu thấy bổ sung ở D1) | A8, C1 | 2 |
| 3B.10 | C4. `upgrade`, `doctor`, bản cài thử, trang việc cần làm | A1 | 3 |
| 3B.6 | D1. Dò lùi, "lần đầu thấy" | B2 | 3 |
| 3B.2 | D2. IIS, PostgreSQL, MySQL, Docker, Kubernetes audit, CloudTrail | A3 | 2 |
| 3B.8 | D3. Tự tạo trang trên web, biến, chia sẻ, xuất nhập | A8 | 2 |

**Mệt thì bỏ đợt D trước.** Mất: IP xấu vừa thêm không được tìm ngược; không có luật "chưa từng thấy"; CloudTrail (42 luật Sigma) và Kubernetes vào kho dạng Base Event; trang của mình phải viết bằng tệp YAML. Khi đó nửa sau của bài thử số 2 ở mục 7 chưa đạt, nên ghi nợ TD-xx và chưa coi là xong 3B. Giai đoạn 6 cũng phải chờ: 6.2 dùng "lần đầu thấy", 6.3 dùng parser CloudTrail.

### 3B.1 Parser khai báo

**Việc:** chạy parser viết bằng YAML, đổi khi đang chạy, không mất log. Chuyển `sshd` sang dạng này và trả TD-09. Hai nợ nữa trả cùng chỗ:

- **TD-39:** hôm nay dòng `sshd` đọc được mà không phải đăng nhập cũng mang `parse_error = syntax`, nên bản cài hằng ngày báo một nửa số dòng là hỏng. Cần một giá trị riêng cho "đọc được, chưa có lớp OCSF". Đó là hợp đồng dữ liệu, nên có ADR trước, và phải xong trước khi báo "định dạng đổi" dựa vào con số này.
- **TD-34:** `Input` viết lại ở đây, nên trường giữ dòng gốc đổi sang `logging.RawLine`.

 Mỗi parser qua sáu cổng mới được chạy. Che bí mật. Báo khi một nguồn đổi định dạng.

**Chỗ chạm:** `internal/normalize/decl` (mới: biên dịch và chạy), `internal/normalize/parsers` (mỗi định dạng một bộ đọc), `internal/normalize/ocsf` (thêm đối tượng), `content/parsers/`, bảng `parsers`, `parser_versions`, `source_format_stats`, lệnh `siemctl parser`, trang "Parser". Xoá `parsers/sshd`.

**Hợp đồng.** Tập thao tác **đóng**. Không biến, không vòng lặp, không biểu thức, không gọi hàm:

| Nhóm | Thao tác |
|---|---|
| Đọc, nối tối đa ba bộ (`read: [syslog, cef]`) | `syslog`, `json`, `kv`, `csv`, `cef`, `leef`, `windows_event` |
| Chọn ca: ca đầu tiên khớp thì dừng | `regex`, `eq`, `in`, `prefix`, `exists` |
| Đổi giá trị | `map` (bảng đổi), `as: ip, port, int, time, lower, basename, url_decode`, `split` |
| Ghi | `from`, `const`, `class`, `activity` |
| Bốn bước của ADR-0032 | `drop`, `mask`, `split_array`, `sample` |
| Dùng lại | `include`: lấy các ca của parser khác, một tầng |

`linux-auth` gồm các ca của `sshd` và `sudo`, vì một máy Linux gửi cả hai qua cùng một kết nối. Tệp `sshd` đầy đủ:

```yaml
id: sshd
version: 1.0.0            # đầu ra y hệt bản viết bằng Go, nên không tăng số
author: siem-go
license: MIT
read: [syslog]            # cho ra: time, host, app, msg
cases:
  - name: xac-thuc
    when: {field: msg, regex: '^(?P<kq>Accepted|Failed) (?P<cach>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)(?: (?P<ban>ssh\d?))?(?:: .*)?$'}
    class: 3002
    activity: 1
    set:
      status_id:             {from: kq, map: {Accepted: 1, Failed: 2}}
      severity_id:           {from: kq, map: {Accepted: 1, Failed: 2}}
      auth_protocol:         {from: cach}
      user.name:             {from: user, keep_empty: true}
      src_endpoint.ip:       {from: ip, as: ip}          # không phải IP: cả dòng thành Base Event
      src_endpoint.port:     {from: port, as: port}
      dst_endpoint.hostname: {from: host}
      service.name:          {from: app}
      metadata.product.name: {const: OpenSSH}
      unmapped.ssh_version:  {from: ban}
  - name: sai-ten-nguoi-dung
    when: {field: msg, regex: '^Invalid user (?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)$'}
    class: 3002
    activity: 1
    set:
      status_id:             {const: 2}
      severity_id:           {const: 2}
      user.name:             {from: user, keep_empty: true}
      src_endpoint.ip:       {from: ip, as: ip}
      src_endpoint.port:     {from: port, as: port}
      dst_endpoint.hostname: {from: host}
      service.name:          {from: app}
      metadata.product.name: {const: OpenSSH}
core: [user.name, src_endpoint.ip]    # mất trường này thì báo "định dạng đổi"
samples: samples/sshd.ndjson          # dòng thô, sự kiện đúng, nguồn và giấy phép của dòng
```

- Khoá YAML lạ, trường OCSF lạ, tên nhóm regex không có: lỗi lúc biên dịch, chỉ đúng dòng.
- `decl.Compile(src []byte) (*Program, error)`. `Program` bất biến, dùng chung giữa nhiều goroutine, thoả interface `Parser` sẵn có.
- Parser đi kèm nằm trong binary, không chép vào PostgreSQL. Bảng `parsers` chỉ giữ parser người dùng thêm hoặc bản sao đã sửa, mỗi bản một dòng trong `parser_versions` kèm kết quả sáu cổng.
- **Sáu cổng** của ADR-0032 chạy bằng máy. Cổng 4 kiểm ba điều: đổi chỗ IP nguồn và đích trong mẫu thì kết quả đổi theo đúng chỗ; giờ và loại hành động khác nhau khi mẫu khác nhau; 50 dòng rác ra 50 Base Event. Cổng 5: ít nhất 80% số IP, tên người dùng, tên máy đọc được trong mẫu phải nằm ở một trường nào đó.
- **Che bí mật chạy trước parser**, trên cả dòng. Nhờ vậy `raw_data`, `unmapped` và mọi trường đều đã che, không sót chỗ nào. Chỉ thay phần giá trị bằng `***` nên JSON và khoá=giá trị vẫn đọc được. Sự kiện có cờ `siem.masked`. `event_id` đã tính ở `ingest` trên dòng gốc nên không đổi.
- `sample` chọn theo `event_id`, không theo số ngẫu nhiên: đọc lại Kafka thì vẫn giữ đúng những dòng cũ. `drop` và `sample` có bộ đếm theo nguồn, hiện ở trang nguồn.
- `split_array` ra nhiều sự kiện từ một dòng, nên mỗi sự kiện con cần `event_id` riêng: băm của `siem-v2`, `split`, `event_id` của dòng, số thứ tự phần tử. Công thức có từ khối 0.2 (ADR-0036 mục 1).
- **Báo định dạng đổi:** `jobs` mỗi 5 phút đếm theo nguồn: dòng không hiểu, dòng có khoá lạ, dòng thiếu trường `core`. So một giờ vừa qua với bảy ngày trước. Trường `core` từ trên 90% tụt dưới 50% thì báo, **kể cả khi không có khoá lạ nào** (ý 7 của báo cáo AiSOC). Báo một lần khi vào trạng thái, một lần khi ra; dưới 200 dòng thì ghi "chưa đủ mẫu".

**Khi hỏng:**

- PostgreSQL chết: chạy tiếp bằng bản chụp trên đĩa. Bản chụp mới có một parser không biên dịch được: riêng parser đó giữ bản cũ, có báo động.
- Parser panic: dòng đó vào `ingest.raw.dlq`, không vào kho, như mã hiện nay; có báo động vì đó là lỗi của siem-go.
- Che nhầm: dòng gốc chỉ còn trong Kafka, tối đa 72 giờ. **Yếu hơn việc giữ nguyên gốc**, đổi lấy việc mật khẩu không nằm trong kho.
- Topic lỗi giữ dòng **chưa che** 14 ngày. Chỉ quản trị đọc được, và số dòng ở đó thường là 0.
- Bí mật viết theo dạng lạ, hay đã mã hoá base64, thì không bị che. Trang nguồn nói rõ "che theo mẫu, không phải che hết".

**Test:**

- `TestDecl_SshdGolden`: 20 dòng cũ ra đúng từng byte như `sshd.golden.json`, trừ `parse_error` của những dòng thuộc TD-39.
- `TestDecl_SwapUnderLoad_INV11` (ca nano số 2): đổi parser 200 lần khi đang có tải; số sự kiện vào bằng số dòng gửi.
- `TestDecl_DottedKeyConflict` (ca nano số 3): một dòng có cả `"a.b"` và `a: {b: 1}`; dòng đó giữ cả hai trong `unmapped`, dòng khác trong lô không đổi.
- `TestDecl_NaiveTime` (ca nano số 23): giờ không kèm múi lấy theo nguồn; lệch 30 phút trở lên so với giờ nhận thì có báo động.
- `TestMask_AllSurfaces_T39`: `password=abc123` và `Authorization: Bearer …` không còn ở `raw_data`, `ocsf_json`, `unmapped`, `events.norm`.
- `TestFormatDrift_CoreGone` và `TestFormatDrift_NoFlap`: báo đúng một lần, không kêu khi chỉ thêm khoá lạ một dòng.
- `FuzzDeclCompile`, `FuzzDeclRun_T09`: YAML bất kỳ, dòng bất kỳ; không panic, không quá trần.

**Bài học Go:** biên dịch cấu hình thành closure. Đọc YAML một lần ra `[]func(*khung) error`, lúc chạy chỉ gọi hàm, không đọc lại cấu hình; giống dựng sẵn chuỗi middleware lúc NestJS khởi động. `atomic.Pointer` để đổi cả tập parser. `recover` đặt đúng một chỗ quanh từng dòng.

**Xong khi:** `go test -bench Parser` cho thấy bản khai báo không chậm quá 10% (F-05), và `internal/normalize/parsers/sshd` không còn.

### 3B.2 Khoảng 20 parser

**Việc:** viết 20 parser phủ sáu nhóm của ADR-0032. Thứ tự theo số luật chúng mở ra và mức hay gặp. Số luật đếm trên [bản phát hành r2026-07-01 của SigmaHQ](https://github.com/SigmaHQ/sigma/releases/tag/r2026-07-01), 3.302 tệp luật, ngày 23/12/2026.

| Lát | Parser | Luật Sigma mở ra |
|---|---|---|
| A4 | Sysmon | 2.038, hơn nửa kho |
| A4 | Windows Security | 141, và phần tạo tiến trình khi máy không có Sysmon |
| A4 | nginx, Apache | 83 (chung với IIS) |
| A4 | Linux auth và sudo | 20 |
| C1 | auditd; BIND, dnsmasq, DHCP | 28; 10 |
| C1 | CEF, LEEF, FortiGate, pfSense, Suricata | 8, nhưng là phần lớn thiết bị mạng |
| D2 | CloudTrail, Kubernetes audit | 42; 9 |
| D2 | IIS, PostgreSQL, MySQL, Docker | 1, ngoài phần web đã tính |

**Chỗ chạm:** `content/parsers/*.yaml`, `content/parsers/samples/`, `internal/normalize/parsers/winevent` (mới), `internal/normalize/ocsf` (lớp 1001 tệp, 1007 tiến trình, 4001 mạng, 4002 HTTP, 4003 DNS, 4004 DHCP, 6003 API).

**Hợp đồng:**

- Mọi trường của `EventData` không có chỗ trong OCSF thì vào `unmapped.<tên gốc>`, giữ đúng tên của Windows. Bộ dịch Sigma dựa vào điều này.
- Mỗi parser khai danh sách trường nó sinh ra; CI kiểm danh sách đó với mẫu. Luật và bộ dịch Sigma chỉ được dùng trường có trong danh sách.
- Dòng mẫu chỉ lấy từ bốn chỗ, ghi nguồn cạnh từng dòng: `loggen`; log của chính máy thử, đã thay tên và IP; tự viết theo tài liệu định dạng của hãng; bộ dữ liệu mở có giấy phép cho chép, như [Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT) và [attack_data](https://github.com/splunk/attack_data) (Apache-2.0).
- Không dùng [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0), không chép dòng mẫu trong tài liệu hãng, không chép mẫu của nano.

**Khi hỏng:** loại sự kiện chưa có ca vẫn vào kho nguyên văn (INV-04). Hãng đổi định dạng thì 3B.1 báo.

**Test:** `TestContentParsers_F21` chạy mọi mẫu của mọi parser qua sáu cổng, thiếu mẫu là đỏ. `TestWinEvent_XML` đọc sự kiện 4624, 4625, 4688, 4720, 1102 và Sysmon 1, 3, 11, 13, 22. `FuzzWinEvent_T09` cho bộ đọc XML.

**Bài học Go:** `encoding/xml` đọc theo luồng bằng `Decoder.Token`, và vì sao không dùng `Unmarshal` cho dữ liệu người lạ gửi. `testing.T.Run` cho mỗi tệp mẫu một ca.

**Xong khi:** `siemctl parser list` in 20 dòng, dòng nào cũng "6/6 cổng", và nguồn Windows thật có dưới 5% sự kiện là Base Event.

### 3B.3 GeoIP và nhà mạng

**Việc:** tra nước, thành phố, toạ độ, nhà mạng cho IP nguồn và IP đích lúc chuẩn hoá, ghi vào sự kiện. Tự viết bộ đọc tệp MMDB. Thay tệp khi đang chạy.

**Chỗ chạm:** `internal/enrich` (mới), `internal/enrich/mmdb` (mới), `internal/normalize`, `api/proto` (`Columns`), migration của `siem.events`, `internal/sink/row`, `siemctl content update geoip`.

**Hợp đồng.** Chỉ thêm cột:

```sql
-- mỗi dòng dưới có cả bản dst_
src_country LowCardinality(String),      -- cột này đã có
src_city    LowCardinality(String),
src_asn     UInt32,
src_as_org  LowCardinality(String),
src_lat     Nullable(Float32),           -- thiếu là NULL, vì 0,0 là một điểm có thật
src_lon     Nullable(Float32),
-- một cột chung
geo_version LowCardinality(String)       -- "dbip-2026-12"
```

- Trong OCSF: `src_endpoint.location.{country,city,lat,long}` và `src_endpoint.autonomous_system.{number,name}`, có trong [lược đồ 1.10.0](https://schema.ocsf.io/1.10.0/objects/network_endpoint).
- Địa chỉ nội bộ, loopback, link-local: không tra, để trống.
- Đã đọc thử tệp DB-IP Lite tháng 12/2026: thành phố 119,5 MB, 14 triệu nút, bản ghi 28 bit; nhà mạng 9,3 MB, bản ghi 24 bit. Bộ đọc phải nhận cả 24, 28 và 32 bit theo [đặc tả MMDB](https://maxmind.github.io/MaxMind-DB/), và có trần độ sâu, vì đặc tả nhắc con trỏ lồng nhau có thể nở rất to.
- Đọc cả tệp vào RAM, không dùng `mmap`. Lý do: tệp `mmap` bị cắt ngắn khi đang đọc thì tiến trình nhận SIGBUS và chết; mặc định Go không `recover` được lỗi này. Cái mất: khoảng 130 MB mỗi `normalizer`, gấp đôi trong vài giây lúc đổi tệp.
- Trang nào hiện vị trí thì có dòng liên kết về DB-IP, đúng [điều khoản CC BY 4.0](https://db-ip.com/db/lite.php). MaxMind cùng định dạng: người dùng trỏ `enrich.geoip.city_file` tới tệp của mình.

**Khi hỏng:** tệp thiếu, bị cắt đôi, hoặc số dải giảm quá nửa: giữ tệp cũ; không có tệp cũ thì để trống. Sự kiện vẫn đi tiếp, trang sức khoẻ báo đỏ (INV-15). Tệp cũ hơn 60 ngày thì nhắc.

**Test:** `TestMMDB_Known` tra 30 địa chỉ, so với kết quả ghi sẵn. `TestEnrich_TruncatedFile_INV15`: cắt tệp ở 20 vị trí. `TestEnrich_SwapUnderLoad`: đổi tệp khi đang tra, chạy với `-race`. `TestEnrich_PrivateSkipped`. `FuzzMMDB_T09`.

**Bài học Go:** cây nhị phân nằm phẳng trên `[]byte`, đi từng bit của địa chỉ; `encoding/binary`; `net/netip.Addr` là kiểu giá trị, so được bằng `==` và làm khoá map được, khác chuỗi IP bên TypeScript.

**Xong khi:** `siemctl query 'src_endpoint.ip=8.8.8.8 | head 1'` in ra US, AS15169; cắt đôi tệp GeoIP rồi gửi 10.000 dòng thì vẫn đủ 10.000.

### 3B.4 `matcher` và luật tức thời

**Việc:** target `matcher` đọc `events.norm`, khớp luật không nhớ trạng thái, ghi tín hiệu vào topic `alert`. `jobs` đọc topic đó và đi chung đường với luật theo lịch (ADR-0036 mục 5).

**Chỗ chạm:** `internal/match` (mới), `internal/app` (target `matcher`), `internal/detect` hoặc `alert` (đọc topic), bảng `rule_gaps`.

**Hợp đồng:**

- Luật tức thời chỉ được dùng bộ lọc, `where`, `eval`, `lookup`. Có `stats`, `sort`, "lần đầu thấy" thì bị từ chối lúc lưu.
- Bản ghi trong topic `alert`: khoá là `signal_id`; header `kind` là `signal` hoặc `rule_health`. `signal_id` băm từ `signal-v1`, `install_id`, `rule_id`, `event_id`. ADR-0022 gọi đây là khoá cảnh báo; ADR-0036 đã sửa thành khoá tín hiệu.
- Vòng một lô: đọc 500 bản ghi, khớp, ghi `alert`, chờ xác nhận, commit offset. Tập luật đổi nguyên bản ở ranh giới lô; tín hiệu ghi phiên bản luật và phiên bản bảng tra.
- Luật xếp sẵn theo lớp OCSF nên mỗi sự kiện chỉ thử luật của lớp nó. Đo thử nháp trên máy này: 1.000 luật kiểu "đuôi là, chứa là" trên một sự kiện hết 8 micro giây.
- Bỏ qua nguồn `findings`, trừ luật khai `dataset: signals`.

**Khi hỏng:**

- Một luật panic hoặc tốn quá hạn mức CPU: `matcher` ngắt riêng luật đó, ghi một bản tin `rule_health`. `jobs` thêm một dòng `rule_gaps` và một báo động. Thử lại sau 5 phút, 30 phút, 6 giờ, như ADR-0034.
- PostgreSQL chết: `matcher` khớp tiếp, tín hiệu chờ trong Kafka. Kafka chết: `matcher` dừng, không bỏ sót vì chưa commit.
- `jobs` chậm tới mức topic `alert` bị xoá phần chưa đọc: phần đó thành khoảng hở, có báo động.
- `matcher` chậm: cảnh báo trễ, `event-sink` không bị ảnh hưởng vì là nhóm đọc khác.

**Test:** `TestMatch_NotDurable_INV02`. `TestMatch_PanicRule_T16` và `TestMatch_SlowRule_T16`: luật khác vẫn khớp, thông lượng của `event-sink` không đổi. `TestMatch_KillBeforeCommit_INV05`: đọc lại lô, một cảnh báo. `TestMatch_SameAsStore_INV08`: `matcher` và kho cùng tập khớp. `TestMatch_FlushLimit_INV10`: luật khớp mọi thứ thì dừng ở trần, có ghi "bị cắt".

**Bài học Go:** `defer` cùng `recover` quanh từng luật và cái giá của nó; đo thời gian trên 1 trong 64 sự kiện thay vì mọi sự kiện; vì sao RE2 làm cho "không ngắt được giữa chừng" vẫn an toàn.

**Xong khi:** gửi một dòng khớp luật thử, `GET /v1/alerts` có cảnh báo trong 30 giây (NFR-04), 99 trên 100 lần.

### 3B.5 Bảng tra và danh sách xấu

**Việc:** một cơ chế bảng tra cho IP, tên miền, băm tệp, máy quan trọng, tài khoản quản trị, địa chỉ được miễn. Lệnh `lookup` và `inputlookup`. Tải danh sách từ ngoài một cách an toàn.

**Chỗ chạm:** `internal/lookup` (mới), `internal/query` (hai lệnh), `internal/storage` (bảng và dictionary), `jobs`, bảng `lookups`, `lookup_versions`, lệnh `siemctl lookup`, `content/lookups/`.

**Hợp đồng:**

```sql
CREATE TABLE siem.lookup_versions (       -- PostgreSQL
  name text, version bigint, state text,  -- loading | ready | rejected
  rows int, sha256 bytea,
  body bytea,                             -- cả bảng, nén; một bản là một dòng, không sửa
  reject_reason text, created_at timestamptz,
  PRIMARY KEY (name, version));
```

Cách dùng trong truy vấn:

```text
class_uid=3002 | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=*
```

- `lookup` thêm các trường `xau.<cột>`; không khớp thì các trường đó thiếu. Khoá IP khớp **dải hẹp nhất**, ở cả Go lẫn ClickHouse.
- Khoá được đưa về một dạng lúc nạp: tên miền chữ thường, bỏ dấu chấm cuối; băm chữ thường; hai dòng cùng khoá là lỗi.
- Tên miền, băm và chữ so chính xác. Cả bảng là một khối `bytea` nên một triệu dòng là một lần đọc, và mã băm chứng minh ba nơi dùng đúng một bản.
- **Thứ tự phát hành một bản** (giữ INV-08):

```text
1. tải, kiểm luật T-36                    → bản 8, trạng thái loading
2. chép vào bảng siem.lookup_rows của ClickHouse, tạo dictionary siem.lk_ip_xau_v8 từ bảng đó, đếm lại
3. số dòng khớp                           → ready, tăng số phiên bản cấu hình
4. matcher, jobs, api lấy bản chụp        → câu truy vấn ghi thẳng "bản 8"
5. giữ bản 7 ít nhất một giờ, và tới khi dò lùi xong → câu đang chạy không hỏng giữa chừng; rồi xoá
```

- Một triệu IP không bao giờ nằm trong chữ của câu SQL (ca nano số 13).
- Danh sách khai sẵn, **tắt sẵn**: Spamhaus DROP ([miễn phí, phải ghi công, không tải quá một lần mỗi giờ](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)); URLhaus và các danh sách khác của abuse.ch ([cần khoá riêng](https://urlhaus.abuse.ch/api/)). Bật thì phải đọc điều khoản. Khoá nằm trong kiểu `Secret`, không ra log.
- Ba bảng trống có sẵn cho người vận hành điền: `may_quan_trong`, `tai_khoan_quan_tri`, `dia_chi_mien`.

**Khi hỏng:**

- Nguồn trả lỗi, trả rỗng, mất quá nửa số dòng, có dải rộng hơn /8 hoặc dải nội bộ: bản mới bị từ chối, bản cũ dùng tiếp, có báo động (T-36).
- Địa chỉ tải trỏ vào mạng nội bộ: chặn sau khi phân giải tên và ở mỗi lần chuyển hướng (T-37). Không dùng proxy trong biến môi trường, vì qua proxy thì phép chặn mất tác dụng.
- ClickHouse chết lúc phát hành: bản mới không lên `ready`, nên không nơi nào dùng bản mà ClickHouse chưa có. Cái mất: danh sách cũ đi cho tới khi ClickHouse sống lại.
- Danh sách đang trống mà luật cần nó: trang sức khoẻ ghi "chưa có dữ liệu".

**Test:** `TestLookup_ThreePlaces_INV08`: cùng dữ liệu, cùng bản; `matcher`, bộ tính Go và ClickHouse ra một tập, có dải lồng nhau và IPv6. `TestLookup_OneMillion` (ca nano số 13): câu SQL dưới 8 KiB. `TestFeed_Poisoned_T36`: sáu kiểu bản hỏng. `TestFeed_SSRF_T37`: 127.0.0.1, `::ffff:10.0.0.1`, 169.254.169.254, tên miền đổi IP giữa hai lần hỏi, chuyển hướng vào trong. `TestLookup_SwapDuringQuery`.

**Bài học Go:** `net.Dialer.Control` được gọi [sau khi tạo kết nối, trước khi nối đi](https://pkg.go.dev/net#Dialer), lúc đã có IP thật; đó là chỗ duy nhất chặn được tên miền đổi IP. Cây tiền tố trên `[][2]uint32`: đo nháp một triệu dòng IPv4 hết 91 MB, tra 50 nano giây; map theo độ dài tiền tố hết 69 MB, tra khoảng 300 nano giây.

**Xong khi:** bật danh sách thử có một IP, gửi một dòng có IP đó, cảnh báo ra dưới 30 giây và ghi rõ danh sách, bản số mấy, ngày thêm.

### 3B.6 Dò lùi và "lần đầu thấy"

**Việc:** mục mới trong danh sách thì tìm trong 30 ngày đã qua. Giữ lần đầu xuất hiện của tên miền, IP đích, băm tệp, cặp (người dùng, IP).

**Chỗ chạm:** `internal/lookup`, `internal/detect`, `jobs`, bảng ClickHouse `siem.first_seen`, `job_state`.

**Hợp đồng:**

```sql
CREATE TABLE siem.first_seen (             -- ClickHouse
  kind LowCardinality(String),             -- domain | dst_ip | file_hash | user_ip
  key  String,
  first_seen SimpleAggregateFunction(min, DateTime64(3)),
  last_seen  SimpleAggregateFunction(max, DateTime64(3))
) ENGINE = AggregatingMergeTree ORDER BY (kind, key);
```

- **Dò lùi không cần bảng riêng:** hai bản của danh sách còn trong ClickHouse, nên điều kiện là "có ở bản 8 và không có ở bản 7". Lượt sau so với bản đã dò xong gần nhất, nên mỗi mục được tìm đúng một lần dù danh sách đổi giữa chừng. Lần đầu bật thì mọi mục đều là mới. Chạy ở làn nền, mỗi câu một ngày, mốc nằm trong `job_state`.
- Cảnh báo ghi `run_kind = BACKMATCH`, tiêu đề "phát hiện muộn". Mỗi thực thể một cảnh báo, nối tới tối đa 100 sự kiện và ghi tổng số. Trong khoá cảnh báo, "đầu khoảng gộp" là lúc bản danh sách sẵn sàng, nên chạy lại ra đúng khoá cũ. Không áp thời gian nguội, để cảnh báo tức thời vừa ra không nuốt mất nó.
- "Lần đầu thấy" do `jobs` gom mỗi phút theo `ingest_time`, lùi lại 2 phút. Gom trùng không sao, vì `min` và `max` tính lại vẫn ra số cũ. Không gắn materialized view vào đường ghi: khi một lần ghi phải thử lại, [tài liệu ClickHouse](https://clickhouse.com/docs/guides/developer/deduplicating-inserts-on-retries) nói view có thể lệch với bảng gốc.
- Mốc tính theo `received_at`, không theo giờ trong log, để kẻ tấn công không tự khai "đã thấy từ năm ngoái".
- Luật chỉ dùng được `first_seen`. `last_seen` đổi theo lúc chạy, nên luật tính lại cửa sổ cũ sẽ ra kết quả khác; nó chỉ hiện ở trang hồ sơ.
- Chưa đủ 14 ngày lịch sử: trả "chưa biết". Bỏ qua nguồn `findings`, `audit`.

**Khi hỏng:** ClickHouse chậm thì dò lùi nhường, luật theo lịch chạy trước. `jobs` chết giữa ngày thứ 12 thì bản khác chạy tiếp từ ngày 12, cùng khoá nên không nhân đôi cảnh báo.

**Test:** `TestRetro_ThreeDaysAgo`: thêm IP đã có trong log ba ngày trước, một cảnh báo muộn. `TestRetro_Once_INV05`: giết giữa chừng, không có cảnh báo thứ hai. `TestRetro_Lane`: đang dò lùi thì luật theo lịch không trễ quá 60 giây. `TestFirstSeen_Unknown14d` với đồng hồ giả. `TestFirstSeen_Recompute_INV08`.

**Bài học Go:** việc nền chia nhỏ có mốc: mỗi bước là một hàm chạy lại được, `context` có hạn riêng cho từng bước; giống job của BullMQ có `progress` lưu lại, nhưng mốc nằm cùng giao dịch với kết quả.

**Xong khi:** bài thử số 2 ở mục 7 đạt trọn cả hai nửa.

### 3B.7 Tệp luật và kho Sigma

**Việc:** luật là tệp YAML trong Git, có lệnh kiểm, thử, so, đẩy. Dịch Sigma sang ngôn ngữ của siem-go, có báo cáo lý do. Kho luật: khoảng 30 luật bật sẵn, phần dịch từ Sigma ở nháp.

**Chỗ chạm:** `internal/content` (mới), `internal/sigma` (mới), `content/rules/`, `content/attack/`, lệnh `siemctl rule` và `siemctl content`.

**Hợp đồng.** Khuôn tệp luật có từ 1.8 và 3A.5; khối này chỉ thêm khoá: `kind`, tác giả, giấy phép, mẫu. Dưới đây dòng mẫu được cắt ngắn; tệp thật chép đủ dòng và có ít nhất hai mẫu mỗi bên.

```yaml
id: ip-xau-dang-nhap
version: 1
name: Đăng nhập từ IP nằm trong danh sách xấu
author: siem-go
license: MIT
severity: high
mode: record              # chỉ ghi nhận
kind: realtime            # hoặc scheduled, khi đó bắt buộc có every và window
query: class_uid=3002 | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=*
entity: [src_endpoint.ip]
cooldown: 60m
technique: [T1078]
requires: [src_endpoint.ip]
ignore_when: IP là cổng ra của một chi nhánh.
suspicious_when: Có đăng nhập thành công ngay sau đó.
tests:
  match:    [{parser: sshd, raw: '…from 45.9.1.2 port 51234 ssh2', lookup: {ip_xau: [45.9.1.0/24]}}]
  no_match: [{parser: sshd, raw: '…from 10.0.1.5 port 51514 ssh2', lookup: {ip_xau: [45.9.1.0/24]}}]
```

- `validate` chạy trên máy, không cần siem-go. Trường lạ, thiếu lịch, sai mã ATT&CK, thiếu mẫu là lỗi (ca nano số 11). `sync` chạy lần thứ hai không đổi gì.
- `siemctl content import <thư mục>` nhập luật, parser, dashboard, bảng tra của người dùng; cần quyền quản trị và có dòng kiểm toán (T-13). Sửa một mục đi kèm thì thành bản sao mang tên mới, nâng cấp không đè lên.
- Bảng mã ATT&CK rút từ [tệp gốc 55 MB](https://github.com/mitre-attack/attack-stix-data) còn mã, tên và chiến thuật; chép nguyên dòng bản quyền.
- SigmaHQ được ghim bằng tệp zip 3,2 MB trong repo, dịch lúc build. Nhờ vậy binary chỉ phụ thuộc vào commit, build được khi không có mạng.

**Bộ dịch phủ gì** của [đặc tả Sigma 2.1.0](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html):

| Sigma | Thành |
|---|---|
| `contains`, `startswith`, `endswith`, `all`, danh sách | `CONTAINS`, `STARTSWITH`, `ENDSWITH`, AND, OR |
| `*`, `?`, `and or not`, `1 of x*`, `all of x*` | Ký tự đại diện, ngoặc |
| `re` và `i m s` | `=~ "(?-i:…)"`, vì Sigma phân biệt hoa thường còn `=~` thì không |
| `cidr`, `exists`, `null`, `lt lte gt gte`, `neq`, `cased` | Phép so sẵn có |
| `windash`, `base64`, `base64offset`, `utf16*`, `wide` | Sinh sẵn mọi biến thể lúc dịch |
| Từ khoá đứng một mình | Tìm trong log gốc |
| `fieldref` (2 luật), `expand`, các phép thời gian, luật correlation | **Không dịch**, ghi lý do |

Đo trên bản đã ghim: 2.380 luật thuộc loại log của 20 parser. Trong số đó 137 mẫu regex đều biên dịch được bằng RE2, khoảng 14 luật ra câu dài hơn 8 KiB. Vậy chỗ khó không phải cú pháp mà là **tên trường**: trường không có trong danh sách của parser thì không dịch.

- 80% nghĩa là: tử số là luật dịch xong và qua `validate`; mẫu số là luật có loại log đã có parser. Bảng báo cáo in cả hai số và từng lý do.
- Dịch được chưa chắc đã khớp. SigmaHQ có [475 bộ mẫu thật](https://github.com/SigmaHQ/sigma/tree/master/regression_data) (EVTX và JSON). CI tải chúng tại commit đã ghim, cho đi qua parser Windows của mình, và in tỉ lệ luật kêu đúng. Giấy phép của các mẫu này chưa ghi rõ, nên **không chép vào repo**.
- Luật Sigma dịch ra là luật tức thời, vì chúng không nhớ trạng thái.
- [DRL 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md): giữ tên tác giả và liên kết trên luật, và **tên tác giả trên cảnh báo**.

**Khi hỏng:** bản SigmaHQ mới làm tỉ lệ dịch tụt dưới 80% thì build đỏ, giữ bản ghim cũ. Bản nâng cấp đổi một luật mà người dùng đã sao: bản sao giữ nguyên, trang luật ghi "bản gốc đã đổi".

**Test:** `TestSigma_Modifiers` mỗi phép một ca khớp và một ca không. `TestSigma_ReasonForEverySkip`: số dịch cộng số bỏ bằng tổng. `TestSigma_AuthorOnAlert`. `TestRuleSync_Idempotent`. `TestRuleValidate_UnknownField` (ca nano số 11). `TestContent_License_F22`. `FuzzSigmaParse`.

**Bài học Go:** `embed.FS` và `io/fs`: thư mục tĩnh nằm trong binary, đọc bằng cùng interface với đĩa thật; giống `import` tệp tĩnh của bundler. Kiểu tổng cho cây điều kiện: interface đóng và `switch` theo kiểu, thay cho union type của TypeScript.

**Xong khi:** `make content-report` in "dịch được N trên M", N chia M từ 80%, và mọi luật bật sẵn đạt mẫu.

### 3B.8 Dashboard, độ phủ, hồ sơ

**Việc:** sáu trang có sẵn; trang tự tạo có biến, chia sẻ, xuất nhập; hình SVG do Go vẽ; trang độ phủ ATT&CK; hồ sơ một máy, một người, một IP.

**Chỗ chạm:** `internal/dashboard` (mới), `internal/api` (trang), `content/dashboards/`, bảng `dashboards`.

**Hợp đồng:**

```yaml
id: dang-nhap
name: Đăng nhập
vars: [{name: may, field: dst_endpoint.hostname}]
panels:
  - title: Hỏng theo quốc gia
    viz: map                       # number | line | bar | table | map | attack
    query: class_uid=3002 status_id=2 dst_endpoint.hostname=$may | stats count() by src_endpoint.location.country
    size: {w: 6, h: 3}
```

- Ô là một truy vấn bình thường: cùng quyền, cùng trần, cùng cờ "chưa đủ" với ô tìm kiếm. Không có đường đọc riêng.
- Biến vào câu ở dạng hằng đã phân tích, không nối chuỗi. Biến để trống thì điều kiện đó bỏ hẳn, và trang ghi "mọi máy".
- Kết quả dùng chung cho mọi người đang mở cùng trang, cùng quyền, cùng khoảng thời gian. Tự làm mới nhanh nhất 60 giây.
- Trang chia sẻ là cho mọi người dùng đã đăng nhập; số liệu tính theo quyền của **người xem**. Không có liên kết công khai.
- **Tỉ lệ nào cũng kèm cỡ mẫu**; chưa đo thì ghi "chưa đo", không ghi 0 (ý 8 của báo cáo AiSOC).
- **Độ phủ:** một kỹ thuật được tô khi có luật đang chạy **và** mọi trường luật cần có đã xuất hiện trong 24 giờ qua. Có luật mà không có log thì hiện gạch chéo "có luật, không có dữ liệu".
- **Hồ sơ** một máy, một người, một IP: dòng thời gian, cảnh báo, lần đầu thấy, thứ hay đi cùng. Mọi chỗ hiện giá trị đó đều bấm sang được.
- Bản đồ dùng đường biên của [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/), thuộc phạm vi công cộng.

**Khi hỏng:** một ô lỗi thì riêng ô đó hiện lỗi, các ô khác vẫn vẽ. Kho chậm thì ô hiện số cũ kèm giờ của số đó.

**Test:** `TestSVG_Escape_T04`: tên máy là `<script>` thì ra chữ. `TestDashboard_VarIsLiteral`: giá trị `a OR 1=1` không đổi nghĩa câu. `TestDashboard_ViewerRights`. `TestCoverage_SilentSource`: tắt nguồn, ô kỹ thuật hết màu. `TestPanel_SampleSize`. `TestBuiltinDashboards`: sáu trang chạy được trên dữ liệu của `loggen`.

**Bài học Go:** vẽ SVG bằng `html/template` theo ngữ cảnh: cùng một giá trị được thoát khác nhau ở chữ, ở thuộc tính và ở URL. Gộp yêu cầu trùng bằng một map các kênh chờ, tự viết, thay cho thư viện singleflight.

**Xong khi:** mở sáu trang trên bản cài thử, ô nào cũng có số hoặc ghi rõ vì sao chưa có.

### 3B.9 Đo chất lượng phát hiện

**Việc:** chứng minh luật bật sẵn bắt đúng và ít kêu nhầm.

**Chỗ chạm:** `internal/content` (bộ chạy mẫu), `internal/loggen` (kịch bản), CI.

**Hợp đồng:**

- Mẫu của luật là **dòng log thô** đi qua parser thật, không phải JSON OCSF viết tay (ý 3 của báo cáo AiSOC). Mỗi luật ít nhất hai mẫu phải khớp và hai mẫu không được khớp, trong đó một mẫu gần giống.
- CI có một bước **cố ý làm hỏng parser**: bỏ lần lượt từng trường mà luật cần. Bài thử của luật phải đỏ theo; vẫn xanh nghĩa là bài đó không kiểm gì.
- `loggen` thêm năm kịch bản có đáp án: nối tới IP xấu, tạo tài khoản quản trị rồi xoá log Windows, đọc bộ nhớ `lsass`, dữ liệu đi qua DNS, leo quyền bằng `sudo`.
- Báo cáo ghi ba số cho từng luật: bắt đúng, bỏ sót, kêu nhầm, kèm cỡ mẫu. Đây là số trên log giả; số trên log thật đo riêng trong bảy ngày ở máy của bạn.

**Khi hỏng:** luật kêu nhầm quá ngưỡng (câu G3B-11) thì về nháp, ghi lý do trong tệp luật.

**Test:** `TestRules_RawSamples_F21`. `TestRules_BrokenParserMustFail`. `TestScenarios_OneAlertRightIP_NFR13`: mỗi đợt tấn công đúng một cảnh báo, đúng thực thể (F-07).

**Bài học Go:** sinh ca thử từ dữ liệu bằng `t.Run`, `testing/fstest.MapFS` để thay thư mục nội dung trong test.

**Xong khi:** `make rules-check` in bảng 30 luật, không luật nào thiếu mẫu, và bước phá parser làm đỏ đúng những luật dùng trường đó.

### 3B.10 Cài bằng một lệnh

**Việc:** một lệnh từ máy trống tới bản đang chạy. Nâng cấp, tự khám, bản cài thử để xem trước.

**Chỗ chạm:** `internal/siemctl` (`install`, `upgrade`, `doctor`), `deploy/single/`, `docs/van-hanh/`.

**Đã có từ giai đoạn 2:** các bước 3, 5, 6, 8, 9 dưới đây đang chạy bằng `setup.sh`, `up.sh` và `single-upgrade.sh`. Khối này chuyển chúng vào `siemctl` rồi xoá script, thêm bước 1, 2, 7, 10 và đường tự quay lui. Hai đường cài song song thì sớm muộn cũng lệch nhau, nên không giữ cả hai.

**Tiếp quản bản cài hằng ngày:** `siemctl install` thấy `/etc/siem-go` đang có thì giữ nguyên bí mật, mã bản cài, CA và dữ liệu, chỉ đổi cách quản lý. Đó là bản đang giữ log thật, nên thử trên một bản khôi phục trước.

**Hợp đồng** (theo đề nghị ở câu G3B-2):

```text
siemctl install            chạy lại được: bước đã xong thì bỏ qua
 1 kiểm máy                → từ chối: dưới 4 luồng, 8 GB RAM, 20 GB đĩa trống, cổng bận, đồng hồ lệch
 2 dò dữ liệu cũ           → có dữ liệu mà thiếu tệp khoá: DỪNG, in cách chép khoá về
 3 sinh bí mật             → /etc/siem-go/secrets, quyền 0600; mỗi hệ một mật khẩu
 4 sinh install_id, CA, chứng chỉ cho 8444, 8086, 6514
 5 bật Kafka, ClickHouse, PostgreSQL       → chờ khoẻ
 6 tạo bảng, tạo topic, ghi siem.install   → mã bản cài ở cấu hình, PostgreSQL, ClickHouse phải khớp
 7 tạo quản trị            → mật khẩu ngẫu nhiên, in một lần, bắt đổi khi đăng nhập
 8 bật các tiến trình Go   → đọc lại phiên bản đang chạy, so với bản vừa cài
 9 siemctl smoke           → gửi một sự kiện, chờ tới khi tìm thấy
10 in việc cần làm tiếp    → nơi chép sao lưu ra ngoài máy, nguồn log đầu tiên, danh sách xấu
```

- Kiểu cài là `single`: Kafka một broker với `flush.messages=1`, ClickHouse và PostgreSQL một bản. Lệnh cài, `/readyz` và web đều có dòng "bản cài này không chịu được mất máy".
- Kafka, ClickHouse, PostgreSQL chỉ mở cổng ở 127.0.0.1. Docker chuyển gói tới cổng đã mở [trước khi `ufw` kịp xét](https://docs.docker.com/engine/network/packet-filtering-firewalls/), nên không được trông vào tường lửa để che chúng.
- Các tiến trình Go chạy ở [mạng của máy chủ](https://docs.docker.com/engine/network/drivers/host/), không qua NAT. Theo đó syslog UDP sẽ thấy đúng IP người gửi, và `ufw` có tác dụng với 8444, 8086, 6514; chưa kiểm, xem việc thử số 6 ở mục 8.
- Mã bản cài có thêm một bản trong ClickHouse, để ổ dữ liệu của nó chưa gắn thì `event-sink`, `jobs`, `api` từ chối chạy, thay vì ghi vào thư mục rỗng và báo khoẻ.
- Chứng chỉ do CA tự sinh, hạn một năm; `doctor` nhắc trước 30 ngày, đổi tự động ở 5.1. Trình duyệt sẽ cảnh báo tới khi bạn tin CA đó hoặc đưa chứng chỉ của mình vào.
- `upgrade`: sao lưu PostgreSQL (2.4), nạp bản mới, tạo bảng mới, thay tiến trình, chạy `smoke`; hỏng thì quay về bản cũ. Bản cũ phải đọc được bảng của bản mới, nên một bản nâng cấp chỉ được thêm.
- `doctor` hỏi thẳng từng hệ, xem đĩa trước (ý 5 của báo cáo AiSOC). Không dựa vào Prometheus.
- `install --demo`: một bản cài **riêng**, thư mục và cổng riêng, có `loggen` gửi vào (ý 10 của báo cáo AiSOC). Không bao giờ nạp dữ liệu mẫu vào bản thật, vì tệp đã xuất lưu trữ không sửa được và bảng "lần đầu thấy" sẽ bẩn.
- Lịch sao lưu bật sẵn. Chưa khai nơi chép ra ngoài máy thì trang sức khoẻ báo vàng mãi, không cho tắt.

**Khi hỏng:** đứt giữa chừng thì chạy lại lệnh. Xoá thư mục cấu hình mà còn volume: bước 2 dừng, thay vì sinh mật khẩu mới rồi bị cơ sở dữ liệu từ chối.

**Test:** `TestInstall_VerifyRunningVersion` (ca nano số 20). `TestInstall_RefuseLostKey` (ca nano số 21). `TestStart_WrongDataVolume` (ca nano số 5): thư mục dữ liệu trống mà cấu hình có `install_id` cũ thì từ chối. `TestInstall_Rerun`: giết ở từng bước rồi chạy lại. `TestUpgrade_SmokeFail_Rollback`. `TestInstall_AdoptsScriptInstall`: bản do `setup.sh` dựng, có dữ liệu; chạy `siemctl install`; số sự kiện, token và kênh gửi còn nguyên. `TestInstall_OnlyLoopback`: quét cổng từ ngoài, chỉ thấy cổng đã định.

**Bài học Go:** `os/exec` với `CommandContext`; máy trạng thái ghi tệp bằng tạm, `fsync`, đổi tên; `crypto/x509` tự cấp chứng chỉ; `syscall.Statfs` xem đĩa trống.

**Xong khi:** trên máy ảo Linux trống, bài thử số 1 đạt trong 30 phút tính cả lúc tải.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số từ đâu |
|---|---|---|---|
| Tệp parser | 64 KiB, 200 ca, 3 bộ đọc nối nhau, không dùng alias YAML | Lỗi biên dịch | Đoán, chờ 20 parser |
| Một dòng log | 256 KiB | `ingest` cắt, cờ `truncated`, đã có | ADR-0040 |
| Phần tử của `split_array` | 1.000 mỗi dòng | Cả dòng thành Base Event | Đoán, chờ đo CloudTrail |
| Sáu cổng cho một parser | 10 giây | Coi như hỏng cổng 2 | Đoán |
| Luật tức thời đang chạy | 2.000 | Từ chối bật thêm | Đo nháp: 1.000 luật, 8 micro giây mỗi sự kiện |
| CPU một luật tức thời | 5% một nhân, trung bình một phút | Ngắt, khoảng hở, báo động | Đoán, chờ đo |
| Tín hiệu một luật mỗi phút | 1.000, sau đó chỉ nhận thực thể mới, tới 2.000 | Ghi "bị cắt" kèm số đã bỏ | ADR-0022 không có số; ADR-0034 lấy 2.000 mỗi lần chạy |
| Một bảng tra | 1 triệu dòng, 64 MB, 20 cột | Bản mới bị từ chối | ADR-0032; cỡ là đoán |
| Số bảng tra | 50 | Từ chối tạo thêm | Đoán theo RAM |
| Tải một danh sách | 100 MB, 60 giây, 3 lần chuyển hướng | Giữ bản cũ, báo động | Đoán |
| Dò lùi | 30 ngày, một câu mỗi ngày, làn nền | Chờ lượt sau | ADR-0032 |
| Một câu truy vấn | 8 KiB, 25 lệnh | Lỗi biên dịch | LLD 01, ADR-0033 |
| Một trang | 20 ô, 10 biến, làm mới từ 60 giây | Lỗi lúc lưu | Đoán |
| Tệp GeoIP | 512 MB | Từ chối, giữ tệp cũ | DB-IP hôm nay 119,5 MB |
| RAM thêm của 3B | Khoảng 1 GB: GeoIP 130 MB, bảng tra lớn nhất 90 MB ở ba tiến trình, phần còn lại cho ClickHouse | Xem mục 8 | Đo nháp phần Go; ClickHouse chưa đo |

## 7. Bài thử để thoát giai đoạn

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Cài trên máy trống, nối một nguồn Linux và một nguồn Windows | Máy ảo Linux trống và một máy Windows thật, bấm giờ | Trong 30 phút: dashboard hiện số, có vị trí của IP ngoài, có luật đang chạy | NFR-03 |
| 2 | Bật một danh sách IP xấu | Danh sách thử có hai IP: một sắp nối tới, một đã có trong log ba ngày trước | Kết nối mới ra cảnh báo trong 30 giây; IP cũ ra cảnh báo "phát hiện muộn" | NFR-04 |
| 3 | Kho luật | `make content-report`, `make rules-check` | Ít nhất 80% luật SigmaHQ thuộc loại log đã có parser dịch được; mọi luật bật sẵn đạt cả mẫu khớp lẫn mẫu không khớp | F-21, F-22 |
| 4 | Mọi nguồn tải trả lỗi, trả rỗng, trả `0.0.0.0/0` | Máy chủ giả, đang có tải | Log vẫn vào kho, danh sách cũ được giữ, có báo động | T-36, INV-15 |
| 5 | Một luật panic và một luật quá nặng | Luật thử chèn vào `matcher` khi đang có 1.000 EPS | Bị ngắt, có báo động, việc nhận log không chậm đi | T-16, NFR-17 |
| 6 | Parser khai báo so với bản Go | Benchmark `Process` cả dòng, 10 lần, so bằng `benchstat` | Không chậm quá 10% | F-05 |
| 7 | Đổi parser liên tục khi có tải | 200 lần đổi trong 5 phút, 1.000 EPS | Đếm đủ, không trùng | INV-11, ca nano 2 |
| 8 | Bảng tra ở ba nơi | Dữ liệu ngẫu nhiên, dải lồng nhau, IPv4 và IPv6, một triệu dòng | Cùng tập khớp | INV-08, ca nano 13 |
| 9 | Phá parser trong CI | Bỏ từng trường luật cần | Bài thử của luật đỏ theo | F-21 |
| 10 | Bí mật trong dòng log | 20 dòng có mật khẩu, token | Không tìm thấy giá trị ở đâu trong kho | T-39 |
| 11 | Địa chỉ tải trỏ vào trong | Năm kiểu ở 3B.5 | Bị từ chối, không có gói nào tới địa chỉ đó | T-37 |
| 12 | Tệp GeoIP cắt đôi | Thay tệp khi có tải | Log vào đủ, vị trí theo tệp cũ, có báo động | INV-15 |
| 13 | Bộ cài gặp chuyện xấu | Ổ chưa gắn, mất khoá, nâng cấp hỏng, đứt giữa chừng | Dừng và nói rõ; không bao giờ báo xong khi chưa tìm thấy sự kiện thử | Ca nano 5, 20, 21 |
| 14 | Chín kịch bản tấn công của `loggen` | Chạy nền 24 giờ log thường, chèn chín đợt | Mỗi đợt đúng một cảnh báo, đúng thực thể | NFR-13, F-07 |

Năm dòng đầu là "Thoát khi" của kế hoạch chung. Bài 1 cần một máy Windows (câu G3B-3). Bài 5 đo bằng độ trễ của `ingest` và thông lượng của `event-sink`, trước và sau khi chèn luật.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

**Rủi ro lớn nhất là phạm vi:** 51 ticket. Cách chặn: bốn đợt, đợt A tự nó dùng được, và mỗi đợt grill lại một lần ngắn trước khi viết LLD của đợt đó.

| # | Câu hỏi | Cách thử | Kết quả nào thì đổi thiết kế |
|---|---|---|---|
| 1 | Bản khai báo có trong 10% không? | Đã thử nháp phần thân của `sshd`: Go khoảng 0,98 micro giây, closure khoảng 1,11, tức **chậm hơn khoảng 13%**. Thử lại trên cả `Process`, dùng lại khung trong `sync.Pool` | Vẫn quá 10%: gộp `const` lúc biên dịch, rồi mới tính tới việc nới F-05 |
| 2 | Dictionary [`ip_trie`](https://clickhouse.com/docs/sql-reference/statements/create/dictionary/layouts/ip-trie) có tra đúng cột `IPv6` chứa địa chỉ IPv4 không? Tài liệu chỉ nói nhận `UInt32` hoặc `FixedString(16)`. | Nạp một triệu dòng vào 26.8, so với cây của Go; đo RAM và thời gian nạp | Sai với IPv4 ánh xạ: ghi tiền tố ở dạng `::ffff:a.b.c.d`. RAM trên 1 GB: chuyển sang phương án B của G3B-7 |
| 3 | Tạo dictionary có phải ghi mật khẩu trong DDL không? Tài khoản đọc cần quyền gì? | Tạo bằng tài khoản của `jobs`, đọc bằng tài khoản chỉ có [`dictGet`](https://clickhouse.com/docs/sql-reference/statements/grant) | Phải ghi mật khẩu: dùng tài khoản riêng, chỉ đọc được `siem.lookup_rows`, chỉ từ 127.0.0.1 |
| 4 | Fluent Bit gửi XML của Windows vào khoá nào, có thoát ký tự đúng không, kênh `Security` cần quyền gì? | Chạy trên máy Windows thật, xem đúng byte nhận được | XML hỏng: chuyển sang JSON có [`event_data_as_map`](https://docs.fluentbit.io/manual/data-pipeline/inputs/windows-event-log-winevtlog) |
| 5 | Bao nhiêu trong 475 bộ mẫu của SigmaHQ làm luật đã dịch kêu đúng? Giấy phép của mẫu là gì? | Chạy bộ dịch nháp trên nhóm tạo tiến trình (284 bộ) | Dưới 90%: ánh xạ trường sai, sửa trước khi dịch cả kho |
| 6 | Container ở mạng máy chủ có thấy đúng IP gửi UDP, và `ufw` có chặn được không? | Gửi từ máy thứ hai, bật `ufw` | Không: chạy binary bằng systemd (phương án B của G3B-2) |
| 7 | GeoIP thêm bao nhiêu thời gian mỗi sự kiện? | Benchmark tra hai IP, có và không nhớ kết quả gần nhất | Trên 5% của `Process`: thêm bộ nhớ đệm theo vị trí bản ghi |
| 8 | Gom "lần đầu thấy" mỗi phút tốn bao nhiêu khi có 100 triệu khoá? | Sinh khoá giả trong ClickHouse | Quá 5 giây: gom mỗi 5 phút |

Việc 2 và 3 cần ClickHouse đang chạy. Việc 2 cần khoảng 2 GB RAM; các việc còn lại vừa máy hiện có. Đĩa đủ: còn 126 GB ngày 29/12/2026; ba image của Kafka, ClickHouse, PostgreSQL khoảng 2,2 GB, bộ GeoIP 130 MB.

## 9. Câu cần chốt khi grill

### Vòng 1

**G3B-1. Cắt đợt.** 51 ticket. Làm liền một mạch hay dừng dùng giữa chừng?

- **A.** Bốn đợt A, B, C, D như mục 5. Hết mỗi đợt thì cài bản đó lên máy và dùng thật vài ngày. Được: có thứ dùng được sau 22 ticket; đợt sau sửa theo điều vừa thấy. Mất: vài chỗ làm hai lần, ví dụ bộ cài và dashboard.
- **B.** Làm từng khối theo số, 3B.1 tới 3B.10. Được: mỗi khối làm một lần. Mất: bộ cài đứng cuối, nên 45 ticket đầu chỉ chạy được trong lab.
- **C.** Đợt A, B, C rồi sang 3C, đợt D để sau 1.0. Được: tới 1.0 sớm hơn. Mất: không dò lùi, không "lần đầu thấy", sáu loại log thiếu. Khác ADR-0032 và 0034, cần ADR mới.

➡️ **Đề nghị: A**, vì phần nội dung chỉ lộ chỗ sai khi có log thật chảy qua. Mệt thì dừng sau C và ghi nợ đợt D. **Cái mất:** khoảng hai ba ticket phải đụng lại mã vừa viết.

**G3B-2. Cài bằng gì.** Kafka cần Java, ClickHouse và PostgreSQL có gói riêng cho từng bản Linux.

- **A.** Docker Compose do `siemctl` sinh ra, mọi thứ trong container; các tiến trình Go dùng mạng của máy chủ. Được: một cách cài cho mọi bản Linux, một cách bật, tắt, xem log; giai đoạn 5 dùng lại. Mất: máy phải có Docker, và ai vào được nhóm `docker` thì có quyền root.
- **B.** Kafka, ClickHouse, PostgreSQL trong container; siem-go chạy bằng systemd. Được: tiến trình Go gần máy nhất, gỡ lỗi dễ, log vào `journald`. Mất: hai cách bật, hai cách nâng cấp.
- **C.** Tất cả bằng systemd. Được: không cần Docker. Mất: tự đóng gói ba hệ cho từng bản Linux, và nuôi chúng mãi.

➡️ **Đề nghị: A**, vì ít thứ phải nuôi nhất và khớp với cách cài không mạng ở 5.2. **Cái mất:** bắt buộc có Docker.

**G3B-3. Máy Windows để thử.** Bài thoát số 1 cần sự kiện Windows thật.

- **A.** Một máy Windows bạn đang có, cài [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (cần Windows 11 hoặc Server 2019 trở lên). Được: log thật hằng ngày, không tốn đĩa. Mất: phải đồng ý cài driver theo dõi lên máy đó.
- **B.** Máy ảo thuê theo giờ. Được: sạch, xoá được. Mất: tốn tiền, và phải mở đường an toàn từ ngoài vào 8444.
- **C.** Máy ảo ngay trên máy này, dùng [bản dùng thử 180 ngày](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025). Được: không cần gì thêm. Mất: tốn vài chục GB trong 126 GB đĩa còn trống, và máy sạch thì không cho biết luật kêu nhầm bao nhiêu.

➡️ **Đề nghị: A**, vì chỉ máy dùng thật mới cho biết luật kêu nhầm bao nhiêu. Không có máy thì B. **Cái mất:** log của máy đó nằm trong kho siem-go của bạn.

**G3B-4. Sự kiện Windows gửi bằng dạng nào.** Cùng một sự kiện 4625, mỗi chương trình gửi đặt tên khoá JSON một kiểu.

- **A.** XML gốc của Windows, gửi bằng Fluent Bit. Được: một định dạng do Microsoft đặt, chương trình gửi nào cũng ra như nhau; tên trường khớp với Sigma. Mất: dòng dài gấp vài lần, tốn đĩa Kafka và CPU đọc XML.
- **B.** JSON của một chương trình gửi. Được: ngắn, đọc nhanh; `loggen` đang sinh kiểu này. Mất: người dùng đổi chương trình gửi là phải đổi parser.
- **C.** Nhận cả hai ngay từ đầu. Được: linh hoạt. Mất: gấp đôi mẫu và ca thử cho parser quan trọng nhất.

➡️ **Đề nghị: A**, thêm JSON khi có người cần. **Cái mất:** log Windows chiếm nhiều chỗ hơn trong Kafka 72 giờ.

**G3B-5. Tập thao tác của parser thiếu thì sao.** Sẽ có hãng ghi log theo kiểu mà bảng thao tác ở 3B.1 không làm được.

- **A.** Tập đóng. Thiếu thì thêm một thao tác bằng Go, đi cùng bản phát hành sau; trong lúc chờ, log đó vào kho dạng Base Event, vẫn tìm được. Được: mọi parser kiểm được bằng máy, không ai treo được `normalizer`. Mất: phải chờ bản mới.
- **B.** Thêm một ngôn ngữ biểu thức nhỏ trong YAML. Được: xử được gần như mọi hãng. Mất: thêm một ngôn ngữ phải thiết kế, đặt trần, fuzz; người đọc YAML không đoán được kết quả.

➡️ **Đề nghị: A**, vì ADR-0008 cấm mã tuỳ ý và hai chục parser đầu sẽ cho biết thật sự thiếu gì. **Cái mất:** vài thiết bị lạ phải chờ.

**G3B-6. Bản cài được tự gọi ra Internet những gì.**

- **A.** Không gì cả cho tới khi bạn bật từng thứ. Được: im lặng tuyệt đối. Mất: GeoIP cũ dần mà ít người để ý.
- **B.** Chỉ tải tệp GeoIP mỗi tháng; danh sách xấu vẫn phải tự bật. Lệnh cài nói rõ và cho tắt. Được: vị trí luôn mới. Mất: nơi cung cấp biết IP của bản cài.
- **C.** Như B, thêm kiểm bản siem-go mới. Được: biết khi nào có bản vá. Mất: thêm một nơi biết bạn đang chạy bản nào.

➡️ **Đề nghị: B**. Không IP nào trong log bị gửi đi. **Cái mất:** phải tự theo dõi bản siem-go mới.

### Vòng 2

**G3B-7. Đưa bảng tra một triệu dòng xuống ClickHouse.** (Sau G3B-2.) Luật theo lịch và ô tìm kiếm tính trong ClickHouse, nên nó cũng phải có danh sách.

- **A.** Mỗi bản của mỗi bảng là một dictionary riêng, tên có số bản; câu truy vấn ghi thẳng số bản. Được: tra nhanh, khớp dải IP có sẵn, không bao giờ dùng nhầm bản. Mất: RAM của ClickHouse giữ hai bản lúc đổi; `jobs` cần quyền tạo dictionary; tạo và xoá mỗi lần danh sách đổi.
- **B.** Gửi kèm danh sách trong từng câu, dạng [bảng ngoài](https://clickhouse.com/docs/engines/table-engines/special/external-data). Được: không để lại gì trong ClickHouse, luôn đúng bản. Mất: hàng chục MB mỗi câu, mỗi phút, mỗi luật; chính tài liệu khuyên nạp trước khi chạy nhiều câu.
- **C.** ClickHouse không biết bảng tra, Go lọc sau. Được: ít mã nhất. Mất: câu nào cũng phải kéo dữ liệu thô về Go, một ngày bận là chạm trần một triệu dòng và báo lỗi.

➡️ **Đề nghị: A**, chờ việc thử số 2 và 3. **Cái mất:** danh sách mới phải đợi ClickHouse sống mới được dùng, kể cả ở luật tức thời.

**G3B-8. "Lần đầu thấy" lưu ở đâu.** Có thể tới hàng chục triệu khoá.

- **A.** ClickHouse, bảng tự gộp `min`, `max`; `jobs` gom mỗi phút. Được: gom trùng không sai số; ghi nhiều vẫn nhẹ. Mất: trễ tới khoảng ba phút; mất ClickHouse thì phải dựng lại từ log còn giữ.
- **B.** PostgreSQL, upsert từng khoá. Được: có trong sao lưu cùng cấu hình; sửa tay được. Mất: hàng nghìn upsert mỗi giây đè lên nơi giữ cảnh báo và quyền chạy.

➡️ **Đề nghị: A**. **Cái mất:** khôi phục từ bản lưu 90 ngày thì lịch sử "lần đầu thấy" cũng chỉ còn 90 ngày.

**G3B-9. Luật nào được báo ngay từ ngày đầu.** ADR-0032 để cả 30 luật ở "chỉ ghi nhận". Nhưng bài thoát số 2 đòi có **cảnh báo** ngay khi bật danh sách.

- **A.** Giữ đúng ADR. Màn hình bật danh sách có thêm một ô "chuyển luật dùng danh sách này sang cảnh báo", chọn sẵn. Được: không luật nào tự kêu; người bật danh sách đang nhìn đúng chỗ. Mất: ai chưa mở màn hình đó thì cài xong chưa có cảnh báo nào.
- **B.** Năm luật rất ít kêu nhầm chạy ở "cảnh báo" ngay, ví dụ xoá nhật ký Windows. Được: cài xong là có tác dụng. Mất: chưa có số liệu mà đã làm phiền. Khác ADR-0032, cần ADR mới.

➡️ **Đề nghị: A**. **Cái mất:** tuần đầu người dùng phải tự bật từng luật; trang việc cần làm sẽ nhắc.

**G3B-10. Mở thêm hai kênh Windows.** (Sau G3B-4.) ADR-0032 có Windows Security và Sysmon. Cùng bộ đọc đó đọc được mọi kênh khác.

- **A.** Thêm kênh PowerShell và System. Được: 183 và 69 luật Sigma nữa; thấy được nội dung script, thứ Sysmon không ghi. Mất: một ticket, và log PowerShell có thể chứa cả script lẫn mật khẩu trong đó.
- **B.** Giữ đúng hai kênh. Được: đúng phạm vi đã duyệt. Mất: mù với script chạy trong bộ nhớ.

➡️ **Đề nghị: A**, ở lát C1. **Cái mất:** 51 thành 52 ticket.

**G3B-11. Kêu nhầm bao nhiêu thì một luật bị đưa về nháp.** Đo bảy ngày trên máy thật của bạn, sau đợt B.

- **A.** Quá một cảnh báo nhầm mỗi ngày cho một luật. Được: 30 luật nhiều nhất là 30 lần làm phiền một ngày, thực tế ít hơn nhiều. Mất: có luật tốt bị loại chỉ vì môi trường của bạn lạ.
- **B.** Quá một lần mỗi tuần. Được: rất im. Mất: loại cả luật dò mật khẩu và quét cổng, hai thứ hay có báo nhầm.
- **C.** Không đặt số, xem từng luật. Được: linh hoạt. Mất: không có tiêu chí để dừng chỉnh.

➡️ **Đề nghị: A**. **Cái mất:** con số chỉ đúng cho một môi trường, và phải nói rõ như vậy.
**G3B-12. Trang dashboard lấy số bằng cách nào.** Thêm ngày 30/12/2026: đo ở 3A cho thấy câu gom cả ngày trên 86 triệu sự kiện mất 3 tới 5 giây, mà một trang có nhiều ô như vậy.

- **A.** Mỗi ô chạy câu tìm thật, kết quả dùng chung và làm mới nhanh nhất 60 giây, như 3B.8. Được: một đường tính duy nhất, số trên ô luôn khớp ô tìm kiếm. Mất: ngày rất bận thì trang hiện số cũ trong lúc tính lại, và các ô tranh RAM của ClickHouse với luật.
- **B.** Sáu trang có sẵn đọc bảng gom sẵn mỗi phút. Được: mở là có số. Mất: thêm bảng, thêm mã, và đường tính thứ hai phải chứng minh là không lệch (INV-08).

➡️ **Đề nghị: A**, đo lại bằng dữ liệu của `loggen` khi làm 3B.8; trang nào quá 5 giây thì mới làm bảng gom. **Cái mất:** ở máy rất nhiều log, trang đầu tiên mở trong ngày chậm.

## 10. Được phép nói

3B không thêm câu nào vào bảng của [ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md). Vẫn dùng hai câu đã có:

- "Log đã nhận không mất khi một tiến trình bị giết."
- "Khôi phục được từ bản lưu ngoài cụm; thử lại hằng tuần."

Câu "Nâng cấp phần ứng dụng khi đang chạy, không mất log." là của cả giai đoạn 3, chỉ dùng **sau 3C**. Câu "SIEM đủ dùng hằng ngày cho một tổ chức" chỉ dùng ở 1.0. Chưa dùng chữ "HA". Con số về Sigma phải kèm mẫu số và bản phát hành, ví dụ "dịch được N trên 2.380 luật, SigmaHQ r2026-07-01", và không viết thành "phát hiện được N kiểu tấn công".
