# 06-9. Quản lý nội dung

**HLD cha:** [03 mục 8.12](../03-kien-truc-backend.md#812-phát-hành-và-áp-dụng-nội-dung-lld-06-9); quyết định ở [ADR-0008](../adr/0008-goi-noi-dung-co-chu-ky.md) (Đề xuất).

**Trạng thái:** Bản nháp 0.1.

**Thay đổi 12/12/2026 (khoá gốc):** mục 6 ghim hai khoá gốc (đang dùng, dự phòng). Sửa theo: ADR-0008 khi chấp nhận, ticket `.scratch/phase-0/issues/12-duyet-adr-0005-0009.md` Q11.

**Thay đổi 12/12/2026 (2):** cứng hoá định dạng gói: chữ ký tách miền, đóng gói tất định, quy tắc giải nén (mục 3); manifest có `sequence` tăng dần (mục 3.1); nhập gói chặn quay lui và thay thế, kích hoạt phiên bản cũ cần quyền `content:rollback` (mục 5); chỉ mục kênh trực tuyến có `expires_at` (mục 6). Phân biệt **nhập** với **kích hoạt** theo [GLOSSARY.md](../../GLOSSARY.md). Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-27 đến K-31) và phiên thống nhất thiết kế ngày 12/12/2026.

**Thay đổi 12/12/2026:** bản đầu, theo HLD 0.2 thay đổi (5). DDL `content` đã chạy thử trên PostgreSQL 16, gồm ca chỉ mục một kích hoạt sống; protobuf qua `buf lint` (STANDARD). Chưa sửa theo: 06-5 mục 2 (parser registry viết bằng Go, chọn parser), 06-6 mục 6 (bảng ánh xạ Sigma nằm trong mã) và mục 7 (thư viện luật trong PostgreSQL `detection`). Khi các mục đó sửa, phần định dạng và vòng đời nội dung lấy từ tài liệu này.

---

## 1. Mục tiêu và ranh giới

Nội dung là phần khách mua ngoài phần mềm: cách đọc từng loại log, luật phát hiện, ánh xạ, danh sách tham chiếu. Nó đổi nhanh hơn phần mềm (một parser firewall mới, một luật cho lỗ hổng vừa công bố), nên cần đường phát hành riêng, không chờ bản phần mềm.

**Làm:**

- Định dạng gói nội dung (`.siempack`) có phiên bản, chữ ký, test đi kèm.
- Content Service: nhận, kiểm, lưu, kích hoạt theo tenant, quay lui, đẩy thay đổi tới Normalizer và Detection.
- Ba lớp nội dung (nhà cung cấp, tổ chức MSSP, tenant) và ghi đè có kiểm soát.
- Đường CI cho nội dung (detection-as-code), dùng chung cho repo của mini-siem và repo của tenant.
- Cập nhật không cần Internet bằng tệp.

**Không làm:** marketplace nội dung của bên thứ ba; trình soạn luật trực quan (console chỉ hiển thị và chỉnh tham số); đồng bộ hai chiều với Git của tenant (tenant đẩy từ CI của họ bằng `siemctl`).

## 2. Khái niệm

| Khái niệm | Định nghĩa |
|---|---|
| Gói (bundle) | Một tệp `.siempack`: manifest, tệp nội dung, test, chữ ký. Định danh bằng `(publisher, name, version)` và bằng băm SHA-256 của manifest |
| Nhà phát hành (publisher) | `mini-siem` (nhà cung cấp), `org:<slug>` (tổ chức MSSP), `tenant:<slug>`. Mỗi publisher có khoá ký riêng |
| Kênh | `stable`, `candidate`. Chỉ áp cho gói của nhà cung cấp và của tổ chức. Tenant theo một kênh, hoặc ghim một phiên bản |
| Lớp | Thứ tự áp: nhà cung cấp → tổ chức → tenant. Lớp sau ghi đè tham số của lớp trước, không sửa logic |
| Nhập (import) | Đưa gói vào Content Service và kiểm tới `Ready`; chưa đổi cách xử lý của tenant nào. Bước này chặn quay lui (mục 5) |
| Kích hoạt (activation) | Bản ghi "tenant T dùng gói G phiên bản V từ thời điểm X", có kiểm toán. Quay lui là một kích hoạt mới trỏ về phiên bản cũ đã nhập |
| Mục nội dung | Một parser, một luật, một ánh xạ hay một danh sách trong gói. Định danh `{publisher}/{name}`, ví dụ `mini-siem/ssh-bruteforce` |

## 3. Định dạng gói

```text
vendor-core-1.4.0.siempack        # tar, nén zstd
├── manifest.yaml                 # mô tả gói và băm SHA-256 của mọi tệp khác
├── manifest.sig                  # chữ ký Ed25519 trên đúng các byte của manifest.yaml
├── parsers/
│   ├── sshd.yaml
│   └── fortigate.yaml
├── rules/
│   ├── ssh-bruteforce.yaml       # Sigma + khối siem
│   └── risk-threshold.yaml       # luật rủi ro (06-10 mục 4)
├── mappings/
│   ├── sigma-logsource.yaml      # logsource → class_uid
│   └── sigma-fields.yaml         # trường Sigma → cột hoặc đường dẫn OCSF
├── lists/
│   └── known-scanners.csv
└── tests/
    ├── parsers/sshd/*.yaml       # dòng log → OCSF mong đợi
    └── rules/ssh-bruteforce/*.yaml  # sự kiện → tín hiệu mong đợi
```

Chỉ chữ ký trên manifest; manifest chứa băm của từng tệp. Kiểm gói là: kiểm chữ ký manifest, rồi kiểm băm từng tệp, rồi từ chối tệp nào không có trong manifest.

**Chữ ký tách miền.** Chữ ký Ed25519 ký trên `"mini-siem/siempack/v1" ‖ 0x00 ‖ <đúng các byte của manifest.yaml>`, không ký trên manifest trần. Loại tệp ký khác dùng miền khác: `mini-siem/channel-index/v1` cho chỉ mục kênh (mục 6), `mini-siem/keys/v1` cho `keys.json` và `revoked.json`, `mini-siem/geoip/v1` cho cơ sở GeoIP. Nhờ vậy một chữ ký hợp lệ của loại này không dùng lại được cho loại kia, kể cả khi cùng một khoá ký cả hai.

**Đóng gói tất định.** `siemctl content build` ghi tar theo thứ tự đường dẫn, mode 0644, mtime 0, uid/gid 0, không tên người dùng, nén zstd mức cố định. Cùng một commit nội dung luôn ra cùng chuỗi byte, nên CI kiểm được gói phát hành đúng là gói build từ commit đó.

**Giải nén có giới hạn (T-13).** Content Service chỉ nhận mục tar là tệp thường. Từ chối cả gói khi gặp: symlink, hardlink, thiết bị, đường dẫn tuyệt đối, thành phần `..`, tên trùng nhau (kể cả chỉ khác hoa thường), hoặc tổng kích thước giải nén vượt `max_bundle_bytes` (mặc định 64 MiB). Kiểm trước khi ghi bất kỳ byte nào ra đĩa.

### 3.1 Manifest

```yaml
schema: siempack/v1
publisher: mini-siem
name: vendor-core
version: 1.4.0                       # SemVer của gói, tách khỏi phiên bản phần mềm
requires:
  mini_siem: ">=0.5.0"               # phiên bản phần mềm tối thiểu
  ocsf: "1.10.0"                     # phiên bản OCSF mà ánh xạ viết theo (ADR-0002)
  bundles:                           # gói khác cần có
    - mini-siem/vendor-mappings@^1.2
sequence: 42                         # tăng dần theo (publisher, name), không bao giờ dùng lại (mục 5)
signing_key_id: "mini-siem-2027-01"  # khoá con đã ký manifest (mục 6)
created_at: 2027-03-02T08:00:00Z
files:
  - path: parsers/sshd.yaml
    sha256: 9f2c…
  - path: rules/ssh-bruteforce.yaml
    sha256: 41ab…
```

### 3.2 Parser

Parser là **khai báo**, ghép từ các bước có sẵn trong phần mềm. Bước nặng (tách định dạng chuẩn) viết bằng Go và đi theo phiên bản phần mềm; phần riêng của từng nguồn (regex, ánh xạ trường) là nội dung. Cách này giống decoder của Wazuh, parser extension của Google SecOps và ingest pipeline của Elastic (NC-1 mục 7.2 ý 2, NC-2 mục 2.2).

```yaml
schema: siem-parser/v1
id: mini-siem/sshd
version: 3
match:                               # parser được chọn khi nguồn để "auto" hoặc gán sshd
  app_name: sshd
steps:
  - syslog: {}                       # bước Go: tách header RFC 3164 hoặc 5424
  - regex:                           # bước Go: RE2, có giới hạn thời gian
      field: message
      patterns:
        - '^Failed password for (invalid user )?(?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)'
        - '^Accepted (?P<auth_method>\S+) for (?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)'
map:                                 # ánh xạ sang OCSF; biểu thức trong tập hàm cho phép
  class_uid: 3002                    # Authentication
  activity_id: 1                     # Logon
  status_id: 'if(has(auth_method), 1, 2)'
  user.name: 'lower(user)'
  src_endpoint.ip: 'to_ip(src_ip)'
  src_endpoint.port: 'to_int(src_port)'
  auth_protocol: 'coalesce(auth_method, "password")'
unmapped: keep                       # trường đã tách mà chưa ánh xạ vào unmapped
```

- **Bước có sẵn (Go):** `syslog`, `cef`, `leef`, `json`, `kv`, `csv`, `xml_windows_event`, `regex`, `grok_lite` (mẫu đặt tên ghép từ RE2), `split`, `drop_if`.
- **Hàm trong `map`:** `lower`, `upper`, `trim`, `to_int`, `to_ip`, `parse_time(layout, tz)`, `coalesce`, `concat`, `if`, `has`, `lookup(list, key)`, `cidr_match`. Không có vòng lặp, không gọi ra ngoài. Biểu thức biên dịch một lần khi nạp gói; lỗi biên dịch là gói bị từ chối.
- Mọi regex là RE2 và chạy với giới hạn thời gian mỗi bản ghi (HLD 8.2, T-09).
- Ngữ pháp đầy đủ của `steps` và `map` chốt bằng RFC ở Phase 3 (việc mở 1). Parser Go viết tay của Phase 1 (sshd) được chuyển sang dạng này ở Phase 3.

### 3.3 Luật

Luật một sự kiện và luật ngưỡng viết bằng Sigma 2.1 cộng một khối `siem` bắt buộc. Luật cần SQL tự do (hiếm) viết bằng khối `sql` với tham số đặt tên.

```yaml
title: SSH brute force từ một địa chỉ
id: 6c1f5a0e-3b0d-4f3a-9d21-2b8f1b6c7d10       # id Sigma
status: stable
logsource: {product: linux, service: sshd}
detection:
  selection: {EventID: failed_password}        # qua ánh xạ trường Sigma của gói
  condition: selection
level: high
tags: [attack.credential_access, attack.t1110.001]
siem:
  rule_id: mini-siem/ssh-bruteforce
  version: 3
  kind: scheduled                              # realtime | scheduled | risk
  default_mode: alert                          # test | signal | alert (06-10 mục 2.1)
  risk_score: 40                               # 0..100, bắt buộc
  entities: [ip: src_ip, user: user_name]      # thực thể đầu là thực thể chính
  correlation:                                 # Sigma correlation event_count
    type: event_count
    group_by: [src_ip]
    timespan: 5m
    condition: {gte: 5}
  schedule: {interval: 1m, lookback: 1h}
  suppress_for: 10m
  params:                                      # tham số tenant được ghi đè (mục 4)
    threshold: {default: 5, min: 3, max: 100}
  tests: [tests/rules/ssh-bruteforce/]
```

- `tags` phải có ít nhất một tactic và một technique ATT&CK; CI từ chối luật thiếu (NC-1 mục 7.2 ý 9).
- `risk_score`, `entities`, `default_mode` bắt buộc với mọi luật (06-10).
- Luật tham chiếu trường Sigma không có trong ánh xạ của gói, hay cột không tồn tại, bị từ chối lúc biên dịch, không chạy với trường rỗng (NC-2 "Nên học" ý 1; NC-3 mục 5.1).
- Khối `sql` chỉ được tham chiếu `siem.events` và `siem.signals`, chỉ dùng tham số đặt tên, và phải có `{tenant:String}`, `{from}`, `{to}`; trình biên dịch phân tích SQL bằng parser của `chquery` và từ chối mọi thứ khác.

### 3.4 Test đi kèm

```yaml
# tests/rules/ssh-bruteforce/positive-5-fails.yaml
schema: siem-rule-test/v1
rule: mini-siem/ssh-bruteforce
input:
  parser: mini-siem/sshd                       # dòng thô đi qua parser thật của gói
  tenant: test
  lines:
    - '<38>Nov 25 10:00:01 web01 sshd[811]: Failed password for root from 45.9.1.2 port 50122 ssh2'
    # … 4 dòng nữa
expect:
  signals:
    - {entity_key: "ip:45.9.1.2", risk_score: 40}
    - {entity_key: "user:root", risk_score: 40}
  alerts: 1
```

Mỗi luật cần ít nhất một test dương tính và một test âm tính. Test parser so OCSF đầu ra theo kiểu "tập con": chỉ các trường ghi trong `expect` phải khớp.

## 4. Lớp và ghi đè

```mermaid
flowchart LR
    v["Nhà cung cấp<br/>mini-siem/vendor-core@1.4.0"] --> o["Tổ chức MSSP<br/>ghi đè tham số chung"]
    o --> t["Tenant acme<br/>ghi đè, ngoại lệ, chế độ"]
    t --> e["Luật hiệu lực của acme"]
```

| Ghi đè được | Không ghi đè được |
|---|---|
| Tham số khai báo trong `params` (trong khoảng `min`, `max`) | Điều kiện `detection`, SQL |
| Chế độ (`test`, `signal`, `alert`, `off`) | `rule_id`, `entities` |
| Mức độ | Ánh xạ của nhà cung cấp |
| `risk_score` (trong khoảng 0–100) | |
| Ngoại lệ (gắn với gán luật, 06-6 mục 7) | |

- Muốn đổi logic thì **tách nhánh**: tạo luật mới thuộc publisher `tenant:<slug>` hoặc `org:<slug>`, ghi `forked_from: mini-siem/ssh-bruteforce@3`. Luật tách nhánh không còn nhận cập nhật tự động.
- Khi nhà cung cấp phát hành phiên bản mới của một luật mà tenant đã ghi đè, Content Service áp phiên bản mới cùng các ghi đè cũ nếu tham số vẫn còn trong khoảng; nếu không, giữ phiên bản cũ và đánh dấu `update_available` kèm lý do, chờ quản trị tenant chọn. Đây là cờ "Update" của Sentinel (NC-1 mục 10.2 ý 4).
- Tổ chức MSSP triển khai ghi đè hàng loạt cho nhiều tenant theo lô có trần (mặc định 50 tenant mỗi lô), có báo cáo khác biệt trước khi áp, như Sumo (NC-1 mục 10.2 ý 5).

## 5. Vòng đời và kích hoạt

```mermaid
stateDiagram-v2
    [*] --> Received
    Received --> Rejected: chữ ký, băm, lược đồ, mục tar hoặc sequence sai
    Received --> Verified: chữ ký và băm đúng
    Verified --> Rejected: test đi kèm hỏng, biên dịch hỏng
    Verified --> Ready: test đi kèm qua
    Ready --> Active: kích hoạt cho kênh hoặc tenant
    Active --> Superseded: phiên bản mới được kích hoạt
    Superseded --> Active: quay lui
    Ready --> Revoked: khoá ký bị thu hồi, hoặc nhà phát hành rút gói
    Active --> Revoked
```

| Bước | Ai | Việc |
|---|---|---|
| 1 | Kênh trực tuyến hoặc `siemctl content import` | Đưa gói vào Content Service |
| 2 | Content Service | Kiểm chữ ký, băm, lược đồ, `requires`, giải nén có giới hạn (mục 3), rồi `sequence` (dưới bảng) |
| 3 | Content Service | Chạy test đi kèm bằng chính mã parser và trình biên dịch luật (cùng gói Go với Normalizer và Detection); test luật chạy trên ClickHouse của cụm trong database `siem_content_test` riêng, tài khoản riêng, xoá sau khi chạy |
| 4 | Quản trị (hoặc tự động với kênh `stable` khi tenant theo kênh) | Kích hoạt; ghi kiểm toán, outbox |
| 5 | Normalizer, Matcher, Scheduler | Nhận thay đổi qua `WatchActivations`, tải gói theo băm (`GetBundle`), biên dịch bên cạnh bản cũ, chuyển ở ranh giới lô, gọi `ReportApplied` |
| 6 | Content Service | Hiện tiến độ áp dụng (bao nhiêu bản dịch vụ đang chạy phiên bản nào); quá 5 phút chưa đủ thì cảnh báo vận hành (NFR-14) |

**Chống quay lui khi nhập.** Với mỗi `(publisher, name)`, Content Service giữ `sequence` lớn nhất đã nhập. Gói mới bị từ chối khi:

- `sequence` bằng một gói đã nhập nhưng băm manifest khác (`substitution`: ai đó ký lại nội dung khác dưới cùng số thứ tự);
- `sequence` nhỏ hơn số lớn nhất đã biết và gói chưa từng được nhập (`rollback`: ép hệ thống nhận một bản cũ có lỗ hổng);
- `version` SemVer không tăng cùng chiều với `sequence`.

Nhập lại đúng một gói đã có (cùng băm) là không làm gì.

**Kích hoạt phiên bản cũ vẫn được**, vì gán luật và tenant có quyền ghim phiên bản (mục 2): kích hoạt một gói có `sequence` thấp hơn gói đang `Active` cho cùng phạm vi cần quyền `content:rollback`, bắt buộc ghi lý do, có kiểm toán riêng. Chặn ở bước nhập, cho phép có chủ đích ở bước kích hoạt.

- Gói kênh `stable` tự kích hoạt cho tenant theo kênh đó sau thời gian chờ cấu hình được (mặc định 24 giờ sau khi gói vào `Ready`), để MSSP kịp chạy thử trên tenant nội bộ.
- **Bản lưu cục bộ:** mỗi tiến trình lưu bản gốc của mọi gói đang dùng vào thư mục dữ liệu (`/var/lib/mini-siem/content/<sha256>`). Khởi động khi Content Service không trả lời thì nạp từ đây, cảnh báo vận hành, không chặn xử lý.
- Thay đổi tập luật ở Matcher và Scheduler không cần DDL ClickHouse (khác MV của HLD 0.1), nên không phụ thuộc Keeper.

## 6. Chữ ký và tin cậy

| Khoá | Ở đâu | Dùng để |
|---|---|---|
| Khoá gốc của nhà cung cấp | Ngoại tuyến (HSM hoặc máy không nối mạng), hai người giữ | Ký danh sách khoá con (`keys.json`) và danh sách thu hồi (`revoked.json`) |
| Khoá con của nhà cung cấp | Hệ thống phát hành, có hạn 12 tháng | Ký manifest của gói nhà cung cấp |
| Khoá của tổ chức, của tenant | Khoá công khai đăng ký trong Content Service; khoá riêng ở CI của họ | Ký gói của họ |

- Binary và cấu hình cài đặt ghim **hai** khoá công khai gốc của nhà cung cấp: khoá đang dùng và khoá dự phòng, giữ ngoại tuyến ở hai nơi khác nhau. Mất hay lộ khoá đang dùng thì ký `keys.json` mới bằng khoá dự phòng và thu hồi khoá cũ; bản phát hành phần mềm sau ghim cặp mới. Không cần phát hành gấp (ADR-0008).
- Kênh trực tuyến phục vụ `channel-index.json` đã ký (miền `mini-siem/channel-index/v1`): danh sách gói hiện hành của kênh kèm băm manifest, `issued_at`, `expires_at` (mặc định 7 ngày). Content Service từ chối chỉ mục đã hết hạn hoặc cũ hơn chỉ mục đã thấy, để máy chủ phân phối bị chiếm không giữ khách ở trạng thái cũ mãi (tấn công đóng băng). Chỉ mục không chứa URL tải; gói được lấy theo băm, nên cùng một tệp `.siempack` dùng được cho kênh trực tuyến lẫn nhập tay.
- `keys.json` và `revoked.json` đi kèm kênh trực tuyến và đi kèm mọi tệp `.siempack` phát hành cho bản không Internet. Content Service từ chối kích hoạt gói ký bằng khoá đã thu hồi, và hạ gói đang `Active` về `Revoked` kèm cảnh báo vận hành.
- Gói của tenant tải lên qua API phải ký bằng khoá đã đăng ký của tenant đó, và người tải lên phải có quyền `content:publish` trên tenant. Khoá của tenant A không ký được gói cho tenant B (T-13).
- Hướng sau 1.0 (việc mở 2): theo khung The Update Framework (vai trò root, targets, snapshot, timestamp) để chống tấn công quay lui phiên bản trên kênh trực tuyến.

## 7. CI cho nội dung

Nội dung nhà cung cấp nằm ở `content/` trong repo mini-siem; tenant có thể dùng cùng cấu trúc trong repo riêng. Cùng một lệnh chạy ở máy dev và trong CI:

```text
siemctl content lint     # lược đồ manifest, parser, luật; luật thiếu MITRE, risk_score, entities, test → lỗi
siemctl content build    # biên dịch mọi parser và luật; Sigma → SQL; báo luật không biên dịch được kèm lý do
siemctl content test     # test parser (dòng → OCSF); test luật trên ClickHouse testcontainer
siemctl content pack     # tạo .siempack (chưa ký)
siemctl content sign     # chỉ chạy ở workflow phát hành, khoá trong secret của CI
siemctl content push     # tải lên Content Service của một cụm (tenant dùng trong CI của họ)
```

| Bước CI | Chặn merge khi |
|---|---|
| Lint, build | Bất kỳ lỗi nào |
| Test parser | Một fixture không khớp |
| Test luật | Một test dương tính hay âm tính sai |
| Hồi quy chất lượng (F-07) | Recall trên kịch bản `loggen` giảm; số tín hiệu trên bộ dữ liệu lành tính tăng quá ngưỡng ghi trong `content/regression.yaml` |
| Coverage | Báo cáo ATT&CK đổi được đăng vào PR (không chặn) |
| Tương thích | Gói mới cần phần mềm cao hơn `requires` cũ mà không tăng phiên bản chính của gói |

Dữ liệu kiểm thử bên ngoài (EVTX-ATTACK-SAMPLES là GPL-3.0, Security-Datasets ghi hai giấy phép) chỉ dùng làm fixture trong `test/`, không đóng vào gói phát hành (NC-3 mục 5.4; việc mở 4).

## 8. Dữ liệu PostgreSQL (schema `content`)

```sql
CREATE TABLE content.publishers (
    publisher   text PRIMARY KEY,                       -- 'mini-siem', 'org:vsoc', 'tenant:acme'
    kind        text NOT NULL CHECK (kind IN ('vendor', 'org', 'tenant')),
    tenant_id   text,                                   -- có giá trị khi kind = 'tenant'
    CHECK ((kind = 'tenant') = (tenant_id IS NOT NULL))
);

CREATE TABLE content.signing_keys (
    key_id      text PRIMARY KEY,
    publisher   text NOT NULL REFERENCES content.publishers,
    public_key  bytea NOT NULL CHECK (length(public_key) = 32),   -- Ed25519
    not_before  timestamptz NOT NULL,
    not_after   timestamptz NOT NULL,
    revoked_at  timestamptz
);

CREATE TABLE content.bundles (
    bundle_sha256 bytea PRIMARY KEY CHECK (length(bundle_sha256) = 32),  -- băm manifest
    publisher     text NOT NULL REFERENCES content.publishers,
    name          text NOT NULL,
    version       text NOT NULL,                        -- SemVer
    sequence      bigint NOT NULL CHECK (sequence > 0),  -- từ manifest; chống quay lui khi nhập (mục 5)
    state         text NOT NULL CHECK (state IN ('received', 'verified', 'ready', 'rejected', 'revoked')),
    reject_reason text,
    object_key    text NOT NULL,                        -- vị trí bản gốc trên object storage
    received_at   timestamptz NOT NULL DEFAULT now(),
    received_by   text NOT NULL,
    UNIQUE (publisher, name, version),
    UNIQUE (publisher, name, sequence)
);

-- Lịch sử kích hoạt; dòng có deactivated_at IS NULL là đang hiệu lực.
CREATE TABLE content.activations (
    activation_id  uuid PRIMARY KEY,                    -- UUIDv7
    scope          text NOT NULL CHECK (scope IN ('channel', 'tenant')),
    channel        text CHECK (channel IN ('stable', 'candidate')),
    tenant_id      text,
    bundle_sha256  bytea NOT NULL REFERENCES content.bundles,
    bundle_name    text NOT NULL,                       -- "{publisher}/{name}", chép từ bundles để đặt chỉ mục
    activated_at   timestamptz NOT NULL DEFAULT now(),
    activated_by   text NOT NULL,
    deactivated_at timestamptz,
    CHECK ((scope = 'channel') = (channel IS NOT NULL)),
    CHECK ((scope = 'tenant') = (tenant_id IS NOT NULL))
);

-- Một phạm vi chỉ có một kích hoạt sống cho mỗi tên gói.
CREATE UNIQUE INDEX activations_one_live_per_scope
    ON content.activations (scope, coalesce(channel, ''), coalesce(tenant_id, ''), bundle_name)
    WHERE deactivated_at IS NULL;

CREATE TABLE content.overrides (
    tenant_id   text NOT NULL,
    item_id     text NOT NULL,                          -- 'mini-siem/ssh-bruteforce'
    params      jsonb NOT NULL DEFAULT '{}'::jsonb,
    mode        text CHECK (mode IN ('test', 'signal', 'alert', 'off')),
    severity    text CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    risk_score  smallint CHECK (risk_score BETWEEN 0 AND 100),
    update_available text,                              -- phiên bản mới chưa áp được, kèm lý do ở bảng kiểm toán
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text NOT NULL,
    PRIMARY KEY (tenant_id, item_id)
);
```

DDL viết theo quy ước 06-1 mục 8.

## 9. Giao diện

```protobuf
// api/proto/siem/content/v1/content.proto
syntax = "proto3";

package siem.content.v1;

option go_package = "github.com/duongbui234/mini-siem/gen/siem/content/v1;contentv1";

import "google/protobuf/timestamp.proto";

service ContentService {
  // Luồng thay đổi kích hoạt cho tập tenant mà tiến trình phục vụ.
  // Lần đầu gửi toàn bộ trạng thái, sau đó chỉ gửi thay đổi.
  rpc WatchActivations(WatchActivationsRequest) returns (stream WatchActivationsResponse);
  // Tải bản gốc của gói theo băm, theo từng khúc.
  rpc GetBundle(GetBundleRequest) returns (stream GetBundleResponse);
  // Báo phiên bản đã áp, hoặc lỗi áp, để hiện tiến độ (NFR-14).
  rpc ReportApplied(ReportAppliedRequest) returns (ReportAppliedResponse);
}

message WatchActivationsRequest {
  string target = 1;          // "normalizer", "detection-matcher", "detection-scheduler"
  string instance_id = 2;
}

message TenantContent {
  string tenant_id = 1;
  repeated bytes bundle_sha256 = 2;   // các gói hiệu lực, theo thứ tự lớp
  bytes overrides_sha256 = 3;         // băm của bản ghi đè hiện hành
}

message WatchActivationsResponse {
  uint64 revision = 1;                // tăng mỗi lần có thay đổi
  bool full = 2;                      // true: thay toàn bộ; false: chỉ các tenant trong danh sách
  repeated TenantContent tenants = 3;
}

message GetBundleRequest {
  bytes bundle_sha256 = 1;
}

message GetBundleResponse {
  bytes data = 1;
}

message ReportAppliedRequest {
  string target = 1;
  string instance_id = 2;
  uint64 revision = 3;
  repeated bytes applied_bundle_sha256 = 4;
  repeated ApplyError errors = 5;
  google.protobuf.Timestamp applied_at = 6;
}

message ApplyError {
  bytes bundle_sha256 = 1;
  string item_id = 2;
  string message = 3;
}

message ReportAppliedResponse {}
```

REST cho console và `siemctl` (chi tiết ở 06-3 khi sửa): `GET /v1/content/bundles`, `POST /v1/content/bundles` (tải lên), `POST /v1/content/activations`, `POST /v1/content/activations/{id}/rollback`, `GET|PUT /v1/tenants/{tenant}/content/overrides/{item}`, `GET /v1/content/rollout` (tiến độ áp dụng).

## 10. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Gói sai chữ ký hoặc băm | Từ chối, giữ lý do, kiểm toán | `siem_content_rejected_total{reason}` |
| Gói vi phạm `sequence` (`rollback`, `substitution`) | Từ chối, kiểm toán, cảnh báo an ninh: có thể là khoá ký bị lộ hoặc kênh bị chiếm | `siem_content_rejected_total{reason="rollback"}` |
| Mục tar không an toàn (symlink, `..`, trùng tên, quá kích thước) | Từ chối cả gói trước khi ghi ra đĩa | `siem_content_rejected_total{reason="unsafe_archive"}` |
| Chỉ mục kênh hết hạn | Giữ gói đang dùng, không nhận gói mới qua kênh, cảnh báo vận hành | `siem_content_channel_index_expired` |
| Test đi kèm hỏng | Gói ở `rejected`, không kích hoạt được | như trên |
| Một bản Normalizer không biên dịch được gói đã `ready` (khác phiên bản phần mềm) | Giữ gói cũ, `ReportApplied` kèm lỗi; Content Service đánh dấu "lỗi một phần", không tự quay lui | `siem_content_apply_errors_total` |
| Content Service chết | Dịch vụ chạy tiếp với gói trong RAM; khởi động lại nạp bản lưu cục bộ | `siem_content_watch_connected` |
| Object storage không đọc được | `GetBundle` lỗi; dịch vụ thử lại với backoff, giữ gói cũ | `siem_content_fetch_errors_total` |
| Gói mới làm số tín hiệu tăng đột biến | Giới hạn cảnh báo (06-10 mục 6) chặn ngập hàng đợi; quản trị quay lui bằng một lệnh | `siem_detect_rule_limited_total` |

## 11. Vận hành

- Metric: `siem_content_active_version{bundle,target}`, `siem_content_apply_seconds`, `siem_content_apply_errors_total`, `siem_content_rejected_total{reason}`, `siem_content_watch_connected`.
- Runbook: "gói áp dụng lỗi một phần", "quay lui gói", "nhập gói cho bản không Internet", "thu hồi khoá ký".
- Kiểm toán: nhập gói, kích hoạt, quay lui, ghi đè, đăng ký và thu hồi khoá.

## 12. Tiêu chí xem xét trước khi viết mã

1. Gói sửa một byte trong một tệp bất kỳ bị từ chối; gói thêm tệp không có trong manifest bị từ chối.
2. Gói ký bằng khoá của tenant A không kích hoạt được cho tenant B.
3. Kích hoạt một gói mới khi `loggen` đang chạy 50k EPS: không mất sự kiện (F-04), không trùng cảnh báo, áp xong ở mọi bản trong ≤ 5 phút (NFR-14).
4. Quay lui về phiên bản trước trong ≤ 5 phút bằng một lệnh.
5. Khởi động Normalizer khi Content Service tắt: chạy với bản lưu cục bộ.
6. Bản tại chỗ không Internet nhập được `.siempack` và kiểm chữ ký bằng `keys.json` đi kèm.
7. Ngữ pháp parser khai báo (việc mở 1) có RFC được chấp nhận trước Phase 3.
8. Gói ký lại cùng `sequence` với nội dung khác bị từ chối; gói `sequence` cũ chưa từng nhập bị từ chối; kích hoạt lại phiên bản cũ đã nhập chỉ được với `content:rollback` và có dòng kiểm toán.
9. Chữ ký hợp lệ của `keys.json` gắn vào chỗ chữ ký manifest thì bị từ chối (tách miền).
10. Gói chứa symlink, `../x`, `/etc/x`, hai tệp `A.yaml` và `a.yaml` đều bị từ chối, không tệp nào được ghi ra đĩa.
11. Build hai lần từ cùng commit cho cùng SHA-256.

## 13. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | RFC ngữ pháp parser khai báo (`steps`, `map`, tập hàm), gồm cách viết parser nhiều dòng và parser Windows XML | Đầu Phase 3 |
| 2 | Áp dụng The Update Framework cho kênh trực tuyến (thay `sequence` và chỉ mục có hạn của mục 5, 6 bằng vai trò root, targets, snapshot, timestamp) | Sau 1.0 |
| 6 | Chạy thử parser và luật nháp trong tiến trình con `mini-siem -target=sandbox-worker` có rlimit, môi trường rỗng, stdin/stdout giới hạn byte; một hàm biên dịch duy nhất có giới hạn kích thước và độ sâu cho mọi biểu thức do tenant viết; kiểm hợp đồng OCSF lúc onboarding bằng hợp đồng nhúng (K-32, K-33, K-34 của [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md)) | Trước Phase 3 |
| 7 | Connector kéo log từ API nhà cung cấp là nội dung khai báo trong gói: `allow` (host, tiền tố đường dẫn), `window` (độ trễ, đọc chồng lấn, trường uid khử trùng), checkpoint, rate limit; có công cụ preview offline trên response đã ghi (K-35) | Phase 6 |
| 3 | Giấy phép nội dung bên ngoài đóng vào gói: luật SigmaHQ (Detection Rule License, cần ghi công), dữ liệu MITRE ATT&CK, cơ sở GeoIP (giấy phép phân phối lại của nhà cung cấp GeoIP). Cần pháp chế xác nhận | Trước Phase 5 |
| 4 | Giấy phép dữ liệu kiểm thử (GPL-3.0 của EVTX-ATTACK-SAMPLES) chỉ dùng trong `test/` có ổn không | Trước Phase 5 |
| 5 | Kích hoạt tự động trên kênh `stable` sau 24 giờ có hợp với khách tại chỗ không, hay mặc định ghim phiên bản | Phase 7 |
