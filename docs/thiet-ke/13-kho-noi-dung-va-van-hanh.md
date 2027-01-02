# LLD 13: parser thiết bị, bộ dịch Sigma, độ phủ, hồ sơ, nâng cấp và `doctor`

**Trạng thái:** Đã duyệt theo uỷ quyền (ddevtk, 27/12/2026), **trừ** các phần dựa trên [ADR-0057](../adr/0057-hop-dong-parser-dot-c.md), [ADR-0058](../adr/0058-kho-luat-sigma-va-tac-gia-tren-canh-bao.md) và [ADR-0059](../adr/0059-truong-da-thay-cho-trang-do-phu.md); ba ADR đó được chấp nhận ngày 30/12/2026 (ddevtk). Các chỗ yếu hơn ở mục 12 chưa được duyệt riêng.

**Thuộc giai đoạn:** 3B, đợt C ([kế hoạch](../ke-hoach/giai-doan-3b.md) mục 3B.1, 3B.2, 3B.7, 3B.8, 3B.10).

**Ticket:** 38 (tài liệu này), 39 tới 42 (parser), 43 tới 45 (Sigma, kho luật), 46, 47 (trang, độ phủ, hồ sơ), 48 tới 50 (nâng cấp, `doctor`, demo).

**Thay đổi 02/01/2027 (ticket 48):** mục 4.3: đã tiếp quản bản đang giữ log thật, unit systemd đã nạp bằng `sudo`.

**Thay đổi 01/01/2027 (ticket 48):** mục 4.3: diễn tập tiếp quản trên bản chép của bản cài đang giữ log thật đạt; sửa chốt kiểm của `single-restore-copy.sh` từ chối mọi bản cài ở `/etc/siem-go`.

**Thay đổi 31/12/2026 (ticket 50):** mục 3.10: việc `idle-rules` thêm điều kiện của kho luật; đường `GET /v1/todo` theo ADR-0066 (chấp nhận cùng ngày, ddevtk).

**Thay đổi 31/12/2026 (ADR-0065, trả TD-106):** mục 3.1, 3.2 và 12: ca lớp 0 của `cef`, `leef`, `fortigate`, `suricata`, `auditd` mang giờ của thiết bị ([LLD 11](11-noi-dung-va-cai-dat.md) mục 3.12).

**Thay đổi 30/12/2026 (LLD 14, ticket 57):** mục 3.3, 3.4 thêm CloudTrail, Kubernetes audit và nguồn qua thẳng đọc JSON.

**Thay đổi 30/12/2026 (ticket 46):** mục 3.6, 4.1, 5, 9 và 12 viết theo mã; thêm ADR-0067 (chấp nhận cùng ngày, ddevtk).

**Thay đổi 30/12/2026 (ticket 48):** mục 3.8, 4.3 và 9 khớp với mã.

**Thay đổi 30/12/2026:** bản đầu.

**Thay đổi 30/12/2026 (ticket 44):** mục 3.4 viết lại theo mã.

**Thay đổi 30/12/2026 (ticket 45):** mục 3.5 viết lại theo mã; dòng zip hỏng ở mục 6.

## Tiêu chí đủ thiết kế

| # | Câu | Ở đâu |
|---|---|---|
| 1 | Mục tiêu, `INV`, `NFR` | Mục 1 |
| 2 | Phương án đã loại | Mục 10 |
| 3 | Hợp đồng đã chạy thử | Mục 4.3: DDL trên PostgreSQL 18.7, SQL trên ClickHouse 26.8.62.8, dạng câu của bộ dịch qua `query.Compile`, [phép thử 5](../nghien-cuu/2026-12-30-thi-nghiem-5-dich-sigma.md), chuỗi nâng cấp và tiếp quản. Chưa thử: hai timer systemd chạy dưới quyền root, định dạng log của FortiGate, pfSense (ticket của chúng thử) |
| 4 | Trình tự có nhánh lỗi | Mục 3.8, 6 |
| 5 | Danh tính và mối đe doạ | Mục 4.2; T-84 tới T-88 |
| 6 | Trần có số | Mục 5 |
| 7 | Số đo và log | Mục 7 |
| 8 | Kế hoạch test gồm đường hỏng | Mục 9 |
| 9 | Đường chuyển đổi giữ cây xanh | Mục 8 |
| 10 | Câu còn mở không chặn | Mục 11 |
| 11 | Không còn gì cần ddevtk | **Chưa**: ba ADR và mục 12 |

## 1. Phạm vi

Làm: năm bộ đọc còn lại và `split_array`; parser CEF, LEEF, FortiGate, pfSense, Suricata, BIND, dnsmasq, DHCP, auditd, PowerShell, System; bộ dịch Sigma và kho luật; hai trang có sẵn còn lại, trang độ phủ ATT&CK, hồ sơ; `siemctl upgrade`, tiếp quản bản cài bằng script, `siemctl doctor`, `install --demo`, trang việc cần làm.

Không làm ở đây: IIS, PostgreSQL, MySQL, Docker, Kubernetes audit, CloudTrail, trang người dùng tự tạo, "lần đầu thấy", dò lùi (đợt D, ticket 52 tới 60).

Phải giữ:

- INV-03: nguồn lấy từ danh tính kết nối, không từ trường của bộ đọc mới.
- INV-04: bộ đọc không hiểu thì dòng vẫn vào kho.
- INV-10: mọi thứ có trần.
- INV-11: sự kiện con có mã tất định.
- INV-14: nâng cấp và tiếp quản không làm mất sự kiện đã trả 200.
- F-21, F-22: mẫu và giấy phép của nội dung đi kèm.

**Giả định về việc đang làm song song:**

| Giả định | Sai thì |
|---|---|
| Ticket 33 và 62 cho 31 luật phát hiện ở `content/rules/`, chế độ `record` (trừ hai luật dò mật khẩu có từ trước), có `technique`, không đổi định dạng tệp luật ngoài những gì ADR đã chấp nhận; không id nào bắt đầu bằng `sigma-` | Mục 3.6 (độ phủ) và 3.5 (cổng rời nháp) phải xem lại |
| Luật tra danh sách xấu của ticket 33 dùng `lookup` | Độ phủ coi trường sinh từ `lookup` là "có thể có", nên **không** kiểm danh sách đã nạp; việc đó của trang việc cần làm |
| Ticket 32 để lại một hàm hỏi "danh sách tải nào đang bật, nạp lúc nào" trong `lookup` | Ticket 49, 50 tự đọc bảng |
| Số migration PostgreSQL trống đầu tiên lúc viết là `00054` | Lấy số trống tiếp theo lúc làm |

## 2. Chạy thử khi xong

```sh
loggen -kind firewall -once 20 …                 # gửi CEF; web: tìm dst_endpoint.port=3389
make content-report                              # "dịch được N trên M", từng lý do bỏ
siemctl content import ./noi-dung-cua-toi        # luật, parser, bảng tra của mình
siemctl upgrade -dir /etc/siem-go -image siem-go:v0.9.1
siemctl doctor -dir /etc/siem-go                 # dừng ClickHouse trước để thấy dòng đỏ
siemctl install --demo -dir /etc/siem-go-demo
```

## 3. Thiết kế

### 3.1 Bộ đọc và `split_array` (ticket 39)

`decl` hôm nay nhận đúng một trong `syslog` và `windows_event`. Ticket 39 thêm `json`, `kv`, `csv`, `cef`, `leef`, mỗi bộ một gói con như `parsers/winevent`:

```text
internal/normalize/parsers/{jsonrec,kv,csvrec,cef,leef}
```

Mỗi gói có cùng hình: nhận byte và ghi từng `parsers.Field{Name, Value}` vào `*parsers.Fields` dùng chung của dòng, theo đúng thứ tự trong dòng. Trùng tên, trần số trường và trần tên được lo ở một chỗ đó, và không bộ nào phải dựng một danh sách rồi chép lại. `winevent.Field` chuyển thành `parsers.Field`. Lỗi bọc `parsers.ErrSyntax` và không mang chữ nào của dòng (T-17). Mỗi gói có fuzz riêng.

**Nối.** `read` là danh sách tối đa ba bộ đọc. Bộ đầu nhận cả payload; bộ sau nhận giá trị một trường của bộ trước, khai ở `from` (sau `syslog` thì mặc định `msg`). Mọi trường của mọi bộ chung một không gian tên; trùng thì tên sau thêm `_2`, `_3`.

```yaml
read: [syslog, cef]
read: [syslog, {kv: {sep: " "}}]
read: [syslog, {csv: {columns: [rule, sub_rule, anchor, tracker, interface, reason, action, direction, ip_version]}}]
read: [syslog, json]        # Suricata: dòng không có header syslog đi thẳng vào msg
```

Chỗ đứng được xét lúc biên dịch: `windows_event` đứng một mình; `syslog` chỉ đứng đầu; bộ đầu không khai `from`; bộ sau phải khai `from`, trừ khi đứng ngay sau `syslog`. Lúc chạy:

- Sau `syslog`, `cef` và `leef` không khai `from` thì đọc **cả dòng** (bảng dưới). Header syslog hỏng thì bỏ header và đọc tiếp, với cả `kv` đọc `msg` (nó bỏ qua mẩu không có `=`); `host`, `app` chứa `|` là đầu header CEF bị đọc nhầm, cũng bỏ.
- Trường `from` vắng hay rỗng thì bỏ qua bộ đọc đó (auditd không phải dòng nào cũng có `msg='…'`).
- `host`, `app`, `msg` của header đọc được bằng `when` và `set`, nhưng không bao giờ vào `unmapped`: máy đã ở `device.hostname`, ứng dụng nằm trong dòng gốc.

| Bộ đọc | Đọc | Tên trường | Luật riêng |
|---|---|---|---|
| `json` | Một đối tượng JSON, đọc theo từng token (giữ thứ tự khoá, không dựng cây) | Đối tượng lồng nối bằng `.` (`alert.signature_id`); mảng giữ nguyên chuỗi JSON; `null` là vắng; số giữ nguyên chữ | Đây là `TestDecl_DottedKeyConflict`: `{"a.b":1,"a":{"b":2}}` cho `a.b=1`, `a.b_2=2`, không mất gì |
| `kv` | `khoá=giá-trị`, cách nhau bằng một byte `sep`; giá trị được bọc `"…"` hay `'…'` | Tên khoá | Bỏ `<PRI>` đứng đầu; mẩu không có `=` thì bỏ qua (dòng gốc vẫn còn). Khi `sep` là dấu cách, byte `0x1D` (auditd `ENRICHED` chèn trước phần diễn giải) cũng ngăn hai cặp; sau nháy đóng còn nhận chữ `#035`, là cách rsyslog viết byte đó khi nhận qua socket hay mạng (đã thử với 8.2504). Dấu `'` dính chữ sau nó, trong một giá trị bọc `'…'`, là chữ của giá trị (auditd không thoát `'`); với `"` thì vẫn là lỗi |
| `csv` | Một bản ghi CSV (`encoding/csv`, `LazyQuotes`) | Theo `columns`; cột thừa hay không khai là `c1`, `c2`, … | Số cột thay đổi được (pfSense) |
| `cef` | `CEF:0\|…\|…` và phần mở rộng `k=v` mà giá trị có thể chứa dấu cách | `deviceVendor`, `deviceProduct`, `deviceVersion`, `signatureId`, `name`, `severity`, rồi khoá của phần mở rộng | Tìm chữ `CEF:` trong **cả dòng**, không trong `msg`: header RFC 3164 của thiết bị làm `syslog` nuốt chữ `CEF` làm tên ứng dụng |
| `leef` | `LEEF:1.0` và `2.0`; dấu cách thuộc tính là tab, hoặc dấu khai trong header 2.0 (ký tự hay `x09`) | `vendor`, `product`, `productVersion`, `eventId`, rồi thuộc tính | Như `cef` |

Tên trường được thu về chữ, số, `_`, `.`; tên bắt đầu bằng `siem` thêm tiền tố `x_` để không đụng khoá hệ thống. Trường không ca nào dùng thì vào `unmapped.<tên>`, đúng luật của `windows_event`. `Format()` là `JSON` khi và chỉ khi bộ **đầu tiên** là `json` (ADR-0040: parser đọc JSON được đưa cả đối tượng).

**Ba thêm nhỏ** để viết được các parser của đợt này ([ADR-0057](../adr/0057-hop-dong-parser-dot-c.md)):

- `when` nhận thêm dạng danh sách, nghĩa là **mọi** điều kiện đúng: `when: [{field: ip_version, eq: "4"}, {field: c17, in: [tcp, udp]}]`.
- `as: time` thử lần lượt một danh sách đóng: RFC 3339, giờ access log, `2006-01-02T15:04:05.999999999-0700` (Suricata), `Jan 02 2006 15:04:05` (CEF), `02-Jan-2006 15:04:05.000` (BIND), và số nguyên hay số thực epoch giây, mili, micro, nano. Không có múi giờ thì dùng múi giờ của nguồn.
- Khoá `keeps` của một ca: tên những trường nguồn mà ca đó để ở `unmapped`. Nó **khai**, không lọc: trường lạ vẫn vào `unmapped`. CI (`TestContent_DeclaredFields`) đòi mỗi tên đã khai có trong ít nhất một mẫu, và mỗi khoá `unmapped` mà mẫu sinh ra đã được khai. `Program.Schema()` trả, cho từng ca, lớp và danh sách trường.

**`split_array`.** Khai ở đầu tệp, chỉ khi `json` đọc thẳng từ dòng: `read: [json]` hay `[syslog, json]`. `json` đọc giá trị của một bộ đọc khác thì giá trị đã được giải mã, không còn là đoạn byte của dòng, nên không giữ được `raw_data` của con như ADR-0057 đòi (TD-117). Ví dụ:

```yaml
read: [json]
split_array: Records
```

```text
dòng    {"account":"111","Records":[{"eventName":"A"},{"eventName":"B"}]}   # id dòng = X
con 0   raw_data={"eventName":"A"}   eventName=A  account=111              # event_id = SplitEventID(X, 0)
con 1   raw_data={"eventName":"B"}   eventName=B  account=111              # event_id = SplitEventID(X, 1)
```

- `raw_data` của con là **đúng các byte của phần tử** trong dòng đã che, không phải cả dòng. Đây là ngoại lệ của ADR-0040, nằm trong ADR-0057. Cái mất: phần vỏ quanh mảng không còn nguyên văn; các trường của nó được chép vào từng con.
- Cả dòng thành một Base Event, `parse_error = split_limit`, khi: quá 1.000 phần tử; trường ngoài mảng cộng lại quá 4 KiB; mảng rỗng. Trường không có hay không phải mảng thì đi đường thường.
- `drop`, `sample`, lỗi đổi giá trị xét theo **từng con**. Mọi con bị bỏ thì bản ghi tính là `Skipped`. Chỉ một vài con bị bỏ thì số dòng bị bỏ của nguồn không đếm chúng.
- Con có `host`, `app` của header nhưng không có `msg`: chép cả dòng vào từng con là cấp phát theo tích số phần tử nhân độ dài dòng.

Interface mới, để `normalizer` không phải biết `decl`:

```go
// Part là một sự kiện tách ra từ một dòng.
type Part struct {
	Raw   []byte     // đoạn của payload, không sao chép
	Event ocsf.Event
	Err   error      // lỗi của riêng phần này: Base Event, ErrDropped, ErrSampled
}

// Splitter là parser có split_array. ok = false: dòng này không tách, gọi Parse như thường.
type Splitter interface {
	Split(ctx context.Context, in Input, sample func(index int) uint32) (parts []Part, ok bool)
}
```

Không có `err` riêng: lỗi của cả dòng là lỗi mà `Parse` nói (`ok = false`), lỗi của một phần tử nằm ở `Part.Err`.

`normalize.Result` thêm `Children []*eventv1.NormalizedEvent` (khi có thì `Event` rỗng). `Service.handle` ghi ra Kafka mỗi khi gom đủ 10.000 bản ghi, rồi đi tiếp, và **chỉ commit offset sau khi mọi khúc đã bền**: một lô 500 dòng × 1.000 phần tử không được nằm hết trong bộ nhớ. Chết giữa chừng thì đọc lại và ra đúng các mã cũ. Kho và đối soát không đổi: mỗi con là một bản ghi riêng của `events.norm`, và đối soát đếm offset của topic đó.

Giữa hai khúc, `Service` còn đợi `events.norm` còn chỗ (cùng ngưỡng đĩa như giữa hai lô), vì một lô tách có thể ghi thêm hàng triệu bản ghi sau lần xét đầu lô; ghi tiếp khi đĩa đầy là để Kafka xoá phần chưa vào kho (INV-01). Cái giá: trong lúc đợi, nhóm không chia lại được partition.

`trial`, sáu cổng và `rulesample` nhận một dòng mẫu ra nhiều sự kiện:

- Tệp mẫu: dòng được tách viết `"events": [{…}, {…}]` thay cho `"event"`, mỗi mục một con còn lại sau `drop`, đúng thứ tự.
- Cổng 3 và 4 xét từng con; cổng 5 tính chung cả dòng, vì mỗi con chỉ mang phần của nó. Cổng 6 đòi mỗi sự kiện mà mẫu cũ nêu khớp một con riêng của bản mới, theo thứ tự; bản mới ra thêm con thì không hỏng.
- Mẫu thô của luật: `match` cần ít nhất một con khớp bộ lọc và mọi con khớp mang đủ thực thể; `no_match` cần không con nào khớp.
- Trang thử parser hiện tối đa 20 con của một dòng.

**Parser CEF, LEEF:** ca có `dst` ra lớp 4001; còn lại lớp 0. Dòng chỉ có `src` (hay `dhost`) ở lại lớp 0: OCSF đòi `dst_endpoint` cho 4001 và cổng 3 của ADR-0032 kiểm điều đó. `severity` 0 tới 3 thành `severity_id` 2, 4 tới 6 thành 3, 7 và 8 thành 4, 9 và 10 thành 5. `act` ở `unmapped.act`. Cả hai ca lấy giờ từ `rt` (CEF), `devTime` (LEEF), ADR-0065; `cef`, `leef` lên 1.1.0.

### 3.2 Parser thiết bị, DNS, DHCP, auditd, PowerShell, System (ticket 40 tới 42)

| Parser | Đọc | Lớp | Điều phải kiểm khi làm |
|---|---|---|---|
| `fortigate` | `[syslog, kv]` | `type=traffic` 4001; quản trị đăng nhập 3002; còn lại 0 | Giờ: `eventtime`, không có thì header syslog (dưới) |
| `pfsense` | `[syslog, csv]` | `filterlog` 4001 | Dạng BSD của pfSense không gửi tên máy (dưới) |
| `suricata` | `[syslog, json]` | `flow`, `netflow` 4001; `dns` 4003; cảnh báo IDS và còn lại 0 | DNS có hai dạng (dưới) |
| `bind`, `dnsmasq` | `syslog` + `regex` | 4003 | `query.hostname` phải tìm được (ADR-0057); `dnsmasq` `include` các ca của `dhcp` (dưới) |
| `dhcp` (ISC và dnsmasq) | `syslog` + `regex` | 4004 | Activity là loại thông điệp: mỗi loại một ca (dưới) |
| `auditd` | `[syslog, kv]` | `USER_LOGIN`, `USER_AUTH` 3002; còn lại 0 | Mỗi dòng một sự kiện (ADR-0036 mục 7); tài liệu của parser nói rõ. Phần `msg='…'` đọc bằng một `kv` thứ hai (`from: msg_2`, vì `msg=audit(…)` đứng trước) |
| `powershell` | `windows_event` | 0; `ScriptBlockText` ở `unmapped` | Script có thể chứa mật khẩu: bước che áp cho nó (dưới). Fluent Bit thu thêm `Microsoft-Windows-PowerShell/Operational` và `Windows PowerShell` |
| `windows-system` | `windows_event` | 0 | Fluent Bit thu thêm `System` |

**Ba thiết bị mạng** (ticket 40; chưa thử với thiết bị thật, TD-105):

- *FortiGate.* Dạng mặc định thường không có header, chỉ `<PRI>date=…`; qua bộ chuyển log thì có thêm giờ và địa chỉ mà không đúng RFC 3164, nên `kv` đọc cả dòng. Giờ lấy `eventtime` trước: là số epoch (giây hay nano, tuỳ bản FortiOS), còn giờ header RFC 3164 thiếu năm và múi giờ. Đổi so với bản đầu của LLD (header trước).
- *pfSense.* Gói `syslog` nhận thêm "giờ `tên[pid]:`" không có tên máy, không cần tuỳ chọn: tên máy không chứa `[` nên không nhập nhằng, và trước đó dòng như vậy là lỗi (`syslog3164` lên 1.2.0). Chín cột đầu có tên, phần sau theo vị trí (`c10`, …) vì đổi theo phiên bản IP. Ca lớp 0 chỉ nhận chương trình của pfSense; với chúng `csv` cắt thông điệp thành `unmapped.rulenr`, `c2`, …
- *Suricata.* Suricata 7 ghi `dns.rrname`; Suricata 8 (version 3) ghi mảng `dns.queries`, đọc tên đầu tiên bằng `regex` trên chuỗi JSON của mảng, và bản trả lời có `src_ip` là máy chủ DNS nên hai đầu được đảo ([ghi chú đổi dạng DNS của Suricata 8](https://docs.suricata.io/en/suricata-8.0.2/upgrade/8.0-dns-logging-changes.html)).
- Ca lớp 0 đặt `time` (ADR-0065): cảnh báo IDS, các sự kiện EVE khác (`tls`, `http`, …) và log UTM của FortiGate mang `timestamp`, `eventtime`; `suricata`, `fortigate` lên 1.1.0. Trước đó chúng mang giờ header, không có header thì giờ nhận (TD-106).

**DNS, DHCP, auditd** (ticket 41). BIND, dnsmasq và ISC dhcpd đã thử với dòng thật của bản 9.20, 2.91, 4.4.3; auditd chỉ có dòng viết tay (TD-114).

- *BIND.* Đọc cả syslog lẫn dòng của tệp log named (giờ lấy từ dòng). Truy vấn là activity 1, `query failed` là activity 2; truy vấn bị từ chối, chép vùng (`AXFR`, `IXFR`) và chép vùng hỏng là activity 1 với `status_id`. named không ghi dòng cho câu trả lời bình thường.
- *dnsmasq.* Câu hỏi là activity 1, câu trả lời (`reply`, `cached`, `config`, tệp hosts) là activity 2 với `unmapped.answer`. `forwarded` là chính câu hỏi đó đi tiếp, trả lời tra ngược (tên là địa chỉ) và `reply error` không nêu tên: cả ba là lớp 0. Chỉ `log-queries=extra` cho dòng trả lời biết máy hỏi.
- *DHCP.* `activity_id` theo OCSF: 1 Discover, 2 Offer, 3 Request, 4 Decline, 5 Ack, 6 Nak, 7 Release, 8 Inform. `src_endpoint` là máy xin địa chỉ, MAC ở `unmapped.mac`. Dòng của `dhclient` (phía máy khách) không đọc.
- *auditd.* `USER_AUTH`, `USER_LOGIN` có `res` thành 3002: tên người từ `acct`, không có thì từ `ID` của phần diễn giải. Đăng nhập được mà bản `RAW` chỉ có `id=` thì ở lại lớp 0. Mọi trường của dòng ở `unmapped` với đúng tên auditd đặt. Một lần đăng nhập SSH sinh cả hai loại bản ghi nên bị đếm hai lần (TD-115). Bản ghi lớp 0 mang giây của `audit(…)` (ADR-0065, `auditd` 1.1.0), nên `EXECVE`, `PATH` đứng cùng giờ với đăng nhập.

**Kênh PowerShell và System.** `windows` 1.2.0 `include` cả hai, nên nguồn máy Windows vẫn khai một parser; hai ca chỉ nhận đúng kênh (và, với `Operational`, đúng bên phát), như mọi ca lớp 0 của Windows ([LLD 11](11-noi-dung-va-cai-dat.md) mục 3.10).

Mật khẩu trong script được che ở hai lớp, cả hai trước khi parser đọc: bước che chung (T-39) bắt phép gán (`$password = "x"`), `khoá=giá trị` và cờ hai gạch; bước `mask` của `powershell` thêm cách viết riêng: `-Password`, `-Passwd`, `-Pwd`, `-Passphrase`, `-Token`, `-AccessToken`, `-ApiKey`, `-Secret`, `-ClientSecret` và `ConvertTo-SecureString`, nháy viết thẳng hay thành `&quot;`, `&apos;`. Giá trị không nháy mở đầu bằng `$`, `(`, `@`, `{` hay `-` là biến, biểu thức hay tham số kế, nên để nguyên cho người điều tra đọc. **Che theo mẫu, không phải che hết:** mật khẩu đặt trong biến tên khác, ghép từ chuỗi, mã hoá, hay truyền theo vị trí (`net use … matkhau`) thì lọt. `include` mang theo `mask`, nên các mẫu này chạy trên mọi sự kiện của nguồn `windows`, kể cả dòng lệnh của 4688 và Sysmon.

Mẫu chỉ lấy từ: `loggen`; log của máy mình đã thay tên và địa chỉ; viết tay theo tài liệu định dạng; `Security-Datasets` (MIT), `attack_data` (Apache-2.0). Mỗi dòng mẫu ghi nguồn và giấy phép. Không chép mẫu trong tài liệu hãng.

### 3.3 Bộ dịch Sigma (ticket 43)

Gói mới `internal/sigma`, chỉ import `query`, thư viện chuẩn và bộ đọc YAML. Hàm thuần, dùng đồng thời được.

```go
// Translate dịch một luật. Lỗi là *Skip khi luật đọc được mà không dịch được; lỗi khác là doc không phải một luật
// (quá 64 KiB, YAML hỏng, không phải đối tượng khoá và giá trị).
func Translate(doc []byte, sources Sources) (Rule, error)

type Rule struct {
	ID, Title, Author, Level, Query string
	Techniques []string
	YAML       []byte   // tệp luật siem-go, realtime, mode: draft
	Notes      []string // chỗ luật dịch khớp khác bản gốc hay thiếu dữ liệu, bằng tiếng Việt
}

// Skip là lý do không dịch: một mã trong danh sách đóng, để báo cáo cộng được, và chi tiết.
type Skip struct{ Reason Reason; Detail string }
```

Trường `Reference` và khoá `reference` của tệp luật thêm ở ticket 44, cùng khoá đó của `detect.Rule` (ADR-0058). Mã luật là `sigma-<uuid viết thường>`; luật không có `id` dạng UUID thì không dịch (`missing_id`).

**Ví dụ.**

```yaml
logsource: {product: windows, category: process_creation}
detection:
  tool:   {Image|endswith: '\certutil.exe'}
  args:   {CommandLine|contains|windash: ' -urlcache '}
  filter: {ParentImage|endswith: '\ccmexec.exe'}
  condition: tool and args and not filter
```

```text
class_uid=1007 AND unmapped.EventID IN (1, 4688)                      # từ logsource
AND (unmapped.Image ENDSWITH "\\certutil.exe"
     OR unmapped.NewProcessName ENDSWITH "\\certutil.exe")            # Image: hai tên, Sysmon và 4688
AND process.cmd_line =~ " [-/–—―]urlcache "                           # windash: một lớp ký tự
AND NOT (unmapped.ParentImage ENDSWITH "\\ccmexec.exe"
         OR unmapped.ParentProcessName ENDSWITH "\\ccmexec.exe")
```

**Bảng phép.**

| Sigma | siem-go |
|---|---|
| Giá trị trơn; `contains`, `startswith`, `endswith` | `=`, `CONTAINS`, `STARTSWITH`, `ENDSWITH`; danh sách giá trị trơn của một trường thì `IN (…)` |
| `*` hay `?` trong giá trị | `*` ở hai đầu đổi thành ba phép trên; ở giữa, hoặc `?`, thành `=~`. Trong ngoặc kép `*` là chữ |
| Danh sách giá trị, `all` | `OR`, `AND`, luôn có ngoặc |
| `re` với `i`, `m`, `s` | `=~ "(?ims)…"` |
| `windash` | `=~` với lớp `[-/–—―]` ở mỗi dấu gạch đầu tham số |
| `base64`, `base64offset`, `utf16*`, `wide` | Sinh đủ biến thể |
| `cidr`, `exists`, `null`, `lt`…`gte`, `neq` | Phép có sẵn; `null` là `NOT f=*` |
| Từ khoá trần | `raw_data CONTAINS`. Ở loại log là XML của Windows, từ có `" ' < > &` thì bỏ và ghi vào `Notes`, vì XML viết chúng khác; bỏ hết, hay bỏ một vế `all` dưới `not`, thì không dịch (`unsearchable_keyword`) |
| `"-"` hay chuỗi rỗng | Trường thiếu: `NOT f=*`, phủ định ngoài cả hai tên khi trường có hai chỗ tìm. Ở XML, bộ đọc coi `-` là không có |
| `and`, `or`, `not`, `1 of x*`, `all of x*`, `them` | Ngoặc tường minh (ADR-0039) |

**Hai cách trích chuỗi.** Chuỗi thường thoát `\` và `"`. Chuỗi sau `=~` **chỉ** thoát `"`: bộ đọc giữ nguyên mọi `\`. Dùng nhầm thì mẫu sai nghĩa mà vẫn biên dịch được (phép thử 5 đã dính).

**Gập hoa thường.** Ngôn ngữ truy vấn gập A–Z ở mọi phép, kể cả `=~`. Nên `cased` và `re` không `i` không dịch đúng được:

- Ở vị trí khẳng định: dịch, khớp **rộng hơn** bản gốc, ghi vào `Notes`.
- Dưới số lẻ lần `not`: **không dịch** (`case_sensitive_negated`). Khớp rộng ở bộ lọc trừ là bỏ sót.

**Không dịch, có lý do:** `fieldref`, `expand`, phép theo thời gian, `correlation`, `condition` có `|`, câu quá 8 KiB hay quá trần số nút, regex quá trần, trường không có hay không tìm được, loại log không parser nào sinh, câu không bao giờ khớp, và phần `detection` luôn đúng (luật sẽ kêu cả loại log). Danh sách mã đóng ở `internal/sigma/sigma.go`.

**Khớp hẹp hơn bản gốc** chỉ ở hai chỗ, cả hai ghi vào `Notes`: từ khoá bị bỏ ở trên, và trường parser chuyển vào cột mà câu tìm không đọc được (dưới đây).

**Nguồn log.** Bảng `internal/sigma/logsources.yaml` là dữ liệu, mỗi mục: `logsource` của Sigma, bộ lọc đứng đầu câu, và trường:

| Loại | Bộ lọc | Trường |
|---|---|---|
| `windows/process_creation` | `class_uid=1007 AND unmapped.EventID IN (1, 4688)` | Danh sách đóng (Sysmon mã 1); `CommandLine` → `process.cmd_line`; `Image`, `ParentImage` hai tên; `Computer` → `device.hostname` |
| Các loại của Sysmon (`registry_*`, `file_event`, `network_connection`, `dns_query`, `image_load`, `process_access`, `pipe_created`, …) | Kênh Sysmon và mã | Danh sách đóng theo mã; trường parser đưa vào cột (`SourceIp`, …) tìm ở cả cột lẫn `unmapped` |
| `windows/ps_script`, `ps_module`, `ps_classic_start`, … | Kênh PowerShell và mã | Danh sách đóng |
| `windows` theo `service` (`security`, `system`, …) | Kênh. Riêng `security` nhận thêm sự kiện 1102, vì parser đưa kênh của nó vào `log_name` | **Qua thẳng:** tên nào cũng là `unmapped.<tên>`, trừ hai bảng dưới |
| `dns` | `class_uid=4003` | `query` → `query.hostname`; `record_type`, `answer` chưa tìm được |
| `linux/auditd` (`service`) | `parser="auditd"` | Danh sách đóng, đúng bằng tập `unmapped` mà parser khai (test kiểm cả hai chiều); `records` chia theo `type` (dưới) |
| `aws/cloudtrail` | `parser="cloudtrail"` | **Qua thẳng**, tên có dấu chấm; `userIdentity.userName` → `user.name`; giờ, đối tượng và trường trong mảng chưa tìm được |
| `kubernetes/audit`, có và không `category: application` | `parser="kubernetes-audit"` | **Qua thẳng**, tên có dấu chấm; `user.username`, `requestURI`, `responseStatus.code` vào cột; `apiGroup` → `unmapped.objectRef.apiGroup` |
| `webserver` | `class_uid=4002` | `cs-uri`, `c-uri`, `cs-uri-query`, `c-uri-query` → `http_request.url.url_string`; `cs-uri-stem` cũng vậy, chỉ so phần trước `?`; `sc-status` → `http_response.code`; `c-ip`, `cs-username`. `cs-method`, user agent, referrer chưa tìm được (TD-78) |

`ProcessId`, `ParentProcessId`, `GrandParentImage` không có chỗ tìm, nên không dịch ở `process_creation`.

Nguồn qua thẳng chỉ nhận dạng tên mà bộ đọc của nó sinh ra: XML của Windows không có dấu chấm (`xml: true`), JSON thì có. Tên khác là `unknown_field`, không phải một câu không bao giờ khớp.

Hai chỗ "qua thẳng" sai nếu làm thẳng, mỗi chỗ một bảng trong `logsources.yaml`:

- **`moved`.** Parser chuyển vài trường vào cột ở một số mã sự kiện và không để lại trong `unmapped` (`TargetUserName` → `user.name` ở 4624, 4625, 4720; `IpAddress` → `src_endpoint.ip`; …). Câu tìm cả hai chỗ, chỗ ở cột kèm điều kiện mã sự kiện. Cột không đọc được thì ghi vào `Notes`.
- **Tên có dấu cách (`windefend`).** XML của Defender ghi `Threat Name`, bộ đọc đổi thành `Threat_Name`, luật Sigma viết `ThreatName`. Bảng tìm cả hai cách viết. `New Value` và `Old Value` (mã 5007) lấy theo trí nhớ về lược đồ của Defender, chưa có mẫu thật.

**Một việc nhiều dòng (`records`).** auditd ghi một lần chạy lệnh thành các dòng `SYSCALL`, `EXECVE`, `CWD`, `PATH`, `PROCTITLE` cùng số hiệu, và siem-go không ghép chúng (ADR-0036 mục 7). Mục `linux/auditd` khai trường riêng của từng loại; bộ dịch hỏi `CanMatch` với từng loại, và với một nhóm "mọi loại còn lại". Không loại nào thoả được thì `never_one_record`. Luật dịch được luôn mang một ghi chú: điều kiện đòi hai loại bản ghi không bao giờ đúng, và phần loại trừ dựa vào bản ghi khác không loại được gì. Trên 53 luật `linux/auditd` của SigmaHQ `r2026-07-01`, cả 53 dịch được (đo 30/12/2026; chưa đo trên log thật). Hai chỗ luật dịch được mà có thể không bao giờ kêu: giá trị auditd mã hex (tham số có dấu cách), và số hiệu lời gọi hệ thống so với tên khi log ở dạng `RAW`.

**Ghi công không bao giờ bị cắt.** `author` quá 200 ký tự (trần của tệp luật) thì không dịch; bản ghim dài nhất 189. `falsepositives` thành `ignore_when` và được cắt ở 500 (một luật).

**Điều kiện thoả được.** Thêm `query.Plan.CanMatch(Group) bool`: có thể có một sự kiện của nhóm này khớp bộ lọc không. `Group` là lớp, parser và hàm "trường này có không"; ticket 41 thêm giá trị mà cả nhóm cùng mang (`Value`) và những giá trị cả nhóm không mang (`Excluded`), để nói được "loại bản ghi". Tính ba trị: so với `class_uid`, `parser` thì biết đúng sai; so trên trường không có thì sai (nên `NOT` của nó đúng); trên trường có thì "chưa biết"; `AND` lấy nhỏ nhất, `OR` lấy lớn nhất; kết quả khác "sai" là thoả được. Bộ dịch dùng nó cho auditd (`never_one_record`, trên), trang độ phủ dùng nó ở mục 3.6. Lá `CanMatch` hỏi là `source_id`, `raw_data`, `event_id` và các cột số mà 0 là có giá trị thì coi là luôn có. Trang độ phủ (mục 3.6, ticket 46) đưa `source_id` và `unmapped.Channel` qua `Value`.

Ticket 43 cũng thêm trường tìm `query.hostname` (cột `dns_query`, ADR-0057), để mọi thay đổi của `internal/query` trong đợt nằm ở một ticket. ADR-0057 đã chấp nhận (30/12/2026), nên dòng `dns` ở bảng trên được giữ.

### 3.4 Ghim SigmaHQ, báo cáo, mẫu trong CI (ticket 44)

```text
content/sigma/rules.zip      rules/, rules-emerging-threats/, rules-threat-hunting/, LICENSE (khoảng 3,6 MB)
content/sigma/pin.yaml       DRL-1.1; kho, thẻ, commit và SHA-256 của luật; SHA-256 của zip; commit và SHA-256 của mẫu
content/sigma/verified.yaml  MIT; commit của mẫu, số luật đã thử, mã những luật đã kêu
content/sigma.go             //go:embed ba tệp trên
scripts/sigma-pin.sh         dựng lại zip, thứ tự và mtime cố định, nên chạy lại ra đúng từng byte (make sigma-pin)
scripts/sigma-verify.sh      tải mẫu theo commit, kiểm SHA-256, chạy phép thử (make sigma-verify, sigma-verify-update)
```

`TestContent_License_F22` chỉ nhận `.yaml`, `.go`, `.md` và mẫu parser. Ticket 44 thêm một nhánh: `sigma/rules.zip` mang giấy phép của `sigma/pin.yaml`. Mỗi lần ghim lại thêm khoảng 4 MB vào lịch sử Git.

- `sigma.Load(fsys, sources) (*Catalog, error)` đọc zip bằng `archive/zip` trong bộ nhớ (không giải ra đĩa) và dịch mọi luật. Người gọi chạy nó **một lần, khi có người cần**; cả kho 3.749 tệp mất khoảng một giây. Một tệp quá 64 KiB, hỏng hay trùng mã thì bỏ riêng tệp đó (`too_large`, `unreadable`, `duplicate_id`); `Load` chỉ lỗi khi chính kho hỏng (thiếu tệp, YAML sai, zip quá 16 MiB hay quá 10.000 mục). `driver_load_win_vuln_drivers.yml` là tệp quá trần của bản ghim (TD-109).
- `Rule` thêm `Reference` (liên kết tới tệp gốc ở đúng commit đã ghim), `LogSource` và `Passthrough` (tên trường lấy qua thẳng, máy chưa kiểm).
- `make content-report` chạy `siemctl content report`: theo từng loại log in "dịch được N trên M" và từng `Reason`, tổng trên mọi luật, số luật "qua thẳng", và số kêu đúng trên mẫu. **M** là số luật có loại log nằm trong `logsources.yaml`. N/M dưới 80% thì `TestSigma_EightyPercent` đỏ.
- `make sigma-verify` (job CI `sigma`): tải zip mẫu theo commit đã ghim, chuyển từng sự kiện JSON thành XML một dòng, chạy qua `rulesample.Run` với parser Windows, so danh sách luật đã kêu với `verified.yaml`. Khác thì đỏ; dưới 100 luật có mẫu cũng đỏ. Test mang build tag `sigmaverify`, nên `go test ./...` không cần mạng. Không chép mẫu vào repo (giấy phép không rõ, phép thử 5). Mẫu ghim ở commit mới hơn thẻ của luật nên có nhiều mẫu hơn.
- `TestLogsources_FieldsDeclaredByParsers` đối chiếu `logsources.yaml` với `Program.Schema()` của parser đi kèm: mọi trường của siem-go (không phải `unmapped.*`) mà bảng trỏ tới phải được một ca cùng lớp khai; với loại log có ca riêng, mọi tên trong danh sách đóng phải được ca đó khai hoặc nằm trong `noSample` của test. Tên trong `noSample` và luật "qua thẳng" là phần **máy không kiểm được**, vì schema của parser chỉ biết trường đã thấy trong mẫu.
- Mọi luật đã dịch phải qua `detect.Parse`; test nằm ở `rulesample` vì nó biết cả `detect` lẫn `normalize`.

Luật trong kho **không** phải "luật đi kèm" của F-21: chúng không có mẫu trong repo và một phần không có mã ATT&CK. Thay vào đó chúng ở `draft` và phải qua cổng rời nháp (mục 3.5).

**Số đo của bản ghim** (SigmaHQ r2026-07-01): dịch được 2.948 trên 3.053 luật thuộc loại log đã có parser (96,5%); cả kho 3.749 tệp, bỏ 801, trong đó 695 thuộc loại log chưa có. Trước ticket 57 là 2.886 trên 2.982; CloudTrail thêm 49 trên 55, Kubernetes audit 13 trên 16. Ticket 41 thêm `linux/auditd`: 54 trên 54 luật dịch được; bộ mẫu của SigmaHQ không có sự kiện auditd nào được chạy, nên số kêu đúng không đổi. Trong 450 luật đã dịch có mẫu, 447 kêu (99,3%). Ba luật không kêu: hai luật SigmaHQ đã sửa sau thẻ đã ghim, một luật bị phần che bí mật giấu dòng lệnh (T-84).

Câu được phép viết: "dịch được N trên M, SigmaHQ r2026-07-01".

### 3.5 Kho luật, tác giả trên cảnh báo, `content import` (ticket 45)

Phần này theo [ADR-0058](../adr/0058-kho-luat-sigma-va-tac-gia-tren-canh-bao.md).

**Kho nằm trong binary, không trong bảng.** `siem.rules` chỉ có luật ai đó đã chọn. `api` dịch kho ở lần dùng đầu rồi giữ trong bộ nhớ.

| Đường | Quyền | Việc |
|---|---|---|
| Trang `/library`, `GET /v1/library` | `rules.read` | Danh sách, lọc theo `log_source`, `technique` (mã cha khớp cả kỹ thuật con), `level`; xếp theo tên; 50 dòng một trang (REST: `limit` tới 200, `cursor` là mã luật cuối trang trước; mức, con trỏ hay tham số lạ là 400) |
| Trang `/library/{id}`, `GET /v1/library/{id}` | `rules.read` | Tệp siem-go, tác giả, liên kết bản gốc, DRL 1.1, `Notes`, đã kêu trên mẫu hay chưa, tên trường có được kiểm không |
| `POST /library/{id}`, `POST /v1/library/{id}` | như tạo một luật nháp (`rules.draft`) | Thêm **một** luật, qua đúng đường tạo luật nên có cùng kiểm toán (`rule.create`), trần số luật và lời từ chối |

Đường của trang không nằm dưới `/rules` vì `library` là một mã luật hợp lệ, cùng lý do đã có `/new-rule`. Không có đường thêm nhiều luật.

**Rời nháp** (ADR-0034): luật mã `sigma-…` chỉ đổi từ `draft` sang chế độ khác khi mã nằm trong `verified.yaml`, **hoặc** tệp của nó có ít nhất một mẫu `match` dạng dòng thô chạy đạt. Chưa đủ thì 409 kèm câu nói cần gì. Kiểm ở `api.RuleDesk`, chỗ chung của web và REST, trên `Create` (tệp luật cũng mang `mode`, và `Copy` đi qua `Create`) và `SetMode`. `Update` không cần cổng: `detect.Save` từ chối mọi lần đổi chế độ qua đường sửa. `SetMode` đổi đúng phiên bản vừa xét, nên một lần sửa chen giữa ra 409. Không đọc được kho thì cổng đóng. `siemctl rule sync` và `content import` là đường của quản trị với tệp của chính họ, không bị chặn.

Cổng xét theo **mã**: luật đã kêu trên mẫu mà người dùng sửa câu vẫn được tin theo mã, và ai cố ý chép sang mã khác thì không bị chặn (ADR-0058 đã nhận).

**Bản gốc đã đổi:** trang luật so câu của phiên bản 1 (khi `reference` của nó trỏ về kho SigmaHQ) với câu trong kho của cùng mã; khác thì hiện dải báo và hai câu. Bản của người dùng không bị đụng.

**Tác giả đi theo cảnh báo.** Tệp luật thêm khoá `reference` (URL `https`, tối đa 500 ký tự). Lúc tạo cảnh báo, ba đường đánh giá chép `author`, `reference` vào hai cột `rule_author`, `rule_reference`; cảnh báo gộp thêm giữ giá trị của lần tạo. REST và trang cảnh báo hiện chúng; tin báo và webhook thêm `rule_author`, `rule_reference`, và dòng "Tác giả luật: …", "Bản gốc của luật: …" (tin gom giữ dòng tác giả). Cảnh báo cũ để trống.

```text
tệp luật        author: Florian Roth          reference: https://github.com/SigmaHQ/…
alert.Firing    RuleAuthor                    RuleReference
siem.alerts     rule_author                   rule_reference        ← còn nguyên khi luật đã sửa hay gỡ
REST, payload   "rule_author"                 "rule_reference"
```

**`siemctl content import <thư mục>`** đọc:

```text
rules/*.yaml
parsers/<id>.yaml    parsers/samples/<id>.ndjson
lookups/<bảng>.csv   hay <bảng>.<ip|domain|hash|text>.csv   (cần loại khi bảng chưa có)
dashboards/*.yaml    trang chia sẻ không chủ (ticket 59, LLD 14 mục 3.10)
```

- Thư mục được đọc qua `os.Root`, nên liên kết không đi ra ngoài (T-85). Mục lạ ở gốc được báo là bỏ qua; tệp lạ **trong** bốn thư mục là lỗi, vì người viết tưởng nó được nhập.
- Bước một kiểm **mọi** tệp bằng đúng phép của `rule sync`, `parser add`, `lookup load` và trang tự tạo, và gom lỗi của cả bốn loại; một tệp sai thì không ghi gì. Parser mang id đi kèm bị từ chối: sửa nội dung đi kèm là chép ra dưới id khác.
- Bước hai ghi luật, parser và trang trong một giao dịch, rồi nạp từng bảng tra (mỗi bảng một giao dịch như `lookup load`, không chờ `jobs`; hỏng giữa chừng thì in bảng nào chưa vào).
- Luật vào như `rule sync` không `-prune`: thành luật do Git quản, sửa trên web thì `siemctl rule release <id>` trước. Luật do Git quản không có trong thư mục được giữ nguyên.
- Mỗi mục đổi một dòng kiểm toán mang SHA-256 (T-13): `rule.*` và `parser.*` là băm của tệp, `lookup.load` là băm của nội dung bảng như `lookup load`. Nhập lại không đổi gì thì không có dòng.
- Chỉ tài khoản quản trị. Bản cài một máy chạy `siemctl` trong container, nên `siemctl -dir` (và `deploy/single/siemctl.sh` của bản cài bằng script) gắn thư mục vào chỉ đọc ở `/import`; thư mục không có hay có dấu `:` trong đường dẫn thì từ chối trước khi gọi Docker. Tệp phải đọc được với người dùng 65532.

### 3.6 Trang có sẵn và độ phủ ATT&CK (ticket 46)

**Hai trang YAML mới.** `mang` (kết nối, việc bị chặn, DNS) và `windows` (đăng nhập, tiến trình, tài khoản, nhật ký bị xoá). Hành động của tường lửa chưa có trường chung, nên trang `mang` đọc cả `unmapped.action` (FortiGate, LEEF, pfSense) và `unmapped.act` (CEF); điều kiện trên `unmapped` không đẩy xuống kho, nên kho lớn thì ô đó báo "chưa đủ". Trang `windows` lọc theo `parser`; `device.hostname=$may` khớp cả đăng nhập của kênh Security, vì cột máy lấy `dst_endpoint.hostname` khi sự kiện không có `device`.

**Bảng ATT&CK.** `content/attack/enterprise.yaml` giữ `id`, `name`, `tactics` của từng kỹ thuật (bản 20.2: 706 kỹ thuật, 15 chiến thuật), cắt từ `attack-stix-data` bằng `scripts/attack-trim.sh` (`make attack-trim`; ghim phiên bản và SHA-256 của dữ liệu lẫn tệp giấy phép). Trang hiện dòng bản quyền chép nguyên. Tệp khai `license: LicenseRef-MITRE-ATTACK`, và mã này được thêm vào danh sách cho phép của F-22 theo ADR-0032.

**Trường đã thấy.** Đọc `unmapped_json` của 24 giờ lúc mở trang quá chậm (đo: 22 giây cho 10 triệu sự kiện). Theo [ADR-0059](../adr/0059-truong-da-thay-cho-trang-do-phu.md), việc nền `field-seen` của `jobs` chạy 5 phút một lần, đọc lát theo **giờ nhận vào kho** (đo: 0,14 giây cho 35.000 sự kiện), ghi vào `siem.field_seen` nhóm (nguồn, parser, lớp, kênh Windows) cùng từng trường và lần thấy cuối. Cột kênh và giá trị của nó theo [ADR-0067](../adr/0067-kenh-windows-trong-truong-da-thay.md) (TD-110).

```text
jobs, mỗi 5 phút
  mốc = job_state.detail.until của lượt tốt cuối; chưa có hay cũ hơn 24 giờ → giờ kho − 24 giờ
  đọc [mốc, min(mốc + 1 giờ, giờ kho − 1 phút))       ClickHouse, siem_reader
  giao dịch canh quyền (siem_app):
      xoá dòng cũ hơn 7 ngày
      đẩy last_seen của dòng đã có
      chèn dòng mới, tới trần 200.000 của cả bảng      phần thừa → sự cố field-seen-full
  báo cáo {until, rows, skipped}; còn tụt → Again, chạy tiếp ở nhịp sau (5 giây)
```

Lượt lỗi không đụng báo cáo, nên lượt sau đọc lại đúng quãng đó; đọc lại chỉ đẩy `last_seen`. Mới cài hay nâng cấp thì việc đọc bù 24 giờ, khoảng hai phút, và trang ghi "chưa đo" trong lúc đó. Tên có byte NUL, UTF-8 hỏng hay dài quá trần cột bị bỏ trước khi ghi: PostgreSQL từ chối cả câu vì một dòng như vậy, và người gửi log đặt được tên khoá.

```text
field_seen      win | windows | 1007 | …Sysmon/Operational | process.cmd_line, unmapped.EventID, unmapped.Channel
luật L1: class_uid=1007 unmapped.OriginalFileName="certutil.exe"   → không nhóm nào thoả: OriginalFileName chưa từng có
luật L2: class_uid=1007 process.cmd_line CONTAINS "urlcache"       → thoả
luật L3: unmapped.Channel="…PowerShell/Operational" …              → không: nhóm này ở kênh khác
```

**Phép tính** (`internal/coverage`, hàm thuần). Luật đang chạy là `record` hay `alert` và còn biên dịch được. Một luật **có dữ liệu** khi có ít nhất một nhóm mang mọi trường luật khai cần (trừ trường sự kiện nào cũng mang) và `query.Plan.CanMatch` không loại nhóm đó; `CanMatch` biết thêm giá trị cả nhóm cùng mang (`source_id`, `unmapped.Channel`). Một kỹ thuật: **có phủ** khi ít nhất một luật của nó có dữ liệu; **có luật, không có dữ liệu** (gạch chéo) khi có luật chạy mà không luật nào có; **trống** khi không có luật. Kỹ thuật con tính vào cả kỹ thuật cha. Trường sinh từ `lookup` và từ khoá trần là "chưa biết". Chỉ tính nhóm của nguồn người xem được phép (`search.SourcesOf`; `audit` cần `audit.read`).

**Chưa đo.** Chưa có báo cáo, báo cáo cũ hơn một giờ, hay đọc PostgreSQL hỏng: kỹ thuật có luật mang trạng thái chưa đo (REST `state: null`), không tô màu "thiếu dữ liệu" và không ghi 0. Không đọc được luật thì cả trang lỗi 503.

**Đường.** `GET /v1/coverage` và trang `/coverage`, quyền `events.search`; tên và liên kết luật chỉ cho người có `rules.read`, số luật thì ai cũng thấy. Trang có thêm bảng **kênh Windows mà luật đang chạy đọc** (tên lấy từ luật) kèm lần cuối thấy. REST:

```json
{"measured_at":"2026-12-30T08:00:00Z","attack":{"version":"20.2","copyright":"© 2026 The MITRE Corporation. …"},
 "rules":42,
 "techniques":[{"id":"T1110","name":"Brute Force","tactics":["credential-access"],"state":"covered","rules":2,"rule_ids":["…"]}],
 "channels":[{"name":"Security","rules":3,"last_seen":"2026-12-30T07:58:00Z"}],
 "unknown_techniques":[]}
```

**Ô `viz: attack`** của tệp trang không có `query` hay `of`; `dashboard.Service` trả ô `done` không có bảng, và web vẽ cùng lưới theo quyền người xem (một lần đọc độ phủ cho cả trang, đọc hỏng thì chỉ ô đó báo lỗi). REST của dashboard không kèm lưới. Chưa trang đi kèm nào dùng, và trang tự tạo không được dùng (LLD 14).

### 3.7 Hồ sơ máy, người, IP (ticket 47)

Ba tệp `content/profiles/{may,nguoi,ip}.yaml`, đúng định dạng trang, thêm `required: true` cho biến (ADR-0059): biến trống thì không chạy ô nào (trang thường coi trống là "mọi máy"). Đường `GET /profiles/{loại}?v=…&earliest=…&latest=…`, và `GET /profiles/{loại}/panels` cho lượt tự làm mới. Cả hai đòi `events.search` và đi qua `api.Dashboards` như trang bảng số, nên phạm vi nguồn, làn chạy câu, bộ đệm theo dấu quyền và kiểm toán (đối tượng `profiles/<loại>`) không viết lại. Không thêm API REST.

**Biến bắt buộc.** `query.CompileWith(câu, biến, bắt buộc...)`: biến trong danh sách không bao giờ bị bỏ khỏi câu nên được đứng cả dưới `OR` và `NOT` (`src_endpoint.ip=$v OR dst_endpoint.ip=$v`). Giá trị vẫn đi vào cây như một hằng, không đọc lại như câu. Sau `stats`, `eval` vẫn bị từ chối. Kế hoạch biên dịch với giá trị rỗng chỉ để kiểm tệp, không được chạy: `=` với rỗng nghĩa là "thiếu trường đó"; `dashboard.checkVars` từ chối trước.

**Giá trị.** `ip` nhận đúng một địa chỉ (dải CIDR thì 400). `may` và `nguoi` so như phép `=` của ô tìm: gập hoa thường A–Z. Tên tham số lạ hay lặp là 400.

**Ô.** Sự kiện theo giờ, thứ hay đi cùng (`stats count() by … | sort -count | head 10`), 50 sự kiện gần nhất kèm dòng gốc. IP xét cả `src_endpoint.ip` lẫn `dst_endpoint.ip`. "Lần đầu thấy" làm ở ticket 55.

**Cảnh báo.** `alert.Store.ByEntityValue`: 20 cảnh báo mới nhất có thực thể bằng giá trị đó ở đúng trường (`device.hostname`, `user.name`, hay cả hai trường địa chỉ), trong phạm vi nguồn của người xem, chỉ hiện khi có `alerts.read`. Không lọc theo khoảng giờ của trang. Không có chỉ mục theo thực thể (TD-119).

**Liên kết.** Máy, người, IP ở kết quả tìm, chi tiết sự kiện, danh sách và chi tiết cảnh báo, ô bảng và nhãn cột của trang bảng số đều mở hồ sơ; chỗ trước đây bấm để lọc ô tìm thì giữ (ô bảng thêm liên kết "lọc", chi tiết sự kiện thêm "hồ sơ"), để không mất một thao tác đang dùng. Không có liên kết khi giá trị có ký tự giấu mặt hay byte hỏng, dài quá 1 KiB, không đọc được thành IP, hay là giá trị thực thể có thể đã bị cắt lúc lưu. Chú giải của biểu đồ đường chưa là liên kết.

### 3.8 `siemctl upgrade` và tiếp quản (ticket 48)

`upgrade` chạy bằng binary **bản mới**, vì compose và tệp triển khai nhúng trong đó. Image phải cùng phiên bản với binary.

```text
siemctl upgrade -dir /etc/siem-go -image siem-go:v0.9.1 [-stores]
 1 kiểm      khoá tệp; bản cài đang xanh; đĩa trống; image đúng bản; tên image cũ còn chỉ đúng image đang chạy
             image Kafka, ClickHouse hay PostgreSQL đổi mà thiếu -stores → dừng, chưa đụng gì
 2 sao lưu   pg_dump -Fc qua `compose exec` → upgrades/<giờ>/postgres.dump (0600); pg_restore --list
             chép compose.env, siem.yaml, stack/ vào cùng thư mục
 3 chuẩn bị  viết stack.new/; sinh bí mật mới nếu bản mới cần, không ghi đè bí mật cũ
 4 bảng      `migrate up` bằng image mới, bản cũ vẫn đang chạy      lỗi → dừng; không có gì để quay lui
 5 đổi       stack.new → stack; `compose up -d --wait siem-go`      ┐ lỗi → quay lui
 6 thử       /readyz trong 3 phút, rồi smoke trong 2 phút           ┘
 7 xong      ghi tệp installed; giữ 3 thư mục upgrades/ gần nhất
   quay lui  trả stack/, compose.env; up bản cũ; smoke → mã thoát 1. Quay lui cũng hỏng → mã thoát 2, in việc phải làm
```

- **Trạng thái** ghi vào `upgrade.json` (tệp tạm, fsync, đổi tên) **trước** mỗi bước. Chạy lại sau khi mất điện: đang ở bước 1 tới 4 thì làm lại từ đầu; ở bước 5, 6 thì quay lui trước.
- `SIGINT`, `SIGTERM` trong bước 5, 6: quay lui bằng context riêng có hạn, không bỏ dở.
- **Không tự khôi phục PostgreSQL** từ bản dump: làm vậy là mất mọi cảnh báo và thay đổi ghi sau đó. Bản dump dành cho người làm tay.
- **Quay lui không che được mọi thứ:** bản cũ không hiểu cột mới, ví dụ luật đã gỡ bằng `-prune` chạy lại trên bản chưa biết `removed_at`.
- **Chỉ thêm** được giữ bằng `TestMigrations_UpOnlyAdds`: phần `Up` của migration mới không được có `DROP TABLE`, `DROP COLUMN`, `RENAME`, `ALTER COLUMN … TYPE`; những migration đã có nằm trong danh sách miễn.
- **Gián đoạn:** vài giây giữa hai bản; bộ thu HTTP gửi lại, **syslog UDP trong lúc đó mất**, và `upgrade` nói vậy trước khi làm.
- **Ba container kho:** `up` của Compose không đụng chúng khi định nghĩa không đổi; chỉ siem-go và các service của profile bị tạo lại (`--force-recreate`).
- **Hai lệnh cùng lúc:** khoá `flock` trên `<thư mục>/.lock`; lệnh thứ hai bị từ chối ngay, không chờ.

**Tiếp quản** bản cài bằng script: `install` thấy `secrets.env` và `compose.env` không có dấu của `siemctl` thì in việc sẽ làm và **dừng**; chạy tiếp cần `-adopt`.

1. Đòi khôi phục thử đạt trong 48 giờ; bản cài không khai sao lưu thì đòi thêm `-without-backup`.
2. Đọc `secrets.env`, `tokens.env` thành `secrets/<TÊN>` (0600). Khoá lạ cũng giữ, không bỏ cái nào. Một DSN hay mật khẩu bị sửa tay (khác thứ `siemctl` suy ra được) thì **dừng và nói tên biến**: `siemctl` không cất bản thứ hai, chạy tiếp là âm thầm bỏ giá trị đã sửa.
3. Viết `compose.env` mới, **giữ** dự án `siem-go-single` (nên giữ volume), cổng, dải mạng, CA, mã bản cài, profile `hang-ngay`, và mọi khoá người vận hành tự thêm. Cổng lấy từ `siem.yaml`; ba cổng syslog, web, quản trị khác mặc định thì ghi thêm `SINGLE_SYSLOG_PORT`, `SINGLE_WEB_PORT`, `SINGLE_ADMIN_PORT`. Vector giữ lại: `vector.yaml` nhúng vào binary. **`loggen` dừng** (mục 12).
4. Image Kafka, ClickHouse, PostgreSQL của bản mới khác bản đang chạy thì **từ chối**: một lần tiếp quản không bao giờ đổi image kho.
5. Dừng và thay container (không cần `sudo`), dựng bằng stack mới, `smoke`.
6. Đạt: ghi unit systemd từ binary (dịch vụ, sao lưu, khôi phục thử, tạm dừng chuông canh) vào đúng đường dẫn cũ, nên liên kết systemd đang có trỏ sang nội dung mới sau `daemon-reload` hay lần bật máy; đổi tên tệp cũ thành `*.pre-adopt`. Hỏng: trả `compose.env`, `up` bằng tệp Compose cũ (đọc từ nhãn của container), kiểm `/readyz` và mã image, xoá `secrets/`, `stack/` vừa tạo. Không gửi sự kiện thử bằng bản cũ. `current/`, `releases/` không bị đụng ở cả hai đường.

Phần `deploy/single/siemctl.sh` làm (nạp `secrets.env`, `recovery.env`, `pgbackrest.conf` cho lệnh sao lưu chạy trên máy chủ) chuyển vào `siemctl -dir`. `loggen` chuyển sang profile `demo`; `deploy/single/compose.sh` bật cả hai profile khi `compose.env` có `hang-ngay`, nên bản cài script chạy như cũ cho tới khi được tiếp quản.

`setup.sh`, `up.sh`, `single-upgrade.sh` chỉ xoá sau khi tiếp quản đạt trên một **bản khôi phục** của bản đang giữ log thật: `scripts/single-restore-copy.sh` dựng nó, [tiep-quan.md](../van-hanh/tiep-quan.md) ghi các bước. Tới lúc đó còn hai đường cài (TD-108).

### 3.9 `siemctl doctor` (ticket 49)

Hai nửa: nửa trên máy chủ, và `siemctl doctor -inside -json` chạy một container trong mạng của bản cài. Mỗi phép khám hạn 10 giây, chạy đồng thời, in theo thứ tự cố định, cả lệnh tối đa 90 giây. Mã thoát 0 (xanh), 1 (vàng), 2 (đỏ).

| Phép | Vàng | Đỏ |
|---|---|---|
| Đĩa (in đầu tiên) | trống dưới 20% | dưới 10% |
| Docker, từng container | đang khởi động; tự khởi động lại từ 3 lần, lần cuối trong 24 giờ | thiếu, không chạy, không khoẻ |
| Kafka: tới được, đủ topic, nhóm đọc không đứng | nhóm đứng (còn bản ghi chờ mà 5 giây sau chưa nhích), hay chờ quá 10.000 bản ghi | không tới được, thiếu topic |
| ClickHouse | việc `disk-check` đang thấy đĩa sẽ đầy trong vài ngày | không tới được, bản sao chỉ đọc ở database của bản cài |
| PostgreSQL | lược đồ **mới hơn** bản đang chạy (đúng như sau khi quay lui) | không tới được, lược đồ thiếu |
| `/readyz` của siem-go | có target đang tự ngừng nhận việc | không 200 |
| Chứng chỉ (cửa nhận, web, CA) | còn dưới 30 ngày | hết hạn |
| Phiên bản: binary, `installed`, image đang chạy | lệch; một lần nâng cấp hay tiếp quản còn dở | |
| Tệp `*.pre-adopt` của tiếp quản (T-87) | còn trên đĩa | |
| Sao lưu, khôi phục thử | quá 26 giờ, quá 8 ngày, **chưa khai nơi chép ra ngoài máy** | lần cuối hỏng |

Phần trăm trống của đĩa tính như `df` (không kể khối dành cho root), đo ở ổ của Docker và ổ của thư mục cài. ClickHouse không đo ổ lần nữa.

Phép ở máy chủ: đĩa, container, `/readyz`, phiên bản, tệp cũ. Phép trong container: Kafka, ClickHouse, PostgreSQL, chứng chỉ, sao lưu. Container khám không chạy được, hay không trả dòng nào, thì ra một dòng **đỏ** nêu những gì chưa được khám; cả nửa này có hạn 60 giây (gồm việc dựng container). `-inside -json` luôn thoát 0.

Lỗi in ra là loại lỗi và gợi ý, không in chuỗi lỗi gốc của thư viện kho (có thể mang mật khẩu trong DSN, T-17). Lệnh trong gợi ý nêu đúng thư mục cài đang khám. Không dùng Prometheus.

### 3.10 Demo và việc cần làm (ticket 50)

`install --demo` dựng bản **riêng**: thư mục `/etc/siem-go-demo` (khi không gõ `-dir`), dự án `siem-go-demo`, cổng lệch 100, dải `10.91.85`, profile `demo` có `loggen`. Tệp `installed` ghi thêm dòng `demo`; `compose.env` ghi `COMPOSE_PROFILES=demo` và `SINGLE_LOGGEN_IMAGE`. Cài xong và các phép kiểm khói qua rồi thì `install` tạo nguồn `gia-lap` (parser `sshd`), cấp token vào `secrets/SINGLE_LOGGEN_TOKEN` và dựng `loggen`.

Hai loại bản cài không đổi sang nhau (T-88). `install` từ chối: `-demo` trên thư mục đã có bản thật hay bản cài bằng script; không `-demo` trên thư mục của bản thử; `-demo` cùng `-adopt`. `installed` và `compose.env` nói khác nhau về việc này thì mọi lệnh đọc bản cài đều dừng. `loggen` chỉ tồn tại dưới profile `demo`, và với bản không phải demo `siemctl` còn đặt `SINGLE_LOGGEN_TOKEN` rỗng cho lệnh Compose.

Khác bản thật ở hai điểm nữa: **không** ghi unit systemd (tên unit trùng với bản thật, nên bản thử không tự sao lưu theo lịch và không tự chạy lại phần dựng sau khi máy khởi động ngoài `restart` của Compose); và cần thêm image `siem-go-loggen:<phiên bản>`, dựng bằng `make image-loggen LOGGEN_IMAGE=…`, preflight kiểm có image đúng phiên bản. `upgrade` giữ image `loggen` cũ, chỉ đòi nó còn: `loggen` là thứ sinh log giả, không đi theo bản phát hành.

Trang `/todo` và `GET /v1/todo` (quyền `health.read`, không tham số, trả `{"items":[{key,title,detail,page?,warning?}]}`) tính từ trạng thái sẵn có, không bảng mới, không nút bỏ qua:

| `key` | Còn khi | Đọc từ |
|---|---|---|
| `offsite-backup` | PostgreSQL chưa đẩy WAL ra ngoài (`archive_mode` tắt), hoặc chưa khai `archive.endpoint` | PostgreSQL và cấu hình; cùng câu với `doctor` |
| `first-source` | chưa nguồn nào ngoài `smoke` và `gia-lap` đã gửi log | `siem.source_seen` |
| `blocklist` | chưa bật danh sách tải nào | `siem.feeds` |
| `idle-rules` | chưa thêm luật nào từ kho (trang `/library`), hay còn luật ở chế độ khác `alert` (trang `/rules`) | `siem.rules` |

Hàng cuối gộp hai tình huống dưới một khoá, vì [ADR-0066](../adr/0066-duong-rest-viec-can-lam.md) chốt bốn khoá. "Chưa thêm luật nào từ kho" là chưa có luật nào mang mã `sigma-…` và đứng trước: bản vừa cài luôn có luật đi kèm chỉ ghi nhận, nên xét theo thứ tự kia thì không ai được chỉ tới kho.

Lời nhắc sao lưu còn hiện ở `/health`, khung vàng trong phần "Bản cài", đến khi khai đủ cả hai. Trang `/todo` chỉ dẫn link tới trang mà người xem mở được.

### 3.11 Chia việc song song

Ticket 39, 43, 48 làm được cùng lúc, mỗi ticket một người, không sửa chung tệp mã.

**ADR:** 39 và phần `query.hostname` của 43 dựa trên ADR-0057; 44 (khoá `reference`) và 45 trên ADR-0058; 46 trên ADR-0059. Cả ba đã chấp nhận ngày 30/12/2026.

| Ticket | Được sửa | Không đụng |
|---|---|---|
| 39 | `internal/normalize/**` (gồm `parsers/{jsonrec,kv,csvrec,cef,leef}`, `decl`, `gate`), `internal/rulesample`, `content/parsers/{cef,leef}.yaml` và mẫu, `internal/content/parsers.go` nếu phép thử parser đổi | `internal/query`, `internal/sigma`, `installer`, `deploy/` |
| 43 | `internal/sigma/**` (mới), `internal/query` (`CanMatch` ở tệp mới, `query.hostname`), `internal/storage` (đẩy xuống `query.hostname`), `.golangci.yml` (luật depguard cho `sigma`), hàng `sigma` của [bảng gói](../kien-truc.md) | `normalize`, `content/`, `Makefile` |
| 48 | `internal/installer/**`, `internal/siemctl/{install,installer,upgrade,siemctl}.go`, `deploy/**`, `scripts/`, `migrations/` (chỉ thêm test), `Makefile`, `docs/van-hanh/` | `normalize`, `query`, `content/` |

Tệp tài liệu chung (`kien-truc.md`, `mo-hinh-de-doa.md`, `no-ky-thuat.md`): mỗi ticket chỉ sửa hàng của mình; T-84 tới T-88 và TD-100 đã cấp ở đây.

Thứ tự sau đó: 40 sau 39; 41 sau 39 **và** 43 (cần `query.hostname`); 42 sau 38; 44 sau 43 **và** 39 (cần `keeps`, `Schema()`); 45 sau 44; 46 sau 40, 44; 47 sau 46; 49, 50 sau 48.

## 4. Dữ liệu

### 4.1 PostgreSQL

```sql
-- ticket 45
ALTER TABLE siem.alerts
    ADD COLUMN IF NOT EXISTS rule_author    text NOT NULL DEFAULT '' CHECK (char_length(rule_author) <= 200),
    ADD COLUMN IF NOT EXISTS rule_reference text NOT NULL DEFAULT '' CHECK (char_length(rule_reference) <= 500);

-- ticket 46 (cột channel: ADR-0067)
CREATE TABLE IF NOT EXISTS siem.field_seen (
    source_id text        NOT NULL,
    parser    text        NOT NULL,
    class_uid bigint      NOT NULL,
    channel   text        NOT NULL DEFAULT '' CHECK (char_length(channel) <= 160),
    field     text        NOT NULL CHECK (char_length(field) <= 160),
    last_seen timestamptz NOT NULL,
    PRIMARY KEY (source_id, parser, class_uid, channel, field)
);
GRANT SELECT, INSERT, DELETE ON siem.field_seen TO siem_app;
GRANT UPDATE (last_seen) ON siem.field_seen TO siem_app;
GRANT SELECT ON siem.field_seen TO siem_api;
```

Ghi một lượt (`internal/coverage/store.go`) trong một giao dịch: `DELETE` dòng quá 7 ngày, `UPDATE … SET last_seen = greatest(…)` cho dòng đã có, rồi một CTE chèn dòng chưa có với `LIMIT` bằng chỗ còn trống. Chỉ một `jobs` giữ việc này tại một thời điểm (quyền chạy có thế hệ), nên không cần `ON CONFLICT`.

Câu đọc lát ở ClickHouse (`internal/storage/fieldseen.go`; điều kiện "trường có mặt" của mỗi cột lấy từ chính bộ dịch câu tìm, nên "đã thấy" và `user.name=*` cùng một nghĩa):

```sql
SELECT source_id, parser, class_uid,
  if(lengthUTF8(JSONExtractString(unmapped_json, 'Channel')) <= 150, JSONExtractString(unmapped_json, 'Channel'), '') AS channel,
  max(ingest_time), groupUniqArrayArray(512)(JSONExtractKeys(unmapped_json)),
  max(user_name != ''), …                    -- mỗi trường có cột mà sự kiện có thể thiếu
FROM events
WHERE ingest_time >= {from} AND ingest_time < {to} AND source_id != 'findings'
GROUP BY source_id, parser, class_uid, channel
ORDER BY source_id, parser, class_uid, count() DESC, channel
LIMIT 64 BY source_id, parser, class_uid
```

Trường của hàng phong bì (`raw_data`, `source_id`, `time`, `class_uid`, …) luôn coi là có.

### 4.2 Danh tính và biên tin cậy

- Nguồn của sự kiện vẫn từ danh tính kết nối; không trường nào của CEF, LEEF, kv, JSON đổi được nó (INV-03).
- `content import`, `upgrade`, `doctor`, `install` chạy bằng người có quyền trên máy và Docker (T-69 áp nguyên).
- Kho, độ phủ, hồ sơ dùng quyền và phạm vi nguồn của **người xem**.
- Mối đe doạ mới: T-84 (che bí mật giấu lệnh khỏi luật), T-85 (nội dung và mẫu của bên ngoài), T-86 (người gửi log làm nổ tài nguyên qua bộ đọc mới), T-87 (bản dump và bí mật cũ trên đĩa), T-88 (dữ liệu mẫu lẫn vào bản thật).

### 4.3 Đã chạy thử (30/12/2026)

| Thứ | Cách | Kết quả |
|---|---|---|
| Hai DDL và câu upsert ở 4.1 | PostgreSQL 18.7 trong container riêng không mạng, sau `bootstrap.sql` và mọi migration hiện có | Chạy được, chạy lại được; ghi lát cũ không kéo `last_seen` lùi |
| Câu đọc lát, và cùng câu trên 24 giờ | `clickhouse local` 26.8.62.8, 4 luồng, i7-12700H, dữ liệu sinh: 24 khoá `unmapped` mỗi sự kiện | 35.000 sự kiện: 0,14 giây. 10 triệu (4,8 GiB `unmapped`): 22 giây |
| Dạng câu của bộ dịch (`NOT f=*`, `IN`, `=~` có `\"`, `unmapped.a.b_2`) | `query.Compile` | Biên dịch được; `query.hostname` hôm nay chưa gọi tên được |
| Dịch và bắn luật | Phép thử 5 | 133/133 trên mẫu của bản ghim |
| Nâng cấp; image cố ý hỏng; Ctrl-C và `kill -9` giữa lúc thử (ticket 48) | Docker 29.10, bản cài vứt đi | Đạt; tự về bản cũ; chạy lại quay lui rồi làm tiếp |
| Tiếp quản bản cài script `d598136` trên bản chép volume, rồi nâng cấp nó | `single-restore-copy.sh`, Docker | Đạt; image hỏng thì bản cũ chạy lại |
| `storage.sh`, `backup run`, xuất bản lưu, `restore verify` trên bản đã tiếp quản | SeaweedFS tạm làm kho S3 | Đạt |
| Nạp tay bản dump trước nâng cấp | `pg_restore --clean --if-exists --single-transaction` | Đạt, sau đó `smoke` đạt |
| Unit systemd sinh ra | `systemd-analyze verify`, **không** cài bằng `sudo` | Không lỗi |
| Tiếp quản trên bản chép của **bản đang giữ log thật** (01/01/2027) | `single-restore-copy.sh /etc/siem-go`, rồi `install -adopt` lên `v0.1.0-289-g33238fe` | Đạt, `doctor` không mục đỏ. Lần chạy đầu script từ chối: đường dẫn chứng chỉ **trong container** (`/etc/siem-go/certs/`) trùng thư mục cài mặc định; chốt kiểm nay bỏ đúng tiền tố đó. Script không có bài tự động, và các lần thử trước dùng thư mục khác nên không lộ |
| Tiếp quản chính **bản đang giữ log thật** (02/01/2027) | `restore verify`, rồi `install -adopt` lên `v0.1.0-289-g33238fe`; bốn lệnh `sudo systemctl` | Đạt sau 46 giây, `doctor` không mục đỏ, dòng journald quanh lúc đổi khớp từng phút với kho. Chưa thấy hai timer chạy dưới quyền root, chưa bật lại máy |

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Trường mỗi dòng của một bộ đọc; tên; độ sâu JSON | 256; 128 byte; 16 | Base Event, `parse_error` |
| Cột CSV | 256 | Base Event |
| Bộ đọc nối | 3 | Lỗi biên dịch |
| Điều kiện của một `when` dạng danh sách | 8 | Lỗi biên dịch |
| Phần tử `split_array`; trường ngoài mảng | 1.000; 4 KiB | Cả dòng một Base Event, `split_limit` |
| Bản ghi gom trước khi ghi ra Kafka | 10.000 | Ghi khúc đó rồi đi tiếp |
| Zip SigmaHQ: cỡ, số mục | 16 MiB, 10.000 | `sigma.Load` lỗi; kho trống kèm câu báo, phần còn lại chạy |
| Zip SigmaHQ: một mục | 64 KiB | Bỏ riêng mục đó kèm lý do, không đọc quá trần; các mục khác vẫn nạp |
| Câu dịch ra | 8 KiB (trần sẵn có) | Không dịch |
| Luật tức thời (LLD 12): đang bật; kể cả nháp | 2.000; 4.000 | Thêm từ kho bị từ chối, nói trần nào |
| `field_seen`: trường một nhóm; cả bảng | 512; 200.000 dòng | Trường thừa không ghi; bảng đầy thì mở sự cố `field-seen-full` |
| `field_seen`: kênh cho một (nguồn, parser, lớp); tên kênh, tên khoá | 64; 150 byte | Giữ kênh nhiều sự kiện nhất; kênh quá dài tính như rỗng, khoá quá dài bị bỏ |
| Một lượt `field-seen` | lát tối đa 1 giờ, hạn 30 giây | Lượt sau đi tiếp |
| `content import`: tệp mỗi loại; một tệp | 200; 64 KiB | Từ chối cả lần |
| `upgrade`: dump; `/readyz`; smoke; bản giữ | 30 phút; 3 phút; 2 phút; 3 | Dừng hay quay lui |
| `doctor`: một phép; cả lệnh | 10 giây; 90 giây | Phép đó đỏ, "quá hạn" |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| Kafka chết giữa lúc ghi các khúc của `split_array` | Như hôm nay: bên gửi không thấy gì | `normalizer` thử lại, không commit; đọc lại ra đúng mã cũ |
| ClickHouse chết hay chậm: `field-seen` | Trang độ phủ dùng số cũ, ghi giờ của lần đo cuối | Lượt lỗi, mốc không tiến, `jobs` mở sự cố như mọi việc nền |
| PostgreSQL chết: kho luật, độ phủ, hồ sơ, `/todo` | Kho vẫn xem được (nằm trong binary), thêm luật trả 503; độ phủ "chưa đo" | Như các trang hiện có |
| ClickHouse chậm: hồ sơ | Ô đó ghi chưa xong, ô khác vẫn vẽ | Làn nền của dashboard |
| Docker chết hay treo: `upgrade`, `doctor` | Dừng kèm câu báo trong hạn | Mọi lệnh Docker có context có hạn |
| Đĩa đầy lúc `pg_dump` | `upgrade` dừng ở bước 2 | Chưa đụng bản đang chạy |
| Một kho treo lúc `doctor` | Phép đó đỏ "quá hạn", các phép khác vẫn in | Mỗi phép một goroutine, context riêng |
| Mất điện giữa `upgrade` | Chạy lại lệnh: tự quay lui hay làm lại | `upgrade.json` |
| Zip SigmaHQ hỏng | `/library` và `/v1/library` trả 503 kèm câu báo; luật `sigma-…` đang nháp chỉ rời nháp bằng mẫu | Không làm sập `api`; log lỗi. Chưa lên trang sức khoẻ (TD-111) |

Không phần nào của đợt này đổi đường nhận: 200 vẫn nghĩa là đã bền (INV-01).

## 7. Quan sát

- `siem_normalize_split_events_total{source}`; lần chạm trần nằm trong số `parse_errors` sẵn có với `split_limit`.
- `siem_jobs_field_seen_rows`, thời gian lượt như mọi việc nền.
- `sigma.Load` log một dòng: số dịch, số bỏ, thời gian. Không log nội dung luật lỗi ngoài mã và lý do.
- `upgrade`, `install -adopt` in từng bước ra màn hình và vào `upgrades/<giờ>/upgrade.log`; không bí mật.
- Dòng kiểm toán: thêm luật từ kho, `content import`.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `parsers/winevent.Field` | Chuyển thành `parsers.Field`; `winevent` giữ tên cũ làm bí danh trong commit đầu, bỏ ở commit sau | 39 |
| `decl` | Khung trường chung cho mọi bộ đọc; `sshd.golden.json` không được đổi byte nào | 39 |
| `normalize.Result`, `service.handle`, `trial`, `gate` | Thêm `Children` | 39 |
| `query` | Thêm `CanMatch`, `query.hostname` | 43 |
| `detect.Rule` | Khoá `reference`. Ở ticket 44, vì test của nó đưa luật đã dịch qua `detect.Parse` và khoá lạ là lỗi | 44 |
| `alert`, `notify` | Hai cột, hai trường tin | 45 |
| `dashboard` | `required` cho biến, `viz: attack` | 46, 47 |
| `installer`, `siemctl` | `upgrade`, `-adopt`, unit systemd, `-dir` thay `siemctl.sh` | 48 |
| `scripts/single-upgrade.sh`, `deploy/single/{setup,up}.sh`, đích `make single-*` | Xoá sau khi tiếp quản đạt trên bản khôi phục | 48 |

Cây xanh sau mỗi ticket: mọi thay đổi chỉ thêm, trừ việc xoá script.

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| Bộ đọc trên byte bất kỳ | `FuzzJSONRec_T09`, `FuzzKV_T09`, `FuzzCSVRec_T09`, `FuzzCEF_T09`, `FuzzLEEF_T09` | 39 |
| Trần ở biên (256, 257 trường; 1.000, 1.001 phần tử) | bảng ca | 39 |
| Trùng khoá chấm | `TestDecl_DottedKeyConflict` | 39 |
| Mã sự kiện con; đọc lại ra cùng mã | `TestProcess_SplitArray_INV11` | 39 |
| Chết giữa hai khúc ghi | `TestService_SplitArray_ResumeNoLoss` (integration) | 39 |
| Mỗi phép một ca khớp, một ca không, chạy qua `MatchRow` | `TestSigma_Modifiers` | 43 |
| Trích chuỗi: `\`, `"`, `*` ở cả hai cách | bảng ca + `FuzzSigmaQuote`: dịch một giá trị bất kỳ rồi khớp đúng giá trị đó | 43 |
| Phép phân biệt hoa thường dưới `not` | `TestSigma_CasedUnderNot` | 43 |
| Đầu vào bất kỳ; luật tham chiếu một selection lớn nhiều lần | `FuzzSigmaParse`, `TestSigma_ExpansionBounded` | 43 |
| Trường parser giữ thì luật khớp được hay nói ra | `TestLogsources_ParsersKeepFields` trên mọi ca Windows của `content/parsers`; `TestSigma_DefenderFieldNames` | 43 |
| `CanMatch` khớp với `MatchRow`: dòng nào khớp thì nhóm của nó thoả được | `FuzzCanMatch` | 43 |
| Dịch cộng bỏ bằng tổng; ngưỡng 80% | `TestSigma_ReasonForEverySkip`, `content report` | 44 |
| Tác giả trên cảnh báo và tin | `TestSigma_AuthorOnAlert` | 45 |
| Rời nháp | `TestRuleDesk_SigmaLeavesDraftNeedsSample` | 45 |
| Nguồn im thì hết màu | `TestCoverage_SilentSource` | 46 |
| Ba trạng thái, kênh Windows, bảng đi kèm | `TestCompute`, `TestCompute_Channels`, `TestAttack_Notice`, `TestAttack_CoversShippedRules`, `TestPlan_CanMatch_Channel` | 46 |
| Câu đọc trường đã thấy trên kho thật | `TestEvents_FieldsSeen` (integration) | 46 |
| Quyền, phạm vi nguồn, "chưa đo", thoát chữ | `TestCoverageDesk`, `TestCoverage_REST`, `TestCoverage_Page`, `TestDashboard_AttackPanel` | 46 |
| Sáu trang chạy trên dữ liệu `loggen` | `TestBuiltinDashboards` (integration) | 46 |
| Khoá lạ không làm phình bảng | `TestFieldSeen_Caps_T86` | 46 |
| Giá trị độc; quyền | `TestProfile_VarIsLiteral`, `TestProfile_ViewerScope`, `TestProfile_BadAddress`, `TestRoutes_EveryRouteDenied` | 47 |
| Biến bắt buộc; không chạy khi thiếu thực thể | `TestCompileWith_Required`, `TestDashboard_Profile` | 47 |
| Cảnh báo theo thực thể | `TestStore_ByEntityValue` (integration) | 47 |
| Ba trang hồ sơ chạy trên dữ liệu `loggen`; câu báo đổi định dạng thấy chúng | `TestBuiltinDashboards`, `TestPageReads_Profiles` | 47 |
| Hỏng ở từng bước 1 tới 6; mất điện; tín hiệu | `TestUpgrade_SmokeFail_Rollback`, `TestUpgrade_ResumeFromState` với `Docker` giả | 48 |
| Chỉ thêm | `TestMigrations_UpOnlyAdds` | 48 |
| Tiếp quản giữ bí mật, mã, CA, cổng | `TestInstall_AdoptsScriptInstall` | 48 |
| Nâng một bản cố ý hỏng trên Docker thật | chạy tay trên bản khôi phục, ghi vào ticket | 48 |
| Một hệ treo không treo cả lệnh | `TestDoctor_HangingCheck` (synctest) | 49 |
| Không nạp mẫu vào bản thật | `TestInstall_DemoNeverOnReal_T88` | 50 |

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| Gieo cả kho Sigma vào `siem.rules` ở trạng thái nháp | Hơn 2.000 dòng sát trần 4.000; bản chụp của `matcher` và trang luật phình; mỗi lần nâng cấp phải viết lại; "không có nút bật tất cả" thành vô nghĩa |
| Dịch lúc build ra tệp và commit | Thêm một bản thứ hai của kho để lệch; dịch lúc chạy tốn dưới một giây. Lợi mất: không xem được diff bản dịch trong Git; `content report` bù phần số |
| Parser 4688 ghi thêm `unmapped.Image` để câu khỏi cần `OR` | Đổi dữ liệu đã lưu và không áp cho sự kiện cũ; `OR` đo được 92 tới 100% |
| Thêm phép phân biệt hoa thường vào ngôn ngữ truy vấn | Đổi cú pháp, đường đẩy xuống kho và INV-08 vì 118 luật; xem lại khi có số kêu nhầm thật |
| Nới trần 8 KiB cho luật của kho | 9 luật trên 1.414 |
| Ép danh sách vào một regex để câu ngắn | Regex chậm hơn so chuỗi ở `matcher`, trần mẫu 1 KiB |
| Độ phủ đọc ClickHouse lúc mở trang, có cache | 22 giây lần đầu, và mỗi phạm vi nguồn một cache |
| Độ phủ lấy mẫu một phần sự kiện | Loại sự kiện hiếm (xoá nhật ký) bị sót, kỹ thuật báo thiếu dữ liệu sai |
| Materialized view gom trường lúc ghi | Thêm việc và chỗ hỏng vào đường ghi của `event-sink` |
| `upgrade` tự khôi phục PostgreSQL khi quay lui | Mất dữ liệu ghi sau bản dump |
| Tiếp quản im lặng khi `install` thấy bản cũ | Đổi bí mật, unit và `loggen` mà người chạy không biết |

## 11. Nợ và việc còn mở

- TD-100: che bí mật trong XML làm hỏng tham chiếu số (có sẵn, tìm ra ở phép thử 5). Đã trả ngày 30/12/2026, trước ticket 44.
- T-84 chưa có biện pháp.
- Tỉ lệ 80% mới đo cho `process_creation` (99,2%); các loại khác đo ở ticket 44, dưới ngưỡng thì việc là thêm ánh xạ.
- Luật "qua thẳng" của kênh Windows chưa được kiểm tên trường bằng máy. Một tên sai thì luật vẫn dịch được và không bao giờ kêu; bảng tên có dấu cách của `windefend` là chỗ đã gặp.
- Bản SigmaHQ đã ghim có một luật 295 KB (`driver_load_win_vuln_drivers.yml`), quá trần 64 KiB một mục của mục 5. Chốt ngày 30/12/2026: bỏ riêng mục đó kèm lý do và giữ trần; nâng trần không cứu được vì câu dịch ra cũng vượt trần 8 KiB của một câu. Cái mất: kho đi kèm không có luật bắt driver dễ bị lợi dụng theo băm; muốn có thì phải viết luật tra bảng.
- Parser Windows chưa thử trên máy Windows thật (TD-79); số 4688 là đổi từ mẫu Sysmon.
- FortiGate, pfSense, Suricata, CEF, LEEF chưa thử với thiết bị thật (TD-105).
- Bộ dịch không có bộ tham chiếu để so.

## 12. Cần ddevtk xem

Ba ADR (chấp nhận ngày 30/12/2026, ddevtk):

1. **ADR-0057:** hợp đồng parser (bộ đọc nối, `when` danh sách, `split_array`, `keeps`) và trường `query.hostname`. Có một ngoại lệ của ADR-0040: sự kiện con chỉ giữ byte của phần tử.
2. **ADR-0058:** kho luật nằm trong binary; khoá `reference`; tác giả trên cảnh báo, REST, webhook; điều kiện rời nháp.
3. **ADR-0059:** bảng `field_seen` và `GET /v1/coverage`.

**Thêm khi làm ticket 46** (chấp nhận ngày 30/12/2026, ddevtk): [ADR-0067](../adr/0067-kenh-windows-trong-truong-da-thay.md), cột kênh Windows trong `field_seen`, và `channels`, `rules`, `unknown_techniques`, `rule_ids` trong `GET /v1/coverage`.

Những chỗ **yếu hơn hoặc khác điều đã chốt**:

| Chỗ | Đã chốt | Ở đây | Cái mất |
|---|---|---|---|
| `cased`, `re` không `i` | kế hoạch: `=~ "(?-i:…)"` | Không làm được vì ngôn ngữ truy vấn gập A–Z: khớp rộng hơn, hoặc bỏ luật khi nằm dưới `not` | Thêm kêu nhầm ở khoảng 118 luật; một số luật không có |
| Trường Sigma của kênh Windows (`security`, `system`, …) | chỉ dùng trường parser khai | Qua thẳng mọi tên | Một tên lạ cho luật không bao giờ kêu; chặn bằng cổng rời nháp và trang độ phủ |
| Luật trong kho | F-21: luật đi kèm đạt mẫu của nó và có mã ATT&CK | Kho Sigma không theo F-21; chỉ luật đi kèm ở `content/rules/` theo | Luật trong kho có thể chưa từng được thử trên dữ liệu nào cho tới khi qua cổng rời nháp |
| Dịch Sigma | "dịch lúc build" | Dịch một lần lúc chạy từ zip đã ghim; ngưỡng 80% vẫn làm đỏ CI | Không xem được diff bản dịch |
| Quay lui của `upgrade` | "hỏng thì về bản cũ" | Chỉ tiến trình siem-go; đổi image kho phải xin bằng `-stores` và **không** tự lui | Nâng ClickHouse, Kafka, PostgreSQL hỏng thì làm tay |
| Tiếp quản | giữ bản cài như đang có | `loggen` bị dừng, vì kế hoạch cấm dữ liệu mẫu trong bản thật; dữ liệu cũ của nó vẫn còn | Muốn có log giả thì dựng `install --demo` |
