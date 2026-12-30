# 41: DNS, DHCP và auditd: lớp 4003, 4004

## Ticket này làm gì

Thêm bốn parser đi kèm: `bind`, `dnsmasq`, `dhcp`, `auditd`, đều là tệp YAML trong `content/parsers/`. DNS thành lớp 4003 (tên miền tìm bằng `query.hostname`), DHCP thành 4004, đăng nhập của auditd thành 3002. Phần Go nhỏ: `kv` đọc được hai thói quen của auditd, `query.Plan.CanMatch` biết thêm "giá trị của cả nhóm", và bộ dịch Sigma dịch được luật `linux/auditd`.

```sh
go run ./cmd/siemctl parser test content/parsers/dnsmasq.yaml content/parsers/samples/dnsmasq.ndjson
# gate 1  pass  compiles
# …
# gate 5  pass  IPs, users and hosts of the samples are mapped
```

## Đi theo một đầu vào

Một dòng thật của ISC dhcpd, qua `content/parsers/dhcp.yaml`:

```text
<30>Dec 30 12:24:54 gw1 dhcpd[985]: DHCPREQUEST for 10.99.0.100 (10.99.0.1) from 9a:03:3b:c2:70:92 (may-ke-toan) via veth0
```

`read: [syslog]` cắt header trước: `host="gw1"`, `app="dhcpd"`, `msg="DHCPREQUEST for …"`. Rồi các ca được thử **theo thứ tự trong tệp**, ca đầu khớp thì dừng:

```yaml
- name: isc-discover      # msg không bắt đầu bằng DHCPDISCOVER → bỏ qua
- name: isc-offer         # không phải DHCPOFFER → bỏ qua
- name: isc-request       # khớp, dừng ở đây
  when: {field: msg, regex: '^DHCPREQUEST for (?P<ip>[0-9.]+)(?: \((?P<may_chu>[0-9.]+)\))? from (?P<mac>…)(?: \((?P<ten_may>.*)\))? via (?P<cong>[^\s:]+)(?:: (?P<ghi_chu>.*))?$'}
                          # ip="10.99.0.100", may_chu="10.99.0.1", mac="9a:03:…", ten_may="may-ke-toan",
                          # cong="veth0", ghi_chu="" (không có ": …" ở cuối)
  class: 4004
  activity: 3             # 3 = Request trong OCSF; mỗi loại thông điệp một ca vì activity phải là số
  set:
    src_endpoint.ip: {from: ip, as: ip}                 # "10.99.0.100"
    dst_endpoint.ip: {from: may_chu, as: ip}            # "10.99.0.1"
    src_endpoint.hostname: {from: ten_may}              # "may-ke-toan", nhưng câu tìm không đọc cột này
    unmapped.client_hostname: {from: ten_may}           # nên chép thêm: unmapped.client_hostname="may-ke-toan"
    unmapped.mac: {from: mac}
    unmapped.dhcp_note: {from: ghi_chu}                 # rỗng → bước này không ghi gì
    # … severity_id, device.hostname, metadata.product.name, unmapped.interface
```

Tên máy là chữ **máy xin địa chỉ tự đặt**. `(?P<ten_may>.*)` tham lam, nên nó ăn tới `) via ` **cuối cùng**: máy tự đặt tên `a) via eth9: x` thì tên vẫn là cả chuỗi đó và cổng vẫn là `veth0`.

Dòng DNS cũng đi đúng đường đó. `1 10.99.0.1/45478 query[AAAA] mail.example.test from 10.99.0.1` (dạng `log-queries=extra` của dnsmasq) khớp ca `hoi` và ra `class_uid=4003`, `query.hostname="mail.example.test"`, `src_endpoint.port=45478`, `unmapped.query_type="AAAA"`.

### auditd: một dòng, hai lượt `kv`

```text
type=USER_AUTH msg=audit(1798632000.123:101): pid=2201 … msg='op=… acct="root" res=failed'<0x1D>UID="root"
```

```yaml
read:
  - syslog
  - kv                      # lượt 1 đọc msg của syslog
  - kv: {from: msg_2}       # lượt 2 đọc msg='…'
```

```text
lượt 1   type="USER_AUTH"
         msg="audit(1798632000.123:101):"     # tên msg đã có chủ từ đây…
         msg_2='op=… acct="root" res=failed'  # …nên cái msg thứ hai thành msg_2
         UID="root"                           # 0x1D ngăn hai cặp, như dấu cách
lượt 2   acct="root", res="failed", addr="203.0.113.7"
```

Hai chỗ phải sửa `internal/normalize/parsers/kv/kv.go`, cả hai đều là dòng thật làm bộ đọc cũ hỏng:

```go
// isSep báo byte c ngăn hai cặp: chính sep, hay 0x1D khi sep là dấu cách.
func isSep(c, sep byte) bool { return c == sep || (sep == ' ' && c == enrichedSep) }
```

```go
case c == quote:
	switch rest := data[i+1:]; {
	case len(rest) == 0 || isSep(rest[0], sep):              // msg='…' đóng đúng chỗ
		return b.String(), i + 1, nil
	case sep == ' ' && bytes.HasPrefix(rest, []byte(escapedEnrichedSep)):
		return b.String(), i + 1 + len(escapedEnrichedSep), nil // rsyslog viết 0x1D thành chữ "#035"
	case quote == '\'':                                      // acct="a'b": dấu ' này là chữ của giá trị
		b.WriteByte(c)
		continue
	}
	return "", 0, errBad                                     // a="x"y vẫn là lỗi như trước
```

Nhánh thứ ba là chỗ đáng nhớ. auditd không thoát dấu `'`, nên trước đó ai đặt tên đăng nhập `a'b` là dòng đăng nhập hỏng của họ không đọc được và **không luật nào đếm**.

## Khái niệm Go mới

### Closure nhớ biến của vòng lặp

`groups()` trong `internal/sigma/logsources.go` dựng mỗi loại bản ghi một nhóm, mỗi nhóm mang một hàm:

```go
for _, kind := range kinds {                 // "CWD", "EXECVE", "PATH", …
	own := set(r.Common, r.Kinds[kind])
	out = append(out, query.Group{
		Has:   has(func(field string) bool { return own[field] }),
		Value: func(name string) (string, bool) { return kind, name == "unmapped."+r.Field },
	})
}
```

Hàm `Value` chạy **sau** khi vòng lặp xong, mà vẫn trả đúng `kind` của vòng tạo ra nó. Từ Go 1.22 mỗi vòng có một biến `kind` riêng, giống `for (const kind of kinds)` của TypeScript. Trước 1.22 cả vòng dùng chung một biến và mọi nhóm sẽ cùng trả loại cuối, giống lỗi `for (var i …)` trong JavaScript.

`query.Group` là một struct có ba trường kiểu hàm. Trong NestJS bạn sẽ khai một interface rồi viết một class cho mỗi chiến lược; ở đây ba closure là đủ, và trường nào `nil` thì nghĩa là "không biết".

### Map không có thứ tự

```go
kinds := slices.Sorted(maps.Keys(r.Kinds))
```

Duyệt `map` của Go ra thứ tự **ngẫu nhiên mỗi lần** (cố ý), khác `Object.keys` hay `Map` của JavaScript vốn giữ thứ tự chèn. `maps.Keys` trả một iterator, `slices.Sorted` gom nó thành slice đã xếp.

### Regex của Go là RE2

Nhóm đặt tên viết `(?P<ip>…)` (JavaScript viết `(?<ip>…)`). RE2 không có lookahead và backreference, đổi lại thời gian luôn tuyến tính: dòng do người ngoài viết không làm regex chạy mãi được.

## Vì sao không làm cách khác

**Ghép các dòng của auditd thành một sự kiện.** Luật Sigma sẽ đòi được `type=EXECVE` cùng `name` của `PATH`. Nhưng normalizer đọc từng bản ghi Kafka, chạy nhiều bản, và được giết bất cứ lúc nào: ghép là phải giữ trạng thái giữa các dòng, chờ dòng chưa tới, và ra cùng một `event_id` khi đọc lại (ADR-0036 mục 7 đã loại). Cái mất được nói ra thay vì giấu: luật đòi hai loại bản ghi nhận `never_one_record` khi nhập, không thành một luật câm.

```text
{type: EXECVE, name: /etc/shadow}
  nhóm EXECVE   type đúng, name không có trường này  → không bao giờ
  nhóm PATH     type sai                              → không bao giờ
  … nhóm "còn lại"  type không phải loại nào đã kể (Excluded) → không bao giờ
→ never_one_record
```

**Một ca DHCP cho mọi loại, lấy activity từ chữ.** Tệp parser chỉ cho `activity` là một số (hay method HTTP). Thêm bảng ánh xạ là đổi hợp đồng tệp parser, cần ADR, chỉ để bớt vài chục dòng YAML.

## Thử phá

1. Trong `kv.go`, bỏ nhánh `case quote == '\'':`. `TestRead` đỏ (`nháy đơn nằm trong giá trị bọc nháy đơn: syntax: not a line of key=value pairs`) và `TestContentParsers_F21/auditd` đỏ ở cổng 3 (`sample 6: not read`).
2. Trong `logsources.go`, bỏ `Excluded` của nhóm cuối. `TestSigma_Auditd` đỏ: `name của PATH trên EXECVE` lại dịch được, vì nhóm "còn lại" không còn biết nó không phải EXECVE.
3. Trong `logsources.yaml`, đổi `only:` thành `[]`. `trường riêng của hai loại` đỏ: `a0` và `nametype` bỗng cùng nằm được trên một bản ghi "còn lại".

## Tự kiểm

1. Vì sao dòng `forwarded … to …` của dnsmasq là lớp 0 chứ không phải một câu hỏi 4003 nữa?
2. `do-mat-khau` đếm một lần đăng nhập SSH hỏng trên auditd thành mấy, và vì sao?
3. Vì sao `parser dnsmasq` phải có mẫu cho cả các ca DHCP?

<details><summary>Đáp án</summary>

1. Nó là chính câu hỏi ngay trên đó được chuyển lên máy chủ tuyến trên. Đếm cả hai thì mọi phép đếm theo tên hay theo phút bị gấp đôi.
2. Hai: PAM ghi `USER_AUTH`, sshd ghi `USER_LOGIN`, cả hai đều là 3002 hỏng và siem-go không ghép (TD-115).
3. `include: dhcp` chép mọi ca vào parser đó, và cổng 4 đòi mọi nhánh có mẫu: ca nào không mẫu nào chạm là chỗ ánh xạ sai có thể nằm yên.

</details>
