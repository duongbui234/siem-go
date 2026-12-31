# Bài 40: viết mẫu theo tài liệu định dạng, không chép

## 1. Ticket này làm gì

Ba parser đi kèm cho thiết bị mạng: `fortigate` (`[syslog, kv]`), `pfsense` (`[syslog, csv]`), `suricata` (`[syslog, json]`). Gần như mọi thứ là tệp YAML. Go chỉ đổi hai chỗ, vì dòng thật của thiết bị không đúng sách: gói `syslog` nhận dòng không có tên máy, và `kv` đọc cả dòng khi header hỏng.

```sh
go test -run 'TestContentParsers_F21/(fortigate|pfsense|suricata)' ./internal/normalize/gate/  # sáu cổng
go run ./cmd/siemctl parser test content/parsers/pfsense.yaml content/parsers/samples/pfsense.ndjson
```

**Mẫu.** Không chép dòng ví dụ trong tài liệu của hãng: chữ đó là của họ. Cách làm: đọc tài liệu để biết **tên và thứ tự trường**, rồi tự dựng dòng với dữ liệu bịa, địa chỉ lấy trong dải dành cho tài liệu (`203.0.113.0/24`, `198.51.100.0/24`, `2001:db8::/32`) và dải riêng. Mỗi dòng mẫu ghi `source` và `license`. Cái mất: mẫu chỉ đúng bằng mức mình hiểu tài liệu (TD-105).

## 2. Đi theo một đầu vào

pfSense ở dạng BSD mặc định gửi:

```text
<134>Dec 30 10:00:02 filterlog[4211]: 72,,,1000000103,igb1,match,pass,out,4,0x0,,64,51111,0,DF,17,udp,60,10.1.1.25,203.0.113.53,53124,53,56
```

Không có tên máy. RFC 3164 nói sau giờ là tên máy, nên bản cũ đọc `filterlog[4211]:` làm tên máy rồi báo `missing rfc3164 tag`. `Parse3164` (`internal/normalize/parsers/syslog/syslog.go`) giờ xét chữ đó trước:

```go
host, after, ok := bytes.Cut(rest, []byte(" ")) // host = "filterlog[4211]:", after = "72,,,…"
// …
if isTagWithPID(host) {                         // true: kết thúc "]:", trong ngoặc toàn chữ số, tên không rỗng
	host = nil                                  // không có tên máy; rest giữ nguyên "filterlog[4211]: 72,,,…"
} else {
	rest = after                                // dòng thường đi nhánh này, như cũ
}
end := bytes.IndexAny(rest, "[: ")              // đọc TAG: "filterlog", rồi "[4211]", rồi ":"
```

Sau header: `app = "filterlog"`, `msg = "72,,,…"`. `csv` cắt `msg` thành cột. Chín cột đầu có tên khai trong tệp, phần sau tên theo vị trí:

```text
rulenr=72  tracker=1000000103  interface=igb1  reason=match  action=pass  direction=out  ip_version=4
c16=17  c17=udp  c19=10.1.1.25  c20=203.0.113.53  c21=53124  c22=53  c23=56
```

(`subrulenr`, `anchor`, `c11` rỗng nên không vào `unmapped`.) Rồi chọn ca:

```yaml
- name: ipv4-co-cong
  when:
    - {field: app, eq: filterlog}   # đúng
    - {field: ip_version, eq: "4"}  # đúng
    - {field: c17, in: [tcp, udp]}  # đúng → mọi điều kiện đúng, ca này nhận
    - {field: c20, exists: true}    # đúng
```

Kết quả: lớp 4001, `dst_endpoint` = `203.0.113.53:53`, `unmapped.action = pass`. Ba ca còn lại (IPv4 không cổng, IPv6 có và không cổng) chỉ khác vị trí cột. Dòng ICMP trượt điều kiện `c17` nên rơi xuống ca kế.

## 3. Khái niệm Go mới

**`bytes.Cut` và `HasSuffix` thay cho regex ở đường nóng.** `isTagWithPID` kiểm "tên[số]:" bằng ba lệnh, không cấp phát. Trong TypeScript bạn viết `/^[^\[]+\[\d+\]:$/.test(token)`; ở Go, regex chạy được nhưng chậm hơn nhiều cho một phép kiểm mà mọi dòng RFC 3164 đều đi qua.

**Trả chữ về chỗ cũ thay vì sao chép.** `rest`, `host`, `after` đều là lát cắt trỏ vào cùng mảng byte. "Bỏ tên máy" chỉ là không dời `rest`. Giống `subarray` của `Uint8Array`, không giống `slice` của chuỗi JS (tạo chuỗi mới).

**Phương thức trên giá trị.** `func (r reader) skipsPrefix() bool` nhận một bản sao của `reader`; nó chỉ đọc nên không cần con trỏ. Đặt câu hỏi thành một phương thức có tên để `readHeader` đọc như câu nói: "header hỏng, bộ kế bỏ qua được chữ lạ thì đi tiếp".

## 4. Đọc thêm trong mã

- `content/parsers/suricata.yaml`: `dns.queries` là một mảng nên `json` giữ nó nguyên chuỗi; `regex` lấy `rrname` đầu tiên. Bản trả lời của Suricata 8 đảo `src`/`dest`.
- `content/parsers/fortigate.yaml`: `set` ghi `unmapped.proto` bên cạnh `connection_info.protocol_name`, vì trường đã được `set` đọc thì không tự vào `unmapped`, và giao thức không có trong bảng sẽ mất.
- `TestShippedNetwork_Broken_T40` (`content/parsers_test.go`): đầu vào hỏng không thành sự kiện mạng sai.

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026; mỗi cái làm test đỏ, rồi trả lại:

1. Vô hiệu nhánh `isTagWithPID` trong `Parse3164`. Cổng 3 của `pfsense` đỏ: `not read: syntax: missing rfc3164 tag` (bảy mẫu dạng BSD).
2. Trong ca `dns-tra-loi-v3`, không đảo hai đầu. Cổng 3 của `suricata` đỏ: `dst_endpoint.ip = "10.1.1.25", want "10.1.1.2"`.
3. Bỏ `kv` khỏi `skipsPrefix`. `TestChain_KVHeaders` và cổng 3 của `fortigate` đỏ: `want colon after rfc3164 tag`.

## 6. Tự kiểm

1. Vì sao nhận dòng không tên máy không cần thêm tuỳ chọn nào trong tệp parser?
2. FortiGate có cả `eventtime` lẫn giờ header. Parser lấy cái nào, vì sao?
3. Một cảnh báo IDS của Suricata đọc từ `eve.json` (không header syslog) mang giờ nào?

<details>
<summary>Đáp án</summary>

1. Tên máy không chứa được `[`, nên `tên[số]:` chỉ có một cách đọc. Trước đó dòng như vậy luôn lỗi hay đọc sai.
2. `eventtime`: số epoch không lẫn múi giờ; giờ RFC 3164 thiếu năm và múi.
3. Lúc viết bài: giờ nhận, vì ca lớp 0 không được `set` gì, kể cả `time` (TD-106). Từ 31/12/2026 ([ADR-0065](../../adr/0065-ca-chua-co-lop-duoc-dat-gio-thiet-bi.md), [bài 40b](40b-gio-cua-thiet-bi.md)): giờ `timestamp` của chính dòng đó.

</details>
