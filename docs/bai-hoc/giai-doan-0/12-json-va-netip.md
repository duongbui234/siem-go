# Bài 12. `json.RawMessage`, byte không phải UTF-8 và `netip.Addr`

## 1. Ticket này làm gì

Dòng log gốc trước đây nằm hai lần trong mỗi bản ghi `events.norm` và mỗi dòng kho: một lần ở `raw_data`, một lần nữa trong `ocsf_json`. Giờ `ocsf_json` bỏ `raw_data` và `unmapped`; `chquery.JoinOCSF` ghép lại lúc đọc. Kèm `chquery.IPText` để địa chỉ hiện đúng dạng quen thuộc.

Đo trên 100.000 dòng sshd mẫu (dòng gốc trung bình 113 byte):

| Đo | Trước | Sau |
|---|---|---|
| Một bản ghi `events.norm` | 1131 B | 969 B |
| Một dòng trong kho, sau nén | 160 B | 136,5 B |
| Riêng cột `ocsf_json`, sau nén | 70,6 B | 47,1 B |

Vì sao cần `IPText`, thử trên lab:

```bash
docker compose -p siem-go-lab -f deploy/lab/compose.yaml exec clickhouse clickhouse-client -u siem_lab --password lab-only-clickhouse \
  -q "SELECT toIPv6('203.0.113.9'), toIPv6('::')"
```

```text
::ffff:203.0.113.9	::
```

Cột `src_ip` là kiểu IPv6, nên địa chỉ IPv4 nằm dưới dạng `::ffff:…` và "không có địa chỉ" là `::`.

## 2. Đi theo một đầu vào

Đầu vào là một dòng sshd có địa chỉ sai (`999.1.1.1`), nên parser không đọc được phần xác thực:

```text
<86>1 2026-11-25T02:15:17Z acme-bastion-01 sshd 1 - - Failed password for root from 999.1.1.1 port 3 ssh2
```

Trong `Normalizer.build` (`internal/normalize/normalize.go`):

```go
unmapped := unmappedJSON(ev.Unmapped) // {"app_name":"sshd","proc_id":"1"}
ev.Unmapped = nil                     // để marshal(ev) phía dưới không chép nó lần nữa
// …
OcsfJson:     marshal(ev),            // {"class_uid":0,…,"siem":{…,"parse_error":"syntax"}}, không có raw_data, unmapped
RawData:      env.GetPayload(),       // nguyên văn từng byte
UnmappedJson: unmapped,
```

Ba phần đi qua Kafka rồi thành ba cột. Lúc đọc:

```go
full, err := chquery.JoinOCSF(ocsfJSON, rawData, unmappedJSON)
```

```go
var event map[string]json.RawMessage
json.Unmarshal(ocsfJSON, &event)   // 9 khoá; mỗi giá trị vẫn là đoạn byte JSON cũ, chưa giải mã
raw, _ := encodeJSON(string(rawData))
event["raw_data"] = raw            // "<86>1 … ssh2", không thoát < >
event["unmapped"] = unmappedJSON   // chép nguyên đối tượng
encodeJSON(event)                  // khoá xếp theo bảng chữ cái
```

```text
{"activity_id":0,…,"raw_data":"<86>1 2026-11-25T02:15:17Z … port 3 ssh2",…,"unmapped":{"app_name":"sshd","proc_id":"1"}}
```

Nếu dòng không có phần chưa hiểu thì `unmapped_json` rỗng, nhánh `len(unmappedJSON) > 0` không chạy, và kết quả không có khoá `unmapped`.

## 3. Khái niệm Go mới

### `json.RawMessage`: giữ nguyên, chưa giải mã

Là `[]byte` mà `encoding/json` hiểu là "đoạn JSON này để nguyên". Giải mã vào `map[string]json.RawMessage` thì chỉ lớp ngoài cùng được tách; giá trị bên trong không bị đụng.

Bẫy: giải mã vào `map[string]any` thì mọi số thành `float64`, mất chữ số khi quá 2^53: `9007199254740993` ra `9007199254740992`. JavaScript cũng vậy với `JSON.parse`, vì TypeScript chỉ có một kiểu `number`. `type_uid`, mốc nano giây hay mã giao dịch trong log đều có thể lớn như thế.

### Chuỗi Go là byte, không phải ký tự

`string` chứa byte bất kỳ, kể cả byte không tạo thành UTF-8 (khác `string` của JavaScript, vốn là UTF-16). Vì vậy `string(rawData)` không mất gì. Nhưng ra khỏi Go thì có luật:

- Trường `string` của protobuf **từ chối** byte hỏng: `proto.Marshal` trả lỗi.
- JSON chỉ chở Unicode: `encoding/json` thay mỗi byte hỏng bằng U+FFFD (`�`).

`validUTF8` trong `normalize.go` dùng `[]rune(s)` để thay **mỗi byte** hỏng bằng một U+FFFD, giống hệt `encoding/json`. `strings.ToValidUTF8` gộp một dãy byte hỏng thành **một** U+FFFD, nên cột `user_name` và `ocsf_json` sẽ lệch nhau.

Chuyện này không chỉ là thẩm mỹ: trước ticket này, một dòng sshd có byte hỏng trong tên đăng nhập làm `proto.Marshal` lỗi, `normalizer` thoát, khởi động lại đọc đúng dòng đó và thoát tiếp.

### `netip.Addr`: địa chỉ IP là một giá trị

Khác `net.IP` (một slice), `netip.Addr` là struct nhỏ: so bằng `==`, làm khoá map được, không cấp phát. Ba điều `IPText` dùng:

- `netip.IPv6Unspecified()` là `::`, ở đây nghĩa là "không có".
- `ip.Unmap()` đổi `::ffff:203.0.113.9` về `203.0.113.9`; địa chỉ IPv6 thật giữ nguyên.
- Zero value `netip.Addr{}` là "không hợp lệ", khác `::`. `IsValid()` phân biệt.

## 4. Vì sao không làm cách khác

**Giữ `ocsf_json` đầy đủ cho đơn giản.** Đọc chỉ cần một cột. Nhưng mỗi dòng tốn thêm 15% đĩa và mỗi bản ghi Kafka thêm 14%, trên đường nóng nhất của hệ thống, suốt thời gian giữ.

**Bỏ cột `raw_data`, lấy dòng gốc từ `ocsf_json`.** JSON không chở được byte hỏng: bằng chứng gốc sẽ bị đổi. Cột `raw_data` còn có chỉ mục tìm chữ.

## 5. Thử phá

Đã chạy thử, rồi trả mã về như cũ.

1. Trong `JoinOCSF`, đổi `map[string]json.RawMessage` thành `map[string]any`. `TestJoinOCSF/số_quá_2^53_giữ_nguyên` đỏ: nhận `9007199254740992`.
2. Trong `IPText`, bỏ `.Unmap()`. `TestIPText` đỏ: `"::ffff:203.0.113.9"`.
3. Trong `validUTF8`, dùng `strings.ToValidUTF8(s, "\uFFFD")`. `FuzzProcess_AlwaysEncodes_T40` đỏ: cột có một `�`, `ocsf_json` có hai.

## 6. Tự kiểm

1. Vì sao `ev.Unmapped = nil` không làm mất dữ liệu?

<details><summary>Đáp án</summary>Nội dung đã được mã hoá vào biến <code>unmapped</code> ngay dòng trên và đi bằng trường <code>unmapped_json</code>.</details>

2. Vì sao `encodeJSON` tắt `SetEscapeHTML`?

<details><summary>Đáp án</summary>Mặc định Go viết <code>&lt;</code> thành <code>\u003c</code> để JSON nhúng được vào HTML. Dòng syslog bắt đầu bằng <code>&lt;PRI&gt;</code> nên sẽ khó đọc, mà JSON này không nhúng vào HTML.</details>

3. Một log ghi địa chỉ nguồn thật là `0.0.0.0`. `IPText` trả gì?

<details><summary>Đáp án</summary><code>"0.0.0.0"</code>: trong cột nó là <code>::ffff:0.0.0.0</code>, khác <code>::</code>.</details>
