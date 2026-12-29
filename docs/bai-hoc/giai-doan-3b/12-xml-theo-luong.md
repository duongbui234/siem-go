# Bài 12: Đọc XML theo luồng, từ dữ liệu của người lạ

## 1. Ticket này làm gì

Thêm bộ đọc `windows_event` và parser `windows-security`: đăng nhập được và hỏng (4624, 4625), tạo tiến trình (4688), tạo tài khoản (4720), xoá nhật ký (1102). Máy Windows gửi XML bằng Fluent Bit ([mẫu cấu hình](../../../deploy/collectors/fluent-bit-windows.yaml)). **Chưa thử trên máy Windows thật.**

```bash
siemctl source create may-ke-toan -parser windows-security
# gửi XML từ máy Windows, rồi:
siemctl query 'class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip'
go test -race ./internal/normalize/...
go test ./internal/normalize/parsers/winevent/ -run '^$' -fuzz FuzzWinEvent_T09 -fuzztime 60s
```

## 2. Đi theo một đầu vào

Một đăng nhập hỏng (rút gọn phần `System`):

```xml
<Event xmlns='…'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID>
  <TimeCreated SystemTime='2026-12-30T03:00:00.1234567Z'/><Channel>Security</Channel><Computer>WIN-01</Computer></System>
  <EventData><Data Name='TargetUserName'>a&lt;b &amp; c</Data><Data Name='IpAddress'>::ffff:45.9.1.2</Data>
    <Data Name='IpPort'>0</Data><Data Name='WorkstationName'>-</Data><Data Name='LogonType'>10</Data>
    <Data Name='SubStatus'>0xc000006a</Data></EventData></Event>
```

[`winevent.Parse`](../../../internal/normalize/parsers/winevent/winevent.go) đọc ra:

```text
Key      = "Security/Microsoft-Windows-Security-Auditing/4625"
Computer = "WIN-01"
Time     = 2026-12-30 03:00:00.1234567 UTC
Fields   = EventID=4625, Channel=Security, Provider_Name=…-Security-Auditing, Computer=WIN-01,
           TargetUserName=a<b & c, IpAddress=::ffff:45.9.1.2, IpPort=0, WorkstationName=-, LogonType=10, SubStatus=0xc000006a
                          └ thực thể &lt; &amp; đã được giải
```

Rồi [`Program.parseWindows`](../../../internal/normalize/decl/decl.go):

```text
p.frame(...)                     → khung trống, một ô cho mỗi tên mà tệp nhắc tới
điền ô theo tên                  → event_key, TargetUserName, IpAddress, IpPort="0", LogonType…
                                   WorkstationName="-"  → không điền: "-" nghĩa là không có
ca dang-nhap      (…/4624)       → không khớp
ca dang-nhap-hong (…/4625)       → khớp
  set status_id, severity_id     → const 2
  set user.name                  → "a<b & c"
  set src_endpoint.ip, as: ip    → ::ffff:45.9.1.2 → 45.9.1.2
  set src_endpoint.port          → 0 → không ghi (0 là "không có")
  set src_endpoint.hostname      → ô rỗng → bỏ
  set dst_endpoint.hostname      → "WIN-01"
trường mà set không đọc          → unmapped: EventID, Channel, Provider_Name, LogonType, SubStatus
                                   (WorkstationName="-" bị bỏ)
```

Sự kiện 4672 (chưa có ca) đi cùng đường tới hết vòng thử ca, rồi rẽ sang `windowsBase`: Base Event có giờ, máy, và **mọi** trường ở `unmapped`, nên `unmapped.EventID=4672` vẫn tìm ra.

### Vì sao khoá chọn ca có cả kênh

Ai trên máy Windows cũng ghi được một sự kiện vào kênh `Application`, đặt tên bên phát và mã tuỳ ý. Ca viết `when: {field: EventID, eq: '4624'}` thì người đó tạo ra "đăng nhập thành công của admin từ địa chỉ X" lúc nào cũng được. Kênh `Security` thì chỉ hệ điều hành ghi, và tên kênh trong XML do dịch vụ nhật ký điền.

## 3. Khái niệm Go mới

### `xml.Decoder.Token`: đọc từng mảnh

`xml.Unmarshal` đọc cả tài liệu vào một struct: ai viết tài liệu thì người đó quyết định nó lớn bao nhiêu, sâu bao nhiêu. `Decoder.Token` trả **từng mảnh** (mở thẻ, chữ, đóng thẻ), nên trần được xét ngay trong lúc đọc và dừng được giữa chừng:

```go
tok, err := r.dec.Token()      // xml.StartElement{Name: {Local: "Data"}, Attr: [...]}
switch t := tok.(type) {       // Token là any: phải hỏi nó thật ra là kiểu gì
case xml.StartElement:         // t có kiểu StartElement trong nhánh này
case xml.EndElement:
case xml.CharData:             // []byte, đã giải &lt; &amp;
}
```

`switch t := tok.(type)` là type switch. Trong TypeScript gần nhất là `switch (tok.kind)` trên một union có trường phân biệt; Go không cần trường đó vì giá trị interface tự mang kiểu. Trong Node, cặp `Unmarshal` và `Token` giống `JSON.parse` so với một bộ đọc kiểu SAX.

**Bẫy:** `CharData` chỉ sống tới lần gọi `Token` kế tiếp. Muốn giữ thì chép ra (`b.Write(t)` là chép).

### Callback đi cùng độ sâu

```go
func (r *reader) children(depth int, f func(xml.StartElement) error) error
```

`Parse` mô tả cấu trúc bằng các lời gọi lồng nhau (`Event` → `System` → từng trường), còn việc đếm tầng và đọc thẻ đóng nằm một chỗ. `f` là closure nên đọc ghi được biến của hàm ngoài (`system.provider = …`). Giống truyền callback trong TypeScript.

Đọc phần tử lá thì dùng **vòng lặp** đếm `level`, không đệ quy: XML lồng một vạn tầng không làm lớn ngăn xếp.

### Fuzz

```go
func FuzzWinEvent_T09(f *testing.F) {
	f.Add(event(system, "<EventData><Data Name='a'>x</Data></EventData>")) // hạt giống
	f.Fuzz(func(t *testing.T, line string) { /* không panic; kết quả trong trần */ })
}
```

Go tự biến đổi các hạt giống theo độ phủ mã. Fuzz bắt panic, không tự bắt **chậm**: chỗ nối chuỗi bậc hai lúc đầu (`Value += "\n" + value` cho tên lặp, một dòng 256 KiB đầy `<Data/>` chép hàng GB) được thấy khi đọc lại mã, rồi đo thời gian trên bảy dòng dựng để hại (chậm nhất 50 ms).

## 4. Vì sao không làm cách khác

- **Che bí mật trên cả dòng như log chữ.** Dòng lệnh `tool.exe password="x` (nháy không đóng) làm bước che ăn tới hết dòng, XML hỏng, sự kiện thành Base Event: ai chạy lệnh cũng giấu được tiến trình của mình khỏi mọi luật. Vì vậy XML được che theo từng đoạn chữ giữa hai thẻ.
- **Nhận JSON của một chương trình gửi thay vì XML.** Đổi chương trình gửi là đổi parser; XML là dạng của chính Windows (G3B-4). Cái mất: tốn đĩa Kafka và CPU hơn.
- **Thêm thao tác "và" vào tệp parser** để so kênh, bên phát và mã riêng. Tập thao tác là hợp đồng; một trường ghép `event_key` làm được việc đó mà không mở rộng ngôn ngữ.

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026:

1. Trong [`maskPayload`](../../../internal/normalize/secrets.go), đổi `return maskXML(line)` thành `return maskSecrets(line)`. `TestProcess_WindowsXML_T39_T81` đỏ: "nháy không đóng: class 0 error "syntax"", và `s3cret two` còn trong kho.
2. Trong [`winevent.Parse`](../../../internal/normalize/parsers/winevent/winevent.go), bỏ `clean(...)`. `TestWinEvent_Process` và một ca của `TestParse` đỏ: một byte `\x07` trong dòng lệnh làm mất cả sự kiện.
3. Trong [windows-security.yaml](../../../content/parsers/windows-security.yaml), đổi `when` của ca `dang-nhap` thành `{field: EventID, eq: '4624'}`. `TestWinEvent_ForgedAndUnknown` đỏ, và cổng 4 báo "junk line 6 was read as class 3002": một trong các dòng rác là sự kiện giả ở kênh `Application`.

## 6. Tự kiểm

1. Vì sao `Parse` trả một lỗi cố định thay vì bọc lỗi của `encoding/xml`?
2. Một sự kiện 4688 không có `ParentProcessName`. Ô đó có thể mang giá trị của sự kiện trước không?
3. `unmapped.NewProcessName` đã có `process.file.path`, sao còn chép?

<details>
<summary>Đáp án</summary>

1. Lỗi đó chép tên phần tử lấy từ dòng log. Lỗi đi vào log và lời báo; chữ của log không được đi theo (T-17).
2. Không: `Program.release` gọi `clear(f.slots)` trước khi trả khung về pool, nên trường vắng mặt đọc ra rỗng.
3. `process.file.path` nằm trong `ocsf_json` nhưng câu tìm không gọi tên được (không có cột). Luật hay so đường dẫn đầy đủ của tiến trình, nên nó cũng phải ở `unmapped`.

</details>
